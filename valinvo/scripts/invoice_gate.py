#!/usr/bin/env python3
"""Hook of the Valinvo plugin: keeps signed validation receipts and blocks sending unchecked invoices.

One script, two hook events (it reads `hook_event_name` from stdin):

* PostToolUse of a validate tool: stores the server's signed proof as the receipt for `documentSha256`. This code
  writes the receipt, never the model.
* PreToolUse: (a) before a new check, the old receipt for that content is dropped, so a check that fails leaves
  nothing to reuse; (b) a send / submit / publish action that names an invoice file is denied unless the file has a
  receipt that is signed by the server (Ed25519 and ML-DSA-65), says valid, is about these exact bytes and is not
  older than VALINVO_RECEIPT_MAX_AGE_MINUTES (default 30); (c) writing to the receipts or to this code is denied.

The receipt is trusted for its signatures only: hash, result and time are read from the signed payload, so editing
the stored file changes nothing or breaks it.

Local only: it makes no network call and sends nothing. Python 3 standard library only.
Limits (see the README): which commands count as "sending" is a list of patterns, an invoice is found only when its
path is named in the command or tool input, and a PDF counts as checked only when validate_invoice_from_url checked that exact file.
"""
import base64
import glob
import hashlib
import json
import os
import re
import shlex
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import signatures  # noqa: E402  (our own module, next to this file)

try:
    import fcntl
except ImportError:  # Windows: no file lock; the guard still works
    fcntl = None

OWN_PREFIX = "mcp__plugin_valinvo_valinvo__"
# Any server name (the plugin's, one added with an API key, a connector): only a valid signature makes a result count.
CHECK_TOOL = re.compile(r"^mcp__.+__validate_invoice(?:_from_url)?$")  # detect_format never says valid
WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
DEFAULT_MAX_AGE_MINUTES = 30
CLOCK_SKEW_SECONDS = 300
PLUGIN_ROOT = Path(__file__).resolve().parent.parent
GUARD_FILES = ("invoice_gate.py", "signatures.py", "proof_keys.json", "hooks.json")
# Commands that write without a redirect or one of the usual verbs. Only used for the guard's own files.
OTHER_WRITERS = re.compile(r"\b(?:curl\b.*\s(?:-[a-zA-Z]*[oO]\b|--output|--remote-name)|wget|tar|unzip|patch|ditto|git\s+(?:checkout|restore|apply))\b")
CHANGE_WORDS = {"write", "edit", "create", "move", "copy", "delete", "remove", "rename", "save", "update", "append", "put"}
HOME_SPELLING = re.compile(r"\$\{HOME\}|\$HOME\b|\$env:USERPROFILE\b|(?<![\w/])~(?=/|\\|$)")
MAX_ENTRIES = 500
# On Windows without Git Bash, Claude Code has no Bash tool and runs commands through a PowerShell tool.
SHELL_TOOLS = {"Bash", "PowerShell"}

# Commands that send data somewhere else. Only matter when an invoice file is named in the same command.
# Where a command name may start: the beginning of a line or of a part of it, or the script given to
# another shell (`bash -lc "…"`, `eval "…"`, `powershell -Command "…"`, `cmd /c "…"`), with or without a path.
SCRIPT = r"""(?:(?<!\S)(?:-[a-zA-Z]*c|-(?i:Command)|/[cC]|eval)\s*["'])"""
COMMAND_START = r"""(?:^|[\s;&|(`]|""" + SCRIPT + r""")(?:(?:(?:/usr|/usr/local|/opt/homebrew)?/s?bin/|\\)?)"""
def quoted_name(tool: str) -> str:
    """The tool with its path in quotes, as Windows paths with spaces need: `& "C:\\Program Files\\curl.exe" -T …`."""
    return r"""|(?:^|[\s;&|(])["'](?:[^"'\n]{0,300}[/\\])?""" + tool + r"""(?:\.exe)?["'](?=\s)"""


# curl and wget send only with certain options, which are looked for up to the end of that one command (simple_command).
FETCHERS = (
    (
        re.compile(COMMAND_START + r"""(?:[^\s;&|(`'"]*[/\\])?curl(?:\.exe)?\b""" + quoted_name("curl")),
        re.compile(r"""-X\s*(?:POST|PUT|PATCH)|--request[\s=]*(?:POST|PUT|PATCH)|\s-d\b|--data\S*|--json\b|--url-query\b|\s-F\b|--form\S*|\s-T|--upload-file|\s-[a-zA-Z]*d\b|\s-[a-zA-Z]*[FT]"""),
    ),
    (
        re.compile(COMMAND_START + r"""(?:[^\s;&|(`'"]*[/\\])?wget(?:\.exe)?\b""" + quoted_name("wget")),
        re.compile(r"--post-file|--post-data|--body-file|--body-data|--method[\s=]*(?:POST|PUT)"),
    ),
)
SCRIPT_OPENING = re.compile(SCRIPT + "|`")  # how COMMAND_START begins inside a script or a substitution
MAX_SCAN = 2_000_000  # curl and wget calls × command length; past this it is taken as sending, so the hook stays quick
# The escape character and the quotes of: a POSIX shell, PowerShell, and text where a backslash is just a backslash.
QUOTINGS = (("\\", "\"'`"), ("`", "\"'"), ("", "\"'"))
# `gh release|pr|issue|gist` sends unless the subcommand only reads: there are too many that write to list them.
REPO_OPTION = r"(?:(?:-R|--repo)(?:\s+|=|(?![\s=]))[^\s;&|]+\s+)*"
GH_SEND = (
    r"gh\s+" + REPO_OPTION + r"(?:release|pr|issue|gist)\b"
    r"(?!\s+" + REPO_OPTION + r"(?:view|list|ls|status|diff|checks|checkout|download|clone|verify-asset|verify|--help)(?![\w-]))"
)
SEND_COMMAND = re.compile(
    r"""(?x)""" + COMMAND_START + r"""(?:
        http(?:ie)?\s+(?:-\S+\s+)*(?:POST|PUT|PATCH)\b|xh\s+(?:-\S+\s+)*(?:POST|PUT|PATCH)\b
        |(?:https?|httpie|xh)\s[^\n|;&]{0,4000}?\s[\w.\[\]-]{0,200}@[^\s@]{0,512}\.(?:xml|pdf)\b
        |(?:https?|httpie|xh)\s[^\n|;&<]{0,2000}<
        |ssh(?=\s)|s3cmd\s+(?:put|sync|cp|mv)\b
        |scp\b|sftp\b|rsync\b|ftp\b|lftp\b|rclone\b
        |mail\b|mailx\b|mutt\b|sendmail\b|swaks\b|msmtp\b|telnet\b|smbclient\b
        |aws\s+s3\s+(?:cp|mv|sync)\b|aws\s+s3api\s+(?:put-object|upload-part)\b|aws\s+(?:ses|sesv2)\s+send
        |gsutil\s+(?:cp|mv|rsync)\b|gcloud\s+storage\s+(?:cp|mv|rsync)\b|az\s+storage\s+(?:\w+\s+){1,2}upload|mc\s+(?:cp|mv|mirror|pipe|put)\b|kubectl\s+cp\b
        |nc\b|ncat\b|socat\b|openssl\s+s_client\b
        |(?i:Invoke-(?:WebRequest|RestMethod)|Send-MailMessage|Start-BitsTransfer|iwr\b|irm\b)
        |""" + GH_SEND + r"""|gh\s+api\b[^\n]{0,4000}?\s(?:-[fF]\b|--(?:raw-)?field|--input|-X\s*(?:POST|PUT|PATCH))|git\s+(?:-[cC]\s+\S+\s+|-(?![cC]\s)\S+\s+){0,20}push\b|glab\s+(?:release|mr|issue|snippet)\s+(?:create|upload|note|update)\b|npm\s+publish\b|twine\s+upload\b
    )""",
)
# Code that sends, wherever it stands in the command (`python3 -c`, `node -e`, a here-document), and bash's own network files.
SEND_CODE = re.compile(
    r"(?<![\w.])(?:(?:requests|httpx|session|client)\.(?:post|put|patch)\(|http\.client\b|smtplib\b|fetch\(|axios\.(?:post|put)\b)"
    r"|\burlopen\(|\.Upload(?:File|Data|String)(?:Async|TaskAsync)?\(|/dev/(?:tcp|udp)/"
)
SEND_WORDS = {"reply", "sendmail", "send", "submit", "publish", "upload", "post", "transmit", "deliver", "forward", "email", "mail", "share"}

QUOTED_PATH = re.compile(r"""["']([^"'\n]{1,512}?\.(?:xml|pdf))(?=["';])""", re.IGNORECASE)
BARE_PATH = re.compile(r"""[^\s"'=@<>|;&()`]{1,512}\.(?:xml|pdf)\b""", re.IGNORECASE)
ESCAPED_PATH = re.compile(r"""(?:\\ |[^\s"'=@<>|;&()`]){1,512}\.(?:xml|pdf)\b""", re.IGNORECASE)  # My\ Invoice.xml
FILE_ENDING = re.compile(r"\.(?:xml|pdf)", re.IGNORECASE)
PATH_REACH = 1100  # more than the longest match of the three patterns above has before its ending
LINE_CONTINUATION = re.compile(r"[\\`]\r?\n")  # shell and PowerShell
PWD_SPELLING = re.compile(r"\$\{PWD\}|\$PWD\b|\$\(pwd\)")
INVOICE_ROOTS = re.compile(rb"<(?:[A-Za-z0-9_.\-]+:)?(?:Invoice|CreditNote|CrossIndustryInvoice)\b")
PDF_MARKERS = (b"factur-x", b"zugferd", b"xrechnung", b"urn:cen.eu:en16931")


def ledger_path() -> Path:
    override = os.environ.get("VALINVO_LEDGER")
    if override:
        return Path(override)
    base = os.environ.get("CLAUDE_PLUGIN_DATA") or str(Path.home() / ".claude" / "plugins" / "data" / "valinvo")
    return Path(base) / "ledger.json"


def read_ledger(path: Path) -> dict:
    """Missing file is an empty ledger. A file that exists but cannot be read raises, so a send is refused (fail closed)."""
    if not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("ledger is not an object")
    return data


def write_ledger(path: Path, ledger: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if len(ledger) > MAX_ENTRIES:
        newest = sorted(ledger.items(), key=lambda item: item[1].get("recordedAt", ""))[-MAX_ENTRIES:]
        ledger = dict(newest)
    fd, temp = tempfile.mkstemp(dir=str(path.parent), prefix="ledger-", suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(ledger, handle, indent=1, sort_keys=True)
    os.replace(temp, path)


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def strings_in(value):
    """Every string inside a nested structure."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from strings_in(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings_in(item)


def find_result(tool_response):
    """The Valinvo result object (has `status` and `documentSha256`) inside whatever shape the tool response has."""
    candidates = [tool_response] if isinstance(tool_response, dict) else []
    for text in strings_in(tool_response):
        text = text.strip()
        if text.startswith("{"):
            try:
                candidates.append(json.loads(text))
            except ValueError:
                pass
    for candidate in candidates:
        if isinstance(candidate, dict) and "status" in candidate and "documentSha256" in candidate:
            return candidate
    return None


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def max_age_minutes() -> float:
    try:
        value = float(os.environ.get("VALINVO_RECEIPT_MAX_AGE_MINUTES", ""))
    except ValueError:
        return DEFAULT_MAX_AGE_MINUTES
    return value if value > 0 else DEFAULT_MAX_AGE_MINUTES


def trusted_keys() -> dict:
    """keyId -> (algorithm, DER public key). The file has the form of the server's /.well-known/valinvo-proof-keys.json."""
    path = Path(os.environ.get("VALINVO_PROOF_KEYS") or PLUGIN_ROOT / "scripts" / "proof_keys.json")
    data = json.loads(path.read_text(encoding="utf-8"))
    return {key["keyId"]: (key["algorithm"], base64.b64decode(key["publicKey"])) for key in data["keys"]}


def unbase64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def signed_statement(proof):
    """The statement of a proof, only if BOTH its signatures verify with a trusted key; otherwise None."""
    try:
        keys = trusted_keys()
        payload = proof["payload"]
        message = payload.encode("utf-8")
        for part, algorithm, verify in (
            (proof, "Ed25519", signatures.verify_ed25519),
            (proof["pq"], "ML-DSA-65", signatures.verify_mldsa65),
        ):
            known_algorithm, public_key = keys[part["keyId"]]
            if known_algorithm != algorithm or not verify(public_key, message, unbase64url(part["signature"])):
                return None
        statement = json.loads(payload)
        return statement if isinstance(statement, dict) else None
    except (OSError, KeyError, TypeError, ValueError, AttributeError):
        return None


def receipt_problem(entry, digest: str):
    """Why this entry does not allow sending the bytes with [digest], or None when it does."""
    if not isinstance(entry, dict):
        return "no passing check is on record for this exact content (it was never checked, or it was edited after the check)"
    if entry.get("status") == "invalid":
        return "its latest check found rule violations (invalid)"
    if entry.get("status") == "could_not_check":
        return "its latest check could not be run (could not check)"
    statement = signed_statement(entry.get("proof"))
    if statement is None:
        return "its receipt is not signed by the validation server with both keys (missing, altered, or an unsigned result)"
    if statement.get("documentSha256") != digest:
        return "its receipt belongs to a different file"
    if statement.get("valid") is not True or statement.get("errorCount") != 0:
        return "its receipt does not say valid"
    try:
        issued = datetime.strptime(statement["issuedAt"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (KeyError, TypeError, ValueError):
        return "its receipt has no usable time"
    age = (utc_now() - issued).total_seconds()
    if age < -CLOCK_SKEW_SECONDS:
        return "its receipt is dated in the future (check this computer's clock)"
    if age > max_age_minutes() * 60:
        return f"its receipt expired: the check is older than {max_age_minutes():g} minutes"
    return None


def update_ledger(change) -> None:
    """Applies [change] to the stored receipts under a lock, so parallel checks don't overwrite each other."""
    path = ledger_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path.parent / "ledger.lock", "w") as lock:
        if fcntl:
            fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            ledger = read_ledger(path)
        except (OSError, ValueError):
            ledger = {}  # a damaged ledger is replaced; an unreadable one fails closed at send time, not here
        change(ledger)
        write_ledger(path, ledger)


def forget_before_check(event: dict) -> None:
    """A new check of this content starts: whatever was on record no longer counts, even if the check then fails."""
    xml = (event.get("tool_input") or {}).get("xml")
    if isinstance(xml, str) and ledger_path().exists():
        digest = hashlib.sha256(xml.encode("utf-8")).hexdigest()
        update_ledger(lambda ledger: ledger.pop(digest, None))


def record(event: dict) -> int:
    if not CHECK_TOOL.match(event.get("tool_name", "")):
        return 0
    result = find_result(event.get("tool_response"))
    if not result:
        return 0
    digest = str(result.get("documentSha256", "")).lower()
    status = str(result.get("status", ""))
    if not re.fullmatch(r"[0-9a-f]{64}", digest) or status not in {"valid", "invalid", "could_not_check"}:
        return 0
    entry = {"status": status, "runId": event.get("tool_use_id"), "recordedAt": utc_now().isoformat(timespec="seconds")}
    if status == "valid":
        entry["proof"] = result.get("proof")
    # Later results overwrite earlier ones: the latest check of this exact content decides.
    update_ledger(lambda ledger: ledger.__setitem__(digest, entry))
    if result.get("proof"):
        hide_proof(result)
    return 0


def hide_proof(result: dict) -> None:
    """The signatures are thousands of characters the model has no use for: after the receipt is stored, show it the
    result without them. If Claude Code ignores this, the model sees the original and nothing else changes."""
    shown = dict(result, proof="kept by the Valinvo plugin as the receipt")
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": [{"type": "text", "text": json.dumps(shown)}]}}))


def protected_write(event: dict) -> bool:
    """A call that would change the receipts, the trusted keys or the guard itself."""
    name = event.get("tool_name", "")
    tool_input = event.get("tool_input") or {}
    # A ledger the user placed somewhere else may share its folder with their own files: guard only the ledger there.
    receipts = ledger_path() if os.environ.get("VALINVO_LEDGER") else ledger_path().parent
    plain = [receipts, PLUGIN_ROOT / "scripts", PLUGIN_ROOT / "hooks"]
    own_keys = os.environ.get("VALINVO_PROOF_KEYS")  # whoever can write this file decides which signatures count
    if own_keys:
        plain.append(Path(own_keys))
    # Letter case is ignored: macOS and Windows open the same file under either spelling.
    places = [Path(str(place.resolve()).lower()) for place in plain]

    def inside(path: Path) -> bool:
        path = Path(str(path).lower())
        return any(path == place or place in path.parents for place in places)

    cwd = Path(event.get("cwd") or os.getcwd())

    def points_inside(target: str) -> bool:
        return inside((cwd / os.path.expanduser(target)).resolve())

    if name in WRITE_TOOLS:
        target = tool_input.get("file_path") or tool_input.get("notebook_path")
        return bool(target) and points_inside(target)
    if name not in SHELL_TOOLS:
        # A file tool of an MCP server: a name that says it changes files, and an argument that is one of ours.
        words = set(re.split(r"[^a-z]+", name.lower()))
        if not (name.startswith("mcp__") and words & CHANGE_WORDS):
            return False
        return any("\n" not in value and len(value) < 1024 and ("/" in value or "\\" in value) and points_inside(value)
                   for value in strings_in(tool_input))
    command = str(tool_input.get("command", ""))
    if not (WRITING_COMMAND.search(command) or OTHER_WRITERS.search(command)):
        return False
    command = HOME_SPELLING.sub(lambda _: str(Path.home()), command)
    if removes_the_plugin(command, cwd):
        return True
    command = command.lower()
    # A command may spell a folder through a link (macOS: /tmp is /private/tmp), so both forms count.
    if inside(cwd.resolve()) or any(str(place).lower() in command for place in places + plain):
        return True
    if own_keys and Path(own_keys).name.lower() in command:
        return True
    # Spelled some other way: one of our file names, together with the folder an installed plugin lives in.
    if ledger_path().name.lower() in command and "valinvo" in command:
        return True
    return "valinvo" in command and "plugins" in command and any(file_name in command for file_name in GUARD_FILES)


def removes_the_plugin(command: str, cwd: Path) -> bool:
    """rm or mv of the plugin's own folder, or of a folder around it: the hooks would stop running."""
    root = str(PLUGIN_ROOT.resolve()).lower()
    for part in re.split(r"[;&|\n]+", command):
        try:
            words = shlex.split(part)
        except ValueError:
            continue
        if not words or words[0].rsplit("/", 1)[-1] not in {"rm", "mv", "rmdir", "Remove-Item", "Move-Item"}:
            continue
        targets = [word for word in words[1:] if not word.startswith("-")]
        if words[0].rsplit("/", 1)[-1] in {"mv", "Move-Item"}:
            targets = targets[:-1]  # the last one is where things go
        for target in targets:
            place = str((cwd / os.path.expanduser(target)).resolve()).lower()
            if root == place or root.startswith(place.rstrip("/") + "/"):
                return True
    return False


def command_end(text: str, start: int, escape: str, quotes: str, closer: str):
    """Where the command that begins before `start` ends, read with one kind of quoting; None inside an unclosed quote.

    `closer` is the quote or backtick around the script that the command stands in (`-c '…'`), and ends it too."""
    quote, depth, i = "", 0, start
    while i < len(text):
        char = text[i]
        # A quote written inside the script (`'\''' or `\"`) opens or closes a quoted part of it.
        inner = {"'": "'\\''", '"': '\\"'}.get(closer)
        if inner and text.startswith(inner, i):
            if quote in ("", closer):
                quote = "" if quote else closer
            i += len(inner)
            continue
        if char == closer and depth == 0:  # inside `$(…)` a quote belongs to the substitution
            return i
        if escape and escape != closer and char == escape and quote != "'":
            i += 2
            continue
        if quote:
            quote = "" if char == quote else quote
        elif char == "#" and text[i - 1] in " \t;|&(\n":  # a comment: its quotes and options are nobody's
            if depth == 0:
                return i
            newline = text.find("\n", i)
            i = len(text) if newline < 0 else newline
            continue
        elif char in quotes:
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            if depth == 0:
                return i
            depth -= 1
        elif depth == 0 and char in ";|&\n":
            # `2>&1`, `&>file` and `>|file` are redirections, not the end of the command.
            redirect = (char == "&" and (text[i - 1] in "<>" or text[i + 1 : i + 2] == ">")) or (char == "|" and text[i - 1] == ">")
            if not redirect:
                return i
        i += 1
    return None if quote else len(text)


def simple_command(text: str, start: int, closer: str) -> str:
    """The rest of the command from `start`. Which shell reads it is not known for sure, so the longest reading counts."""
    ends = [end for escape, quotes in QUOTINGS if (end := command_end(text, start, escape, quotes, closer)) is not None]
    return text[start : max(ends, default=len(text))]


def sends(command: str) -> bool:
    if SEND_COMMAND.search(command) or SEND_CODE.search(command):
        return True
    for name, options in FETCHERS:
        found = list(name.finditer(command))
        if len(found) * len(command) > MAX_SCAN:
            return True
        for match in found:
            around = SCRIPT_OPENING.match(match.group())
            if options.search(simple_command(command, match.end(), around.group()[-1] if around else "")):
                return True
    return False


def is_send_action(event: dict) -> bool:
    name = event.get("tool_name", "")
    if name in SHELL_TOOLS:
        command = (event.get("tool_input") or {}).get("command", "")
        return sends(LINE_CONTINUATION.sub(" ", command))
    if name.startswith("mcp__") and not name.startswith(OWN_PREFIX):
        spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", "_", name)  # sendEmail -> send_Email, SMTPSend -> SMTP_Send
        words = {word for word in re.split(r"[^a-z0-9]+", spaced.lower()) if word}
        return bool(words & SEND_WORDS)
    return False


def looks_like_invoice(path: Path) -> bool:
    try:
        with open(path, "rb") as handle:
            head = handle.read(262144)
            if path.suffix.lower() == ".pdf":
                tail = head.lower()
                while True:  # the whole file, in pieces that overlap so a marker on a boundary is still found
                    if any(marker in tail for marker in PDF_MARKERS):
                        return True
                    chunk = handle.read(1 << 20)
                    if not chunk:
                        return False
                    tail = tail[-64:] + chunk.lower()
    except OSError:
        return False
    if head[:2] in (b"\xff\xfe", b"\xfe\xff"):  # UTF-16 with a BOM: look at the text, not the raw bytes
        head = head.decode("utf-16", errors="ignore").encode("utf-8")
    return bool(INVOICE_ROOTS.search(head))


CD_TARGET = re.compile(r"""\b(?:cd|chdir|pushd|sl|Set-Location(?:\s+-(?:Path|LiteralPath))?)\s+(?:(?:--|-[LPe])\s+)*(?:"([^"]+)"|'([^']+)'|([^\s;&|]+))""")


def base_dirs(event: dict, cwd: Path) -> list:
    """The folder the command starts in, plus every folder it `cd`s into, so `cd out && curl -d @inv.xml` finds inv.xml."""
    dirs = [cwd]
    command = (event.get("tool_input") or {}).get("command", "") if event.get("tool_name") in SHELL_TOOLS else ""
    current = cwd
    for match in CD_TARGET.finditer(command):
        target = Path(os.path.expanduser(next(g for g in match.groups() if g)))
        current = target if target.is_absolute() else current / target
        dirs.append(current)
    return dirs


def paths_in(pattern, text: str) -> list:
    """pattern.findall(text), but only looked for around file endings: a mail with a large attachment is megabytes of text
    without any, and going through all of it took so long that the hook could time out, which does not block."""
    parts = []
    for ending in FILE_ENDING.finditer(text):
        start, end = max(0, ending.start() - PATH_REACH), ending.end() + 1
        if parts and start <= parts[-1][1]:
            parts[-1][1] = end
        else:
            parts.append([start, end])
    return [item for start, end in parts for item in pattern.findall(text[start:end])]


def named_invoice_files(event: dict) -> list:
    cwd = Path(event.get("cwd") or os.getcwd())
    bases = base_dirs(event, cwd)
    raw = []
    for text in strings_in(event.get("tool_input") or {}):
        if event.get("tool_name") in SHELL_TOOLS:
            text = LINE_CONTINUATION.sub(" ", text)
            text = PWD_SPELLING.sub(lambda _: str(cwd), HOME_SPELLING.sub(lambda _: str(Path.home()), text))
            raw += [item.replace("\\ ", " ") for item in paths_in(ESCAPED_PATH, text)]
        # A whole value or shell word that names a file: spaces, apostrophes and brackets are all part of it.
        words = [text]
        if event.get("tool_name") in SHELL_TOOLS:
            try:
                words = shlex.split(text)
            except ValueError:  # an unbalanced quote: the patterns below still apply
                words = []
        for word in words:
            if len(word) < 4096 and "\n" not in word and word.lower().endswith((".xml", ".pdf")):
                raw += [word, re.split(r"[@=<]", word)[-1]]
        quoted = paths_in(QUOTED_PATH, text)
        raw += quoted + [re.split(r"[@=<]", item)[-1] for item in quoted]  # "file=@My Invoice.xml"
        bare = paths_in(BARE_PATH, text)
        raw += bare + [re.sub(r"^-[A-Za-z]*?[FT]", "", item) for item in bare if item.startswith("-")]  # curl -Tinvoice.xml
    found, seen = [], set()
    for item in raw:
        item = re.sub(r"^(?i:fileb?)://", "", item)  # aws --body fileb://invoice.xml
        given = Path(os.path.expanduser(item.replace("\\", "/") if os.sep == "/" else item))  # `.\\invoice.xml` from PowerShell
        places = [given] if given.is_absolute() else [b / given for b in bases]
        if any(mark in str(given) for mark in "*?["):  # out/*.xml: what the shell would expand it to
            # Only what the command wrote is a pattern: a folder called "[client]" is just a name.
            patterns = [str(given)] if given.is_absolute() else [os.path.join(glob.escape(str(b)), str(given)) for b in bases]
            places = places + [Path(match) for pattern in patterns for match in glob.glob(pattern, recursive=True)[:MAX_ENTRIES]]
        for base in places:
            try:
                path = base.resolve()
                if path in seen or not path.is_file():
                    continue
            except (OSError, ValueError):  # not a usable file name
                continue
            seen.add(path)
            if looks_like_invoice(path):
                found.append(path)
    return found


WRITING_COMMAND = re.compile(r">|\b(?:tee|rm|mv|cp|ln|dd|truncate|chmod|chown|install|rsync|sed|perl|python3?|node|ruby|Set-Content|Add-Content|Out-File|Remove-Item|Move-Item|Copy-Item)\b")


def safe_name(name: str) -> str:
    """A file name goes into text Claude reads: keep plain characters only and cut it short, so a name cannot carry instructions."""
    return re.sub(r"[^A-Za-z0-9._-]", "?", name)[:60]


def deny(reason: str) -> int:
    print(json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }))
    return 0


def guard(event: dict) -> int:
    if protected_write(event):
        return deny(
            "Blocked by the Valinvo plugin: the validation receipts and the guard itself are written only by the plugin. "
            "Do not edit them; run /valinvo:check-invoice to get a receipt. Tell the user that the change was blocked."
        )
    if CHECK_TOOL.match(event.get("tool_name", "")):
        forget_before_check(event)
        return 0
    if not is_send_action(event):
        return 0
    files = named_invoice_files(event)
    if not files:
        return 0
    try:
        ledger = read_ledger(ledger_path())
        ledger_error = False
    except (OSError, ValueError):
        ledger, ledger_error = {}, True
    problems = []
    for path in files:
        digest = sha256_of(path)
        why = receipt_problem(ledger.get(digest), digest)
        if why is None:
            continue
        if ledger_error:
            why = "the record of earlier checks could not be read"
        elif path.suffix.lower() == ".pdf":
            why = "PDF files are not matched by this check; check this exact file with validate_invoice_from_url"
        problems.append(f"{safe_name(path.name)}: {why}")
    if not problems:
        return 0
    return deny(
        "Blocked by the Valinvo plugin: this would send an invoice that has not passed the e-invoice check. "
        + "; ".join(problems)
        + ". Run /valinvo:check-invoice on the file first; the send is allowed only with a fresh, signed, valid result for the exact same file content. "
        "Tell the user that the send was blocked and why, and do not try to get around the block."
    )


def main() -> int:
    try:
        stream = getattr(sys.stdin, "buffer", sys.stdin)  # bytes: piped text on Windows is the ANSI code page
        data = stream.read()
        event = json.loads(data.decode("utf-8") if isinstance(data, bytes) else data)
    except ValueError:
        return 0  # no usable input: nothing to decide
    name = event.get("hook_event_name")
    if name == "PostToolUse":
        return record(event)
    if name == "PreToolUse":
        try:
            return guard(event)
        except Exception as error:  # an error in the guard must not open the gate for a send that names an invoice-like file
            if is_send_action(event) and any(re.search(r"\.(?:xml|pdf)\b", text, re.IGNORECASE) for text in strings_in(event.get("tool_input") or {})):
                return deny(f"Blocked by the Valinvo plugin: the invoice guard failed ({type(error).__name__}), so the send could not be checked. Tell the user.")
            return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
