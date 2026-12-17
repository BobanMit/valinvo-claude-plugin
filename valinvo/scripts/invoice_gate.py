#!/usr/bin/env python3
"""Hook of the Valinvo plugin: remembers check results and blocks sending unchecked invoices.

One script, two hook events (it reads `hook_event_name` from stdin):

* PostToolUse of a Valinvo MCP tool: records `documentSha256 -> status` from the tool result in a ledger.
* PreToolUse of Bash or any MCP tool: when the call is a send / submit / publish action that names an invoice
  file, the file's SHA-256 must have `status: "valid"` in the ledger, otherwise the call is denied with the reason.

Local only: it makes no network call and sends nothing. Python 3 standard library only.
Limits (see the README): which commands count as "sending" is a list of patterns, an invoice is found only when its
path is named in the command or tool input, and a PDF is never recorded as checked (only XML is sent to the check).
"""
import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path

try:
    import fcntl
except ImportError:  # Windows: no file lock; the guard still works
    fcntl = None

OWN_PREFIX = "mcp__plugin_valinvo_valinvo__"
CHECK_TOOLS = {OWN_PREFIX + "validate_invoice", OWN_PREFIX + "validate_invoice_from_url"}  # detect_format never says valid, so it is not recorded
MAX_ENTRIES = 500
# On Windows without Git Bash, Claude Code has no Bash tool and runs commands through a PowerShell tool.
SHELL_TOOLS = {"Bash", "PowerShell"}

# Commands that send data somewhere else. Only matter when an invoice file is named in the same command.
SEND_COMMAND = re.compile(
    r"""(?x)(?:^|[\s;&|(`])(?:
        curl\b[^\n]*?(?:-X\s*(?:POST|PUT|PATCH)|--request[\s=]*(?:POST|PUT|PATCH)|\s-d\b|--data\S*|\s-F\b|--form\S*|\s-T\b|--upload-file|\s-[a-zA-Z]*[dFT]\b)
        |wget\b[^\n]*?(?:--post-file|--post-data|--method[\s=]*(?:POST|PUT))
        |http(?:ie)?\s+(?:POST|PUT|PATCH)\b|xh\s+(?:POST|PUT|PATCH)\b
        |scp\b|sftp\b|rsync\b|ftp\b|lftp\b|rclone\b
        |mail\b|mailx\b|mutt\b|sendmail\b|swaks\b|msmtp\b
        |aws\s+s3\s+(?:cp|mv|sync)\b|gsutil\s+(?:cp|mv|rsync)\b|az\s+storage\s+blob\s+upload
        |nc\b|ncat\b|socat\b|openssl\s+s_client\b
        |(?:requests|httpx|session|client)\.(?:post|put|patch)\(|urlopen\(|http\.client|fetch\(|axios\.(?:post|put)|Invoke-(?:WebRequest|RestMethod)|Send-MailMessage|Start-BitsTransfer|iwr\b|irm\b
        |gh\s+(?:release|pr|issue|gist)\b|git\s+push\b|npm\s+publish\b|twine\s+upload\b
    )""",
)
SEND_WORDS = {"send", "submit", "publish", "upload", "post", "transmit", "deliver", "forward", "email", "mail", "share"}

QUOTED_PATH = re.compile(r"""["']([^"'\n]+\.(?:xml|pdf))["']""", re.IGNORECASE)
BARE_PATH = re.compile(r"""[^\s"'=@<>|;&()`]+\.(?:xml|pdf)\b""", re.IGNORECASE)
INVOICE_ROOTS = re.compile(rb"<(?:[A-Za-z0-9_]+:)?(?:Invoice|CreditNote|CrossIndustryInvoice)\b")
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


def record(event: dict) -> int:
    if event.get("tool_name") not in CHECK_TOOLS:
        return 0
    result = find_result(event.get("tool_response"))
    if not result:
        return 0
    digest = str(result.get("documentSha256", "")).lower()
    status = str(result.get("status", ""))
    if not re.fullmatch(r"[0-9a-f]{64}", digest) or status not in {"valid", "invalid", "could_not_check", "detected"}:
        return 0
    # `detected` never says the invoice is valid, and must not overwrite an earlier result.
    if status == "detected":
        return 0
    path = ledger_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    lock = open(path.parent / "ledger.lock", "w")
    if fcntl:
        fcntl.flock(lock, fcntl.LOCK_EX)  # parallel checks must not overwrite each other's entries
    try:
        ledger = read_ledger(path)
    except (OSError, ValueError):
        ledger = {}  # a damaged ledger is replaced; an unreadable one fails closed at send time, not here
    check = result.get("check") if isinstance(result.get("check"), dict) else {}
    # Later results overwrite earlier ones: the latest check of this exact content decides.
    from datetime import datetime, timezone
    ledger[digest] = {
        "status": status,
        "ruleSet": check.get("ruleSet"),
        "rulesVersion": check.get("rulesVersion"),
        "asOf": check.get("asOf"),
        "recordedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    write_ledger(path, ledger)
    lock.close()
    return 0


def is_send_action(event: dict) -> bool:
    name = event.get("tool_name", "")
    if name in SHELL_TOOLS:
        command = (event.get("tool_input") or {}).get("command", "")
        return bool(SEND_COMMAND.search(command))
    if name.startswith("mcp__") and not name.startswith(OWN_PREFIX):
        words = {word for word in re.split(r"[^a-z0-9]+", name.lower()) if word}
        return bool(words & SEND_WORDS)
    return False


def looks_like_invoice(path: Path) -> bool:
    try:
        with open(path, "rb") as handle:
            head = handle.read(262144)
            if path.suffix.lower() == ".pdf":
                rest = handle.read(2_000_000)
                blob = (head + rest).lower()
                return any(marker in blob for marker in PDF_MARKERS)
    except OSError:
        return False
    if head[:2] in (b"\xff\xfe", b"\xfe\xff"):  # UTF-16 with a BOM: look at the text, not the raw bytes
        head = head.decode("utf-16", errors="ignore").encode("utf-8")
    return bool(INVOICE_ROOTS.search(head))


CD_TARGET = re.compile(r"""\b(?:cd|chdir|sl|Set-Location(?:\s+-(?:Path|LiteralPath))?)\s+(?:"([^"]+)"|'([^']+)'|([^\s;&|]+))""")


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


def named_invoice_files(event: dict) -> list:
    cwd = Path(event.get("cwd") or os.getcwd())
    bases = base_dirs(event, cwd)
    raw = []
    for text in strings_in(event.get("tool_input") or {}):
        raw += QUOTED_PATH.findall(text)
        raw += BARE_PATH.findall(text)
    found, seen = [], set()
    for item in raw:
        given = Path(os.path.expanduser(item.replace("\\", "/") if os.sep == "/" else item))  # `.\\invoice.xml` from PowerShell
        for base in ([given] if given.is_absolute() else [b / given for b in bases]):
            try:
                path = base.resolve()
            except OSError:
                continue
            if path in seen or not path.is_file():
                continue
            seen.add(path)
            if looks_like_invoice(path):
                found.append(path)
    return found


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
    if not is_send_action(event):
        return 0
    files = named_invoice_files(event)
    if not files:
        return 0
    try:
        ledger = read_ledger(ledger_path())
        ledger_error = None
    except (OSError, ValueError) as error:
        ledger, ledger_error = {}, error
    problems = []
    for path in files:
        entry = ledger.get(sha256_of(path))
        status = entry.get("status") if isinstance(entry, dict) else None
        if status == "valid":
            continue
        if ledger_error is not None:
            why = "the record of earlier checks could not be read"
        elif status == "invalid":
            why = "its latest check found rule violations (invalid)"
        elif status == "could_not_check":
            why = "its latest check could not be run (could not check)"
        elif path.suffix.lower() == ".pdf":
            why = "PDF files are not matched by this check; only the XML of an invoice is checked"
        else:
            why = "no passing check is on record for this exact content (it was never checked, or it was edited after the check)"
        problems.append(f"{safe_name(path.name)}: {why}")
    if not problems:
        return 0
    return deny(
        "Blocked by the Valinvo plugin: this would send an invoice that has not passed the e-invoice check. "
        + "; ".join(problems)
        + ". Run /valinvo:check-invoice on the file first; the send is allowed only if the result is valid for the exact same file content. "
        "Tell the user that the send was blocked and why, and do not try to get around the block."
    )


def main() -> int:
    try:
        event = json.load(sys.stdin)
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
