# Valinvo plugin for Claude Code

A verification toolkit for AI agents that handle e-invoices (XRechnung, Peppol BIS, ZUGFeRD / Factur-X XML, French profiles):

- **Skill `/valinvo:check-invoice <file or https URL>`**: checks an invoice with the Valinvo MCP server and reports
  VALID, INVALID (rule violations in plain language, with suggested fixes) or COULD NOT CHECK. It never says an invoice is
  valid unless the check ran and returned `status: "valid"`. It only reads the file; it never changes it.
- **MCP server `valinvo`**: `validate_invoice`, `validate_invoice_from_url`, `list_formats`, `detect_format`, `create_invoice`
  at `https://valinvo.bmk-hub.com/mcp`. Every result has a `status` (`valid`, `invalid`, `could_not_check`), the rules version and
  the time of the check. A failure is never shaped like a result.
- **Hook**: blocks a send, submit or publish action for an invoice file unless the latest check of that exact file content
  (SHA-256) was `valid`, and tells Claude to tell you why.

## Install

You need Claude Code and Python 3 on the PATH, as `python3` or as `python` (the hook tries `python3` first and then `python`, and uses only the standard library). On Windows the usual Python install provides `python`.

1. Read the Terms of Use at https://valinvo.bmk-hub.com/terms. The plugin does not accept them for you.
2. Set the acceptance in the environment Claude Code starts from (for example in your shell profile):

   ```bash
   export VALINVO_ACCEPT_TERMS=1.0
   ```

3. Add this repository as a marketplace (it holds one plugin) and install the plugin:

   ```bash
   claude plugin marketplace add BobanMit/valinvo-claude-plugin
   claude plugin install valinvo@valinvo-tools
   ```

   From a local copy of the repository, use its folder instead: `claude plugin marketplace add ./path/to/valinvo-claude-plugin`.
   To try it for one session without installing: `claude --plugin-dir ./path/to/valinvo-claude-plugin/valinvo`.
4. Restart Claude Code, then run `/valinvo:check-invoice path/to/invoice.xml`.

With an API key instead of the terms header, add the server yourself with the key
(`claude mcp add --transport http valinvo-key https://valinvo.bmk-hub.com/mcp --header "Authorization: Bearer <key>"`)
and leave `VALINVO_ACCEPT_TERMS` unset. The plugin's own config sends only the terms header: an empty key header
is answered with `401 invalid_api_key`, so it cannot be offered as an optional extra.

To use another server (a local build, or a copy inside your own network), set `VALINVO_URL` to its `/mcp` address before starting Claude Code. Without it the plugin uses `https://valinvo.bmk-hub.com/mcp`.

## What leaves your machine

| What | Where to | When |
| --- | --- | --- |
| The XML text of the invoice you check (`validate_invoice`), or the https address you give (`validate_invoice_from_url`) | `valinvo.bmk-hub.com` (operated by BMK HUB DOOEL), over HTTPS | Only when a check runs |
| The JSON of a test invoice (`create_invoice`) | the same server | Only when you ask for a test invoice |
| Your network address, as any web request | the same server | Used for rate limiting; see the privacy notice at https://valinvo.bmk-hub.com/privacy |

- The server processes the document in memory and does not store it. It keeps only fixed-label usage counts (no content,
  no address). No AI model is called on the server. The address you give to `validate_invoice_from_url` is not logged.
  The server then fetches that address itself, so the site that hosts the file sees a request from the Valinvo server.
- Claude (the model you use in Claude Code) sees the invoice and the results as part of your conversation, as with any file it reads.
- Use sample data or invoices you may share. Free use is for businesses and testing (Terms of Use).
- The hook runs on your machine only and sends nothing. It keeps a ledger of check results in the plugin's data folder
  (`$CLAUDE_PLUGIN_DATA/ledger.json`; set `VALINVO_LEDGER` to a file path to use another place): the SHA-256 of each checked document, the status, the rule set and the time. No invoice content.
- The skill and the hook never write to your invoice files.

## How the guard decides

1. After each check by a Valinvo tool, the hook stores `documentSha256 -> status`. A later result for the same content
   replaces the earlier one, so the latest check decides.
2. Before every Bash or PowerShell command (Claude Code on Windows without Git Bash has only the PowerShell tool) and every MCP tool call that is not Valinvo's own, the hook asks: does this send data out
   (`curl -X POST`/`-d`/`-F`/`-T`, `wget --post-*`, `scp`, `rsync`, `mail`, `aws s3 cp`, `gh release`, `git push`, `npm publish` and the like; an MCP
   tool whose name has `send`, `submit`, `publish`, `upload`, `post` and similar)? And does it name an invoice file (an `.xml` with an
   `Invoice`, `CreditNote` or `CrossIndustryInvoice` root, or a `.pdf` that mentions Factur-X, ZUGFeRD or XRechnung)?
3. If both: the file's SHA-256 must be `valid` in the ledger. If not, the call is denied with the reason (never checked or edited
   since the check; latest check invalid; latest check could not run; ledger unreadable). A ledger that cannot be read blocks the send.

## Limits (read these)

- If the guard itself fails on a send that names an `.xml` or `.pdf`, the send is blocked (fail closed). If neither `python3` nor `python` is found, or the hook cannot start at all, Claude Code treats it as a non-blocking error and the send is NOT blocked. Not tested on Windows.
- Action detection is a list of patterns (including `cd` into another folder first, and in-code HTTP posts such as `requests.post`). The hook cannot see inside a script (`./send.sh`), a Makefile target, or a command that
  builds the file name at run time. `git push` and `npm publish` are only caught when an invoice file is named in the same command.
- A PDF (ZUGFeRD / Factur-X) is never recorded as checked, because only the XML is sent to the check, so a PDF invoice is blocked
  from being sent by the patterns above. Check the embedded XML, then send the PDF yourself or tell Claude that you accept the risk.
- The check says the invoice passes the official rules. It is not a qualified signature, not archiving, and not a statement
  about the content being right.
- The ledger is a plain file. An agent with file-write access (or one that was tricked by a hostile document) could write a `valid` entry into it; consider a permission rule that denies writes to the plugin's data folder.
- This is a safety net for an agent, not access control: a person or a process outside Claude Code is not affected.
- `claude plugin validate` passes on the plugin and the marketplace (Claude Code 2.1.347, 2026-12-17). The plugin directory's only remaining note is that there is no icon, which is optional. The skill and hook were run in a real Claude Code session on 2026-12-17 against a local build of the server: VALID and INVALID reports, a send of a failed file blocked, a send of a checked file allowed, a send after an edit blocked, and COULD NOT CHECK without the terms variable. Against the old 1.x server the skill reported NOT CHECKED, as intended.

## Tests

```bash
python3 -m unittest discover -s tests   # from the folder that contains tests/
```

The server side (the three result states) is tested in `api/src/test/kotlin/dev/einvoice/api/McpTest.kt`.
