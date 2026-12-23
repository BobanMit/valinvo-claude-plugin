# Valinvo plugin for Claude Code

A verification toolkit for AI agents that handle e-invoices (XRechnung, Peppol BIS, ZUGFeRD / Factur-X XML, French profiles):

- **Skill `/valinvo:check-invoice <file or https URL>`**: checks an invoice with the Valinvo MCP server and reports
  VALID, INVALID (rule violations in plain language, with suggested fixes) or COULD NOT CHECK. It never says an invoice is
  valid unless the check ran and returned `status: "valid"`. It only reads the file; it never changes it.
- **MCP server `valinvo`**: `validate_invoice`, `validate_invoice_from_url`, `list_formats`, `detect_format`, `create_invoice`
  at `https://valinvo.bmk-hub.com/mcp`. Every result has a `status` (`valid`, `invalid`, `could_not_check`), the rules version and
  the time of the check. A failure is never shaped like a result.
- **Hook**: blocks a send, submit or publish action for an invoice file unless there is a fresh, signed receipt saying that
  exact file content (SHA-256) is `valid`, and tells Claude to tell you why.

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
- The hook runs on your machine only and sends nothing. It keeps the receipts in the plugin's data folder
  (`$CLAUDE_PLUGIN_DATA/ledger.json`; set `VALINVO_LEDGER` to a file path to use another place): per checked document its SHA-256, the status, a run id, the time and, for a valid result, the signed proof. No invoice content.
- The skill and the hook never write to your invoice files.

## How the guard decides

1. When a check by a `validate_invoice` or `validate_invoice_from_url` tool returns, the hook (not the model) stores the
   **receipt**: the server's signed proof, with the call's id as run id. A later result for the same content replaces it.
   Before a new check of some XML starts, its old receipt is dropped, so a check that fails leaves nothing behind.
2. Before every Bash or PowerShell command (Claude Code on Windows without Git Bash has only the PowerShell tool) and every
   MCP tool call, the hook asks: does this send data out (`curl -X POST`/`-d`/`-F`/`-T`/`--json`, `wget --post-*`, `scp`,
   `rsync`, `mail`, `aws s3 cp`, `gh release`, `git push`, `npm publish` and the like; an MCP tool whose name has `send`,
   `submit`, `publish`, `upload`, `post` and similar)? And does it name an invoice file (an `.xml` with an `Invoice`,
   `CreditNote` or `CrossIndustryInvoice` root, or a `.pdf` that mentions Factur-X, ZUGFeRD or XRechnung)?
3. If both, the file needs a receipt that passes all of these, otherwise the call is denied with the reason:
   - **signed** by the server with Ed25519 **and** ML-DSA-65, checked against the keys in `scripts/proof_keys.json`;
   - about **these exact bytes** (SHA-256 in the signed payload);
   - **valid** with no errors, as signed;
   - **not older** than `VALINVO_RECEIPT_MAX_AGE_MINUTES` (default 30) and not dated in the future.

   The status, hash and time are read only from the signed payload, so editing the stored file cannot turn a failed check
   into a passed one. `invalid`, `could_not_check`, a missing receipt and an unreadable store all block.
4. Write, Edit and shell commands that would change the receipts, the trusted keys or the hook itself are denied.

For your own server (`VALINVO_URL`), set `VALINVO_PROOF_KEYS` to a file with its
`/.well-known/valinvo-proof-keys.json`. A server without both signing keys can check invoices, but its results never open the guard.

The model is then shown the result without the signatures, which saves several thousand characters per check. The receipt
keeps them.

## Stronger protection

The guard reads commands, so it cannot see a send hidden inside a script. Two things go further.

**Check in the step that sends.** Run [`tools/check_before_send.py`](tools/check_before_send.py) in your mail step, CI job
or ERP upload, and send only when it exits with 0:

```bash
python3 check_before_send.py invoice.xml && <your send command> invoice.xml
```

Give only that step the password for sending. This is the one measure that enforces the rule. In GitHub Actions, the
[Valinvo validator Action](https://github.com/BobanMit/valinvo-validate-action) does the check.

**Limit where commands can connect.** Claude Code's [sandbox](https://code.claude.com/docs/en/sandboxing) also covers
scripts. In your own settings (a plugin cannot set this), with your hosts in the list:

```json
{"sandbox": {"enabled": true, "failIfUnavailable": true, "allowUnsandboxedCommands": false,
  "network": {"allowedDomains": ["your-allowed-host.example"], "strictAllowlist": true}}}
```

It is extra protection, not a guarantee: it does not cover MCP tools, an allowed host can still receive a file, and it does
not run on native Windows.

## Limits (read these)

- If the guard itself fails on a send that names an `.xml` or `.pdf`, the send is blocked (fail closed). If neither `python3` nor `python` is found, or the hook cannot start at all, Claude Code treats it as a non-blocking error and the send is NOT blocked. Not tested on Windows.
- Action detection is a list of patterns (including `cd` into another folder first, and in-code HTTP posts such as `requests.post`). The hook cannot see inside a script (`./send.sh`), a Makefile target, or a command that
  builds the file name at run time. `git push` and `npm publish` are only caught when an invoice file is named in the same command.
- A PDF (ZUGFeRD / Factur-X) passes only after `validate_invoice_from_url` checked that exact file. Checking the XML
  embedded in it does not count for the PDF, so otherwise send the PDF yourself.
- The check says the invoice passes the official rules. It is not a qualified signature, not archiving, and not a statement
  about the content being right.
- The signatures stop a forged or edited receipt. They don't stop an agent that manages to change the hook, its keys or
  your settings in a way the rule in step 4 does not recognise. A permission rule that denies writes to the plugin's
  folders helps.
- This is a safety net for an agent, not access control: a person or a process outside Claude Code is not affected.

## Tests

```bash
python3 -m unittest discover -s tests   # from the folder that contains tests/
```

The server side (the three result states) is tested in `api/src/test/kotlin/dev/einvoice/api/McpTest.kt`.
