# Valinvo plugin for Claude Code

Check e-invoices (XRechnung, Peppol BIS, ZUGFeRD / Factur-X XML, French profiles) from Claude Code, and block sending
an invoice file that has not passed the check. It uses the [Valinvo](https://valinvo.bmk-hub.com) MCP server.

- Skill `/valinvo:check-invoice <file or https URL>`: VALID, INVALID (rule violations in plain language) or COULD NOT CHECK.
  It never says "valid" unless the check ran.
- MCP server `valinvo`: five read-only tools, every result with a `status`, the rules version and the time of the check.
- A hook that denies a send, submit or publish action for an invoice file unless the latest check of that exact content was valid.

## Install

1. Read the Terms of Use at https://valinvo.bmk-hub.com/terms. The plugin does not accept them for you.
2. Accept them for your session by setting `VALINVO_ACCEPT_TERMS=1.0` where you start Claude Code.
3. Add this repository as a marketplace and install the plugin:

   ```bash
   claude plugin marketplace add BobanMit/valinvo-claude-plugin
   claude plugin install valinvo@valinvo-tools
   ```

Needs Python 3 on the PATH (as `python3` or `python`) for the hook. Full details, what leaves your machine and the limits of the guard are in
[valinvo/README.md](valinvo/README.md).

## Licence

Apache-2.0, see [LICENSE](LICENSE). This repository is generated from the Valinvo source tree; send issues here and they will be handled there.
