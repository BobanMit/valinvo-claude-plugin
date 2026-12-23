#!/usr/bin/env python3
"""Check an invoice with Valinvo in the step that sends it, and stop unless it is valid.

    python3 check_before_send.py invoice.xml && <your send command> invoice.xml

Put this in your mail step, CI job or ERP upload, and give only that step the password for sending. An AI assistant or a
script it writes then has nothing to send with. It is a fresh check of the exact file, so it needs no receipt.

Settings: VALINVO_API_KEY, or VALINVO_ACCEPT_TERMS=<terms version> if you accept the Terms of Use (/terms) for keyless
use; VALINVO_URL for your own server. The file is sent to that server. Standard library only.
Exit code 0 = valid. 1 = the invoice is invalid. 2 = it could not be checked. Send only on 0.
"""
import json
import os
import sys
import urllib.parse
import urllib.request

DEFAULT_URL = "https://valinvo.bmk-hub.com"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry the key to another address and drop the file: treat it as a failure."""

    def redirect_request(self, *args, **kwargs):
        return None


OPEN = urllib.request.build_opener(NoRedirect).open


def check(path: str) -> int:
    base = (os.environ.get("VALINVO_URL") or DEFAULT_URL).rstrip("/")
    if base.endswith("/mcp"):  # the plugin's VALINVO_URL names the MCP endpoint
        base = base[: -len("/mcp")]
    address = urllib.parse.urlsplit(base)
    if address.scheme != "https" and not (address.scheme == "http" and address.hostname in {"localhost", "127.0.0.1", "::1"}):
        print("NOT CHECKED: VALINVO_URL must be https (http only for localhost): do not send.", file=sys.stderr)
        return 2
    headers = {"Content-Type": "application/pdf" if path.lower().endswith(".pdf") else "application/xml"}
    if os.environ.get("VALINVO_API_KEY"):
        headers["Authorization"] = "Bearer " + os.environ["VALINVO_API_KEY"]
    elif os.environ.get("VALINVO_ACCEPT_TERMS"):
        headers["X-Accept-Terms"] = os.environ["VALINVO_ACCEPT_TERMS"]
    try:
        with open(path, "rb") as handle:
            request = urllib.request.Request(base + "/v1/validate", handle.read(), headers, method="POST")
        with OPEN(request, timeout=120) as response:
            report = json.load(response)
        valid, errors = report["valid"], report["errors"]
    except Exception as error:  # anything that goes wrong means: not checked, do not send
        print(f"NOT CHECKED ({type(error).__name__}: {getattr(error, 'code', '')}): do not send.", file=sys.stderr)
        return 2
    if valid is True and errors == []:
        print("VALID")
        return 0
    print(f"INVALID, {len(errors)} errors: do not send.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(check(sys.argv[1]) if len(sys.argv) == 2 else (print(__doc__, file=sys.stderr) or 2))
