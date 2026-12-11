"""
email_parser.py - Reads a .eml file SAFELY (as text only) and pulls out
the important parts: headers, authentication results, body and attachments.

Safety: this file never opens links and never runs attachments.
Attachments are only hashed (SHA256).
"""

import hashlib
import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr


def get_domain(address):
    """'service@paypa1-secure.example' -> 'paypa1-secure.example'"""
    if address and "@" in address:
        return address.split("@")[-1].strip().lower()
    return ""


def parse_auth_results(header_value):
    """Find spf / dkim / dmarc results inside the Authentication-Results header."""
    results = {"spf": "none", "dkim": "none", "dmarc": "none"}
    if not header_value:
        return results
    for check in results:
        match = re.search(rf"\b{check}=(\w+)", header_value, re.IGNORECASE)
        if match:
            results[check] = match.group(1).lower()
    return results


def parse_email(path):
    """Read one .eml file and return a dictionary with its important parts."""
    with open(path, "rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)

    from_name, from_addr = parseaddr(str(msg.get("From", "")))
    _, reply_to = parseaddr(str(msg.get("Reply-To", "")))
    _, return_path = parseaddr(str(msg.get("Return-Path", "")))

    body_text, body_html, attachments = "", "", []

    for part in msg.walk():
        if part.is_multipart():
            continue
        if part.get_content_disposition() == "attachment":
            data = part.get_payload(decode=True) or b""
            attachments.append({
                "filename": part.get_filename() or "unknown",
                "content_type": part.get_content_type(),
                "size_bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            })
        elif part.get_content_type() == "text/plain":
            body_text += part.get_content()
        elif part.get_content_type() == "text/html":
            body_html += part.get_content()

    return {
        "file": str(path),
        "subject": str(msg.get("Subject", "")),
        "date": str(msg.get("Date", "")),
        "from_name": from_name,
        "from_address": from_addr.lower(),
        "from_domain": get_domain(from_addr),
        "reply_to": reply_to.lower(),
        "reply_to_domain": get_domain(reply_to),
        "return_path": return_path.lower(),
        "return_path_domain": get_domain(return_path),
        "auth": parse_auth_results(str(msg.get("Authentication-Results", ""))),
        "body_text": body_text,
        "body_html": body_html,
        "attachments": attachments,
    }


if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) != 2:
        print("Usage: python src/email_parser.py samples/01_paypal_phish.eml")
        sys.exit(1)

    result = parse_email(sys.argv[1])
    ##Hide the long body text so the output is easy to read
    result["body_text"] = result["body_text"][:80] + "..."
    result["body_html"] = "(" + str(len(result["body_html"])) + " characters of HTML)"
    print(json.dumps(result, indent=2))