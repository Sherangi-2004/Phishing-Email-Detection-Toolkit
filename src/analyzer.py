"""
analyzer.py - The "brain" of the toolkit.

It runs every check on an email, gives points for each red flag,
and decides: LOW / MEDIUM / HIGH risk - always WITH the reasons.

Safety: static analysis only. No links are visited, no attachments are run.
"""

import re
from pathlib import Path

from email_parser import parse_email
from url_extractor import extract_urls

# --- Settings you can change -------------------------------------------------

# Brands / organisations that attackers like to pretend to be
PROTECTED_BRANDS = ["paypal", "microsoft", "apple", "amazon", "google",
                    "netflix", "dhl", "mycompany"]

# Words that try to scare or rush the reader
SUSPICIOUS_PHRASES = ["urgent", "immediately", "suspended", "verify your account",
                      "within 24 hours", "password", "gift card", "confidential",
                      "do not call", "overdue", "legal action", "payment details",
                      "unusual activity", "click here", "login"]

# Attachment types that can run code or show fake login pages
RISKY_EXTENSIONS = [".html", ".htm", ".exe", ".js", ".vbs", ".scr", ".bat",
                    ".cmd", ".iso", ".zip", ".docm", ".xlsm", ".lnk"]

# Letter tricks used in lookalike domains (paypa1 -> paypal, rn -> m)
LOOKALIKE_TRICKS = {"rn": "m", "vv": "w", "1": "l", "0": "o", "3": "e", "5": "s"}

# Score limits for the final verdict
HIGH_SCORE = 8
MEDIUM_SCORE = 4

# -----------------------------------------------------------------------------


def undo_lookalike_tricks(text):
    """'paypa1-secure' -> 'paypal-secure', 'rnycompany' -> 'mycompany'"""
    for trick, real in LOOKALIKE_TRICKS.items():
        text = text.replace(trick, real)
    return text


def check_authentication(email, findings):
    auth = email["auth"]
    if auth["spf"] in ("fail", "softfail"):
        findings.append((2, f"SPF check {auth['spf']}: the sending server is not allowed to send for this domain"))
    if auth["dkim"] in ("fail", "none"):
        findings.append((1, f"DKIM is '{auth['dkim']}': the email has no valid digital signature"))
    if auth["dmarc"] == "fail":
        findings.append((3, "DMARC failed: the domain owner says this email should not be trusted"))
    elif auth["dmarc"] == "none":
        findings.append((1, "No DMARC result: the sender domain has no anti-spoofing policy"))


def check_header_mismatch(email, findings):
    sender = email["from_domain"]
    if email["reply_to_domain"] and email["reply_to_domain"] != sender:
        findings.append((2, f"Reply-To goes to a different domain ({email['reply_to_domain']}) than the sender ({sender})"))
    if email["return_path_domain"] and email["return_path_domain"] != sender:
        findings.append((1, f"Return-Path domain ({email['return_path_domain']}) is different from the sender ({sender})"))


def check_spoofing(email, findings):
    name = email["from_name"].lower().replace(" ", "")
    domain = email["from_domain"]

    # Display-name spoofing: the NAME says a brand, the ADDRESS does not
    for brand in PROTECTED_BRANDS:
        if brand in name and brand not in domain:
            findings.append((3, f"Display name pretends to be '{brand}' but the address is {domain}"))
            break

    # Lookalike domain: looks like a brand only after undoing letter tricks
    cleaned = undo_lookalike_tricks(domain)
    for brand in PROTECTED_BRANDS:
        if brand in cleaned and brand not in domain:
            findings.append((3, f"Lookalike domain: '{domain}' imitates '{brand}'"))
            break


def check_urls(urls, findings):
    for url in urls:
        if url["mismatch"]:
            findings.append((3, f"Link text shows '{url['shown_text']}' but really goes to {url['defanged']}"))
        if re.fullmatch(r"[\d.]+", url["domain"] or ""):
            findings.append((2, f"Link points to a raw IP address: {url['defanged']}"))


def check_attachments(email, findings):
    for att in email["attachments"]:
        name = att["filename"].lower()
        suffixes = Path(name).suffixes
        if len(suffixes) >= 2:
            findings.append((3, f"Double file extension (hides the real type): {att['filename']}"))
        if suffixes and suffixes[-1] in RISKY_EXTENSIONS:
            findings.append((2, f"Risky attachment type '{suffixes[-1]}': {att['filename']}"))


def check_language(email, findings):
    text = (email["subject"] + " " + email["body_text"]).lower()
    hits = [p for p in SUSPICIOUS_PHRASES if p in text]
    if hits:
        points = min(len(hits), 4)   # max 4 points, so words alone can't decide
        findings.append((points, "Pressure / scare words: " + ", ".join(hits)))


def analyze(path):
    """Run every check on one .eml file and return the full result."""
    email = parse_email(path)
    urls = extract_urls(email["body_text"], email["body_html"])

    findings = []   # list of (points, reason)
    check_authentication(email, findings)
    check_header_mismatch(email, findings)
    check_spoofing(email, findings)
    check_urls(urls, findings)
    check_attachments(email, findings)
    check_language(email, findings)

    score = sum(points for points, _ in findings)
    if score >= HIGH_SCORE:
        verdict = "HIGH"
    elif score >= MEDIUM_SCORE:
        verdict = "MEDIUM"
    else:
        verdict = "LOW"

    return {
        "file": Path(path).name,
        "subject": email["subject"],
        "from": f"{email['from_name']} <{email['from_address']}>",
        "verdict": verdict,
        "score": score,
        "reasons": [f"+{points}  {reason}" for points, reason in findings],
        "urls": urls,
        "attachments": email["attachments"],
    }


def print_report(result):
    icons = {"HIGH": "[!!!]", "MEDIUM": "[!]", "LOW": "[ok]"}
    print("=" * 70)
    print(f"File    : {result['file']}")
    print(f"From    : {result['from']}")
    print(f"Subject : {result['subject']}")
    print(f"VERDICT : {icons[result['verdict']]} {result['verdict']} RISK  (score {result['score']})")
    if result["reasons"]:
        print("Reasons :")
        for reason in result["reasons"]:
            print(f"   {reason}")
    else:
        print("Reasons : no red flags found")


if __name__ == "__main__":
    import sys

    if len(sys.argv) != 2:
        print("Usage: python src/analyzer.py samples/01_paypal_phish.eml")
        print("   or: python src/analyzer.py samples")
        sys.exit(1)

    target = Path(sys.argv[1])
    files = sorted(target.glob("*.eml")) if target.is_dir() else [target]
    for eml in files:
        print_report(analyze(eml))
    print("=" * 70)