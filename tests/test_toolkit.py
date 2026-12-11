"""
test_toolkit.py - Automatic checks that the toolkit still works correctly.

Run with:  python -m pytest -v
"""

import sys
from pathlib import Path

import pytest

# Let the tests find the code inside the src folder
PROJECT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT / "src"))

from analyzer import analyze, undo_lookalike_tricks          # noqa: E402
from email_parser import parse_auth_results, parse_email     # noqa: E402
from url_extractor import defang, extract_urls               # noqa: E402

SAMPLES = PROJECT / "samples"


## ---------- Parser ----------

def test_parser_reads_sender_and_reply_to():
    email = parse_email(SAMPLES / "01_paypal_phish.eml")
    assert email["from_name"] == "PayPal Security"
    assert email["from_domain"] == "paypa1-secure.example"
    assert email["reply_to_domain"] == "freemail.example"


def test_parser_reads_spf_dkim_dmarc():
    auth = parse_auth_results("mx.example; spf=fail; dkim=none; dmarc=fail")
    assert auth == {"spf": "fail", "dkim": "none", "dmarc": "fail"}


def test_attachment_is_hashed_not_opened():
    email = parse_email(SAMPLES / "02_invoice_attachment.eml")
    attachment = email["attachments"][0]
    assert attachment["filename"] == "Invoice_INV-0042.pdf.html"
    assert attachment["sha256"] == "85dfa15d08484e8011d10d400f028b2dc363cb34f78edbd39585c5fad4d31633"


## ---------- URLs ----------

def test_defang_makes_links_unclickable():
    assert defang("http://evil.example/login") == "hxxp://evil[.]example/login"
    assert defang("https://a.b.example") == "hxxps://a[.]b[.]example"


def test_link_mismatch_is_detected():
    html = '<a href="http://bad.example/x">https://www.paypal.com</a>'
    urls = extract_urls("", html)
    assert urls[0]["mismatch"] is True


def test_honest_link_is_not_a_mismatch():
    urls = extract_urls("See https://www.university.example/events", "")
    assert urls[0]["mismatch"] is False


## ---------- Spoofing ----------

def test_lookalike_tricks_are_undone():
    assert undo_lookalike_tricks("paypa1") == "paypal"
    assert undo_lookalike_tricks("rnycompany") == "mycompany"


## ---------- Final verdicts for all 5 samples ----------

@pytest.mark.parametrize("filename, expected", [
    ("01_paypal_phish.eml", "HIGH"),
    ("02_invoice_attachment.eml", "HIGH"),
    ("03_ceo_giftcard.eml", "HIGH"),
    ("04_legit_newsletter.eml", "LOW"),
    ("05_legit_meeting_notes.eml", "LOW"),
])
def test_verdicts(filename, expected):
    assert analyze(SAMPLES / filename)["verdict"] == expected


def test_legit_emails_have_no_red_flags():
    for name in ("04_legit_newsletter.eml", "05_legit_meeting_notes.eml"):
        assert analyze(SAMPLES / name)["reasons"] == []