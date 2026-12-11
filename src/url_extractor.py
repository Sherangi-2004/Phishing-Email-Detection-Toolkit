"""
url_extractor.py - Finds links inside an email WITHOUT visiting them.

It also:
  - "defangs" links (http -> hxxp, . -> [.]) so nobody can click them by mistake
  - catches "mismatched" links, where the text you SEE is different
    from where the link REALLY goes
"""

import re
from html.parser import HTMLParser
from urllib.parse import urlparse

URL_PATTERN = re.compile(r"https?://[^\s\"'<>)]+", re.IGNORECASE)


class LinkCollector(HTMLParser):
    """Collects <a href="...">visible text</a> pairs from HTML."""

    def __init__(self):
        super().__init__()
        self.links = []          ## list of (href, visible_text)
        self._href = None
        self._text = ""

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href", "")
            self._text = ""

    def handle_data(self, data):
        if self._href is not None:
            self._text += data

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, self._text.strip()))
            self._href = None


def get_url_domain(url):
    """'http://paypa1-secure.example/login' -> 'paypa1-secure.example'"""
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def defang(url):
    """'http://evil.example/a' -> 'hxxp://evil[.]example/a' (safe to share)"""
    url = re.sub(r"^http", "hxxp", url, flags=re.IGNORECASE)
    domain = get_url_domain(url.replace("hxxp", "http", 1))
    if domain:
        url = url.replace(domain, domain.replace(".", "[.]"), 1)
    return url


def extract_urls(body_text, body_html):
    """Return a list of unique links found in the plain text and HTML body."""
    found = {}

    ## 1) Links written as plain text
    for url in URL_PATTERN.findall(body_text or ""):
        found.setdefault(url, {"url": url, "shown_text": None})

    # 2) Links inside HTML <a> tags (where the visible text can lie!)
    collector = LinkCollector()
    collector.feed(body_html or "")
    for href, text in collector.links:
        if href.lower().startswith("http"):
            found[href] = {"url": href, "shown_text": text}

    results = []
    for item in found.values():
        real_domain = get_url_domain(item["url"])
        shown_urls = URL_PATTERN.findall(item["shown_text"] or "")
        shown_domain = get_url_domain(shown_urls[0]) if shown_urls else ""
        results.append({
            "defanged": defang(item["url"]),
            "domain": real_domain,
            "shown_text": item["shown_text"],
            "mismatch": bool(shown_domain) and shown_domain != real_domain,
        })
    return results


if __name__ == "__main__":
    import json
    import sys
    from email_parser import parse_email

    if len(sys.argv) != 2:
        print("Usage: python src/url_extractor.py samples/01_paypal_phish.eml")
        sys.exit(1)

    email_data = parse_email(sys.argv[1])
    urls = extract_urls(email_data["body_text"], email_data["body_html"])
    print(json.dumps(urls, indent=2))