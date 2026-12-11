# 🎣 Phishing Email Detection & Investigation Toolkit

A Python toolkit that analyses suspicious emails (`.eml` files) the way a SOC analyst would. It inspects headers, checks SPF/DKIM/DMARC results, detects spoofing and lookalike domains, extracts and defangs URLs, hashes attachments without opening them and flags pressure language. It then gives a **risk-scored verdict (LOW / MEDIUM / HIGH)** and explains every finding.

> 🛡️ **Static analysis only.** The tool never visits links and never opens or runs attachments. All sample emails are synthetic and use reserved `.example` domains.

**MITRE ATT&CK:** [T1566 – Phishing](https://attack.mitre.org/techniques/T1566/) &nbsp;|&nbsp; **Built with:** Python 3.14 (standard library), pytest

---

## 📸 Demo

**Risk report with explainable reasons**
![Analyzer report](screenshots/03_analyzer_report.png)

**Link mismatch detection: the text shows paypal.com, the real link goes elsewhere**
![URL mismatch](screenshots/02_url_mismatch.png)

**Automated tests**
![Tests passed](screenshots/04_tests_passed.png)

---

## 🔍 What it checks

| # | Check | Red flag example | Points |
|---|---|---|---|
| 1 | **Email authentication** | SPF fail/softfail, DKIM fail/none, DMARC fail/none | 1–3 |
| 2 | **Header mismatch** | Reply-To or Return-Path domain differs from the sender | 1–2 |
| 3 | **Display-name spoofing** | Name says "PayPal Security", address is not PayPal | 3 |
| 4 | **Lookalike domains** | `paypa1` (1 for l), `rnycompany` (rn for m) | 3 |
| 5 | **Deceptive links** | Visible link text ≠ real destination; raw IP links | 2–3 |
| 6 | **Risky attachments** | Double extensions (`.pdf.html`), risky types; SHA256 hash for threat-intel lookup | 2–3 |
| 7 | **Pressure language** | "urgent", "suspended", "gift card", "do not call" (capped at 4 points) | 1–4 |

**Verdict:** score ≥ 8 → **HIGH** · 4–7 → **MEDIUM** · 0–3 → **LOW**

---

## 📊 Results on the sample set

| Sample | Type | Verdict | Score |
|---|---|---|---|
| `01_paypal_phish.eml` | Credential phishing + fake link | 🔴 HIGH | 22 |
| `02_invoice_attachment.eml` | Malicious-style attachment | 🔴 HIGH | 15 |
| `03_ceo_giftcard.eml` | Business Email Compromise (SPF/DKIM **pass**) | 🔴 HIGH | 10 |
| `04_legit_newsletter.eml` | Legitimate | 🟢 LOW | 0 |
| `05_legit_meeting_notes.eml` | Legitimate | 🟢 LOW | 0 |

**3/3 phishing detected, 0/2 false positives.** Sample 03 shows that *passing* SPF/DKIM does not mean an email is safe: the attacker owns the lookalike domain.

---

## 🚀 Quick start

```powershell
git clone <this-repo-url>
cd 02-Phishing-Toolkit
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt

# Analyse every sample
python src\main.py samples

# Analyse one email and save a JSON report in reports/
python src\main.py samples\01_paypal_phish.eml --save

# Run the tests
python -m pytest -v
```

---

## 🗂️ Project structure

```
02-Phishing-Toolkit/
├── src/
│   ├── email_parser.py    # reads headers, auth results, body, hashes attachments
│   ├── url_extractor.py   # finds links, defangs them, detects link mismatch
│   ├── analyzer.py        # runs all checks, scores, gives the verdict
│   └── main.py            # command-line entry point + JSON report export
├── samples/               # 5 synthetic .eml files (3 phishing, 2 legitimate)
├── reports/               # example JSON report
├── tests/                 # 13 pytest tests
├── screenshots/
└── requirements.txt
```

---

## 🛡️ Safety by design

- Emails are parsed as **text only**: nothing is rendered, no images or trackers load
- Links are **never visited**; output links are **defanged** (`hxxp://evil[.]example`)
- Attachments are **never written to disk or executed**; only their SHA256 hash is calculated in memory
- **No network access** at all
- Samples are **synthetic**; domains use the reserved `.example` TLD and IPs use documentation ranges (RFC 5737)
- `.gitignore` keeps secrets (`.env`) and the virtual environment out of the repo

---

## ⚠️ Limitations

- **Rule-based:** new phishing styles that avoid these rules can be missed, and the scores are hand-tuned
- **Relies on the receiving server's `Authentication-Results` header;** it does not re-verify SPF/DKIM/DMARC itself
- **Lookalike detection** covers common character tricks for a fixed brand list; it does not cover every homoglyph (e.g., Cyrillic letters)
- **No reputation lookups yet:** URLs, domains and hashes are not checked against threat-intelligence feeds
- **Small synthetic test set:** results on 5 samples do not prove real-world accuracy
- **English keyword list only**

## 🔮 Future work

- Optional VirusTotal / URLhaus lookups (API key in `.env`, never committed)
- Homoglyph and edit-distance (Levenshtein) lookalike detection
- Test against public phishing datasets and measure precision/recall
- Export alerts to a SIEM (e.g., Wazuh)
- GitHub Actions to run tests on every push

---

## ⚖️ Disclaimer

Built for education and defensive security practice. Use only with emails you are authorised to analyse.