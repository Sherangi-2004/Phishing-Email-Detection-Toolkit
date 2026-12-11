"""
main.py - Run the Phishing Toolkit from the command line.

Examples:
    python src/main.py samples                 # analyse every .eml in a folder
    python src/main.py samples/01_paypal_phish.eml
    python src/main.py samples --save          # also save a JSON report in reports/

Safety: static analysis only. No links are visited, no attachments are run.
"""

import argparse
import json
from datetime import datetime
from pathlib import Path

from analyzer import analyze, print_report


def save_json_report(results, folder="reports"):
    """Save all results into one JSON file and return its path."""
    Path(folder).mkdir(exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = Path(folder) / f"report_{stamp}.json"

    summary = {verdict: sum(1 for r in results if r["verdict"] == verdict)
               for verdict in ("HIGH", "MEDIUM", "LOW")}
    report = {
        "tool": "Phishing Email Detection & Investigation Toolkit",
        "created": datetime.now().isoformat(timespec="seconds"),
        "emails_analysed": len(results),
        "summary": summary,
        "results": results,
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    return path


def main():
    parser = argparse.ArgumentParser(description="Analyse .eml files for phishing (static analysis only).")
    parser.add_argument("target", help="a .eml file or a folder of .eml files")
    parser.add_argument("--save", action="store_true", help="save a JSON report in the reports folder")
    args = parser.parse_args()

    target = Path(args.target)
    if not target.exists():
        print(f"Not found: {target}")
        return

    files = sorted(target.glob("*.eml")) if target.is_dir() else [target]
    if not files:
        print("No .eml files found.")
        return

    results = [analyze(eml) for eml in files]
    for result in results:
        print_report(result)
    print("=" * 70)

    counts = {v: sum(1 for r in results if r["verdict"] == v) for v in ("HIGH", "MEDIUM", "LOW")}
    print(f"Summary: {len(results)} emails -> HIGH {counts['HIGH']} | MEDIUM {counts['MEDIUM']} | LOW {counts['LOW']}")

    if args.save:
        print(f"JSON report saved: {save_json_report(results)}")


if __name__ == "__main__":
    main()