#!/usr/bin/env python3
"""
Email Header & Spoofing Checker
Analyzes raw .eml files for sender/return-path domain mismatches,
authentication result indicators (SPF/DKIM/DMARC), and unusual Received hop counts.
"""

import argparse
import re
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses
from pathlib import Path

MAX_NORMAL_HOPS = 5


def extract_domain(header_value: str | None) -> str | None:
    """Extract lowercase domain from the first email address in a header."""
    if not header_value:
        return None
    addresses = getaddresses([header_value])
    for _, addr in addresses:
        if "@" in addr:
            return addr.rsplit("@", 1)[1].strip().lower()
    return None


def parse_eml(file_path: Path):
    """Parse an .eml file using Python's email policy.default."""
    with file_path.open("rb") as f:
        return BytesParser(policy=policy.default).parse(f)


def analyze_headers(msg) -> dict:
    """Inspect key routing and authentication headers and score risk."""
    from_hdr = msg.get("From", "")
    reply_to_hdr = msg.get("Reply-To", "")
    return_path_hdr = msg.get("Return-Path", "")
    subject_hdr = msg.get("Subject", "(No Subject)")
    date_hdr = msg.get("Date", "(No Date)")

    received_headers = msg.get_all("Received", [])
    auth_results_headers = msg.get_all("Authentication-Results", [])

    from_domain = extract_domain(from_hdr)
    reply_to_domain = extract_domain(reply_to_hdr)
    return_path_domain = extract_domain(return_path_hdr)

    findings = []
    score = 0

    # 1. Check From vs. Return-Path domain alignment
    if from_domain and return_path_domain:
        if from_domain != return_path_domain:
            score += 2
            findings.append(
                f"[WARN] Domain mismatch: From ({from_domain}) != Return-Path ({return_path_domain})"
            )
    elif from_domain and not return_path_domain:
        score += 1
        findings.append("[INFO] Return-Path header is missing.")

    # 2. Check From vs. Reply-To domain alignment
    if from_domain and reply_to_domain and from_domain != reply_to_domain:
        score += 2
        findings.append(
            f"[WARN] Reply-To mismatch: From ({from_domain}) != Reply-To ({reply_to_domain})"
        )

    # 3. Check Authentication-Results (SPF, DKIM, DMARC)
    if not auth_results_headers:
        score += 1
        findings.append(
            "[INFO] No Authentication-Results header present (cannot verify SPF/DKIM/DMARC)."
        )
    else:
        combined_auth = " ; ".join(auth_results_headers).lower()
        for protocol in ("spf", "dkim", "dmarc"):
            fail_match = re.search(
                rf"\b{protocol}=(fail|softfail|permerror|temperror|none)\b",
                combined_auth,
            )
            if fail_match:
                status = fail_match.group(1)
                weight = 3 if status == "fail" else 1
                score += weight
                findings.append(
                    f"[HIGH] {protocol.upper()} check reported '{status}' in Authentication-Results."
                )

    # 4. Check Received hop count
    hop_count = len(received_headers)
    if hop_count == 0:
        score += 1
        findings.append("[INFO] No Received headers found (typical of unsent drafts or stripped headers).")
    elif hop_count > MAX_NORMAL_HOPS:
        score += 2
        findings.append(
            f"[WARN] High relay hop count ({hop_count} Received headers; threshold is {MAX_NORMAL_HOPS})."
        )

    if score >= 4:
        risk_level = "HIGH"
    elif score >= 2:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return {
        "subject": subject_hdr,
        "date": date_hdr,
        "from": from_hdr or "(Missing)",
        "reply_to": reply_to_hdr or "(None)",
        "return_path": return_path_hdr or "(Missing)",
        "hop_count": hop_count,
        "received_headers": received_headers,
        "findings": findings,
        "score": score,
        "risk_level": risk_level,
    }


def print_report(file_path: Path, report: dict, show_hops: bool = False) -> None:
    """Format and print the inspection summary."""
    print("=" * 64)
    print(f"Email Header Analysis : {file_path}")
    print("=" * 64)
    print(f"Subject     : {report['subject']}")
    print(f"Date        : {report['date']}")
    print(f"From        : {report['from']}")
    print(f"Reply-To    : {report['reply_to']}")
    print(f"Return-Path : {report['return_path']}")
    print(f"Relay Hops  : {report['hop_count']}")
    print("-" * 64)
    print(f"Risk Level  : {report['risk_level']} (Score: {report['score']})")
    print("-" * 64)

    if report["findings"]:
        print("Findings:")
        for item in report["findings"]:
            print(f"  - {item}")
    else:
        print("Findings:\n  - [OK] No obvious header mismatches or authentication failures detected.")

    if show_hops and report["received_headers"]:
        print("-" * 64)
        print("Received Chain (Top = Most Recent Hop, Bottom = Earliest Hop):")
        for idx, hop in enumerate(report["received_headers"], start=1):
            compact_hop = " ".join(hop.split())
            print(f"  {idx}. {compact_hop}")

    print("=" * 64)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Inspect .eml email headers for spoofing and routing anomalies."
    )
    parser.add_argument(
        "eml_file",
        type=Path,
        help="Path to the .eml file to inspect",
    )
    parser.add_argument(
        "--show-hops",
        action="store_true",
        help="Print each Received header in order",
    )
    args = parser.parse_args()

    if not args.eml_file.is_file():
        raise SystemExit(f"Error: File not found -> {args.eml_file}")

    msg = parse_eml(args.eml_file)
    report = analyze_headers(msg)
    print_report(args.eml_file, report, show_hops=args.show_hops)


if __name__ == "__main__":
    main()