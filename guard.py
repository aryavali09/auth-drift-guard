#!/usr/bin/env python3
"""AuthDrift Guard: detect email auth & domain-alignment drift in raw headers."""

from __future__ import annotations

import argparse
import json
import re
import sys
from email.parser import Parser

TWO_PART_TLDS = {
    "co.uk", "org.uk", "gov.uk", "ac.uk",
    "com.au", "net.au", "org.au",
    "co.jp", "ne.jp",
    "com.br", "com.mx",
}


def extract_address_parts(header_value: str) -> tuple[str, str]:
    """Return (display_name, email_address) from a header."""
    if not header_value:
        return "", ""
    match = re.search(r"([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})", header_value)
    addr = match.group(1).lower() if match else ""
    display = re.sub(r"<[^>]+>", "", header_value).strip().strip('"').strip("'")
    return display, addr


def registrable_domain(domain_or_email: str) -> str:
    """Approximate organizational/registrable domain (e.g. mail.shopify.com -> shopify.com)."""
    if not domain_or_email:
        return ""
    domain = domain_or_email.split("@")[-1].lower().strip("<> .")
    parts = [p for p in domain.split(".") if p]
    if len(parts) < 2:
        return domain
    tail2 = ".".join(parts[-2:])
    if tail2 in TWO_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return tail2


def parse_auth_mechanisms(auth_text: str) -> dict[str, str]:
    """Extract spf, dkim, and dmarc results from Authentication-Results."""
    results = {"spf": "missing", "dkim": "missing", "dmarc": "missing"}
    if not auth_text:
        return results
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(
            rf"\b{mech}=(pass|fail|softfail|neutral|none|temperror|permerror)\b",
            auth_text,
            re.IGNORECASE,
        )
        if m:
            results[mech] = m.group(1).lower()
    return results


def analyze(raw_headers: str) -> dict:
    msg = Parser().parsestr(raw_headers)

    from_raw = msg.get("From", "")
    reply_raw = msg.get("Reply-To", "")
    return_raw = msg.get("Return-Path", "")
    auth_raw = msg.get("Authentication-Results", "")
    received_spf = msg.get("Received-SPF", "")
    message_id = msg.get("Message-ID", "").strip()
    received_hops = msg.get_all("Received", [])

    from_display, from_addr = extract_address_parts(from_raw)
    _, reply_addr = extract_address_parts(reply_raw)
    _, return_addr = extract_address_parts(return_raw)

    from_org = registrable_domain(from_addr)
    reply_org = registrable_domain(reply_addr)
    return_org = registrable_domain(return_addr)

    auth = parse_auth_mechanisms(auth_raw)
    if auth["spf"] == "missing" and received_spf:
        first = received_spf.strip().split()[0].lower()
        if first in {"pass", "fail", "softfail", "neutral", "none"}:
            auth["spf"] = first

    aligned_match = re.search(r"header\.from=([A-Za-z0-9.-]+)", auth_raw, re.IGNORECASE)
    dmarc_from_org = registrable_domain(aligned_match.group(1)) if aligned_match else ""
    dmarc_aligned = bool(dmarc_from_org and from_org and dmarc_from_org == from_org)

    score = 0
    reasons: list[str] = []

    if reply_org and from_org and reply_org != from_org:
        score += 35
        reasons.append(f"Reply-To org ({reply_org}) != From org ({from_org}) [BEC hijack risk].")

    if return_org and from_org and return_org != from_org:
        score += 20
        reasons.append(f"Return-Path org ({return_org}) != From org ({from_org}) [envelope mismatch].")

    if auth["spf"] in {"fail", "softfail"}:
        score += 25
        reasons.append(f"SPF {auth['spf']}.")
    elif auth["spf"] == "none":
        score += 10
        reasons.append("SPF missing/none.")

    if auth["dkim"] in {"fail", "none"}:
        score += 15
        reasons.append(f"DKIM {auth['dkim']}.")

    if auth["dmarc"] in {"fail", "none"}:
        score += 20
        reasons.append(f"DMARC {auth['dmarc']}.")
    elif dmarc_from_org and not dmarc_aligned:
        score += 20
        reasons.append(f"DMARC header.from ({dmarc_from_org}) does not align with From ({from_org}).")

    if from_display and re.search(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", from_display):
        score += 10
        reasons.append("Display name contains an email address (common spoofing pattern).")

    if not message_id:
        score += 10
        reasons.append("Missing Message-ID header.")

    if len(received_hops) >= 8:
        score += 5
        reasons.append(f"High relay hop count ({len(received_hops)} Received headers).")

    score = min(score, 100)
    severity = "HIGH" if score >= 60 else ("MEDIUM" if score >= 30 else "LOW")

    return {
        "severity": severity,
        "risk_score": score,
        "from": {"raw": from_raw, "org_domain": from_org},
        "reply_to": {"raw": reply_raw, "org_domain": reply_org},
        "return_path": {"raw": return_raw, "org_domain": return_org},
        "auth": auth,
        "dmarc_aligned": dmarc_aligned if dmarc_from_org else None,
        "received_hops": len(received_hops),
        "reasons": reasons,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Detect email authentication & domain-alignment drift.")
    ap.add_argument("file", help="Path to .eml or .txt raw headers")
    ap.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    args = ap.parse_args()

    try:
        with open(args.file, "r", encoding="utf-8", errors="replace") as f:
            raw = f.read()
    except OSError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    report = analyze(raw)
    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    print(f"Severity:     {report['severity']} ({report['risk_score']}/100)")
    print(f"From org:     {report['from']['org_domain'] or '(none)'}")
    print(f"Reply-To org: {report['reply_to']['org_domain'] or '(none)'}")
    print(f"Return org:   {report['return_path']['org_domain'] or '(none)'}")
    a = report["auth"]
    print(f"Auth:         SPF={a['spf']} | DKIM={a['dkim']} | DMARC={a['dmarc']}")
    if report["dmarc_aligned"] is not None:
        print(f"DMARC align:  {report['dmarc_aligned']}")
    print("Reasons:")
    if report["reasons"]:
        for r in report["reasons"]:
            print(f"  - {r}")
    else:
        print("  - Clean alignment.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
