# AuthDrift Guard

Zero-dependency Python CLI tool that detects email authentication and domain-alignment drift in raw email headers (`.eml` or `.txt`)—built to triage Business Email Compromise (BEC) spoofing signals.

## What It Checks
- **Domain alignment:** Compares registrable/organizational domains across `From`, `Reply-To`, and `Return-Path`.
- **Auth & DMARC signals:** Parses `SPF`, `DKIM`, and `DMARC` results from `Authentication-Results` (with `Received-SPF` fallback) and flags `header.from` misalignment.
- **Triage heuristics:** Scores display-name email spoofing, missing `Message-ID`, and high `Received` hop counts.
- **Outputs:** Human-readable triage summary or JSON via `--json`.

## Quick Start
```bash
python3 guard.py examples/bec_invoice_hijack.eml
python3 guard.py examples/bec_invoice_hijack.eml --json
