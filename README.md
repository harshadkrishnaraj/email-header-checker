# Email Header & Spoofing Checker

A lightweight Python CLI utility that parses raw `.eml` email files using Python's built-in `email` module to inspect sender alignment, authentication indicators (`SPF`, `DKIM`, `DMARC`), and `Received` relay chains.

## What It Checks

1. **Sender Domain Alignment (`From` vs. `Return-Path` & `Reply-To`)**: Flags mismatches between the visible sender domain, bounce address domain, and reply target domain.
2. **Authentication Indicators (`Authentication-Results`)**: Scans gateway-added authentication headers for `fail`, `softfail`, `temperror`, `permerror`, or `none` statuses across `SPF`, `DKIM`, and `DMARC`.
3. **Relay Hop Count (`Received` headers)**: Counts mail transfer hops (ordered top-to-bottom from newest hop to earliest hop) and flags unusually long forwarding chains.

## Usage

Requires Python 3.9+ (standard library only, no third-party packages required).

```bash
# Inspect a clean sample email
python header_checker.py samples/clean_email.eml

# Inspect a spoofed/mismatched sample and print all relay hops
python header_checker.py samples/domain_mismatch.eml --show-hops

# Inspect a multi-hop forwarded sample
python header_checker.py samples/long_relay_chain.eml --show-ho


# Email Header & Spoofing Checker

A lightweight Python CLI and local web dashboard for inspecting raw email headers and `.eml` files to detect domain mismatches, missing authentication headers, and suspicious relay chains.

## Features

- **CLI Header Analyzer**: Parses `.eml` files using Python's standard library (`email`, `argparse`) to evaluate `From`, `Reply-To`, `Return-Path`, `Authentication-Results`, and `Received` hops.
- **Local Web Dashboard**: Serves a browser-based interface (`http.server`) to review all `.eml` fixtures in `samples/` and paste raw email headers for instant analysis.
- **Zero External Dependencies**: Runs on Python 3.9+ using only built-in modules.

## CLI Usage

Run from the project root (`email-header-checker/`):

```bash
python header_checker.py samples/clean_email.eml
python header_checker.py samples/domain_mismatch.eml
python header_checker.py samples/long_relay_chain.eml