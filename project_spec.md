# Project Specification

## Research question
How accurately can a lightweight Python tool detect suspicious SSH authentication activity from Linux system logs while keeping false alarms low?

## Purpose
Create an offline, host-based defensive prototype that parses SSH authentication events, detects selected suspicious patterns, and provides explainable alerts.

## Scope
- Parse supported OpenSSH-style syslog lines.
- Detect repeated failed logins from one source within a configurable time window.
- Detect one source producing failed logins against multiple usernames.
- Evaluate the rules on labeled synthetic data.

## Out of scope
- Blocking connections or modifying accounts.
- Detecting all attack types.
- Production deployment or guaranteed attribution.

## Environment
Chromebook browser, GitHub for version control, Google Colab for Python execution, and synthetic log data.

## Limitations
The parser supports a limited format. Thresholds are starting hypotheses and must be evaluated.
