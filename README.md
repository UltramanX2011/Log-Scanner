# Lightweight Linux Intrusion Detection System

A small defensive Python prototype that analyzes SSH authentication logs and flags:
1. Repeated failed logins from one source within a rolling time window.
2. One source targeting many distinct usernames.

It is designed for synthetic or authorized, anonymized log data.

## Requirements
- Python 3.10+
- No third-party packages required

## Project layout
- `src/parser.py`: parses supported SSH log lines into normalized events.
- `src/detector.py`: sliding-window detection rules.
- `src/main.py`: command-line entry point and terminal output.
- `config.json`: configurable thresholds.
- `data/`: synthetic examples.
- `tests/`: automated tests.
- `docs/`: project specification, lab design, safety, and parser notes.

## Run
From the project root:

```bash
python src/main.py data/synthetic_attack.log
```

Optional config path:

```bash
python src/main.py data/synthetic_attack.log --config config.json
```

Run tests:

```bash
python -m unittest discover -s tests -v
```

## Detection settings
The starter settings use a 300-second window, 10 failures, and 4 distinct usernames.
These are initial values for experimentation, not universal indicators of an attack.

## Supported input format
This starter parser supports common OpenSSH-style syslog messages containing:
- `Failed password for USER from IP ...`
- `Accepted password for USER from IP ...`
- `Failed password for invalid user USER from IP ...`
- `Accepted publickey for USER from IP ...`

Other authentication formats may be skipped and should be considered for future parser improvements.

## Limitations
- This is an offline prototype, not a production IDS.
- The sample logs are synthetic.
- Syslog timestamps do not contain a year or timezone; the program assigns the current year.
- Threshold alerts are indicators, not proof of malicious activity.
- The prototype does not block traffic or change accounts.
