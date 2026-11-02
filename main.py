"""Command-line runner for the lightweight SSH IDS."""
import argparse
import json
from pathlib import Path
from parser import parse_log_line
from detector import detect

def main():
    cli = argparse.ArgumentParser(description="Analyze SSH authentication logs offline.")
    cli.add_argument("logfile", help="Path to a supported SSH log file")
    cli.add_argument("--config", default="config.json", help="JSON config path")
    args = cli.parse_args()

    config = json.loads(Path(args.config).read_text(encoding="utf-8"))
    events = []
    skipped = 0
    for line in Path(args.logfile).read_text(encoding="utf-8", errors="replace").splitlines():
        parsed = parse_log_line(line)
        if parsed is None:
            skipped += 1
        else:
            events.append(parsed)

    alerts = detect(events, config)
    print(f"Processed events: {len(events)}")
    print(f"Skipped lines: {skipped}")
    print(f"Alerts: {len(alerts)}")

    for alert in alerts:
        print("\nALERT:", alert["rule"])
        print("Source:", alert["source_ip"])
        print("Failed attempts:", alert["failed_attempts"])
        print("Targeted accounts:", alert["targeted_accounts"])
        print("Window end:", alert["window_end"])
        print("Reason:", alert["reason"])

    # Save machine-readable results for repeatable review.
    Path("alerts.json").write_text(json.dumps(alerts, indent=2) + "\n", encoding="utf-8")
    print("\nWrote alerts.json")

if __name__ == "__main__":
    main()
