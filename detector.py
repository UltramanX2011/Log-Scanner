"""Simple rolling-window SSH authentication detection rules."""
from collections import defaultdict
from datetime import datetime, timedelta

def _time(event):
    return datetime.fromisoformat(event["timestamp"])

def detect(events, config):
    """Return explainable alerts using sliding windows per source IP."""
    window = timedelta(seconds=int(config["time_window_seconds"]))
    failure_threshold = int(config["failure_threshold"])
    username_threshold = int(config["username_threshold"])

    # Ignore events missing essential normalized fields.
    valid = []
    for event in events:
        try:
            if event.get("source_ip") and event.get("username") and event.get("result") in {"failure", "success"}:
                _time(event)
                valid.append(event)
        except (KeyError, TypeError, ValueError):
            continue

    by_source = defaultdict(list)
    for event in valid:
        by_source[event["source_ip"]].append(event)

    alerts = []
    for source_ip, source_events in by_source.items():
        source_events.sort(key=_time)

        # Evaluate windows ending at each observed event.
        for end_event in source_events:
            end = _time(end_event)
            start = end - window
            group = [e for e in source_events if start <= _time(e) <= end]
            failures = [e for e in group if e["result"] == "failure"]
            usernames = {e["username"] for e in failures}

            if len(failures) >= failure_threshold:
                alerts.append({
                    "rule": "repeated_failures",
                    "source_ip": source_ip,
                    "window_start": start.isoformat(timespec="seconds"),
                    "window_end": end.isoformat(timespec="seconds"),
                    "failed_attempts": len(failures),
                    "targeted_accounts": len(usernames),
                    "reason": (
                        f"{len(failures)} failed logins from this source "
                        f"within {int(window.total_seconds())} seconds"
                    ),
                })

            if len(usernames) >= username_threshold:
                alerts.append({
                    "rule": "multi_account_targeting",
                    "source_ip": source_ip,
                    "window_start": start.isoformat(timespec="seconds"),
                    "window_end": end.isoformat(timespec="seconds"),
                    "failed_attempts": len(failures),
                    "targeted_accounts": len(usernames),
                    "reason": (
                        f"{len(usernames)} distinct usernames had failed "
                        f"logins from this source within "
                        f"{int(window.total_seconds())} seconds"
                    ),
                })

    # Deduplicate repeated reports for the same rule/source/window end.
    unique = {}
    for alert in alerts:
        key = (alert["rule"], alert["source_ip"], alert["window_end"])
        unique[key] = alert
    return sorted(unique.values(), key=lambda a: (a["window_end"], a["rule"], a["source_ip"]))
