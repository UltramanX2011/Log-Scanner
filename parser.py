"""Parse a limited set of OpenSSH syslog authentication messages."""
import re
from datetime import datetime

# Example: Nov  1 14:20:01 server sshd[101]: Failed password for student from 192.0.2.15 port 5012 ssh2
PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
    r"\s+\S+\s+sshd(?:\[\d+\])?:\s+"
    r"(?P<message>.*)$"
)
AUTH_PATTERN = re.compile(
    r"^(?P<event>Failed password|Accepted password|Accepted publickey)\s+"
    r"for\s+(?:(?:invalid user)\s+)?(?P<username>\S+)\s+"
    r"from\s+(?P<ip>[0-9A-Fa-f:.]+)(?:\s|$)"
)

def parse_log_line(line: str, year: int | None = None) -> dict | None:
    """Return normalized event data, or None for unsupported/malformed lines."""
    line = line.rstrip("\r\n")
    outer = PATTERN.match(line)
    if not outer:
        return None
    inner = AUTH_PATTERN.match(outer.group("message"))
    if not inner:
        return None

    timestamp_text = outer.group("timestamp")
    chosen_year = year if year is not None else datetime.now().year
    try:
        timestamp = datetime.strptime(
            f"{chosen_year} {timestamp_text}", "%Y %b %d %H:%M:%S"
        )
    except ValueError:
        return None

    event = inner.group("event")
    return {
        "timestamp": timestamp.isoformat(timespec="seconds"),
        "source_ip": inner.group("ip"),
        "username": inner.group("username"),
        "service": "sshd",
        "result": "failure" if event == "Failed password" else "success",
        "method": "publickey" if event == "Accepted publickey" else "password",
    }
