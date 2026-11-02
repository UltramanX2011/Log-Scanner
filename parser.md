# Parser Documentation

`src/parser.py` supports selected OpenSSH syslog lines with `sshd` and messages for failed passwords, accepted passwords, and accepted public keys.

Normalized fields:
- `timestamp`: ISO-like local timestamp, with the current year assigned by default
- `source_ip`
- `username`
- `service`
- `result`: `failure` or `success`
- `method`: `password` or `publickey`

Malformed and unsupported lines return `None`.

Limitations:
- The year and timezone are not present in classic syslog timestamps.
- This prototype uses the machine's current year unless a year is passed.
- Parser support is intentionally limited and should be expanded with additional fixtures and tests.
