# Security Policy

## Reporting a Vulnerability
Please report security vulnerabilities responsibly by opening a private security advisory on GitHub (`POuRIos/machdive/security/advisories/new`) or contacting the maintainer via GitHub.

## Security Guarantees
- The MachDive daemon binds strictly to `127.0.0.1` and requires an ephemeral 256-bit bearer token stored in `~/.machdive/session.json`.
- Sensitive windows matching the privacy blocklist are redacted in RAM before image encoding or streaming.
- Hardware mouse divergence and `ESC` key detection immediately preempt any active `ReflexBus` batch and release all held keys/buttons.
