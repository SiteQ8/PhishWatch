# Changelog

## 2.0.0, 7 March 2026

Rewritten as a package (`phishwatch.core`) with a new API under `/api/v2/`.

- Reads CertStream and openSquat, and keeps the names that carry a watched word
- Scores a name on nine weighted parts, from 0 to 100
- Finds names aimed at industrial systems: 32 vendors, 19 protocols, tied to MITRE ATT&CK for ICS
- Dashboard with four views, fed over WebSocket
- Command line: `phishwatch serve`, `phishwatch analyze` and `phishwatch scan`
- Export to CSV and JSON
- Dockerfile, Docker Compose and tests on Python 3.9 to 3.12

## 1.0.0, 2025

First release, with CertStream, openSquat and a basic dashboard.
