# Security

Report a vulnerability by email to ali@alenezi.me with the subject `[PhishWatch Security]`, not in a public issue. Say what it is, how to reproduce it and what it affects. You will hear back within 48 hours.

Fixes go to version 2.1. Earlier versions are no longer supported.

When you run it:

- Set your own `SECRET_KEY`.
- Put it behind a reverse proxy with TLS and a sign-in, because the dashboard has neither.
- Let only the people who need it reach the port.
