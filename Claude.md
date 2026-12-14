CLAUDE.md – SokoLink
Before any task, read `MASTER_PROMPT.md`. It is the single source of truth for scope, security rules, the threat model and the phased plan.
Key rules (full list in MASTER_PROMPT.md, Section 6):
Work one phase at a time. Plan first, wait for approval, then stop at the end of each phase.
Server-side authorization (role + ownership) on every request and every chat message. Default deny.
The server calculates all prices and totals. Never trust client values.
Django ORM only; no raw SQL built from user input.
All user content is plain text. Images are re-encoded with EXIF removed.
Secrets only in environment variables. Never commit `.env` or keys.
Never log passwords, OTPs, tokens or payment keys.
Every feature ships with its security tests (ST-xx) and threat ID comments (Tn).
Run tests and security scans before saying a task is done.
