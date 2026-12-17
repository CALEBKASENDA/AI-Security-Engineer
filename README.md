# AI Security Engineer

Universal application-security agent for AI coding environments. Supports Claude Code, Cursor, Codex, Cline, Windsurf and compatible repository agents.

## What is included
- Controlled operating contract in `AGENTS.md`.
- 26-point application security checklist.
- Python standard-library CLI for local source and Git-history secret scanning plus heuristic security checks.
- AI-tool instruction adapters.
- CI workflow for syntax and unit tests.
- Report templates and evidence requirements.

## Quick start
```bash
python -m security_engine.cli --target . --output reports/security-audit-initial.md
python -m unittest discover -s tests -v
```

The scanner is intentionally read-only with respect to the target application (it writes only the requested report). It does not remediate code, rotate credentials, run migrations, contact production, or perform exploit tests.

## Controlled workflow
1. Add/merge `AGENTS.md` into the target repository.
2. Run the audit and review its findings.
3. Prepare a bounded remediation plan.
4. Obtain explicit approval before code changes.
5. Apply small reversible patches and add regression tests.
6. Re-run static checks and authorized staging tests.

## Important limitations
Static scanning is not a penetration test and cannot prove security. Framework-specific review, provider webhook verification, deployment configuration, TLS, CORS, session behavior, and live authorization require contextual/manual or staging verification. Secret regex scanning can produce false positives and false negatives. Rotate any confirmed exposed credential at its issuing provider; removing it from source does not invalidate it.
