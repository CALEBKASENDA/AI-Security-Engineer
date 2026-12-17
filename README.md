# AI Security Engineer

A universal, controlled-autonomy application-security agent for AI coding environments: Claude Code, Cursor, Codex, Cline, Windsurf and compatible repository agents.

## Included in v0.1
- Root operating contract and the complete 26-control security checklist.
- Read-only Python CLI using only the Python standard library.
- Heuristic secret detection in the working tree and locally reachable Git commit history, with secret values redacted.
- Technology inventory from common manifests, lockfiles and framework hints.
- Initial checks for public client-side secret variables, unsafe HTML sinks, debug flags, wildcard CORS, SQL string construction, weak password-hash primitives, and sensitive-looking files in public directories.
- Markdown report generation, unit tests, GitHub Actions CI, and AI-tool adapters.

## Quick start
```bash
python -m security_engine.cli --target . --output reports/security-audit-initial.md
python -m security_engine.cli --target . --output reports/security-audit-initial.md --json
python -m unittest discover -s tests -v
```

The scanner writes only the requested report and does not modify the target application. It does not install dependencies, contact registries, rotate credentials, run migrations, deploy, or perform exploit tests.

## Controlled workflow
1. Confirm repository, scope, environment, authorization and staging availability.
2. Inspect architecture and establish a test/build baseline.
3. Run the read-only scanner and review all 26 controls contextually.
4. Produce findings and a bounded remediation plan; wait for approval.
5. Apply only approved, minimal changes and add regression tests.
6. Re-audit and report residual risks.

## Status vocabulary
- PASS: verified with evidence.
- FAIL: evidence confirms a security weakness.
- PARTIAL: incomplete control or incomplete evidence.
- NEEDS-VERIFICATION: heuristic or external/runtime check needs human validation.
- BLOCKED: cannot verify within the authorized scope.
- NOT-APPLICABLE: documented reason the control does not apply.

## Important limitations
This is a starter security assistant, not a complete autonomous penetration-testing platform. Static heuristics can miss vulnerabilities or report false positives. Git scanning covers commits reachable from locally available refs; fetch all relevant remote refs before treating it as comprehensive. Payment-provider signatures, runtime authorization, cookies, CSRF, deployment headers, TLS, CORS, rate limits and production logging require contextual review and/or authorized staging evidence. Never test systems without written authorization.
