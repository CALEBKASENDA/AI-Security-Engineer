# Tooling

The Python CLI is read-only against the target application and uses only the Python standard library. It detects common technology manifests and framework hints, scans supported text files for credential patterns, scans locally reachable Git history, and emits a Markdown report.

Run:
```bash
python -m security_engine.cli --target /path/to/app --output reports/security-audit-initial.md
python -m security_engine.cli --target /path/to/app --output reports/security-audit-initial.md --json
```

The CLI does not automatically run package-manager audits because those commands may contact external registries and have ecosystem-specific behavior. Once the package manager is identified and network access is authorized, use the relevant native audit:
- Node: `npm audit`, `pnpm audit`, or the equivalent Yarn audit.
- PHP: `composer audit`.
- Python: `pip-audit` or an approved Poetry audit plugin.
- Ruby: `bundle audit`.
- Rust: `cargo audit`.

Do not install tools, upload source code to external services, or force-upgrade dependencies without approval.
