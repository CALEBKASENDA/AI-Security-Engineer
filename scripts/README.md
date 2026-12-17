# Tooling

The Python CLI uses only the standard library and performs read-only source/history scanning. Dependency audits are intentionally ecosystem-specific and should be run after identifying the actual package manager.

Examples:
- Node: `npm audit`, `pnpm audit`, or `yarn npm audit`
- PHP: `composer audit`
- Python: `pip-audit` or the Poetry audit plugin
- Ruby: `bundle audit`
- Rust: `cargo audit`

Do not install tools, send source code to external services, or force-upgrade dependencies without approval.
