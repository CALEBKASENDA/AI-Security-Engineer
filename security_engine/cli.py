"""Read-only, heuristic security audit CLI. Python standard library only."""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", ".next", ".venv", "venv", "__pycache__", ".idea"}
TEXT_SUFFIXES = {".py", ".js", ".jsx", ".ts", ".tsx", ".php", ".rb", ".go", ".java", ".cs", ".html", ".vue", ".svelte", ".json", ".yml", ".yaml", ".toml", ".ini", ".conf", ".env", ".sh", ".sql"}
SECRET_PATTERNS = [
    ("AWS access key", re.compile(rb"AKIA[0-9A-Z]{16}")),
    ("GitHub token", re.compile(rb"(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,})")),
    ("Stripe secret key", re.compile(rb"sk_live_[A-Za-z0-9]{16,}")),
    ("Private key block", re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Generic credential assignment", re.compile(rb"(?i)(?:api[_-]?key|secret|password|passwd|access[_-]?token)\\s*[:=]\\s*['\"][^'\"]{8,}['\"]")),
]
PUBLIC_PREFIXES = ("NEXT_PUBLIC_", "VITE_", "REACT_APP_", "NUXT_PUBLIC_", "PUBLIC_")
SECRET_WORDS = ("SECRET", "TOKEN", "PASSWORD", "PRIVATE_KEY", "API_KEY", "CLIENT_SECRET")

@dataclass
class Finding:
    check: str
    severity: str
    status: str
    location: str
    evidence: str
    recommendation: str

def run_git(target: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(target), *args], capture_output=True, check=False)

def safe_text(data: bytes) -> bool:
    return b"\\x00" not in data[:4096]

def scan_worktree(target: Path) -> list[Finding]:
    findings: list[Finding] = []
    for base, dirs, names in os.walk(target):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in names:
            path = Path(base) / name
            if path.suffix.lower() not in TEXT_SUFFIXES and name not in {".env", ".env.local", ".env.production"}:
                continue
            try:
                data = path.read_bytes()
            except (OSError, PermissionError):
                continue
            if not safe_text(data):
                continue
            for label, pattern in SECRET_PATTERNS:
                if pattern.search(data):
                    findings.append(Finding("Secrets in working tree", "CRITICAL", "FAIL", str(path.relative_to(target)), f"Potential {label}; value redacted.", "Verify without printing the value, then rotate at the issuing provider. Remove from current code and use server-side secret storage."))
            for line_no, raw in enumerate(data.splitlines(), 1):
                line = raw.decode("utf-8", "replace")
                match = re.search(r"(?i)(?:^|\\s)([A-Z][A-Z0-9_]{2,})\\s*=", line)
                if match:
                    var = match.group(1)
                    if var.startswith(PUBLIC_PREFIXES) and any(word in var for word in SECRET_WORDS):
                        findings.append(Finding("Client-exposed environment variable", "HIGH", "FAIL", f"{path.relative_to(target)}:{line_no}", f"Potential secret variable name {var}; value not shown.", "Move the secret to a server-only variable and ensure it is not bundled into browser code."))
    return findings

def scan_git_history(target: Path) -> tuple[list[Finding], str]:
    findings: list[Finding] = []
    revs = run_git(target, "rev-list", "--all")
    if revs.returncode != 0:
        return findings, "Git history scan unavailable (not a Git repository or Git error)."
    commits = revs.stdout.decode("ascii", "ignore").splitlines()
    if not commits:
        return findings, "No commits/refs available to scan."
    seen: set[tuple[str, str, str]] = set()
    for commit in commits:
        tree = run_git(target, "ls-tree", "-r", "-z", "--full-tree", commit)
        if tree.returncode != 0:
            continue
        for entry in tree.stdout.split(b"\\x00"):
            if not entry or b"\\t" not in entry:
                continue
            meta, raw_path = entry.split(b"\\t", 1)
            bits = meta.split()
            if len(bits) < 3 or bits[1] != b"blob":
                continue
            path = raw_path.decode("utf-8", "replace")
            if any(part in SKIP_DIRS for part in Path(path).parts):
                continue
            blob = run_git(target, "cat-file", "blob", bits[2].decode("ascii"))
            if blob.returncode != 0 or len(blob.stdout) > 2_000_000 or not safe_text(blob.stdout):
                continue
            for label, pattern in SECRET_PATTERNS:
                if pattern.search(blob.stdout):
                    key = (commit, path, label)
                    if key not in seen:
                        seen.add(key)
                        findings.append(Finding("Secrets in Git history", "CRITICAL", "FAIL", f"{path} @ {commit[:12]}", f"Potential {label} in historical blob; value redacted.", "Treat the credential as compromised and rotate it with its provider. History rewriting is a separate action requiring explicit approval."))
    return findings, f"Scanned {len(commits)} locally available commits across fetched refs. Unfetched remote refs are not included."

def static_heuristics(target: Path) -> list[Finding]:
    findings: list[Finding] = []
    patterns = [
        ("Potential unsafe HTML sink", "HIGH", re.compile(r"dangerouslySetInnerHTML|\\.innerHTML\\s*=", re.I), "Review whether untrusted content can reach this sink; prefer safe rendering or context-aware sanitization."),
        ("Potential debug enabled", "MEDIUM", re.compile(r"(?i)(DEBUG\\s*=\\s*true|APP_DEBUG\\s*=\\s*true)"), "Ensure debug is disabled in production and errors are generic to clients."),
        ("Potential wildcard CORS", "HIGH", re.compile(r"(?i)(Access-Control-Allow-Origin\\s*[:=]\\s*['\"]?\\*|origin\\s*:\\s*['\"]\\*['\"])"), "Restrict CORS to explicit trusted origins; review credentials and private APIs."),
        ("Potential unparameterized SQL construction", "HIGH", re.compile(r"(?i)(execute|query)\\s*\\([^\\n]*(?:\\+|%s\\s*%)"), "Inspect data flow and use prepared statements/ORM parameters; this heuristic requires manual confirmation."),
    ]
    for base, dirs, names in os.walk(target):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in names:
            path = Path(base) / name
            if path.suffix.lower() not in TEXT_SUFFIXES:
                continue
            try:
                lines = path.read_text(encoding="utf-8").splitlines()
            except (OSError, UnicodeError):
                continue
            for number, line in enumerate(lines, 1):
                for title, severity, pattern, recommendation in patterns:
                    if pattern.search(line):
                        findings.append(Finding(title, severity, "NEEDS-VERIFICATION", f"{path.relative_to(target)}:{number}", "Potential risky pattern detected; surrounding context not yet validated.", recommendation))
    return findings

def env_inventory(target: Path) -> list[Finding]:
    findings: list[Finding] = []
    example = target / ".env.example"
    if not example.exists():
        findings.append(Finding("Environment template", "LOW", "PARTIAL", ".env.example", "No .env.example found.", "Create a value-free template listing required variable names and safe placeholders; do not copy actual secret values."))
    for manifest in ("package.json", "pyproject.toml", "composer.json", "Cargo.toml", "Gemfile"):
        if (target / manifest).exists():
            findings.append(Finding("Dependency audit", "MEDIUM", "NEEDS-VERIFICATION", manifest, "Dependency manifest detected; package-manager audit not run by this read-only scanner.", "Run the ecosystem's native audit command and review reachability/compatibility before upgrades."))
    return findings

def render(findings: list[Finding], target: Path, history_note: str) -> str:
    counts = {s: sum(1 for f in findings if f.severity == s) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    lines = ["# AI Security Engineer — Initial Audit", "", f"- Target: `{target}`", f"- Generated: {datetime.now(timezone.utc).isoformat()}", "- Mode: read-only static scan", f"- Git history: {history_note}", "", "## Summary", ""]
    lines += [f"- {key}: {value}" for key, value in counts.items()]
    lines += ["", "## Findings", ""]
    if not findings:
        lines.append("No heuristic findings detected. This is not proof of security; complete the 26-point manual review.")
    for index, f in enumerate(findings, 1):
        lines += [f"### {index}. [{f.severity}] {f.check}", f"- Status: {f.status}", f"- Location: `{f.location}`", f"- Evidence: {f.evidence}", f"- Recommendation: {f.recommendation}", ""]
    lines += ["## Controls requiring contextual verification", "", "Payment webhook signatures, server-side price calculation, authorization behavior, session invalidation, CSRF behavior, upload validation, deployed HTTPS/TLS, response headers, CORS behavior, production rate limits, logging, and authorized penetration testing require framework-aware review and/or staging evidence.", "", "## Limitations", "", "Regex and source heuristics can produce false positives and false negatives. This scanner does not execute application code, inspect remote provider dashboards, test deployed infrastructure, or prove absence of vulnerabilities.", ""]
    return "\n".join(lines)

def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only web application security audit.")
    parser.add_argument("--target", default=".", help="Target repository directory")
    parser.add_argument("--output", default="security-audit-report.md", help="Markdown report path")
    args = parser.parse_args()
    target = Path(args.target).resolve()
    if not target.is_dir():
        parser.error("--target must be a directory")
    findings = scan_worktree(target)
    history, note = scan_git_history(target)
    findings.extend(history)
    findings.extend(static_heuristics(target))
    findings.extend(env_inventory(target))
    report = render(findings, target, note)
    output = Path(args.output).resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(report, encoding="utf-8")
    print(json.dumps({"report": str(output), "findings": len(findings), "git_history": note}, indent=2))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
