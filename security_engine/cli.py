"""Read-only heuristic security scanner."""
from __future__ import annotations
import argparse, json, os, re, subprocess
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

SKIP_DIRS={".git","node_modules","vendor","dist","build",".next",".nuxt",".venv","venv","__pycache__",".idea","coverage",".cache"}
SUFFIXES={".py",".js",".jsx",".ts",".tsx",".php",".rb",".go",".java",".cs",".html",".vue",".svelte",".json",".yml",".yaml",".toml",".ini",".conf",".env",".sh",".sql",".xml",".properties"}
SPECIAL={".env",".env.local",".env.production",".env.development","Dockerfile","Procfile","Gemfile","Makefile",".htaccess"}
SECRETS=[
("AWS access key",re.compile(rb"AKIA[0-9A-Z]{16}")),
("GitHub token",re.compile(rb"(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,})")),
("Stripe live secret",re.compile(rb"sk_live_[A-Za-z0-9]{16,}")),
("Slack token",re.compile(rb"xox[baprs]-[A-Za-z0-9-]{20,}")),
("Google API key",re.compile(rb"AIza[0-9A-Za-z_-]{30,}")),
("Private key block",re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
("Generic credential assignment",re.compile(rb"""(?i)(?:api[_-]?key|secret|password|passwd|access[_-]?token)\s*[:=]\s*['"][^'"]{8,}['"]""")),
]
PUBLIC=("NEXT_PUBLIC_","VITE_","REACT_APP_","NUXT_PUBLIC_","PUBLIC_")
SECRET_WORDS=("SECRET","TOKEN","PASSWORD","PRIVATE_KEY","API_KEY","CLIENT_SECRET")

@dataclass
class Finding:
    check:str
    severity:str
    status:str
    location:str
    evidence:str
    recommendation:str

def git(target,*args):
    try:
        return subprocess.run(["git","-C",str(target),*args],capture_output=True,check=False,timeout=30)
    except (OSError,subprocess.TimeoutExpired):
        return None

def files(target):
    for base,dirs,names in os.walk(target):
        dirs[:]=[d for d in dirs if d not in SKIP_DIRS]
        for name in names:
            p=Path(base)/name
            if p.suffix.lower() in SUFFIXES or name in SPECIAL:
                yield p

def scan_worktree(target):
    out=[]
    for p in files(target):
        try: data=p.read_bytes()
        except OSError: continue
        if b"\x00" in data[:4096]: continue
        rel=str(p.relative_to(target))
        for label,pattern in SECRETS:
            if pattern.search(data):
                out.append(Finding("Secrets in working tree","CRITICAL","FAIL",rel,f"Potential {label}; value redacted.","Rotate at the issuing provider, then remove from active source. Never include the value in a report."))
        for n,raw in enumerate(data.splitlines(),1):
            line=raw.decode("utf-8","replace")
            m=re.search(r"(?i)(?:^|\s)([A-Z][A-Z0-9_]{2,})\s*=",line)
            if m and m.group(1).startswith(PUBLIC) and any(w in m.group(1) for w in SECRET_WORDS):
                out.append(Finding("Client-exposed environment variable","HIGH","FAIL",f"{rel}:{n}",f"Potential secret variable name {m.group(1)}; value hidden.","Move to a server-only variable and verify it is absent from browser bundles."))
    return out

def scan_history(target):
    out=[]; revs=git(target,"rev-list","--all")
    if revs is None or revs.returncode: return out,"Git history unavailable."
    commits=revs.stdout.decode("ascii","ignore").splitlines()
    seen=set()
    for commit in commits:
        tree=git(target,"ls-tree","-r","-z","--full-tree",commit)
        if tree is None or tree.returncode: continue
        for entry in tree.stdout.split(b"\x00"):
            if not entry or b"\t" not in entry: continue
            meta,pathraw=entry.split(b"\t",1); bits=meta.split()
            if len(bits)<3 or bits[1]!=b"blob": continue
            path=pathraw.decode("utf-8","replace")
            if any(x in SKIP_DIRS for x in Path(path).parts): continue
            blob=git(target,"cat-file","blob",bits[2].decode("ascii"))
            if blob is None or blob.returncode or len(blob.stdout)>2_000_000 or b"\x00" in blob.stdout[:4096]: continue
            for label,pattern in SECRETS:
                key=(commit,path,label)
                if pattern.search(blob.stdout) and key not in seen:
                    seen.add(key)
                    out.append(Finding("Secrets in Git history","CRITICAL","FAIL",f"{path} @ {commit[:12]}",f"Potential {label} in historical blob; value redacted.","Rotate at provider immediately. History cleanup is separate and requires explicit approval."))
    note=f"Scanned {len(commits)} commits reachable from locally available refs; unfetched refs and dangling objects may be absent."
    return out,note

def detect_stack(target):
    manifests=["package.json","pyproject.toml","requirements.txt","Pipfile","composer.json","Gemfile","Cargo.toml","go.mod","pom.xml","build.gradle"]
    found=[m for m in manifests if (target/m).exists()]
    if any(target.glob("*.csproj")): found.append("*.csproj")
    locks=[m for m in ["package-lock.json","pnpm-lock.yaml","yarn.lock","composer.lock","poetry.lock","Pipfile.lock","Cargo.lock","Gemfile.lock"] if (target/m).exists()]
    frameworks=[]
    pkg=target/"package.json"
    if pkg.exists():
        try:
            d=json.loads(pkg.read_text()); deps={**d.get("dependencies",{}),**d.get("devDependencies",{})}
            frameworks += [label for key,label in {"next":"Next.js","nuxt":"Nuxt","react":"React","vue":"Vue","express":"Express","@nestjs/core":"NestJS","svelte":"Svelte"}.items() if key in deps]
        except (OSError,ValueError,TypeError): pass
    for file,names in [("pyproject.toml",{"django":"Django","fastapi":"FastAPI","flask":"Flask"}),("requirements.txt",{"django":"Django","fastapi":"FastAPI","flask":"Flask"})]:
        p=target/file
        if p.exists():
            try:
                raw=p.read_text().lower()
                frameworks += [v for k,v in names.items() if k in raw]
            except OSError: pass
    if (target/"artisan").exists(): frameworks.append("Laravel")
    if (target/"manage.py").exists(): frameworks.append("Django")
    if (target/"bin"/"rails").exists(): frameworks.append("Ruby on Rails")
    return {"manifests":found,"lockfiles":locks,"frameworks":sorted(set(frameworks))}

def static_checks(target):
    out=[]
    patterns=[
    ("Potential unsafe HTML sink","HIGH",re.compile(r"dangerouslySetInnerHTML|\.innerHTML\s*=",re.I),"Trace untrusted data; prefer safe rendering or context-aware sanitization."),
    ("Potential debug enabled","MEDIUM",re.compile(r"(?i)(DEBUG\s*=\s*true|APP_DEBUG\s*=\s*true)"),"Disable debug in production and return generic client errors."),
    ("Potential wildcard CORS","HIGH",re.compile(r"""(?i)(Access-Control-Allow-Origin\s*[:=]\s*['"]?\*|origin\s*:\s*['"]\*['"])"""),"Restrict CORS to explicit trusted origins, methods and headers."),
    ("Potential SQL string concatenation","HIGH",re.compile(r"(?i)(execute|query)\s*\([^\n]*(?:\+|%s\s*%)"),"Use prepared statements or ORM parameter binding."),
    ("Weak password hash primitive","HIGH",re.compile(r"(?i)(md5|sha1)\s*\(\s*(password|passwd|pwd)"),"Use Argon2id or bcrypt via a vetted password-hashing library."),
    ]
    for p in files(target):
        try: lines=p.read_text(encoding="utf-8").splitlines()
        except (OSError,UnicodeError): continue
        rel=str(p.relative_to(target))
        for n,line in enumerate(lines,1):
            for title,sev,rx,advice in patterns:
                if rx.search(line):
                    out.append(Finding(title,sev,"NEEDS-VERIFICATION",f"{rel}:{n}","Potential risky pattern; context and runtime behavior need review.",advice))
    return out

def inventory(target,stack):
    out=[]
    if not (target/".env.example").exists():
        out.append(Finding("Environment template","LOW","PARTIAL",".env.example","No .env.example found.","Create a value-free template with required variable names and safe placeholders."))
    for m in stack["manifests"]:
        out.append(Finding("Dependency audit","MEDIUM","NEEDS-VERIFICATION",m,"Manifest detected; native package-manager audit not run.","Run the ecosystem-native dependency audit and assess compatibility before upgrades."))
    public={"public","www","htdocs","static"}
    for p in files(target):
        parts={x.lower() for x in p.relative_to(target).parts}
        if parts & public and (p.name.lower().startswith(".env") or p.name.lower().endswith((".bak",".backup",".sql",".dump",".map")) or p.name.lower() in {".htpasswd","id_rsa","id_ed25519"}):
            out.append(Finding("Potential sensitive artifact in public directory","HIGH","NEEDS-VERIFICATION",str(p.relative_to(target)),"Sensitive-looking filename under a public/static directory.","Verify deployment exposure and deny public access. Do not delete automatically."))
    return out

def render(findings,target,history_note,stack):
    counts={s:sum(x.severity==s for x in findings) for s in ("CRITICAL","HIGH","MEDIUM","LOW")}
    lines=["# AI Security Engineer — Initial Audit","",f"- Target: {target}",f"- Generated: {datetime.now(timezone.utc).isoformat()}","- Mode: read-only static scan",f"- Git history: {history_note}","","## Technology inventory","",f"- Manifests: {', '.join(stack['manifests']) or 'Not detected'}",f"- Lockfiles: {', '.join(stack['lockfiles']) or 'Not detected'}",f"- Framework hints: {', '.join(stack['frameworks']) or 'Not detected'}","","## Summary",""]
    lines += [f"- {k}: {v}" for k,v in counts.items()]
    lines += ["","## Findings",""]
    if not findings: lines.append("No heuristic findings detected. This is not proof of security; complete the contextual 26-point review.")
    for i,f in enumerate(findings,1):
        lines += [f"### {i}. [{f.severity}] {f.check}",f"- Status: {f.status}",f"- Location: {f.location}",f"- Evidence: {f.evidence}",f"- Recommendation: {f.recommendation}",""]
    lines += ["## Controls requiring contextual verification","","Price calculation, payment webhook signatures, route/object authorization, session invalidation, CSRF, uploads, deployed HTTPS/TLS, headers, runtime CORS, production rate limits, safe logging and authorized penetration testing require framework-aware or staging evidence.","","## Limitations","","Heuristics can produce false positives and false negatives. Git scan covers commits reachable from locally available refs, not necessarily unfetched refs or dangling objects. This scanner does not execute app code, inspect provider dashboards, test deployed infrastructure, or prove absence of vulnerabilities.",""]
    return "\n".join(lines)

def main():
    ap=argparse.ArgumentParser(description="Read-only web application security audit.")
    ap.add_argument("--target",default=".")
    ap.add_argument("--output",default="security-audit-report.md")
    ap.add_argument("--json",action="store_true",help="Print individual findings as JSON after the summary.")
    args=ap.parse_args(); target=Path(args.target).resolve()
    if not target.is_dir(): ap.error("--target must be a directory")
    stack=detect_stack(target)
    findings=scan_worktree(target)
    hist,note=scan_history(target); findings+=hist
    findings+=static_checks(target); findings+=inventory(target,stack)
    output=Path(args.output).resolve(); output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(render(findings,target,note,stack),encoding="utf-8")
    summary={"report":str(output),"findings":len(findings),"severity_counts":{s:sum(f.severity==s for f in findings) for s in ("CRITICAL","HIGH","MEDIUM","LOW")},"technology":stack,"git_history":note}
    print(json.dumps(summary,indent=2))
    if args.json: print(json.dumps([asdict(f) for f in findings],indent=2))
    return 0

if __name__=="__main__": raise SystemExit(main())
