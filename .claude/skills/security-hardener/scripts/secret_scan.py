#!/usr/bin/env python3
"""Scan de secrets (points 1 à 3) : arbre de travail + historique Git complet.

Stdlib seulement. Les valeurs trouvées sont masquées (4 premiers caractères + ***) : ne jamais les recopier.
Usage : python3 -I secret_scan.py [dossier]
Code de sortie : 1 si des secrets sont trouvés dans l'historique ou dans des fichiers suivis, sinon 0.
"""
import os
import re
import subprocess
import sys

PATTERNS = {
    "Clé d'accès AWS": r"AKIA[0-9A-Z]{16}",
    "Clé secrète Stripe": r"sk_(?:live|test)_[0-9A-Za-z]{10,}",
    "Clé de type OpenAI/Anthropic": r"sk-(?:ant-)?[A-Za-z0-9_\-]{20,}",
    "Jeton GitHub": r"gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}",
    "Jeton Slack": r"xox[abprs]-[A-Za-z0-9\-]{10,}",
    "Clé API Google": r"AIza[0-9A-Za-z_\-]{35}",
    "Clé privée": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "JWT (peut être une clé publique « anon »)": r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
    "URL avec identifiants": r"[a-z][a-z0-9+.\-]*://[^/\s:@]+:[^/\s@]{3,}@[^/\s]+",
    "Secret en dur": r"(?i)(?:password|passwd|secret|api_?key|token)\s*[=:]\s*[\"'][^\"'\s]{8,}[\"']",
}
COMPILED = {k: re.compile(v) for k, v in PATTERNS.items()}
PLACEHOLDER = re.compile(r"(?i)example|your[_-]|xxx|changeme|placeholder|\$\{|<.+>|process\.env|os\.environ|\*\*\*")

WHERE = {
    "Clé d'accès AWS": "AWS : console IAM > Utilisateurs > Identifiants de sécurité > désactiver puis recréer la clé d'accès",
    "Clé secrète Stripe": "Stripe : Dashboard > Développeurs > Clés API > faire tourner la clé secrète",
    "Clé de type OpenAI/Anthropic": "Fournisseur d'IA : console > API keys > révoquer et recréer (OpenAI : platform.openai.com ; Anthropic : console.anthropic.com)",
    "Jeton GitHub": "GitHub : Settings > Developer settings > Personal access tokens > révoquer",
    "Jeton Slack": "Slack : api.slack.com/apps > ton app > OAuth & Permissions > révoquer/régénérer",
    "Clé API Google": "Google Cloud : APIs et services > Identifiants > supprimer/régénérer la clé et la restreindre",
    "Clé privée": "Révoquer le certificat/la clé chez l'émetteur (SSH : retirer la clé publique des serveurs et de GitHub) et en générer une nouvelle",
    "JWT (peut être une clé publique « anon »)": "Si c'est une clé « service_role » ou un jeton de session : régénérer le secret JWT/la clé (Supabase : Project Settings > API). Une clé « anon » est publique par conception",
    "URL avec identifiants": "Changer le mot de passe de la base/du service chez l'hébergeur et mettre l'URL dans une variable d'environnement",
    "Secret en dur": "Identifier le service concerné, changer ce secret dans son tableau de bord et le déplacer dans une variable d'environnement",
}
SENSITIVE_NAME = re.compile(
    r"(^|/)(\.env(\.(?!example|sample|template)[^/]*)?|id_rsa|id_ed25519|[^/]*\.pem|[^/]*\.p12|[^/]*\.pfx|"
    r"service[-_]?account[^/]*\.json|\.npmrc|\.pypirc|credentials(\.json)?|\.htpasswd)$"
)
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".next", "dist", "build", "vendor", ".tox"}


def mask(value):
    value = value.strip()
    if value.startswith("-----BEGIN"):
        return "-----BEGIN ... PRIVATE KEY-----"
    return value[:4] + "***"


def scan_line(line):
    found = []
    for kind, rx in COMPILED.items():
        for m in rx.finditer(line):
            text = m.group(0)
            if PLACEHOLDER.search(text):
                continue
            found.append((kind, mask(text)))
    return found


def git(root, *args):
    return subprocess.run(["git", "-C", root, *args], capture_output=True, text=True, errors="replace")


def main():
    root = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else ".")
    is_git = git(root, "rev-parse", "--is-inside-work-tree").stdout.strip() == "true"
    tracked = set()
    if is_git:
        tracked = set(git(root, "ls-files").stdout.splitlines())
    bad = 0
    kinds_seen = set()

    print("== Arbre de travail ==")
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for fn in fns:
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if SENSITIVE_NAME.search(rel):
                is_tr = rel in tracked
                print(f"[{'FAIL' if is_tr else 'WARN'}] fichier sensible {rel} (suivi par Git : {'OUI' if is_tr else 'non'})")
                bad += 1 if is_tr else 0
            try:
                if os.path.getsize(full) > 1_000_000:
                    continue
                with open(full, "rb") as fh:
                    raw = fh.read()
                if b"\0" in raw[:2048]:
                    continue
                for n, line in enumerate(raw.decode("utf-8", "replace").splitlines(), 1):
                    for kind, m in scan_line(line):
                        kinds_seen.add(kind)
                        print(f"[{'FAIL' if rel in tracked or not is_git else 'WARN'}] {kind} dans {rel}:{n} -> {m}")
                        bad += 1 if (rel in tracked or not is_git) else 0
            except OSError:
                continue

    if is_git:
        print("== Historique Git (toutes les branches) ==")
        seen = set()
        names = git(root, "log", "--all", "--name-only", "--pretty=format:", "--diff-filter=A").stdout.splitlines()
        for name in sorted(set(n for n in names if n)):
            if SENSITIVE_NAME.search(name):
                print(f"[FAIL] fichier sensible déjà ajouté à l'historique : {name}")
                bad += 1
        proc = subprocess.Popen(
            ["git", "-C", root, "log", "--all", "-p", "-U0", "--no-color", "--no-ext-diff"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace",
        )
        commit = path = ""
        count = 0
        for line in proc.stdout:
            if line.startswith("commit "):
                commit = line.split()[1][:7]
            elif line.startswith("+++ b/"):
                path = line[6:].strip()
            elif line.startswith("+") and not line.startswith("+++"):
                for kind, m in scan_line(line[1:]):
                    key = (kind, m, path)
                    if key in seen:
                        continue
                    seen.add(key)
                    kinds_seen.add(kind)
                    print(f"[FAIL] {kind} dans l'historique : commit {commit}, fichier {path} -> {m}")
                    bad += 1
                    count += 1
                    if count >= 200:
                        print("... plus de 200 résultats : arrêt de l'affichage")
                        proc.kill()
                        break
            if count >= 200:
                break
        proc.wait()
    else:
        print("(pas de dépôt Git ici : historique non analysé)")

    if kinds_seen:
        print("\n== Où changer les clés exposées ==")
        for k in sorted(kinds_seen):
            print(f"- {k} : {WHERE[k]}")
        print("\nUne clé qui a été dans l'historique est compromise : révoque-la d'abord. "
              "Nettoyer l'historique (filter-repo/BFG) est irréversible : demande l'accord de l'utilisateur.")
    print(f"\nRésumé : {bad} problème(s) bloquant(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
