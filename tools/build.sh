#!/usr/bin/env bash
# Régénère les versions de l'agent pour chaque outil à partir de la source unique src/body.md.
# Usage : bash tools/build.sh      (à relancer après toute modification de src/body.md)
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
BODY="$ROOT/src/body.md"

DESC_FR="Expert sécurité web : blinde une application avant son lancement (secrets, paiements, formulaires, comptes, sessions, réseau, ménage, logs), l'attaque pour vérifier, puis rend un rapport. À utiliser avant une mise en production, surtout pour du code généré par IA. Présente d'abord un plan et attend l'accord de l'utilisateur."
DESC_SKILL="Use when an agent must audit and harden a web application before production launch or after AI-generated code - leaked secrets, price tampering, unverified payments, XSS, SQL injection, weak auth, CSRF, missing security headers, CORS, rate limiting, exposed files, vulnerable dependencies, Supabase/Firebase rules, API, Docker/CI, mobile, AI features. Presents a plan and waits for approval first."

mkdir -p "$ROOT/.claude/agents" "$ROOT/.claude/skills/security-hardener" "$ROOT/.cursor/rules" "$ROOT/prompts"

# Claude Code : agent
{ printf -- '---\nname: security-hardener\ndescription: %s\nmodel: inherit\n---\n\n' "$DESC_FR"; cat "$BODY"; } > "$ROOT/.claude/agents/security-hardener.md"

# Skill (SKILL.md) : Claude Code et outils compatibles
{ printf -- '---\nname: security-hardener\ndescription: %s\n---\n\n' "$DESC_SKILL"; cat "$BODY"; } > "$ROOT/.claude/skills/security-hardener/SKILL.md"

# Cursor : règle demandée par l'agent selon la description
{ printf -- '---\ndescription: %s\nglobs:\nalwaysApply: false\n---\n\n' "$DESC_FR"; cat "$BODY"; } > "$ROOT/.cursor/rules/security-hardener.mdc"

# Prompt universel (aucune en-tête)
cp "$BODY" "$ROOT/prompts/security-hardener.prompt.md"

echo "Versions régénérées depuis src/body.md :"
ls -1 "$ROOT/.claude/agents/security-hardener.md" "$ROOT/.claude/skills/security-hardener/SKILL.md" \
  "$ROOT/.cursor/rules/security-hardener.mdc" "$ROOT/prompts/security-hardener.prompt.md"
