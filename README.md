# AI-Security-Engineer

Agent de sécurité pour IA codeuses : il blinde une application web avant son lancement (secrets, paiements, formulaires, comptes, sessions, réseau, ménage, logs), l'attaque pour vérifier, puis rend un rapport.

## Fichiers

| Outil | Fichier dans ce dépôt | Où le copier dans ton projet | Comment l'appeler |
|---|---|---|---|
| Claude Code (agent) | `.claude/agents/security-hardener.md` | `.claude/agents/` (projet) ou `~/.claude/agents/` (global) | « Utilise l'agent security-hardener sur ce projet » |
| Skill (`SKILL.md`) | `.claude/skills/security-hardener/` | `.claude/skills/` ou le dossier skills de l'outil | « Blinde cette appli avant le lancement » |
| Cursor | `.cursor/rules/security-hardener.mdc` | `.cursor/rules/` | `@security-hardener` dans le chat |
| Codex, Gemini CLI, Aider, Cline, Windsurf, GitHub Copilot, autres | `prompts/security-hardener.prompt.md` | Colle-le dans `AGENTS.md`, `GEMINI.md`, `.clinerules/`, `.windsurf/rules/`, `.github/prompts/` selon l'outil, ou comme premier message | « Suis les instructions de security-hardener sur ce projet » |

Les chemins sont les usages courants : vérifie la documentation de ton outil si une version a changé.

## Mode d'emploi

1. Ouvre ton projet dans l'outil, appelle l'agent.
2. Il explore en lecture seule et te présente un **plan**. Il ne modifie rien.
3. Tu réponds **GO** (ou tu demandes des changements).
4. Il corrige dans l'ordre, te demande avant toute action irréversible (historique Git, migration de base, suppression de fichiers), attaque l'appli en local, puis écrit `SECURITY_REPORT.md`.

## À savoir

- Lance-le sur ton environnement local ou de test, jamais sur la production.
- Si une clé a fuité dans l'historique, révoque-la tout de suite : le rapport te dit laquelle et où.
- Un audit par IA réduit les risques mais ne remplace pas un test d'intrusion humain pour une appli qui manipule de l'argent.
