# Guide d'utilisation pas à pas

## 1. Installer

Copie dans **ton projet** (celui que tu veux blinder) :

| Tu utilises | Copie | Dans |
|---|---|---|
| Claude Code | `.claude/agents/security-hardener.md` | `.claude/agents/` du projet (ou `~/.claude/agents/` pour tous tes projets) |
| Claude Code ou un outil compatible `SKILL.md` | le dossier `.claude/skills/security-hardener/` entier | `.claude/skills/` du projet (ou `~/.claude/skills/`) |
| Cursor | `.cursor/rules/security-hardener.mdc` | `.cursor/rules/` |
| Codex, Gemini CLI, Aider, Cline, Windsurf, Copilot, autre | `prompts/security-hardener.prompt.md` | colle-le dans `AGENTS.md`, `GEMINI.md`, `.clinerules/`, `.windsurf/rules/`, `.github/prompts/`, ou comme premier message |

Pour que l'agent profite des **guides par stack, des modules et des scripts**, le dossier `.claude/skills/security-hardener/` (avec `references/` et `scripts/`) doit être présent dans le projet, ou dans `~/.claude/skills/`. Sans lui, l'agent travaille quand même avec les principes de son texte.

Prérequis des scripts : `bash`, `curl`, `python3`. Facultatif mais conseillé : `gitleaks` pour le scan de secrets.

## 2. Premier lancement

Dans l'outil, ouvre le projet puis écris par exemple :

> Utilise l'agent security-hardener sur ce projet. Montre-moi ton plan avant de toucher quoi que ce soit.

(Cursor : `@security-hardener`. Autres outils : « Suis les instructions de security-hardener sur ce projet ».)

## 3. Ce qui se passe ensuite

1. **Reconnaissance (lecture seule).** L'agent identifie la stack, lance les tests de départ, repère les modules utiles (API, Docker/CI, mobile, fonctions d'IA).
2. **Plan.** Il te présente les 24 points, les modules proposés, ce qu'il ne pourra pas faire seul et les actions irréversibles à valider. **Il s'arrête.**
3. **Ton GO.** Réponds `GO`, ou demande des changements (« pas de module mobile », « ne touche pas à la base de données »).
4. **Correction.** Il traite les points dans l'ordre, sur une branche `security/hardening` si le dépôt est sous Git, et relance les tests. Pour chaque point : état actuel, correction, note.
5. **Questions.** Avant toute action irréversible (réécrire l'historique Git, migrer la base, supprimer des fichiers) il te demande. Dans un sous-agent qui ne peut pas dialoguer, il laisse la décision « en attente » dans le rapport et termine le reste.
6. **Attaque.** Il lance les scripts contre l'appli en local, joue le reste à la main, corrige ce qui passe, rejoue.
7. **Rapport.** `SECURITY_REPORT.md` : verdict, tableau des points, failles par gravité, ce que **toi** tu dois faire, décisions en attente.

## 4. Si une clé a fuité

Le rapport indique la clé (masquée), le commit, le fichier et **où la changer**. Fais-le tout de suite : une clé passée dans l'historique est compromise, même supprimée ensuite. Nettoyer l'historique est une étape en plus, irréversible, que l'agent ne fait qu'avec ton accord.

## 5. Lancer les scripts toi-même

```bash
S=.claude/skills/security-hardener/scripts

bash $S/scan-secrets.sh .                              # secrets : fichiers + tout l'historique Git
bash $S/run-all.sh http://localhost:3000               # tous les contrôles génériques
bash $S/check-headers.sh http://localhost:3000         # un contrôle à la fois
COOKIE='sid=...' bash $S/check-csrf.sh http://localhost:3000/api/profile
bash $S/selftest/selftest.sh                           # vérifie que les scripts fonctionnent (aucun accès externe)
```

Les routes de ton appli diffèrent sûrement des valeurs par défaut : règle-les avec des variables (`LOGIN_PATH`, `INJ_PATH`, `INJ_PARAM`, `ERR_ENDPOINT`, `WEBHOOK_PATH`, `UPLOAD_PATH`, `CSRF_PATH`, `ADMIN_ROUTES`, `COOKIE`). L'en-tête de `run-all.sh` les liste.

**Garde-fou.** Les scripts refusent toute cible qui n'est pas locale (`localhost`, `127.x`, `*.test`, `*.local`). Pour ton propre staging distant : `ALLOW_REMOTE=1 I_OWN_THIS_TARGET=yes bash ...`. Jamais sur une production, ni sur le site de quelqu'un d'autre.

## 6. Questions fréquentes

**Est-ce que l'agent peut casser mon appli ?** Il lance les tests avant et après, travaille sur une branche et ne fait rien d'irréversible sans te demander. Relis tout de même le diff avant de fusionner.

**Mon appli n'a pas de tests.** L'agent vérifie à la main les parcours critiques (inscription, connexion, paiement) et le dit dans le rapport.

**Les scripts ne trouvent rien : je suis tranquille ?** Non. Ils détectent des erreurs courantes. Prix falsifiés, accès aux données d'autres utilisateurs, jetons de réinitialisation et courses critiques demandent de lire le code et de jouer le playbook (`references/attack-playbook.md`).

**Puis-je l'utiliser sur une appli déjà en ligne ?** Pour l'audit du code, oui. Pour les attaques (point 25), uniquement sur une copie locale ou de test.

**Mon outil n'est pas dans la liste.** Utilise `prompts/security-hardener.prompt.md` comme premier message ou comme fichier d'instructions : il ne dépend d'aucun outil.

**Modifier l'agent.** Édite `src/body.md`, puis `bash tools/build.sh` régénère toutes les versions.
