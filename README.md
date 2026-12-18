# AI-Security-Engineer

Un agent de sécurité pour les IA qui codent. Tu le lances sur ton projet avant la mise en production : il explore, te présente un **plan**, attend ton **GO**, corrige, **attaque ton appli** pour vérifier, puis te rend un **rapport**.

Pensé pour les applications codées avec une IA : secrets laissés dans le code, prix lus depuis le navigateur, paiements non vérifiés, routes admin ouvertes, règles d'accès absentes sur Supabase ou Firebase, paquets inventés...

## Ce qu'il contrôle

| Famille | Points |
|---|---|
| Les secrets | 1 historique Git · 2 plus de clé dans le code · 3 variables d'environnement et `.env.example` |
| L'argent | 4 prix recalculés sur le serveur · 5 paiement vérifié par webhook signé |
| Les formulaires | 6 validation serveur · 7 XSS · 8 requêtes paramétrées · 9 fichiers envoyés |
| Les comptes | 10 mot de passe oublié · 11 vraie connexion · 12 hachage · 13 routes admin |
| La session | 14 cookies · 15 CSRF |
| Le réseau | 16 HTTPS · 17 en-têtes · 18 CORS · 19 plafonds de requêtes |
| Le ménage | 20 debug coupé · 21 dépendances à risque · 22 paquets inutiles · 23 fichiers exposés |
| La trace | 24 journal des activités louches |
| L'attaque et le rapport | 25 attaque réelle · 26-27 rapport (failles, gravité, correctifs, reste à faire) |

Modules complémentaires, activés seulement si le plan les retient : **M1** API et GraphQL · **M2** Docker, CI/CD, cloud · **M3** applis mobiles · **M4** fonctions d'IA dans l'appli (injection de prompt, coûts, agents).

## Règles qu'il s'impose

- Plan d'abord, **aucune modification avant ton GO**.
- Il ne casse rien : tests avant et après, branche dédiée, pas de commit ni de push sans ta demande.
- **Il te demande avant toute action irréversible** : réécriture de l'historique Git, migration de base de données, suppression de fichiers, opération sur un service externe.
- Il n'affiche jamais un secret en entier (4 premiers caractères puis `***`), ni dans le rapport.
- Il n'attaque que des cibles locales ou de test. Les scripts refusent le reste.
- Un point n'est « Corrigé » que s'il a une preuve. Sinon : `Partiel`, `À faire par toi` ou `Non vérifiable`.

## Installation

| Outil | Fichier de ce dépôt | À copier dans ton projet | Appel |
|---|---|---|---|
| Claude Code (agent) | `.claude/agents/security-hardener.md` | `.claude/agents/` ou `~/.claude/agents/` | « Utilise l'agent security-hardener » |
| Skill (`SKILL.md`) | `.claude/skills/security-hardener/` (dossier entier) | `.claude/skills/` ou `~/.claude/skills/` | « Blinde cette appli avant le lancement » |
| Cursor | `.cursor/rules/security-hardener.mdc` | `.cursor/rules/` | `@security-hardener` |
| Codex, Gemini CLI, Aider, Cline, Windsurf, Copilot, autres | `prompts/security-hardener.prompt.md` | `AGENTS.md`, `GEMINI.md`, `.clinerules/`, `.windsurf/rules/`, `.github/prompts/`, ou premier message | « Suis security-hardener sur ce projet » |

Pour profiter des guides par stack, des modules et des scripts, copie aussi le dossier `.claude/skills/security-hardener/` (il contient `references/` et `scripts/`). Les chemins sont les usages courants : vérifie la documentation de ton outil si une version a changé.

Détails, déroulement et questions fréquentes : [docs/usage.md](docs/usage.md).

## Contenu du dépôt

```
.claude/agents/security-hardener.md          agent Claude Code
.claude/skills/security-hardener/
  SKILL.md                                   même agent, format skill
  references/stacks/                         Node/Next, Python (Django, FastAPI, Flask), PHP/Laravel, Supabase/Firebase
  references/modules/                        M1 API/GraphQL · M2 Docker/CI/cloud · M3 mobile · M4 fonctions d'IA
  references/attack-playbook.md              attaques propres à l'appli (prix, IDOR, jetons, courses critiques)
  scripts/                                   scripts d'attaque et de scan, app de démonstration, autotest
.cursor/rules/security-hardener.mdc          version Cursor
prompts/security-hardener.prompt.md          version universelle
src/body.md                                  source unique de l'agent
tools/build.sh                               régénère les 4 versions depuis src/body.md
docs/                                        usage, exemple de rapport, checklist imprimable
```

## Les scripts

```bash
S=.claude/skills/security-hardener/scripts
bash $S/scan-secrets.sh .                    # secrets : fichiers + tout l'historique Git (valeurs masquées)
bash $S/run-all.sh http://localhost:3000     # en-têtes, fichiers exposés, CORS, cookies, erreurs, XSS/SQL,
                                             # routes admin, CSRF, webhook, envois de fichiers, limites de requêtes
bash $S/selftest/selftest.sh                 # prouve que les scripts détectent les failles sans fausse alerte
```

L'autotest lance deux mini-applis locales, l'une volontairement trouée, l'autre durcie. Les scripts doivent trouver les failles de la première (dernier essai : 46 détectées) et ne rien signaler sur la seconde (0 fausse alerte). **Ils ne remplacent pas la lecture du code ni les attaques propres à ton appli** : prix falsifiés, accès aux données des autres utilisateurs, jetons de réinitialisation, courses critiques sont dans le [playbook](.claude/skills/security-hardener/references/attack-playbook.md).

## Limites

- Un audit par IA réduit fortement les risques mais ne garantit pas une sécurité absolue. Pour une appli qui encaisse de l'argent ou manipule des données sensibles, fais aussi un test d'intrusion par un humain.
- Les extraits de code des guides sont des modèles : l'agent doit les adapter au projet réel et vérifier avec les versions installées des bibliothèques.
- Les scripts supposent `bash`, `curl` et `python3`.

## Documentation

- [Guide d'utilisation](docs/usage.md)
- [Exemple de rapport](docs/example-report.md)
- [Checklist avant lancement](docs/checklist.md)
