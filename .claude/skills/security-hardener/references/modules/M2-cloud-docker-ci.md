# Module M2 : cloud, Docker, CI/CD et hébergement

À activer si le projet contient un `Dockerfile`, `docker-compose*.yml`, `.github/workflows/`, `.gitlab-ci.yml`, des fichiers Terraform/Kubernetes, ou un fichier de config d'hébergeur (`vercel.json`, `render.yaml`, `netlify.toml`, `fly.toml`, `railway.json`, `Procfile`). Beaucoup de fuites viennent de là plutôt que du code.

## Docker

- **Utilisateur non-root** : `USER node` / `USER app` dans le Dockerfile ; système de fichiers en lecture seule si possible.
- **Aucun secret dans l'image** : pas de `ENV SECRET=...`, pas d'`ARG` secret (visible dans l'historique de l'image : `docker history`), pas de `COPY .env`. Les secrets arrivent au démarrage par variables d'environnement de l'hébergeur ou secrets Docker/BuildKit (`--mount=type=secret`).
- **`.dockerignore`** : `.git`, `.env*`, `node_modules`, `*.pem`, `*.key`, `tests`, `.github`, sauvegardes. Sans lui, `COPY . .` embarque tout le dépôt.
- **Image de base** : version épinglée (pas `latest`), image légère et maintenue (`-slim`, `-alpine`, distroless), build multi-étapes pour ne livrer ni compilateurs ni outils de dev. Scan : `docker scout cves` ou `trivy image`.
- **docker-compose** : pas de `privileged: true`, pas de montage de `/var/run/docker.sock`, pas de port de base de données publié sur `0.0.0.0` (`5432:5432` expose Postgres sur Internet : remplace par `127.0.0.1:5432:5432` ou aucun port). Mots de passe par défaut (`postgres/postgres`, `admin/admin`) remplacés.
- **Healthchecks** sans informations sensibles ; pas de shell de debug ouvert.

## CI/CD (GitHub Actions et équivalents)

- Secrets dans les « Secrets » du dépôt, jamais en clair dans le YAML ni affichés (`echo $SECRET`). Les journaux de CI sont lisibles par les collaborateurs et parfois publics.
- `permissions:` minimales au niveau du workflow (`contents: read` par défaut, élargir au cas par cas).
- Jamais `pull_request_target` qui exécute du code d'une branche externe avec les secrets ; attention aux injections via `${{ github.event.pull_request.title }}` dans un `run:` (passe par une variable d'environnement).
- Actions tierces épinglées par **SHA de commit**, pas par `@main` ou un tag mutable.
- Protection de branche sur `main` : revue obligatoire, tests et audit de dépendances requis avant fusion, pas de `push --force`.
- Active Dependabot/Renovate, le scan de secrets (secret scanning + push protection) et un scan de dépendances en CI (`npm audit`, `pip-audit`, `composer audit`).
- Déploiement : jeton de déploiement à portée limitée, rotation planifiée.

## Cloud et hébergement

- **Stockage** (S3, GCS, Azure Blob, Supabase Storage) : buckets privés par défaut, accès public seulement pour les fichiers voulus, URL signées à durée courte ; pas de listage public.
- **Base de données** : jamais joignable depuis tout Internet ; accès par réseau privé, liste d'IP autorisées ou tunnel ; TLS obligatoire ; utilisateur applicatif aux droits minimaux (pas de superutilisateur) ; sauvegardes automatiques **et testées en restauration**.
- **IAM** : principe du moindre privilège ; une clé par service ; pas de clé « root » ; pas d'`AdministratorAccess` pour l'appli ; MFA sur les comptes humains de l'hébergeur, du dépôt, du registre de paquets, du nom de domaine, du prestataire de paiement.
- **Métadonnées cloud** : protège contre le SSRF vers `169.254.169.254` (IMDSv2 sur AWS).
- **Variables d'environnement** par environnement (prod ≠ staging ≠ dev) : un secret de prod n'est jamais utilisé en développement ; clés de test du prestataire de paiement hors production.
- **Domaine et DNS** : verrouillage du domaine, MFA chez le registraire, enregistrements SPF/DKIM/DMARC pour le courrier (évite l'usurpation d'e-mails de réinitialisation), CAA si possible.
- **Surveillance** : alertes sur pics d'erreurs, de 401/403/429, factures anormales (un abus d'API ou de calcul se voit d'abord sur la facture) ; budgets et plafonds de dépense activés.
- **Pages d'administration** de l'infrastructure (Grafana, Kibana, Portainer, phpMyAdmin, Adminer, Redis, MongoDB, Elasticsearch) : pas exposées publiquement, ou derrière authentification forte et liste d'IP.

## Attaques à rejouer (point 25)

- `docker history <image>` et `docker run --rm <image> env` : aucun secret visible.
- Scan des ports du serveur de **staging/local appartenant à l'utilisateur** (`nmap -p- <hôte>` seulement avec autorisation) : seuls 80/443 (et SSH restreint) doivent répondre.
- Relire les workflows : un secret peut-il fuiter via une PR externe ?
- Tenter l'accès anonyme au bucket : `curl -I https://<bucket>.s3.amazonaws.com/` ne doit pas lister le contenu.
