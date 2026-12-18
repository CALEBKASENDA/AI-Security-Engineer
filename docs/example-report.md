# Exemple de rapport (fictif)

> Exemple inventé pour montrer le format de `SECURITY_REPORT.md`. Aucune de ces valeurs n'est réelle.

# Rapport de sécurité : boutique « Démo Shop »

Date : 2026-12-18 · Stack : Next.js 15, PostgreSQL, Stripe · Branche : `security/hardening` · Tests : 42/42 avant, 47/47 après.

## 1. Verdict

**Prêt sous conditions.** Les failles critiques sont corrigées. Avant le lancement, tu dois : révoquer la clé Stripe exposée, définir les variables d'environnement chez l'hébergeur et activer la redirection HTTPS du domaine.

## 2. Les 24 points

| # | Point | Statut |
|---|---|---|
| 1 | Secrets dans l'historique Git | **À faire par toi** : 1 clé Stripe exposée à révoquer |
| 2 | Plus de clé dans le code | Corrigé |
| 3 | Variables d'environnement et `.env.example` | Corrigé |
| 4 | Prix recalculés sur le serveur | Corrigé |
| 5 | Paiement vérifié par webhook signé | Corrigé |
| 6 | Validation côté serveur | Corrigé |
| 7 | XSS | Corrigé |
| 8 | Requêtes paramétrées | Corrigé |
| 9 | Envoi de fichiers | Corrigé |
| 10 | Lien de mot de passe oublié | Partiel : migration de base en attente d'accord |
| 11 | Connexion, déconnexion | Corrigé |
| 12 | Hachage des mots de passe | Corrigé |
| 13 | Routes admin | Corrigé |
| 14 | Cookies | Corrigé |
| 15 | CSRF | Corrigé |
| 16 | HTTPS | À faire par toi : redirection au niveau du domaine |
| 17 | En-têtes de sécurité | Corrigé (CSP testée en mode rapport avant application) |
| 18 | CORS | Corrigé |
| 19 | Plafonds de requêtes | Corrigé |
| 20 | Debug coupé | Corrigé |
| 21 | Dépendances | Partiel : 1 mise à jour majeure à tester par toi |
| 22 | Paquets inutiles | En attente de ton accord (liste ci-dessous) |
| 23 | Fichiers exposés | Corrigé |
| 24 | Journal de sécurité | Corrigé |

## 3. Failles trouvées

| ID | Faille | Gravité | Point | Emplacement | Correction faite | Reste à faire |
|---|---|---|---|---|---|---|
| F1 | Clé secrète Stripe (`sk_l***`) dans l'historique | **Critique** | 1 | commit `a1b2c3d`, `config.js` | Clé retirée du code, lue depuis `STRIPE_SECRET_KEY` | **Toi** : Stripe > Développeurs > Clés API > faire tourner la clé. Nettoyage d'historique : en attente (voir §5) |
| F2 | Prix lu depuis le navigateur | **Critique** | 4 | `app/api/checkout/route.ts:18` | Prix relus en base, schéma strict qui refuse `price`/`total` | Rien |
| F3 | Commande livrée sur la page « succès » sans vérifier le paiement | **Critique** | 5 | `app/checkout/success/page.tsx:9` | Livraison déplacée dans le webhook signé, idempotent | Rien |
| F4 | `/api/admin/users` accessible sans connexion | **Critique** | 13 | `app/api/admin/users/route.ts` | Contrôle du rôle côté serveur (relu en base) | Rien |
| F5 | Requête SQL construite par concaténation | **Élevée** | 8 | `lib/search.ts:31` | Requête paramétrée | Rien |
| F6 | Lien de réinitialisation valable 24 h et réutilisable | **Élevée** | 10 | `lib/auth/reset.ts` | Jeton haché, 30 min, usage unique (code) | **Toi** : valider la migration `add_used_at_to_password_resets` (§5) |
| F7 | Déconnexion qui n'efface que le cookie | **Élevée** | 11 | `app/api/logout/route.ts` | Session détruite côté serveur | Rien |
| F8 | Envoi de fichiers sans limite de type ni de taille | **Élevée** | 9 | `app/api/upload/route.ts` | Liste blanche, signature réelle, 5 Mo, nom aléatoire | Rien |
| F9 | Aucune limite sur la connexion | **Moyenne** | 19 | `/api/login` | 10 essais / 15 min par IP + e-mail | Rien |
| F10 | En-têtes de sécurité absents | **Moyenne** | 17 | `next.config.js` | 5 en-têtes ajoutés | Rien |
| F11 | Cartes de sources publiques | **Moyenne** | 23 | `/_next/static/**/*.map` | Désactivées en production | Rien |
| F12 | `lodash` 4.17.15 vulnérable | **Moyenne** | 21 | `package.json` | Passé en 4.17.21 | **Toi** : tester `next` 14 → 15 (mise à jour majeure) |

## 4. Actions pour toi avant le lancement (par priorité)

1. Révoquer la clé Stripe `sk_l***` (Stripe > Développeurs > Clés API), puis mettre la nouvelle dans `STRIPE_SECRET_KEY` chez l'hébergeur.
2. Définir toutes les variables de `.env.example` dans le tableau de bord de l'hébergeur.
3. Activer la redirection HTTP → HTTPS du domaine et le certificat.
4. Activer l'alerte e-mail sur les séries de connexions ratées (journal prêt, canal non configuré).

## 5. Décisions en attente (actions irréversibles)

- **Migration de base** `add_used_at_to_password_resets` (ajoute une colonne, réversible par migration inverse). Accord demandé.
- **Réécriture de l'historique Git** pour retirer `config.js` du commit `a1b2c3d` (irréversible, oblige tous les collaborateurs à re-cloner). Conseillé seulement après la révocation de la clé. Accord demandé.
- **Suppression de 3 paquets inutilisés** : `moment`, `left-pad`, `uuid-random`. Accord demandé.

## 6. Résultats de l'attaque

| Attaque | Avant | Après |
|---|---|---|
| Prix à 1 dans la requête de paiement | Faille (commande à 0,01) | Tenu (400) |
| Webhook sans signature | Faille (200) | Tenu (400) |
| `/api/admin/users` sans cookie | Faille (200) | Tenu (401) |
| `' OR '1'='1` sur `/search?q=` | Faille (toutes les lignes) | Tenu |
| Lien de réinitialisation réutilisé | Faille | Tenu |
| Ancien cookie après déconnexion | Faille (200) | Tenu (401) |
| 30 connexions de suite | Faille (aucun 429) | Tenu (429 dès la 11e) |
| `Origin: https://evil.example` | Faille (reflétée avec identifiants) | Tenu |
| `/.env`, `/.git/config`, `*.map` | Faille (cartes de sources) | Tenu |

**Non testé :** envoi réel d'e-mails (pas de serveur SMTP en local) ; paiement réel (clés de test uniquement) ; redirection HTTPS (HTTP local).

## 7. Après le lancement

Sauvegardes de la base testées en restauration, surveillance des journaux, mise à jour régulière des dépendances, rotation périodique des clés, double authentification pour les comptes admin, et un test d'intrusion par un humain dès que la boutique encaisse de l'argent réel.

*Cet audit réduit fortement les risques mais ne garantit pas une sécurité absolue.*
