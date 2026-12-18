# Checklist avant lancement (à cocher à la main)

Les 24 points de l'agent, sous forme de liste à imprimer ou à copier dans ton gestionnaire de tâches.

## Les secrets
- [ ] 1. Historique Git scanné ; toute clé exposée a été **révoquée** et recréée
- [ ] 2. Plus aucune clé dans le code, les configs, les images Docker, le JavaScript servi
- [ ] 3. Variables présentes, bien nommées, validées au démarrage ; aucun secret avec un préfixe public (`NEXT_PUBLIC_`, `VITE_`...) ; `.env.example` sans valeurs

## L'argent
- [ ] 4. Chaque prix et total recalculé sur le serveur ; codes promo vérifiés côté serveur
- [ ] 5. Paiement confirmé par webhook signé (corps brut, idempotent) avant toute livraison

## Les formulaires
- [ ] 6. Validation côté serveur par schéma strict ; aucun champ sensible (rôle, prix, userId) lu dans la requête
- [ ] 7. Aucune XSS : échappement par défaut, HTML riche assaini
- [ ] 8. Requêtes SQL/NoSQL paramétrées
- [ ] 9. Envois de fichiers : liste blanche, signature réelle, taille maximale, nom aléatoire

## Les comptes
- [ ] 10. Mot de passe oublié : jeton haché, 30 min maximum, usage unique
- [ ] 11. Authentification vérifiée à chaque requête protégée ; déconnexion invalide côté serveur
- [ ] 12. Mots de passe en argon2id ou bcrypt (coût 12 ou plus)
- [ ] 13. Routes admin fermées côté serveur (401 sans connexion, 403 pour un utilisateur ordinaire)

## La session
- [ ] 14. Cookies `HttpOnly`, `Secure`, `SameSite`
- [ ] 15. Protection CSRF sur toute action qui modifie des données

## Le réseau
- [ ] 16. HTTPS partout, redirection depuis HTTP, HSTS
- [ ] 17. CSP, HSTS, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`
- [ ] 18. CORS limité à tes domaines, pas de `*` sur une API privée
- [ ] 19. Plafonds de requêtes : connexion, inscription, mot de passe oublié, API

## Le ménage
- [ ] 20. Debug coupé en production ; messages d'erreur génériques
- [ ] 21. Audit des dépendances lancé, correctifs appliqués, paquets vérifiés
- [ ] 22. Paquets inutiles retirés
- [ ] 23. `.env`, `.git`, sauvegardes, fichiers de test, cartes de sources non accessibles

## La trace
- [ ] 24. Journal des connexions ratées, accès refusés, erreurs inhabituelles, sans mot de passe ni donnée bancaire

## Pour finir
- [ ] 25. Attaque jouée sur l'appli locale/de test (`scripts/run-all.sh` + playbook), failles rejouées après correction
- [ ] 26-27. Rapport écrit : failles, gravité, emplacement, correctif, reste à faire

## Hors code, à ne pas oublier
- [ ] Double authentification sur : hébergeur, dépôt Git, registraire du domaine, prestataire de paiement, messagerie
- [ ] Sauvegardes de la base automatiques **et** restauration testée
- [ ] Clés de test du prestataire de paiement absentes de la production
- [ ] Plafond de dépense et alertes de facturation (hébergeur, services d'IA)
- [ ] SPF, DKIM, DMARC pour les e-mails envoyés par l'appli
