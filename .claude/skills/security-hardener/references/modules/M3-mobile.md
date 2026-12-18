# Module M3 : applications mobiles (Flutter, React Native, Expo, Swift, Kotlin)

À activer si le dépôt contient `pubspec.yaml` (Flutter), `app.json`/`expo` ou `react-native` (JS), `ios/`, `android/`, `*.xcodeproj`, `build.gradle`. Une appli mobile est un **client que l'attaquant possède** : il peut la décompiler, lire son contenu, intercepter son trafic et appeler ton API sans l'appli.

## Règle de base

Tout ce qui est dans l'appli est public. Une clé « cachée » dans le code, un fichier `.env` embarqué, une valeur « obfusquée » se retrouvent en quelques minutes. Les contrôles (prix, droits, limites) vivent **sur le serveur**, comme pour le web (points 4, 5, 6, 11, 13, 19).

## Contrôles

**M3.1 Secrets embarqués.** Cherche les clés dans le code, dans `.env` packagé (`flutter_dotenv`, `react-native-config`, `EXPO_PUBLIC_*`), dans `google-services.json`/`GoogleService-Info.plist` (ces deux fichiers contiennent des identifiants **publics**, pas des secrets, mais leurs clés API doivent être restreintes à l'identifiant de l'appli). Aucune clé secrète de prestataire (Stripe `sk_`, clés d'IA, SMTP, base de données) dans l'appli : passe par ton serveur.

**M3.2 Stockage local.** Jetons et identifiants dans le coffre du système : Keychain (iOS), Keystore/`EncryptedSharedPreferences` (Android), `flutter_secure_storage`, `expo-secure-store`. Pas de jeton dans `SharedPreferences`, `AsyncStorage`, `UserDefaults` en clair, ni dans des fichiers journaux.

**M3.3 Transport.** HTTPS uniquement : Android `usesCleartextTraffic="false"` (et `network_security_config`), iOS App Transport Security non désactivé (`NSAllowsArbitraryLoads` à `false`). Épinglage de certificat (pinning) en option pour les applis sensibles (avec un plan de renouvellement, sinon l'appli casse).

**M3.4 API derrière l'appli.** L'appli n'est pas une preuve d'identité : le serveur authentifie chaque requête (jeton court + rafraîchissement), vérifie les droits, applique le rate limit, et ne fait jamais confiance à un champ envoyé par l'appli (« isPremium », prix, userId). Attestation de l'appli en complément : Play Integrity (Android), App Attest (iOS), Firebase App Check.

**M3.5 Liens profonds et WebView.** Deep links/URL schemes : valide les paramètres comme n'importe quelle entrée ; pas d'action sensible déclenchée par un simple lien. WebView : `javascriptEnabled` seulement si nécessaire, pas d'interface JavaScript exposée à du contenu distant, liste blanche d'URL, pas de chargement d'URL arbitraires.

**M3.6 Configuration de build de production.** Android : `debuggable=false`, `android:allowBackup="false"` (ou règles de sauvegarde précises), `minifyEnabled`/R8 activé, composants (`activity`, `service`, `receiver`, `provider`) non exportés sauf besoin (`android:exported`). iOS : pas de logs sensibles (`print`/`NSLog`) en release. Flutter : `--obfuscate --split-debug-info` (frein, pas une protection). Aucun mode debug, serveur de test ou menu développeur dans la version publiée.

**M3.7 Journaux et analytics.** Aucun jeton, mot de passe, donnée bancaire ni donnée personnelle dans les logs, rapports de plantage ou outils d'analyse (point 24).

**M3.8 Mises à jour et dépendances.** Audit des paquets (`flutter pub outdated`, `npm audit`, `./gradlew dependencyCheckAnalyze`, `pod outdated`) ; vérifie les paquets inconnus ; mécanisme de mise à jour forcée pour les versions vulnérables (version minimale acceptée par l'API).

**M3.9 Paiements.** Achats intégrés : le reçu est **vérifié côté serveur** auprès d'Apple/Google avant d'accorder l'accès (équivalent du webhook du point 5). Jamais « payé = vrai » décidé par l'appli.

## Attaques à rejouer (point 25)

- Décompiler l'APK de test (`apktool`/`jadx`) ou inspecter le bundle JS (`strings`, `grep`) : aucune clé secrète.
- Appeler l'API directement avec `curl`, sans l'appli, en modifiant prix, rôle, identifiant : refus attendu.
- Intercepter le trafic de la version de test avec un proxy (mitmproxy) : aucune donnée sensible hors HTTPS ; si le pinning est en place, il doit bloquer l'interception.
