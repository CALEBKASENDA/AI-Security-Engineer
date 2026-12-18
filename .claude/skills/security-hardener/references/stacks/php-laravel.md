# Guide de stack : PHP (Laravel, Symfony, PHP simple)

Détection : `artisan` et `composer.json` avec `laravel/framework` (Laravel), `symfony/*` (Symfony), sinon PHP simple. Les extraits sont en Laravel.

## Secrets et fichiers exposés (points 1 à 3 et 23)

- Le **document root du serveur web doit être `public/`**, jamais la racine du projet. Sinon `/.env`, `/composer.json`, `/storage/logs/laravel.log` sont téléchargeables. Test : `curl -I https://domaine/.env` doit renvoyer 403 ou 404.
- `.env` hors Git (`.gitignore`), `.env.example` sans valeurs. Après déploiement : `php artisan config:cache` (le code lit alors `config()` et non `env()` directement).
- `APP_KEY` : générée (`php artisan key:generate`), secrète. Si elle a fuité, les sessions et données chiffrées sont compromises : régénère-la (les sessions existantes sautent, c'est attendu).
- Retire en production ce qui expose des internes : Laravel Telescope, Debugbar, `/_ignition`, `/horizon` sans garde, `phpinfo()`, fichiers `test.php`. Les outils d'admin (`telescope`, `horizon`, `pulse`) se protègent par un `Gate` dans leur ServiceProvider.

## Prix et paiement (points 4 et 5)

```php
$data = $request->validate([
    'items' => ['required', 'array', 'min:1', 'max:50'],
    'items.*.product_id' => ['required', 'uuid', 'exists:products,id'],
    'items.*.qty' => ['required', 'integer', 'min:1', 'max:20'],
]);                                                   // seuls ces champs sont lus
$products = Product::whereIn('id', collect($data['items'])->pluck('product_id'))->get()->keyBy('id');
$total = collect($data['items'])->sum(fn ($i) => $products[$i['product_id']]->price_cents * $i['qty']);
```

Webhook : route hors du groupe `web` (ou exclue de la vérification CSRF), signature vérifiée sur `$request->getContent()` :

```php
$event = \Stripe\Webhook::constructEvent(
    $request->getContent(), $request->header('Stripe-Signature'), config('services.stripe.webhook_secret')
);   // lève une exception si la signature est fausse : réponds 400
```

Avec Laravel Cashier, le contrôleur de webhook intégré vérifie la signature (`STRIPE_WEBHOOK_SECRET` obligatoire). Idempotence : table `processed_events` avec contrainte unique sur l'identifiant d'événement.

## Formulaires (points 6 à 9)

- Validation : `FormRequest` + `$request->validated()`. Mass assignment : `$fillable` explicite sur chaque modèle ; jamais `$guarded = []` ni `Model::create($request->all())` (exemple d'attaque : `is_admin=1`).
- IDOR : `auth()->user()->orders()->findOrFail($id)` plutôt que `Order::findOrFail($id)` ; ajoute des **Policies** (`$this->authorize('view', $order)`).
- XSS (Blade) : `{{ $x }}` échappe ; `{!! $x !!}` n'échappe pas : à chasser. HTML riche : `mews/purifier`.
- SQL : Eloquent et le Query Builder lient les paramètres. À chasser : `DB::raw`, `whereRaw`, `selectRaw`, `orderByRaw`, `DB::select("... $x")`. Correct : `whereRaw('LOWER(email) = ?', [$email])`. Pour un `ORDER BY` dynamique : liste blanche de colonnes.
- Upload :

```php
$request->validate(['file' => ['required', 'file', 'mimes:png,jpg,jpeg,webp', 'max:5120']]); // 5 Mo
$path = $request->file('file')->store('uploads', 'private');   // nom aléatoire généré par Laravel, disque non public
```

Réglage serveur : `upload_max_filesize` et `post_max_size` en `php.ini`, `client_max_body_size` côté nginx. Interdis l'exécution de PHP dans les dossiers d'upload.

## Comptes (points 10 à 13)

- Hachage : `Hash::make($pw)` ; dans `config/hashing.php`, `'driver' => 'argon2id'` (ou bcrypt avec `rounds` à 12 minimum). `Hash::needsRehash()` à la connexion pour migrer les anciens hachages.
- Mot de passe oublié : le broker Laravel stocke un jeton haché, supprime le jeton après usage. Dans `config/auth.php` : `'passwords' => ['users' => ['expire' => 30, 'throttle' => 60]]`.
- Connexion : `Auth::attempt` puis `$request->session()->regenerate()` ; déconnexion : `Auth::logout()`, `$request->session()->invalidate()`, `$request->session()->regenerateToken()`.
- Admin : middleware ou Gate sur le groupe de routes : `Route::middleware(['auth', 'can:admin'])->prefix('admin')->group(...)`. Pas de « isAdmin » lu dans la requête. Teste aussi les routes d'API (`routes/api.php`) et Livewire (chaque action est un point d'entrée : autorise dedans).

## Session et réseau (points 14 à 19)

- `config/session.php` : `'secure' => true`, `'http_only' => true`, `'same_site' => 'lax'`, `'lifetime' => 120`. `SESSION_DRIVER` : `redis` ou `database` (pas `array`).
- CSRF : `@csrf` dans chaque formulaire, middleware `VerifyCsrfToken` actif. `$except` : **uniquement** le webhook. Les requêtes AJAX envoient `X-CSRF-TOKEN`.
- Proxy : `bootstrap/app.php` → `->withMiddleware(fn ($m) => $m->trustProxies(at: '*'))` (ou la liste des IP du proxy) pour que `https` et l'IP réelle soient bien lues.
- HTTPS : `URL::forceScheme('https')` dans `AppServiceProvider::boot()` en production, redirection au niveau du serveur/hébergeur.
- En-têtes : middleware global qui pose `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Content-Security-Policy` (ou le paquet `spatie/laravel-csp`).
- CORS : `config/cors.php` → `'allowed_origins' => [env('FRONTEND_URL')]`, `'supports_credentials' => true`, jamais `['*']` avec credentials ; `paths` limité à `api/*`.
- Rate limit :

```php
RateLimiter::for('login', fn (Request $r) => Limit::perMinutes(15, 10)->by($r->ip().'|'.strtolower((string) $r->input('email'))));
RateLimiter::for('forgot', fn (Request $r) => Limit::perHour(3)->by(strtolower((string) $r->input('email'))));
Route::post('/login', ...)->middleware('throttle:login');
Route::post('/forgot-password', ...)->middleware('throttle:forgot');
```

Cache de limitation : Redis en multi-instances (`CACHE_STORE=redis`).

## Ménage et trace (points 20 à 24)

- `APP_ENV=production`, `APP_DEBUG=false` (si `true`, la page d'erreur affiche les variables d'environnement). Personnalise `resources/views/errors/500.blade.php`.
- Audit : `composer audit`, puis `composer update --with-all-dependencies` selon le risque ; commite `composer.lock`. Vérifie que chaque paquet de `composer.json` existe vraiment.
- Journaux : canal dédié `security` dans `config/logging.php` ; masque `password`, `token`, `authorization`, `card`, `cvv` (`Log::withContext` + filtrage, ou `$dontFlash` dans le gestionnaire d'exceptions pour les champs sensibles). Écouter les événements `Illuminate\Auth\Events\Failed`, `Lockout`, `PasswordReset` pour enregistrer les connexions ratées.
- Symfony : `APP_ENV=prod`, `APP_DEBUG=0`, `security.yaml` avec `access_control`, `password_hashers: auto`, `framework.session.cookie_secure: auto`, `cookie_samesite: lax`, et `composer audit` pour les dépendances.
- PHP simple : `password_hash($pw, PASSWORD_ARGON2ID)` / `password_verify`, PDO avec `prepare()` + `execute([...])`, `htmlspecialchars($x, ENT_QUOTES, 'UTF-8')` à l'affichage, `session_regenerate_id(true)` à la connexion, `session_set_cookie_params(['secure'=>true,'httponly'=>true,'samesite'=>'Lax'])`, `display_errors=Off` en production.
