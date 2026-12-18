# Guide de stack : Python (Django, FastAPI, Flask)

Détection : `manage.py` et `settings.py` (Django), `from fastapi import` (FastAPI), `from flask import` (Flask). Gestionnaire : `requirements.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`.

## Django

Réglages de production (point 3 : tout vient de l'environnement) :

```python
import os
DEBUG = False
SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]                 # KeyError au démarrage si absente : c'est voulu
ALLOWED_HOSTS = os.environ["ALLOWED_HOSTS"].split(",")
CSRF_TRUSTED_ORIGINS = os.environ["CSRF_TRUSTED_ORIGINS"].split(",")  # https://mon-domaine.com

SECURE_SSL_REDIRECT = True                                    # point 16
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https") # seulement si le proxy écrase cet en-tête
SECURE_HSTS_SECONDS = 31536000
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SESSION_COOKIE_SECURE = True                                  # point 14
CSRF_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SAMESITE = "Lax"
SECURE_CONTENT_TYPE_NOSNIFF = True                            # point 17
X_FRAME_OPTIONS = "DENY"
SECURE_REFERRER_POLICY = "strict-origin-when-cross-origin"

PASSWORD_HASHERS = [                                          # point 12 (pip install argon2-cffi)
    "django.contrib.auth.hashers.Argon2PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",       # garde l'ancien pour relire les hachages existants
]
PASSWORD_RESET_TIMEOUT = 1800                                 # point 10 : 30 minutes
DATA_UPLOAD_MAX_MEMORY_SIZE = 5 * 1024 * 1024                 # point 9
FILE_UPLOAD_MAX_MEMORY_SIZE = 5 * 1024 * 1024
```

- Lance toujours `python manage.py check --deploy` : il liste ce qui manque.
- Jeton de réinitialisation Django : sans état, il devient invalide dès que le mot de passe change (usage unique de fait) et expire avec `PASSWORD_RESET_TIMEOUT`.
- CSP : intégrée à Django à partir de la version 6, sinon `django-csp` (la syntaxe de configuration dépend de la version : lis la doc installée).
- Mots de passe existants : Django re-hache automatiquement à la connexion vers le premier hasheur de la liste. Aucune migration à faire.
- ORM : requêtes paramétrées par défaut. À chasser : `.raw()`, `.extra()`, `RawSQL`, `cursor.execute(f"...")`. Correct : `cursor.execute("SELECT ... WHERE email = %s", [email])`.
- XSS : les templates échappent. À chasser : `|safe`, `mark_safe`, `{% autoescape off %}`.
- Validation : `forms.Form`/`ModelForm` avec `fields = [...]` explicite (jamais `"__all__"` si le modèle contient `is_staff`, `price`, `owner`) ; DRF : serializers avec `fields` explicites et `read_only_fields`.
- Upload : `FileExtensionValidator(["png","jpg","webp"])` + vérification de taille + `upload_to` avec nom aléatoire (`uuid4().hex`) ; stocker hors de `MEDIA_ROOT` public si le contenu est privé.
- Admin : `/admin/` derrière `is_staff`, change l'URL, ajoute `django-axes` ou `django-ratelimit` pour les tentatives (point 19). Vues : `@login_required`, `@permission_required`, `UserPassesTestMixin` ; DRF : `permission_classes` explicites et `DEFAULT_PERMISSION_CLASSES = [IsAuthenticated]` dans `REST_FRAMEWORK`.
- IDOR : toujours filtrer `Model.objects.filter(owner=request.user, pk=pk)`, jamais `get(pk=pk)` seul.
- Webhook : `@csrf_exempt` **uniquement** sur la vue webhook, qui lit `request.body` brut et vérifie la signature.
- Logs : `LOGGING` avec un filtre qui masque `password`, `token`, `authorization`. Canal `django.security` activé.
- Audit : `pip-audit -r requirements.txt` (ou `uv pip audit`/`poetry audit` selon l'outil).

## FastAPI

```python
from fastapi import FastAPI, Depends, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.httpsredirect import HTTPSRedirectMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, ConfigDict, Field
from uuid import UUID

PROD = os.environ["APP_ENV"] == "production"
app = FastAPI(docs_url=None if PROD else "/docs", redoc_url=None, openapi_url=None if PROD else "/openapi.json")  # point 20

class CheckoutItem(BaseModel):
    model_config = ConfigDict(extra="forbid")        # refuse price, total, role...
    product_id: UUID
    qty: int = Field(ge=1, le=20)

class Checkout(BaseModel):
    model_config = ConfigDict(extra="forbid")
    items: list[CheckoutItem] = Field(min_length=1, max_length=50)

app.add_middleware(TrustedHostMiddleware, allowed_hosts=os.environ["ALLOWED_HOSTS"].split(","))
if PROD:
    app.add_middleware(HTTPSRedirectMiddleware)
app.add_middleware(
    CORSMiddleware, allow_origins=os.environ["ALLOWED_ORIGINS"].split(","),   # jamais ["*"] avec credentials
    allow_credentials=True, allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Content-Type", "Authorization"],
)

@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"  # adapte aux besoins réels
    return resp
```

- Auth : une dépendance `get_current_user` appliquée via `APIRouter(dependencies=[Depends(get_current_user)])` sur tous les routeurs privés ; une dépendance `require_admin` qui relit le rôle en base. IDOR : filtre toujours par `user_id`.
- JWT (PyJWT) : `jwt.decode(token, KEY, algorithms=["HS256"], options={"require": ["exp", "sub"]})`. `passlib` n'est plus maintenu : préfère `argon2-cffi` (`PasswordHasher().hash(pw)`, `.verify(hash, pw)`, `.check_needs_rehash(hash)`) ou `bcrypt` directement.
- Webhook : `payload = await request.body()` puis `stripe.Webhook.construct_event(payload, sig_header, secret)`.
- Rate limit : `slowapi` (`@limiter.limit("5/15minutes")` sur login) avec stockage Redis en multi-instances. Derrière un proxy, lance uvicorn avec `--proxy-headers --forwarded-allow-ips=<IP du proxy>` pour lire la vraie IP.
- SQL : SQLAlchemy `text("... WHERE id = :id")` avec `execute(stmt, {"id": id})`. Jamais d'f-string.
- Gestionnaire d'erreurs global : renvoie un message générique ; `debug=False`. Désactive `reload` en production.
- Upload : limite la taille (`Content-Length` + lecture par morceaux), vérifie la signature réelle avec `python-magic` ou `filetype`, nom `uuid4().hex`.
- Audit : `pip-audit`.

## Flask

```python
app.config.update(
    SECRET_KEY=os.environ["FLASK_SECRET_KEY"],
    SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
    MAX_CONTENT_LENGTH=5 * 1024 * 1024,           # taille max des envois
    PERMANENT_SESSION_LIFETIME=8 * 3600,
)
CSRFProtect(app)                                  # flask-wtf ; @csrf.exempt seulement sur le webhook
Talisman(app, content_security_policy={...}, force_https=True)   # flask-talisman : HSTS, CSP, X-Frame-Options...
Limiter(get_remote_address, app=app, storage_uri=os.environ["REDIS_URL"])   # flask-limiter
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)       # derrière un proxy
```

- `debug=False` et jamais `app.run()` en production : sers avec gunicorn/uwsgi. Le débogueur Werkzeug exposé donne l'exécution de code à distance.
- Upload : `werkzeug.utils.secure_filename` pour assainir, mais préfère un nom `uuid4().hex` + liste blanche d'extensions + signature réelle.
- Jinja2 échappe par défaut ; chasse `|safe`, `Markup(...)`, `render_template_string` avec du texte utilisateur (injection de template).
- Sessions Flask : cookie signé mais lisible par le client : n'y mets jamais de secret ; pour que la déconnexion invalide vraiment, utilise une session côté serveur (Flask-Session + Redis) ou une liste de révocation.
