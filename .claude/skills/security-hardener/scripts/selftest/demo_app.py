#!/usr/bin/env python3
"""Mini application de DÉMONSTRATION pour tester les scripts d'attaque. Ne jamais la déployer.

--mode vulnerable : volontairement trouée (sert à vérifier que les scripts détectent les failles).
--mode hardened   : corrigée (sert à vérifier que les scripts ne donnent pas de fausses alertes).
Écoute uniquement sur 127.0.0.1.
"""
import argparse
import hashlib
import hmac
import html
import json
import re
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ALLOWED_ORIGINS = {"https://app.example.test"}
WEBHOOK_SECRET = b"demo-webhook-secret"
ADMIN_TOKEN = "demo-admin-session"
MODE = "vulnerable"
HITS = {}
MAX_UPLOAD = 5 * 1024 * 1024

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
}


class Handler(BaseHTTPRequestHandler):
    def version_string(self):
        return "Apache/2.4.49 (Unix)" if MODE == "vulnerable" else "demo"

    def log_message(self, *args):
        pass

    # ---------- utilitaires ----------
    def send_all(self, code, body=b"", ctype="text/html; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        origin = self.headers.get("Origin")
        if origin and (MODE == "vulnerable" or origin in ALLOWED_ORIGINS):
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        if MODE == "vulnerable":
            self.send_header("X-Powered-By", "Express")
        else:
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def read_body(self):
        n = int(self.headers.get("Content-Length") or 0)
        data = bytearray()
        remaining = min(n, 60 * 1024 * 1024)
        while remaining > 0:
            chunk = self.rfile.read(min(65536, remaining))
            if not chunk:
                break
            data += chunk
            remaining -= len(chunk)
        return bytes(data)

    def cookies(self):
        return self.headers.get("Cookie", "")

    # ---------- méthodes ----------
    def do_OPTIONS(self):
        self.send_all(204, b"", extra={
            "Access-Control-Allow-Methods": "GET,POST,PUT,DELETE",
            "Access-Control-Allow-Headers": "authorization,content-type",
        })

    def do_TRACE(self):
        if MODE == "vulnerable":
            self.send_all(200, "TRACE " + self.path, "message/http")
        else:
            self.send_all(405, "Method Not Allowed")

    def do_GET(self):
        u = urlparse(self.path)
        p = u.path
        vulnerable = MODE == "vulnerable"
        if p == "/":
            return self.send_all(200, '<html><body><h1>Demo</h1><script src="/static/app.js"></script></body></html>')
        if p == "/static/app.js":
            tail = "\n//# sourceMappingURL=app.js.map" if vulnerable else ""
            return self.send_all(200, "console.log('demo');" + tail, "application/javascript")
        if p == "/static/app.js.map" and vulnerable:
            return self.send_all(200, '{"version":3,"sources":["src/app.js"],"mappings":""}', "application/json")
        if vulnerable:
            leaks = {
                "/.env": "DB_PASSWORD=demo-password\nAPP_SECRET=demo-not-a-real-secret\n",
                "/.git/config": "[core]\n\trepositoryformatversion = 0\n",
                "/.git/HEAD": "ref: refs/heads/main\n",
                "/backup.zip": "PK\x03\x04demo",
                "/phpinfo.php": "<html>phpinfo()</html>",
                "/swagger": "<html>Swagger UI</html>",
            }
            if p in leaks:
                return self.send_all(200, leaks[p], "text/plain")
        if p == "/search":
            q = (parse_qs(u.query).get("q") or [""])[0]
            if vulnerable:
                if "'" in q:
                    return self.send_all(500, "SQLSTATE[42000]: Syntax error or access violation: 1064 You have an error "
                                              "in your SQL syntax near '''' at line 1", "text/plain")
                return self.send_all(200, f"<html><body>Résultats pour : {q}</body></html>")
            return self.send_all(200, f"<html><body>Résultats pour : {html.escape(q)}</body></html>")
        if p.startswith(("/admin", "/api/admin")):
            if vulnerable:
                return self.send_all(200, "panneau d'administration")
            ck = self.cookies()
            if ADMIN_TOKEN in ck:
                return self.send_all(200, "panneau d'administration")
            return self.send_all(403 if ck else 401, "refusé")
        return self.send_all(404, "Not found")

    def do_POST(self):
        u = urlparse(self.path)
        p = u.path
        body = self.read_body()
        vulnerable = MODE == "vulnerable"

        if p == "/login":
            if not vulnerable:
                ip = self.client_address[0]
                now = time.time()
                HITS[ip] = [t for t in HITS.get(ip, []) if now - t < 60] + [now]
                if len(HITS[ip]) > 5:
                    return self.send_all(429, "Trop de tentatives", extra={"Retry-After": "60"})
            sid = uuid.uuid4().hex
            cookie = f"sid={sid}; Path=/" if vulnerable else f"__Host-sid={sid}; Path=/; HttpOnly; Secure; SameSite=Lax"
            return self.send_all(200, '{"ok":true}', "application/json", {"Set-Cookie": cookie})

        if p == "/api/json":
            try:
                json.loads(body or b"")
            except ValueError:
                if vulnerable:
                    return self.send_all(500, "Traceback (most recent call last):\n  File \"/var/www/app.py\", line 12, in handler\n"
                                              "json.decoder.JSONDecodeError", "text/plain")
                return self.send_all(400, '{"error":"Requête invalide","id":"%s"}' % uuid.uuid4().hex[:8], "application/json")
            return self.send_all(200, '{"ok":true}', "application/json")

        if p == "/api/profile":
            if not self.cookies():
                return self.send_all(401, "non connecté")
            if not vulnerable and self.headers.get("Origin") not in ALLOWED_ORIGINS:
                return self.send_all(403, "origine refusée")
            return self.send_all(200, '{"ok":true}', "application/json")

        if p == "/webhook":
            if vulnerable:
                return self.send_all(200, '{"received":true}', "application/json")
            sig = self.headers.get("X-Signature", "")
            expected = hmac.new(WEBHOOK_SECRET, body, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(sig, expected):
                return self.send_all(400, "signature invalide")
            return self.send_all(200, '{"received":true}', "application/json")

        if p == "/upload":
            if vulnerable:
                return self.send_all(200, '{"stored":true}', "application/json")
            if len(body) > MAX_UPLOAD:
                return self.send_all(413, "fichier trop gros")
            m = re.search(rb'filename="([^"]*)"', body[:2000])
            if not m:
                return self.send_all(400, "fichier manquant")
            name = m.group(1).decode(errors="replace")
            content = body.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in body else b""
            if "/" in name or "\\" in name or ".." in name or name.count(".") != 1:
                return self.send_all(400, "nom refusé")
            ext = name.rsplit(".", 1)[-1].lower()
            magic = {"png": b"\x89PNG", "jpg": b"\xff\xd8", "jpeg": b"\xff\xd8"}
            if ext not in magic or not content.startswith(magic[ext]):
                return self.send_all(415, "type refusé")
            return self.send_all(201, '{"stored":"%s.%s"}' % (uuid.uuid4().hex, ext), "application/json")

        return self.send_all(404, "Not found")


def main():
    global MODE
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["vulnerable", "hardened"], required=True)
    ap.add_argument("--port", type=int, required=True)
    a = ap.parse_args()
    MODE = a.mode
    ThreadingHTTPServer(("127.0.0.1", a.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
