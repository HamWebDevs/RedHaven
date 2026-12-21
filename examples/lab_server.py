"""Deliberately weak local lab target for Redhaven demos and tests.

Serves a fake WordPress site on 127.0.0.1 with missing security headers,
XML-RPC, an exposed readme, enumerable REST users, a two-hop temporary
redirect chain on the homepage and (for active-mode demos) an exposed .env. Never expose this beyond localhost / a lab network.
"""

from __future__ import annotations

import json
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOME = """<!DOCTYPE html><html><head>
<meta name="generator" content="WordPress 6.2.2">
<link rel="stylesheet" href="/wp-content/themes/demo/style.css?ver=1.0">
<script src="/wp-content/plugins/contact-form-7/includes/js/index.js?ver=6.2.2"></script>
<script src="/app.js"></script>
<script src="/jquery-1.12.4.min.js"></script>
</head><body><h1>Redhaven Lab News</h1><p>A deliberately weak test site.</p>
<nav><a href="/news?page=2&cat=local">News</a>
<a href="/?next=/news">Continue</a> <a href="/?q=local">Search</a>
<a href="/?id=1">Story</a> <a href="/?file=about">About file</a>
<a href="/?url=/news">Import feed</a>
<a href="/wp-json/wp/v2/posts">API</a>
<a href="https://example.org/partner">Partner</a></nav>
<form method="post" action="http://127.0.0.1:8765/wp-login.php">
<input name="log"><input type="password" name="pwd"></form>
<script>fetch("/api/orders")</script>
</body></html>"""


class LabHandler(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.49"
    sys_version = ""

    def log_message(self, *args) -> None:  # keep demo output clean
        pass

    def _send(self, status: int, body: str, content_type: str = "text/html") -> None:
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Powered-By", "PHP/7.4.3")
        origin = self.headers.get("Origin")
        if origin:  # deliberately weak CORS: reflect anyone, with credentials
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Set-Cookie", "session=lab123; Path=/")
        self.end_headers()
        self.wfile.write(raw)

    def _redirect(self, status: int, location: str) -> None:
        self.send_response(status)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?")[0]
        query = urllib.parse.parse_qs(
            urllib.parse.urlparse(self.path).query)
        # Deliberately weak autonomous-probe fixtures.
        if "next" in query:  # open redirect
            self._redirect(302, query["next"][0])
            return
        if "q" in query:  # reflected + SSTI + CRLF fixtures
            value = query['q'][0]
            if "\r\nX-Redhaven-Probe:" in value:
                self.send_response(200)
                self.send_header("X-Redhaven-Probe", "injected")
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><body>ok</body></html>")
                return
            rendered = value.replace("{{913*7}}", "6391")
            self._send(200, f"<html><body>Results for {rendered}"
                            "</body></html>")
            return
        fetch_url = query.get("url", [""])[0]
        if fetch_url.startswith("http"):  # SSRF fixture: server fetches it
            try:
                import urllib.request as _urlreq
                with _urlreq.urlopen(fetch_url, timeout=3) as r:
                    r.read()
            except Exception:
                pass
            self._send(200, "<html><body>Imported.</body></html>")
            return
        if "'" in query.get("id", [""])[0]:  # DB error disclosure
            self._send(500, "You have an error in your SQL syntax; "
                            "check the manual that corresponds to your "
                            "MySQL server version")
            return
        if "etc/passwd" in query.get("file", [""])[0]:  # traversal
            self._send(200, "root:x:0:0:root:/root:/bin/bash\n",
                       "text/plain")
            return
        forwarded = self.headers.get("X-Forwarded-Host", "")
        if "redhaven-forwarded-probe" in forwarded:
            self._send(200, f"<html><body>Canonical: https://{forwarded}/"
                            "</body></html>")
            return
        host = self.headers.get("Host", "")
        if "redhaven-host-probe" in host:  # host header reflection
            self._send(200, f"<html><body>Welcome to {host}</body></html>")
            return
        port = self.server.server_address[1]
        # Redirect fixtures for redirect-chain analysis. The homepage chain
        # is deliberately imperfect: a temporary hop, then a permanent one.
        redirects = {
            "/": (302, "/landing"),
            "/landing": (301, "/home"),
            "/redirect-loop-a": (302, "/redirect-loop-b"),
            "/redirect-loop-b": (302, "/redirect-loop-a"),
            "/chain/1": (302, "/chain/2"),
            "/chain/2": (302, "/chain/3"),
            "/chain/3": (302, "/chain/4"),
            "/chain/4": (301, "/home"),
            # Cross-host (and out of scope unless localhost is allowlisted).
            "/redirect-cross-host": (302, f"http://localhost:{port}/home"),
        }
        if path in redirects:
            status, location = redirects[path]
            self._redirect(status, location)
            return
        routes = {
            "/home": (200, HOME, "text/html"),
            "/graphql": (200, '{"data":{"__typename":"Query",'
                              '"__schema":{"queryType":{"name":"Query"}}}}',
                         "application/json"),
            "/.well-known/openid-configuration": (200, json.dumps({
                "issuer": "http://lab.example",
                "authorization_endpoint": "http://lab.example/auth",
                "token_endpoint": "http://lab.example/token",
                "response_types_supported": ["code", "token"],
                "grant_types_supported": ["authorization_code",
                                          "password"],
                "id_token_signing_alg_values_supported": ["RS256",
                                                          "none"]}),
                "application/json"),
            "/openapi.json": (200, '{"openapi":"3.0.0","info":'
                                   '{"title":"Lab API","version":"1"}}',
                              "application/json"),
            "/phpinfo.php": (200, "<h1>PHP Version 8.1.2</h1>phpinfo()",
                             "text/html"),
            "/app.js": (200, "const cfg={stripe:'sk_live_labfake1234567890'};\n",
                        "application/javascript"),
            "/jquery-1.12.4.min.js": (200, "/* jQuery 1.12.4 */",
                                      "application/javascript"),
            "/robots.txt": (200, "User-agent: *\nDisallow: /wp-admin/\nDisallow: /private-backups/\n", "text/plain"),
            "/sitemap.xml": (200, "<urlset></urlset>", "application/xml"),
            "/wp-json/": (200, json.dumps({"namespaces": ["wp/v2", "oembed/1.0"]}), "application/json"),
            "/wp-json/wp/v2/users": (200, json.dumps(
                [{"id": 1, "slug": "admin", "name": "Admin"}]), "application/json"),
            "/xmlrpc.php": (405, "XML-RPC server accepts POST requests only.", "text/plain"),
            "/readme.html": (200, "<h1>WordPress</h1><p>Version 6.2.2</p>", "text/html"),
            "/wp-login.php": (200, '<form><input name="log" id="user_login"></form>', "text/html"),
            "/.env": (200, "APP_ENV=lab\nDB_PASSWORD=not-a-real-secret\n", "text/plain"),
            "/.git/HEAD": (404, "Not found", "text/plain"),
            "/wp-content/plugins/contact-form-7/readme.txt": (
                200, "=== Contact Form 7 ===\nStable tag: 6.2.2\n", "text/plain"),
            "/wp-content/themes/demo/style.css": (
                200, "/*\nTheme Name: Demo\nVersion: 1.0\n*/\n", "text/css"),
            "/wp-content/uploads/": (
                200, "<title>Index of /wp-content/uploads</title>Index of /wp-content/uploads",
                "text/html"),
        }
        # Authenticated-check fixtures: a low-privilege test account.
        cookie = self.headers.get("Cookie", "")
        authed = "wordpress_logged_in_lab=" in cookie
        second = "lab-session-2" in cookie
        if path == "/wp-json/wp/v2/users/me":
            if authed:
                self._send(200, json.dumps({
                    "id": 3 if second else 2,
                    "slug": "redhaven-test2" if second else "redhaven-test",
                    "roles": ["subscriber"],
                    "capabilities": {"read": True, "level_0": True}}),
                    "application/json")
            else:
                self._send(401, json.dumps({"code": "rest_not_logged_in"}),
                           "application/json")
            return
        if path in ("/wp-json/wp/v2/users/2", "/wp-json/wp/v2/users/3"):
            # Deliberately weak IDOR fixture: any logged-in account can
            # read another account's private fields with context=edit.
            if authed:
                uid = int(path.rsplit("/", 1)[1])
                self._send(200, json.dumps({
                    "id": uid, "email": f"user{uid}@lab.example",
                    "roles": ["subscriber"]}), "application/json")
            else:
                self._send(401, json.dumps({"code": "rest_not_logged_in"}),
                           "application/json")
            return
        if path == "/wp-admin/options-general.php":
            self._send(403 if authed else 302,
                       "Sorry, you are not allowed to access this page."
                       if authed else "Login required")
            return
        if path == "/wp-admin/profile.php":
            self._send(200 if authed else 302,
                       "<h1>Profile</h1><p>Application Passwords</p>"
                       if authed else "Login required")
            return
        status, body, content_type = routes.get(path, (404, "Not found", "text/plain"))
        self._send(status, body, content_type)

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("Allow", "GET, POST, PUT, DELETE, OPTIONS")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self) -> None:  # noqa: N802
        path = self.path.split("?")[0]
        length = int(self.headers.get("Content-Length", 0))
        form = urllib.parse.parse_qs(self.rfile.read(length).decode())
        if path == "/wp-login.php":
            accounts = {"redhaven-test": ("lab-test-password",
                                          "lab-session"),
                        "redhaven-test2": ("lab-test-password-2",
                                           "lab-session-2")}
            account = accounts.get(form.get("log", [""])[0])
            if account and form.get("pwd", [""])[0] == account[0]:
                self.send_response(302)
                self.send_header("Location", "/wp-admin/")
                # Deliberately weak: HttpOnly only, no Secure/SameSite.
                self.send_header(
                    "Set-Cookie",
                    f"wordpress_logged_in_lab={account[1]}; "
                    "Path=/; HttpOnly")
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                self._send(200, "<div id='login_error'>Invalid username "
                                "or password.</div>")
            return
        self._send(404, "Not found", "text/plain")


def main() -> None:
    host = os.environ.get("LAB_HOST", "127.0.0.1")
    port = int(os.environ.get("LAB_PORT", "8765"))
    server = ThreadingHTTPServer((host, port), LabHandler)
    print(f"Redhaven lab target on http://{host}:{port} (Ctrl+C to stop)")
    server.serve_forever()


if __name__ == "__main__":
    main()
