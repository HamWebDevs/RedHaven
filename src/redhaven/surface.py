"""Passive attack-surface mining from a page the scanner already fetched.

No extra requests: links, query parameters, forms, scripts and API-ish
paths are extracted from homepage HTML so a researcher can see where to
look next. Form risks (password over HTTP, external form action) are
reported as findings by the caller.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urljoin, urlparse

API_HINTS = ("/api/", "/wp-json/", "/graphql", "/rest/", "/v1/", "/v2/",
             "swagger", "openapi", "/.well-known/")


class _SurfaceParser(HTMLParser):
    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.links: set[str] = set()
        self.scripts: set[str] = set()
        self.forms: list[dict] = []
        self._form: dict | None = None

    def handle_starttag(self, tag, attrs):
        attr = dict(attrs)
        if tag == "a" and attr.get("href"):
            self.links.add(urljoin(self.base_url, attr["href"]))
        elif tag == "script" and attr.get("src"):
            self.scripts.add(urljoin(self.base_url, attr["src"]))
        elif tag == "form":
            self._form = {
                "action": urljoin(self.base_url, attr.get("action") or ""),
                "method": (attr.get("method") or "get").lower(),
                "has_password": False,
                "fields": [],
            }
            self.forms.append(self._form)
        elif tag == "input" and self._form is not None:
            if (attr.get("type") or "").lower() == "password":
                self._form["has_password"] = True
            if attr.get("name"):
                self._form["fields"].append(attr["name"])

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None


def mine_surface(base_url: str, body: str) -> dict:
    parser = _SurfaceParser(base_url)
    try:
        parser.feed(body or "")
    except Exception:  # malformed HTML must never break a scan
        pass
    base_host = (urlparse(base_url).hostname or "").lower()
    internal, external, params, api_paths = set(), set(), set(), set()
    for link in parser.links | parser.scripts:
        parsed = urlparse(link)
        if parsed.scheme not in {"http", "https"}:
            continue
        host = (parsed.hostname or "").lower()
        (internal if host == base_host else external).add(link)
        for name, _value in parse_qsl(parsed.query):
            params.add(name)
        if any(hint in parsed.path.lower() for hint in API_HINTS):
            api_paths.add(parsed.path)
    # Inline JS endpoint hints, e.g. fetch("/api/orders")
    for match in re.findall(r"""["'](/[A-Za-z0-9_\-/]+)["']""", body or ""):
        if any(hint in match.lower() for hint in API_HINTS):
            api_paths.add(match)
    return {
        "internal_links": sorted(internal),
        "external_links": sorted(external),
        "scripts": sorted(parser.scripts),
        "parameters": sorted(params),
        "api_paths": sorted(api_paths),
        "forms": parser.forms,
    }
