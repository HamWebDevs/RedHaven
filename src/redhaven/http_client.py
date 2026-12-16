"""Scope-checked HTTP client. Every request, including redirects, is
validated against the engagement allowlist before it is sent.

Request-budget accounting: the initial request of each fetch costs one unit,
every redirect hop costs one further unit, and every TLS handshake (the
certificate fetch and each TLS-version probe) costs one unit. That keeps the
budget an honest cap on packets sent to the target, not just on fetches
started. TLS probes only ever connect to the already-allowlisted target host
and port.
"""

from __future__ import annotations

import socket
import ssl
import warnings
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from urllib.parse import urlparse

from . import __version__
from .scope import Scope, ScopeError

MAX_BODY_BYTES = 512 * 1024
PERMANENT_REDIRECTS = {301, 308}
TEMPORARY_REDIRECTS = {302, 303, 307}


@dataclass
class RedirectHop:
    status: int
    from_url: str
    to_url: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Response:
    url: str
    final_url: str
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    elapsed_ms: int = 0
    error: str = ""
    redirect_chain: list[RedirectHop] = field(default_factory=list)
    set_cookies: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.error and 200 <= self.status < 400


class _ScopeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Records every hop, blocks out-of-scope hops, charges the budget."""

    def __init__(self, scope: Scope, client: "SafeHttpClient") -> None:
        self._scope = scope
        self._client = client
        self.chain: list[RedirectHop] = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        hop = RedirectHop(status=int(code), from_url=req.full_url, to_url=newurl)
        self.chain.append(hop)
        if not self._scope.is_target_allowed(newurl):
            raise ScopeError(f"Redirect to out-of-scope URL blocked: {newurl}")
        if not self._client.spend_budget():
            raise ScopeError(
                f"Request budget exhausted ({self._scope.max_requests}) "
                "while following redirects."
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Surface redirects as responses (login flows set cookies on a 302)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


class SafeHttpClient:
    def __init__(self, scope: Scope, timeout: float = 8.0) -> None:
        self.scope = scope
        self.timeout = timeout
        self.requests_made = 0
        self._last_request_at = 0.0

    def _respect_rate_limit(self) -> None:
        rpm = self.scope.requests_per_minute
        if rpm <= 0:
            return
        interval = 60.0 / rpm
        wait = self._last_request_at + interval - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        self._last_request_at = time.monotonic()

    def spend_budget(self, units: int = 1) -> bool:
        """Charge the request budget; False (and no charge) if it would exceed."""
        if self.requests_made + units > self.scope.max_requests:
            return False
        self.requests_made += units
        return True

    def fetch(self, url: str, method: str = "GET",
              data: bytes | None = None, cookies: dict | None = None,
              follow_redirects: bool = True,
              extra_headers: dict | None = None) -> Response:
        self.scope.require_target(url)
        if not self.spend_budget():
            raise ScopeError(
                f"Request budget exhausted ({self.scope.max_requests}). "
                "Raise max_requests in the scope if authorisation covers it."
            )
        handler = _ScopeRedirectHandler(self.scope, self)
        handlers = [handler] if follow_redirects else [_NoRedirectHandler()]
        opener = urllib.request.build_opener(*handlers)
        headers_out = {
            "User-Agent": f"Redhaven/{__version__} (authorised security assessment)",
            "Accept": "text/html,application/json,text/plain,*/*;q=0.5",
        }
        # Program-required identifying headers (e.g. X-Bug-Bounty: handle).
        headers_out.update(self.scope.identifying_headers)
        if extra_headers:
            headers_out.update(extra_headers)
        if data is not None:
            headers_out["Content-Type"] = "application/x-www-form-urlencoded"
        if cookies:
            headers_out["Cookie"] = "; ".join(
                f"{name}={value}" for name, value in cookies.items())
        request = urllib.request.Request(
            url, data=data, headers=headers_out, method=method)
        self._respect_rate_limit()
        started = time.monotonic()

        def elapsed() -> int:
            return int((time.monotonic() - started) * 1000)

        try:
            with opener.open(request, timeout=self.timeout) as resp:
                raw = resp.read(MAX_BODY_BYTES)
                headers = {k.lower(): v for k, v in resp.headers.items()}
                set_cookies = resp.headers.get_all("Set-Cookie") or []
                return Response(
                    url=url,
                    final_url=resp.geturl(),
                    status=int(resp.status),
                    headers=headers,
                    body=raw.decode("utf-8", errors="replace"),
                    elapsed_ms=elapsed(),
                    redirect_chain=list(handler.chain),
                    set_cookies=list(set_cookies),
                )
        except urllib.error.HTTPError as exc:
            # Includes redirect loops / too many redirects: urllib raises the
            # last redirect response as an HTTPError, chain already recorded.
            raw = exc.read(MAX_BODY_BYTES) if exc.fp else b""
            headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            set_cookies = (exc.headers.get_all("Set-Cookie") or []) if exc.headers else []
            return Response(
                url=url,
                final_url=exc.geturl() or url,
                status=int(exc.code),
                headers=headers,
                body=raw.decode("utf-8", errors="replace"),
                elapsed_ms=elapsed(),
                redirect_chain=list(handler.chain),
                set_cookies=list(set_cookies),
            )
        except ScopeError as exc:
            # A redirect hop was blocked (out of scope) or the budget ran out
            # mid-chain. The hop was recorded but never sent; report it as an
            # error response so the scan can record a finding and continue,
            # rather than aborting the whole engagement.
            last = handler.chain[-1] if handler.chain else None
            return Response(
                url=url,
                final_url=last.from_url if last else url,
                status=last.status if last else 0,
                elapsed_ms=elapsed(),
                error=str(exc),
                redirect_chain=list(handler.chain),
            )
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return Response(
                url=url,
                final_url=handler.chain[-1].to_url if handler.chain else url,
                status=0,
                elapsed_ms=elapsed(),
                error=str(exc),
                redirect_chain=list(handler.chain),
            )


def resolve_host(hostname: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(hostname, None)
    except OSError:
        return []
    return sorted({info[4][0] for info in infos})


# ---------------------------------------------------------------------------
# TLS configuration grading
# ---------------------------------------------------------------------------

TLS_VERSIONS: list[tuple[str, ssl.TLSVersion]] = [
    ("TLS 1.0", ssl.TLSVersion.TLSv1),
    ("TLS 1.1", ssl.TLSVersion.TLSv1_1),
    ("TLS 1.2", ssl.TLSVersion.TLSv1_2),
    ("TLS 1.3", ssl.TLSVersion.TLSv1_3),
]
DEPRECATED_TLS = {"TLS 1.0", "TLS 1.1"}

# Substrings in a handshake error that clearly mean the server refused the
# offered protocol version (as opposed to a local/OpenSSL refusal or a
# network problem, which prove nothing about the server).
_PROTOCOL_REFUSAL_MARKERS = (
    "protocol version", "unsupported protocol", "protocol_version",
    "no protocols available", "unsupported_protocol",
)


def tls_certificate(hostname: str, port: int = 443, timeout: float = 8.0) -> dict:
    """Return verified TLS facts for an in-scope host, or {'error': ...}.

    Includes the negotiated cipher suite. Certificate verification stays on:
    a self-signed or expired certificate is reported as an error here, while
    probe_tls_versions() still grades protocol support separately.
    """
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as tls:
                cert = tls.getpeercert()
                cipher = tls.cipher() or ("", "", 0)
                return {
                    "protocol": tls.version() or "",
                    "cipher": cipher[0],
                    "cipher_bits": cipher[2],
                    "not_after": cert.get("notAfter", ""),
                    "issuer": _flatten_name(cert.get("issuer", ())),
                    "subject": _flatten_name(cert.get("subject", ())),
                }
    except (OSError, ssl.SSLError) as exc:
        return {"error": str(exc)}


def probe_tls_versions(hostname: str, port: int = 443, timeout: float = 5.0,
                       budget=None) -> dict[str, dict]:
    """Test which TLS versions the server accepts, one handshake per version.

    Returns {label: {"status": "accepted"|"not_accepted"|"untestable",
    "detail": str, "cipher": str}}. "untestable" means this client/OpenSSL
    build could not even offer the version (common for TLS 1.0/1.1 on modern
    builds), the budget ran out, or the failure was ambiguous — it is never
    evidence that the server has the version disabled.

    Certificate verification is off for these probes on purpose: the question
    is protocol acceptance, and an expired/self-signed certificate (reported
    separately) should not mask it. No application data is sent.

    ``budget`` is an optional callable returning True if one unit was spent
    (SafeHttpClient.spend_budget); each handshake costs one unit.
    """
    results: dict[str, dict] = {}
    for label, version in TLS_VERSIONS:
        if budget is not None and not budget():
            results[label] = {
                "status": "untestable", "cipher": "",
                "detail": "not tested: request budget exhausted",
            }
            continue
        results[label] = _probe_one_tls_version(hostname, port, version, timeout)
    return results


def _probe_one_tls_version(hostname: str, port: int,
                           version: ssl.TLSVersion, timeout: float) -> dict:
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        # Allow this client to offer old versions/weak ciphers at all;
        # otherwise OpenSSL security levels refuse locally and every old
        # version would look "disabled" when it was never tested.
        try:
            context.set_ciphers("DEFAULT@SECLEVEL=0")
        except ssl.SSLError:
            pass
        with warnings.catch_warnings():
            # Pinning deprecated versions is the point of the probe.
            warnings.simplefilter("ignore", DeprecationWarning)
            context.minimum_version = version
            context.maximum_version = version
    except (ValueError, ssl.SSLError) as exc:
        return {"status": "untestable", "cipher": "",
                "detail": f"this client could not offer it: {exc}"}
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as tls:
                cipher = tls.cipher() or ("", "", 0)
                return {"status": "accepted", "cipher": cipher[0],
                        "detail": f"negotiated {tls.version() or 'TLS'} "
                                  f"with {cipher[0] or 'unknown cipher'}"}
    except ssl.SSLError as exc:
        message = str(exc).lower()
        if any(marker in message for marker in _PROTOCOL_REFUSAL_MARKERS):
            return {"status": "not_accepted", "cipher": "",
                    "detail": f"server refused it: {exc}"}
        return {"status": "untestable", "cipher": "",
                "detail": "handshake failed ambiguously, so acceptance "
                          f"could not be determined: {exc}"}
    except (OSError, TimeoutError) as exc:
        return {"status": "untestable", "cipher": "",
                "detail": f"could not connect to test it: {exc}"}


# Cipher-suite weaknesses detectable from the negotiated suite name.
_WEAK_CIPHERS = [
    (("NULL", "EXPORT", "ANON", "ADH", "AECDH"), "high",
     "uses no/anonymous encryption"),
    (("RC4",), "high", "uses RC4, which is broken"),
    (("3DES", "DES-CBC3", "DES_EDE"), "medium",
     "uses 3DES (64-bit block, Sweet32)"),
    (("DES-CBC", "DES_CBC", "_DES_", "-DES-"), "high", "uses single DES"),
    (("MD5",), "medium", "uses MD5"),
]


def grade_tls(versions: dict[str, dict], cipher: str = "",
              cipher_bits: int = 0) -> dict:
    """Grade TLS posture from probe results + negotiated cipher.

    Pure function (no network) so the rubric is unit-testable. Returns
    {"grade": "A".."F"|"unknown", "findings": [(severity, title, evidence,
    remediation), ...], "observations": [(label, value), ...]}. The grade is
    Redhaven's own simple rubric, not an SSL Labs equivalent.
    """
    findings: list[tuple[str, str, str, str]] = []
    observations: list[tuple[str, str]] = []

    accepted = [label for label, r in versions.items() if r["status"] == "accepted"]
    untestable = [label for label, r in versions.items() if r["status"] == "untestable"]
    deprecated_accepted = [label for label in accepted if label in DEPRECATED_TLS]

    summary_parts = []
    for label, _ in TLS_VERSIONS:
        result = versions.get(label)
        if result:
            summary_parts.append(f"{label}: {result['status'].replace('_', ' ')}")
    if summary_parts:
        observations.append(("TLS versions accepted", "; ".join(summary_parts)))
    for label in untestable:
        observations.append((
            f"{label} could not be tested",
            f"{versions[label]['detail']}. This is not evidence that "
            f"{label} is disabled on the server."))
    if cipher:
        observations.append((
            "TLS cipher suite",
            f"{cipher}" + (f" ({cipher_bits} bits)" if cipher_bits else "")))

    if deprecated_accepted:
        findings.append((
            "medium",
            f"Deprecated TLS version(s) accepted: {', '.join(deprecated_accepted)}",
            "Server completed handshakes pinned to "
            f"{' and '.join(deprecated_accepted)}, deprecated by RFC 8996 "
            "and prohibited by PCI DSS. Full probe: "
            + "; ".join(summary_parts) + ".",
            "Disable TLS 1.0 and TLS 1.1; serve TLS 1.2 and TLS 1.3 only."))
    elif accepted and not any(label in untestable for label in DEPRECATED_TLS):
        observations.append((
            "TLS version posture",
            f"Only modern TLS accepted ({', '.join(accepted)}); "
            "TLS 1.0/1.1 refused by the server."))

    upper_cipher = cipher.upper()
    for markers, severity, why in _WEAK_CIPHERS:
        if any(marker in upper_cipher for marker in markers):
            findings.append((
                severity, "Weak TLS cipher suite negotiated",
                f"Negotiated cipher {cipher} {why}.",
                "Disable weak cipher suites; prefer ECDHE+AESGCM/CHACHA20 "
                "(TLS 1.3 suites are strong by design)."))
            break
    else:
        if cipher and upper_cipher.startswith("TLS_RSA_WITH"):
            findings.append((
                "low", "TLS cipher suite has no forward secrecy",
                f"Negotiated cipher {cipher} uses RSA key exchange, so a "
                "future private-key compromise decrypts past traffic.",
                "Prefer ECDHE cipher suites so sessions have forward secrecy."))
    if cipher_bits and cipher_bits < 128:
        findings.append((
            "high", "TLS cipher suite below 128 bits",
            f"Negotiated cipher {cipher} is only {cipher_bits} bits.",
            "Disable sub-128-bit cipher suites."))

    if not accepted:
        grade = "unknown"
    elif any(sev == "high" for sev, *_ in findings):
        grade = "F"
    elif "TLS 1.0" in deprecated_accepted:
        grade = "D"
    elif deprecated_accepted or findings:
        grade = "C"
    elif "TLS 1.3" in accepted:
        grade = "A"
    else:
        grade = "B"
    observations.append((
        "TLS grade (Redhaven rubric)",
        f"{grade} — based on accepted versions and the negotiated cipher "
        "only; not an SSL Labs grade."))
    return {"grade": grade, "findings": findings, "observations": observations}


# ---------------------------------------------------------------------------
# Redirect-chain analysis
# ---------------------------------------------------------------------------

def analyse_redirect_chain(chain: list[RedirectHop]) -> dict:
    """Analyse a homepage redirect chain. Pure function, no network.

    Returns {"findings": [(severity, title, evidence, remediation), ...],
    "observations": [(label, value), ...]}.
    """
    findings: list[tuple[str, str, str, str]] = []
    observations: list[tuple[str, str]] = []
    if not chain:
        observations.append(("Redirect chain", "none — homepage served directly"))
        return {"findings": findings, "observations": observations}

    rendered = " → ".join(
        [chain[0].from_url] + [f"[{hop.status}] {hop.to_url}" for hop in chain])
    observations.append(("Redirect chain", f"{len(chain)} hop(s): {rendered}"))

    visited = [chain[0].from_url] + [hop.to_url for hop in chain]
    if len(set(visited)) != len(visited):
        repeated = next(url for url in visited if visited.count(url) > 1)
        findings.append((
            "medium", "Homepage redirect loop",
            f"Redirect chain revisits {repeated}: {rendered}. Browsers "
            "give up with ERR_TOO_MANY_REDIRECTS.",
            "Fix the redirect rules so the homepage resolves in one "
            "permanent hop to its canonical URL."))
    elif len(chain) >= 8:
        findings.append((
            "medium", "Excessive homepage redirect chain",
            f"{len(chain)} hops before the homepage loads: {rendered}.",
            "Collapse the chain to a single permanent redirect to the "
            "canonical URL."))
    elif len(chain) > 3:
        findings.append((
            "low", "Long homepage redirect chain",
            f"{len(chain)} hops before the homepage loads: {rendered}. "
            "Each hop adds a round trip for every visitor.",
            "Collapse the chain to a single permanent redirect to the "
            "canonical URL."))

    for hop in chain:
        source, dest = urlparse(hop.from_url), urlparse(hop.to_url)
        if source.scheme == "https" and dest.scheme == "http":
            findings.append((
                "high", "Homepage redirects HTTPS down to HTTP",
                f"{hop.status} {hop.from_url} → {hop.to_url}. Visitors "
                "starting on the secure URL are sent to plaintext, where "
                "traffic can be read or tampered with.",
                "Never downgrade to HTTP; redirect HTTP to HTTPS instead "
                "and enable HSTS."))
        elif source.scheme == "http" and dest.scheme == "https":
            if hop.status in TEMPORARY_REDIRECTS:
                findings.append((
                    "low", "HTTP-to-HTTPS upgrade uses a temporary redirect",
                    f"{hop.status} {hop.from_url} → {hop.to_url}. Temporary "
                    "redirects are not cached as permanent and weaken the "
                    "upgrade signal for browsers and search engines.",
                    "Use a permanent 301/308 for the HTTP-to-HTTPS upgrade "
                    "and add HSTS once HTTPS is stable."))
            else:
                observations.append((
                    "HTTP-to-HTTPS upgrade",
                    f"permanent {hop.status} redirect to HTTPS (good)"))
        if source.hostname and dest.hostname and source.hostname != dest.hostname:
            findings.append((
                "info", "Homepage redirects to a different host",
                f"{hop.status} {hop.from_url} → {hop.to_url} (still inside "
                "the authorised scope, or it would have been blocked).",
                "Confirm the cross-host redirect is intended and the "
                "destination is under your control."))

    if not any(sev in {"high", "medium"} for sev, *_ in findings) and \
            all(hop.status in TEMPORARY_REDIRECTS for hop in chain) and \
            not any(urlparse(h.from_url).scheme != urlparse(h.to_url).scheme
                    for h in chain):
        findings.append((
            "info", "Homepage redirect is temporary, not permanent",
            f"Chain uses only temporary redirects: {rendered}. If the "
            "destination is the canonical homepage, a permanent redirect "
            "caches better and passes ranking signals cleanly.",
            "Use 301/308 for a permanent canonical homepage redirect."))
    return {"findings": findings, "observations": observations}


def _flatten_name(name: tuple) -> str:
    parts = []
    for rdn in name:
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


def join_url(base: str, path: str) -> str:
    parsed = urlparse(base)
    return f"{parsed.scheme}://{parsed.netloc}{path}"
