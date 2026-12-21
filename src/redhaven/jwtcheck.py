"""JWT audit: decode-only checks on a token you own.

Never forges or cracks: flags alg=none, missing/long expiry,
sensitive claims and kid injection surface.
"""

from __future__ import annotations

import base64
import json
import time


def _decode(segment: str) -> dict:
    segment += "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(segment))


def audit_jwt(token: str) -> list[dict]:
    parts = token.strip().split(".")
    if len(parts) != 3:
        return [{"severity": "medium", "title": "Not a JWT",
                 "evidence": f"{len(parts)} segment(s), expected 3"}]
    try:
        header, payload = _decode(parts[0]), _decode(parts[1])
    except Exception as exc:
        return [{"severity": "medium", "title": "JWT undecodable",
                 "evidence": str(exc)}]
    findings = []
    alg = str(header.get("alg", "")).lower()
    if alg == "none" or not parts[2]:
        findings.append({"severity": "critical",
                         "title": "JWT alg=none / unsigned",
                         "evidence": f"header alg={header.get('alg')!r}"})
    if "kid" in header:
        findings.append({"severity": "medium",
                         "title": "JWT kid header present",
                         "evidence": "kid can be an injection surface "
                                     "(path/SQL) if used unsanitised"})
    exp = payload.get("exp")
    if exp is None:
        findings.append({"severity": "high",
                         "title": "JWT never expires",
                         "evidence": "no exp claim"})
    elif isinstance(exp, (int, float)):
        days = (exp - time.time()) / 86400
        if days > 30:
            findings.append({"severity": "medium",
                             "title": "JWT lifetime over 30 days",
                             "evidence": f"expires in {days:.0f} days"})
    sensitive = [k for k in payload
                 if k.lower() in {"password", "secret", "ssn", "card",
                                  "api_key", "token"}]
    if sensitive:
        findings.append({"severity": "high",
                         "title": "Sensitive data in JWT payload",
                         "evidence": f"claims: {', '.join(sensitive)} "
                                     "(payload is only base64)"})
    return findings
