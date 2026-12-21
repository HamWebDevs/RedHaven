"""Subdomain-takeover checks: dangling CNAMEs to dead services.

Minimal DNS-over-UDP CNAME lookup (stdlib only, works on old
devices) plus a fingerprint list of claimable services. A CNAME
pointing at a service that no longer exists can be re-registered by
anyone — the classic quiet takeover. DNS failure is inconclusive,
never "safe".
"""

from __future__ import annotations

import socket
import struct

# service suffix -> (name, body fingerprint of an unclaimed resource)
SERVICES = {
    "github.io": ("GitHub Pages", "There isn't a GitHub Pages site here"),
    "herokuapp.com": ("Heroku", "No such app"),
    "s3.amazonaws.com": ("AWS S3", "NoSuchBucket"),
    "azurewebsites.net": ("Azure", "404 Web Site not found"),
    "cloudfront.net": ("CloudFront", "Bad Request"),
    "netlify.app": ("Netlify", "Not Found - Request ID"),
    "vercel.app": ("Vercel", "DEPLOYMENT_NOT_FOUND"),
    "pages.dev": ("Cloudflare Pages", "project not found"),
    "wordpress.com": ("WordPress.com", "Do you want to register"),
    "ghost.io": ("Ghost", "The thing you were looking for is no longer here"),
    "surge.sh": ("Surge", "project not found"),
    "bitbucket.io": ("Bitbucket", "Repository not found"),
}


def _encode_name(host: str) -> bytes:
    out = b""
    for label in host.rstrip(".").split("."):
        out += bytes([len(label)]) + label.encode()
    return out + b"\x00"


def _read_name(data: bytes, offset: int) -> tuple[str, int]:
    labels, jumped, end = [], False, offset
    while True:
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            pointer = struct.unpack(">H", data[offset:offset + 2])[0] & 0x3FFF
            if not jumped:
                end = offset + 2
            offset, jumped = pointer, True
            continue
        labels.append(data[offset + 1:offset + 1 + length].decode(
            errors="replace"))
        offset += 1 + length
    return ".".join(labels), (end if jumped else offset)


def cname_lookup(host: str, server: str = "8.8.8.8",
                 timeout: float = 4.0) -> str | None:
    """Return the CNAME target, '' if none, None if inconclusive."""
    query_id = 0x5248  # 'RH'
    packet = (struct.pack(">HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
              + _encode_name(host) + struct.pack(">HH", 5, 1))
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(packet, (server, 53))
            data, _ = sock.recvfrom(4096)
    except OSError:
        return None
    try:
        _id, _flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
        offset = 12
        for _ in range(qd):
            _name, offset = _read_name(data, offset)
            offset += 4
        for _ in range(an):
            _name, offset = _read_name(data, offset)
            rtype, _rclass, _ttl, rdlen = struct.unpack(
                ">HHIH", data[offset:offset + 10])
            offset += 10
            if rtype == 5:  # CNAME
                target, _ = _read_name(data, offset)
                return target
            offset += rdlen
    except (struct.error, IndexError):
        return None
    return ""


def check_takeover(host: str, body: str = "",
                   lookup=cname_lookup) -> dict | None:
    """Finding dict if host dangles, else None. Body confirms claim."""
    cname = lookup(host)
    if cname is None:
        return {"title": "Subdomain takeover check inconclusive",
                "severity": "info",
                "evidence": f"CNAME lookup for {host} did not complete "
                            "from this network; not evidence of safety.",
                "remediation": "Re-check from another network or in "
                               "your DNS provider."}
    if not cname:
        return None
    for suffix, (service, fingerprint) in SERVICES.items():
        if cname.lower().rstrip(".").endswith(suffix):
            confirmed = fingerprint.lower() in body.lower() if body else False
            return {
                "title": f"Possible subdomain takeover via {service}",
                "severity": "high" if confirmed else "medium",
                "evidence": f"{host} CNAMEs to {cname} ({service})"
                            + (" and the response matches the "
                               "unclaimed-resource fingerprint — "
                               "anyone may be able to claim it."
                               if confirmed else
                               ". Verify the pointed-to resource "
                               "still exists and is yours."),
                "remediation": "Remove the dangling DNS record or "
                               "reclaim the service name immediately; "
                               "audit all subdomain records."}
    return None
