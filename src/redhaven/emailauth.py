"""Email-authentication posture: SPF + DMARC (v3.0.0).

A site can be perfectly hardened while anyone spoofs its domain
by email. Passive TXT lookups only (same DNS-over-UDP approach as
the takeover check); lookup failure is inconclusive, never safe.
DKIM is not checked: selectors are unguessable, and guessing them
would be noise, not evidence.
"""

from __future__ import annotations

import socket
import struct

from .takeover import SERVICES, _encode_name, _read_name


def txt_lookup(name: str, server: str = "8.8.8.8",
               timeout: float = 4.0) -> list[str] | None:
    """TXT records for name, [] if none, None if inconclusive."""
    packet = (struct.pack(">HHHHHH", 0x5248, 0x0100, 1, 0, 0, 0)
              + _encode_name(name) + struct.pack(">HH", 16, 1))
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(packet, (server, 53))
            data, _ = sock.recvfrom(8192)
    except OSError:
        return None
    records = []
    try:
        _id, _flags, qd, an, _ns, _ar = struct.unpack(
            ">HHHHHH", data[:12])
        offset = 12
        for _ in range(qd):
            _n, offset = _read_name(data, offset)
            offset += 4
        for _ in range(an):
            _n, offset = _read_name(data, offset)
            rtype, _rc, _ttl, rdlen = struct.unpack(
                ">HHIH", data[offset:offset + 10])
            offset += 10
            if rtype == 16:  # TXT: length-prefixed strings
                end, chunks = offset + rdlen, []
                while offset < end:
                    size = data[offset]
                    chunks.append(data[offset + 1:offset + 1 + size]
                                  .decode(errors="replace"))
                    offset += 1 + size
                records.append("".join(chunks))
            else:
                offset += rdlen
    except (struct.error, IndexError):
        return None
    return records


def _item(title, severity, evidence, remediation):
    return {"title": title, "severity": severity,
            "evidence": evidence, "remediation": remediation}


def audit_email_auth(domain: str, txt: list[str],
                     dmarc_txt: list[str]) -> list[dict]:
    out = []
    spf = [r for r in txt if r.lower().startswith("v=spf1")]
    if not spf:
        out.append(_item(
            "No SPF record", "low",
            f"{domain} publishes no SPF TXT record, so receivers "
            "cannot tell which servers may send its mail.",
            "Publish SPF, e.g. v=spf1 include:<your sender> -all "
            "(or v=spf1 -all if the domain sends no mail)."))
    else:
        record = spf[0]
        if len(spf) > 1:
            out.append(_item(
                "Multiple SPF records", "medium",
                f"{domain} has {len(spf)} SPF records; receivers "
                "treat that as a permanent error and may ignore SPF.",
                "Merge into a single SPF record."))
        lowered = record.lower()
        if "+all" in lowered:
            out.append(_item(
                "SPF allows anyone to send (+all)", "high",
                f"SPF record ends in +all: {record[:160]}",
                "Replace +all with -all (or ~all while testing); "
                "+all authorises the whole internet."))
        elif "?all" in lowered:
            out.append(_item(
                "SPF is neutral (?all)", "medium",
                f"SPF record ends in ?all: {record[:160]}",
                "Move to -all once legitimate senders are listed."))
        elif "~all" in lowered:
            out.append(_item(
                "SPF soft-fail only (~all)", "low",
                f"SPF record ends in ~all: {record[:160]}",
                "Tighten to -all once DMARC reports show all "
                "legitimate senders pass."))
        lookups = sum(lowered.count(mech) for mech in
                      ("include:", " a ", " a:", " mx ", " mx:",
                       "ptr", "exists:", "redirect="))
        if lookups > 10:
            out.append(_item(
                "SPF over the 10-lookup limit", "medium",
                f"SPF needs ~{lookups} DNS lookups; receivers "
                "stop evaluating after 10 (permerror).",
                "Flatten includes or drop unused senders to stay "
                "under 10 lookups."))
    dmarc = [r for r in dmarc_txt if r.lower().startswith("v=dmarc1")]
    if not dmarc:
        out.append(_item(
            "No DMARC record", "medium",
            f"_dmarc.{domain} publishes no DMARC policy, so "
            "spoofed mail from this domain faces no domain-level "
            "instruction to reject it.",
            "Publish DMARC starting at p=none with rua reports, "
            "then move to p=quarantine and p=reject."))
    else:
        record = dmarc[0]
        tags = {}
        for part in record.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                tags[k.strip().lower()] = v.strip().lower()
        policy = tags.get("p", "")
        if policy == "none":
            out.append(_item(
                "DMARC policy is monitor-only (p=none)", "low",
                f"DMARC: {record[:160]}",
                "Once reports are clean, raise p to quarantine, "
                "then reject; p=none stops nothing."))
        pct = tags.get("pct", "100")
        if pct.isdigit() and int(pct) < 100:
            out.append(_item(
                "DMARC applies to only part of mail", "low",
                f"DMARC pct={pct}: most spoofed mail is exempt "
                "from the policy.",
                "Raise pct to 100 as confidence grows."))
        if "rua" not in tags:
            out.append(_item(
                "DMARC has no aggregate reports (rua)", "info",
                "No rua tag: you get no visibility of who sends "
                "as your domain.",
                "Add rua=mailto:dmarc@your-domain for reports."))
    return out


def email_domain_for(host: str) -> str:
    """Domain whose SPF/DMARC to check, '' when not meaningful."""
    host = host.lower().rstrip(".")
    if host in ("localhost",) or host.replace(".", "").isdigit():
        return ""
    if any(host.endswith("." + suffix) for suffix in SERVICES):
        return ""  # platform subdomain: not your email domain
    if host.startswith("www."):
        host = host[4:]
    labels = host.split(".")
    # Deep subdomains rarely carry their own SPF/DMARC; checking
    # them would manufacture false findings. (co.uk-style domains
    # have 3 labels and are kept.)
    if len(labels) > 3:
        return ""
    return host


def check_email_auth(host: str, lookup=txt_lookup) -> list[dict]:
    domain = email_domain_for(host)
    if not domain:
        return []
    txt = lookup(domain)
    dmarc_txt = lookup(f"_dmarc.{domain}")
    if txt is None or dmarc_txt is None:
        return [_item(
            "Email-auth check inconclusive", "info",
            f"TXT lookup for {domain} did not complete from this "
            "network; not evidence about SPF/DMARC either way.",
            "Re-check from another network or in your DNS "
            "provider.")]
    return audit_email_auth(domain, txt, dmarc_txt)
