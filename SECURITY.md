# Security and authorised use

Redhaven is for testing systems you own or have explicit written permission
to test. Unauthorised access to computer systems is illegal in the UK
(Computer Misuse Act 1990) and elsewhere. You are responsible for your use.

Built-in guardrails:

- No traffic is sent until a scope file confirms authorisation in writing,
  names allowlisted targets, and is within its expiry date.
- Every request, including redirects, is checked against the allowlist.
- Active exposure probes need both scope permission and a per-run
  `--approve-active` flag.
- A per-engagement request budget caps traffic volume.
- The scanner identifies itself in its User-Agent and logs every action.

Reporting vulnerabilities in Redhaven itself: open a private security advisory
on the GitHub repository (once published) rather than a public issue.
