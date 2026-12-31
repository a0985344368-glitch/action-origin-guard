# Action Origin Guard

**Experimental open-source policy core — v0.1.0. Not a certified security product.**

A small, dependency-free Python demonstration of the principle “inspect before acting, block scope violations, retain minimal evidence.” It is an invitation to test, report false positives and false negatives, and improve the design.

## What it checks

- An exact configured HTTPS origin, no userinfo or lookalike suffixes.
- Each supplied redirect hop, including a hop that returns to the original origin.
- A declared and independently observed read action, GET method, no extra requested permissions.
- Missing/incomplete observations fail closed.
- Minimal local decision receipts: random event ID, UTC time, rule version, result and reason. URLs, credentials, account data, IP addresses and other identifying information are **not** included.

`MATCHES_POLICY` means the supplied observation matches the narrow policy; **it does not mean a website, app, request, or account is safe.** `BLOCK` is a policy decision, not proof that an actual network request was blocked.

## Try it offline

Python 3.10+; no dependencies, network requests, credentials, installation, Android permissions or services.

```sh
python3 -m unittest discover -s tests -v
python3 demo.py
```

All sample hosts use the reserved .example domain. No real banking site is contacted.

## Integration boundary

This is an offline library, not an Android app, browser extension, VPN, firewall, anti-malware or payment control system. It cannot observe a webpage or verify its own input. No actual interception, DNS/TLS validation, app identity verification or bank integration is implemented. A future trusted adapter must obtain the actual destination, every attempted redirect, action and permission from the browser/OS, and enforce decisions **before** any sensitive action. Never accept action assertions from an untrusted webpage. A GET request can have side effects; it is not evidence of read-only behavior. A preview request may itself disclose information, consume a one-time URL, or have side effects. Do not fetch arbitrary links solely to inspect them.

The URL parser is deliberately conservative, not a general browser-compatible URL parser; it accepts only an ASCII HTTPS DNS-name subset. Use the actual browser's parsed origin in any future adapter, and test parser differences. It rejects other origins rather than assuming legitimate redirects are safe; real multi-origin services require explicit, independently verified policies. No identity attribution, attacker tracing, persistent audit storage or tamper-proof logs are implemented. Receipts are minimal by design; don't publish live logs. Protect any future audit storage with access controls, retention limits, and independently verified integrity.

## Contributions

Report issues with fictional or sanitized reproduction steps. Please never include live suspicious URLs, session tokens, banking details, private data or exploit payloads against real systems. Add a failing test first, implement the smallest correction, then re-run the full suite. Independent validation of a real browser/OS adapter is future work. No contributions are automatically trusted or deployed.

This repository is intentionally a standalone example and includes no private policy configurations, production account details, other defense systems or integration code.

MIT license. See LICENSE.

## Mobile debugging advisory

See [Mobile debugging safety](DEBUGGING-SAFETY.md) for a defensive checklist and an independent offline warning function. This is not a phone monitor, system policy enforcer, or proof of device safety. It is intentionally separate from the HTTPS policy core.
