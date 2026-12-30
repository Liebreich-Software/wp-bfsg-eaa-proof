# Security Policy — Liebreich BFSG & EAA Proof

## Supported Versions

| Version | Supported |
|---|---|
| `1.0.x` | Yes |

## Reporting a Vulnerability

Please report security issues privately via email to **support@liebreichsoftware.com** with:
- Affected file(s) and WordPress / PHP versions
- Minimal reproduction steps or proof-of-concept payload
- Expected vs. actual behavior

We acknowledge valid security reports promptly and coordinate fixes before public disclosure.

## Cryptographic Verification

- Official Ed25519 production verification public key (`LBFSG1` offline license keys):
  `617a039230d0fcbd99c468b7c9c2f96d2ca49befd45d98aceeebab697e0fe67f`
- Published live at `https://liebreichsoftware.com/api/v1/pro-license/pubkey` and `https://liebreichsoftware.com/.well-known/jwks.json`.
- See [PRIVACY_AND_SECURITY.md](PRIVACY_AND_SECURITY.md) for the complete SSRF, XXE, CSRF, XSS, CWE-1236, and fail-closed threat model.
