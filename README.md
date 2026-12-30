# Liebreich BFSG & EAA Proof for WordPress & WooCommerce

[![CI (PHP 8.3 · Node 20 · Security Audit)](https://github.com/Liebreich-Software/wp-bfsg-eaa-proof/actions/workflows/ci.yml/badge.svg)](https://github.com/Liebreich-Software/wp-bfsg-eaa-proof/actions/workflows/ci.yml)
[![License: GPL-2.0](https://img.shields.io/badge/License-GPL--2.0-blue.svg)](LICENSE)

**Zero-overlay, 100% local-first WCAG 2.2 AA, EU European Accessibility Act (EAA / EN 301 549) & German BFSG (`§ 14 BFSG`) compliance auditor for WordPress & WooCommerce.**

Runs completely inside your WordPress PHP server (`DOMDocument` / `DOMXPath` + `ext-sodium`) — **zero third-party overlay scripts, zero external CDNs, zero Google Fonts, zero visitor cookies, and zero outbound phone-home telemetry.**

---

## Quick Install (WordPress Admin)

1. Download **`liebreich-bfsg-eaa-proof-1.0.0.zip`** and **`SHA256SUMS.txt`** from the [latest GitHub Release](https://github.com/Liebreich-Software/wp-bfsg-eaa-proof/releases/latest).
2. Verify archive integrity locally:
   ```bash
   sha256sum -c SHA256SUMS.txt
   ```
3. In WordPress Admin, open **Plugins → Add New → Upload Plugin**, upload `liebreich-bfsg-eaa-proof-1.0.0.zip`, and activate.
4. Open **Tools → BFSG Proof** and click **Run Quick Scan** (`< 60s` local same-origin audit).

**Requirements:** PHP `8.1+` (`ext-dom`, `ext-libxml`, `ext-sodium`) · WordPress `6.2–7.2` · WooCommerce `7.0–11.4` (optional, HPOS compatible).

---

## What It Checks & Produces (Free Core — Free Forever)

- **36 Deterministic WCAG 2.2 AA, EN 301 549, BFSG & WooCommerce Rules**
  - Missing `<html lang>`, `<title>`, `<main>` landmark, broken or missing skip links, skipped heading levels (`h1` → `h4`), multiple `<h1>` tags.
  - Missing `<img>` / `<input type="image">` alt text, interactive `<svg>` icons without accessible names, empty links/buttons, ambiguous link text, `target="_blank"` without screen-reader hint, PDF links without format/accessibility hints.
  - Unlabeled form controls (`<input>`, `<select>`, `<textarea>`), missing `<fieldset><legend>` on radio/checkbox groups, missing `autocomplete` on personal fields (WCAG 1.3.5), positive `tabindex`, `outline: none` focus suppression, disabled viewport zoom (`user-scalable=no`, `maximum-scale=1`).
  - Inline color contrast ratios (WCAG 1.4.3 / 1.4.11 with alpha & gradient false-positive guards), missing `<th scope>` data table headers, `<iframe title>`, invalid ARIA roles, `aria-hidden="true"` focusable descendants, duplicate IDs, deprecated `<marquee>`/`<blink>`, autoplay media without controls.
  - German *Impressum* (`§ 5 DDG`) & *Barrierefreiheitserklärung* (`§ 14 BFSG`) link checks, **honest detection of third-party accessibility overlay widgets**, and **client-rendered JS shell detection** (suppressing absence false positives).
- **WooCommerce Checkout Readiness (`HPOS` Compatible)**
  - Auto-discovers `/cart/`, `/checkout/`, `/my-account/` (and German `/warenkorb/`, `/kasse/`, `/mein-konto/`) and audits `billing_*`, `shipping_*`, payment radios, coupon, and terms controls.
- **DE / EN / FR *Barrierefreiheitserklärung* Generator (`§ 14 / Anlage 3 BFSG` & EU EAA)**
  - Embed via `[liebreich_bfsg_statement lang="de"]` shortcode or native Gutenberg block (`liebreich-bfsg/statement`). Updates automatically from your latest local scan.
- **Tamper-Evident Audit Chain & Reports**
  - Immutable SHA-256 hash-chained audit snapshots (`<= 5` Free, `<= 100` Pro) with optional Ed25519 detached signatures (`sodium_crypto_sign_detached`).
  - OWASP `CWE-1236` formula-safe CSV export and high-contrast printable A4 Client Compliance Report.

---

## Security & Privacy Architecture

See [PRIVACY_AND_SECURITY.md](PRIVACY_AND_SECURITY.md) and our live cryptographic trust dossier at [liebreichsoftware.com/trust/dpa-toms/](https://liebreichsoftware.com/trust/dpa-toms/).

- **SSRF Protection:** Exact `home_url()` scheme/host/port enforcement, credentials & CRLF rejection, cloud metadata block (`169.254.0.0/16`, `metadata.google.internal`, `fd00:ec2::254`, `0.0.0.0`), fail-closed DNS IP verification, `redirection => 0` with manual hop validation.
- **XXE & Entity Bomb Guard:** Linear internal `<!DOCTYPE [...]>` / `<!ENTITY>` sanitizer + strict `LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING` + `2 MiB` body cap.
- **Fail-Closed Access Control & Licensing:** All REST endpoints (`liebreich-bfsg/v1/*`) enforce `is_user_logged_in() && current_user_can('manage_options')`; all admin forms verify WordPress nonces; Ed25519 offline keys fail closed on empty, tampered, expired, or wrong-host payloads.
- **Zero Storefront Overhead:** Zero JS/CSS injected on normal visitor, product, cart, or checkout pages. Clean `uninstall.php` removes exclusively `lbfsg_*` options, transients, and cron hooks.

---

## Transparent EUR Pricing (`Endpreise gemäß § 19 UStG`)

The Free Core plugin is complete and usable indefinitely offline. Optional 1-year Pro licenses (zero auto-renewal, **Endpreise gemäß § 19 UStG**, keine Ausweisung der Umsatzsteuer) activate **100% offline** via Ed25519-signed `LBFSG1` license keys verified against the pinned Liebreich Software public verification key (`617a039230d0fcbd99c468b7c9c2f96d2ca49befd45d98aceeebab697e0fe67f`, published at [liebreichsoftware.com/api/v1/pro-license/pubkey](https://liebreichsoftware.com/api/v1/pro-license/pubkey)) — **zero phone-home and zero `wp-config.php` edits required.**

| Plan | Annual Final Price (`§ 19 UStG`) | Sites | Max Pages / Scan | Snapshots | Key Capabilities |
|---|---:|---:|---:|---:|---|
| **Free Core** | **0 €/Jahr** | 1 | 4 | 5 (SHA-256) | 36-rule local scan, WooCommerce checkout check, DE/EN/FR `§ 14` statement, CSV, A4 report |
| **Site Pro** | **149 €/Jahr** (`12,42 €/Mo`) | 1 | 15 | 100 (Ed25519) | Scheduled WP-Cron weekly & post-update drift alerts (`wp_mail`), full 100-snapshot Ed25519 ring |
| **Agency 10-Site** | **399 €/Jahr** (`33,25 €/Mo`) | 10 | 25 | 100 (Ed25519) | Everything in Site Pro + White-Label A4 Client Reports across 10 client sites |
| **Agency 50-Site** | **899 €/Jahr** (`74,92 €/Mo`) | 50 | 25 | 100 (Ed25519) | Everything in Agency 10 + bulk agency compliance export across 50 client sites |

More information, live online BFSG checks, and commercial audits:
- WordPress & WooCommerce BFSG Hub (DE): [liebreichsoftware.com/de/woocommerce-wordpress-bfsg/](https://liebreichsoftware.com/de/woocommerce-wordpress-bfsg/)
- Free Instant Online BFSG Scanner (DE): [liebreichsoftware.com/tools/de/bfsg-check/](https://liebreichsoftware.com/tools/de/bfsg-check/)
- Free `§ 14 BFSG` Statement Generator (DE): [liebreichsoftware.com/tools/de/barrierefreiheitserklaerung-generator/](https://liebreichsoftware.com/tools/de/barrierefreiheitserklaerung-generator/)
- All Commercial Packages & Self-Serve Checkout: [liebreichsoftware.com/pricing/](https://liebreichsoftware.com/pricing/)
- Companion Zero-Egress CI Action: [Liebreich-Software/bfsg-wcag22-ci-action](https://github.com/Liebreich-Software/bfsg-wcag22-ci-action)
- Companion WooCommerce B2B E-Rechnung Plugin (`01.01.2027`): [Liebreich-Software/woocommerce-xrechnung-zugferd](https://github.com/Liebreich-Software/woocommerce-xrechnung-zugferd)

---

## Running Tests Locally

```bash
# PHP 8.1+ syntax check across all plugin and test files
find . -name '*.php' -not -path './.git/*' -print0 | xargs -0 -n1 php -l

# Full standalone PHP 8.1+ runtime test suite (110 assertions, zero WP/PHPUnit dependency)
php tests/run_tests.php

# JavaScript contrast, CWE-1236 CSV & static security tests (Node 20+)
node --test tests/test_js_utils.mjs

# Deep static PHP security & WordPress.org compliance validator
python3 tests/validate_php_static.py
```

---

## Honest Scope & Legal Notice (`§ 2 RDG`)

Automated DOM inspection cannot detect every accessibility barrier (such as screen-reader phrasing quality, dynamic SPA keyboard traps, image semantic accuracy, or PDF/UA document tag trees). Liebreich BFSG & EAA Proof provides deterministic engineering evidence and documentation tooling — it does **not** constitute legal advice (`§ 2 RDG`) and **never claims 100% lawsuit immunity**.

---

## License

Licensed under the [GNU General Public License v2.0 or later](LICENSE).
