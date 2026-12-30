# Privacy & Security Architecture — Liebreich BFSG & EAA Proof

## 1. Local-First Privacy Guarantee (Zero Phone-Home)
- The plugin makes **zero outbound HTTP requests** to Liebreich Software, Google Fonts, CDNs, third-party payment SDKs, or analytics endpoints.
- All WCAG 2.2 AA, EU EAA, BFSG, and WooCommerce checks execute locally inside PHP (`DOMDocument` / `DOMXPath`).
- Scan data is stored exclusively inside `wp_options` (`lbfsg_*`, `autoload = false`) on the site owner's WordPress database.
- Zero visitor cookies, zero frontend tracking scripts, zero overlay widgets injected on storefront pages.

## 2. Offline Pro Licensing (Zero Telemetry, Endpreise gemäß § 19 UStG)
- Optional Pro tiers (`Site Pro 149 €/Jahr`, `Agency 10-Site 399 €/Jahr`, `Agency 50-Site 899 €/Jahr` — Endpreise gemäß § 19 UStG, 1-year license with zero auto-renewal) are available directly at `https://liebreichsoftware.com/de/woocommerce-wordpress-bfsg/`.
- Pro entitlements activate **100% offline** using Ed25519-signed `LBFSG1` license keys verified locally via PHP `ext-sodium` (`sodium_crypto_sign_verify_detached`) against the pinned Liebreich Software verification key (`DEFAULT_PUBLIC_KEY_HEX`) — zero phone-home and zero `wp-config.php` edits required.

## 3. Threat Model & Implemented Defenses
| Threat Class | Defense Implemented |
|---|---|
| **SSRF (Server-Side Request Forgery)** | `LBFSG_Scanner::validate_scan_url()` enforces exact `home_url()` scheme + hostname + port match, rejects credentials, rejects control chars, blocks cloud metadata hosts/IPs (`169.254.0.0/16`, `metadata.google.internal`, `100.100.100.200`, `fd00:ec2::254`, `0.0.0.0`), checks resolved DNS records, sets `redirection => 0`, and manually re-validates every redirect hop (max 3). |
| **XXE / Entity Expansion Bombs** | Strips internal `<!DOCTYPE [...]>` blocks and `<!ENTITY>` declarations; parses HTML strictly with `LIBXML_NONET \| LIBXML_NOERROR \| LIBXML_NOWARNING` (never `LIBXML_NOENT` / `LIBXML_DTDLOAD`); enforces `2 MiB` max HTML body size. |
| **CSRF / Broken Access Control** | Every REST route (`liebreich-bfsg/v1/*`) requires `is_user_logged_in() && current_user_can('manage_options')` (`permission_callback`). Every admin POST/GET action requires `check_admin_referer()`. |
| **XSS / Output Injection** | Strict `esc_html`, `esc_attr`, `esc_url`, `esc_textarea`, and `sanitize_*` across all PHP templates. Admin JavaScript uses strictly `document.createElement` + `textContent` (zero untrusted `innerHTML`, zero `eval`). |
| **CSV Formula Injection (CWE-1236)** | `LBFSG_Proof::sanitize_csv_cell()` neutralizes leading `=`, `+`, `-`, `@`, `\t`, `\r` (including after leading whitespace) and strips embedded CR/LF prior to RFC 4180 quoting. |
| **Audit Log Tampering** | SHA-256 hash chain (`prevHash \| payloadSha256 -> entryHash`) with canonical key-sorted JSON (`liebreich-attestation-v1`). Optional Ed25519 detached signatures verify snapshot authenticity via `sodium_crypto_sign_verify_detached`. |
| **License Bypass** | `LBFSG_License::verify_offline_key()` fails closed on empty/missing public key, invalid base64url, wrong signature length, invalid Ed25519 signature, unknown plan, expired timestamp, or mismatched host binding. |
| **Database Bloat / Dirty Uninstall** | All options use `autoload = false`, snapshots are capped (`<= 100` Pro / `<= 5` Free), and `uninstall.php` removes exclusively `lbfsg_*` options, transients, and cron hooks. |
| **False Accusations on JS Shells** | Client-rendered shells / bot challenges trigger `CLIENT_RENDERED_LIMITED` and suppress absence-based rules (`missing-h1`, `missing-main-landmark`, `missing-skip-link`, `missing-accessibility-statement`, etc.). |

## 4. Known Honest Limitations
- Automated DOM checks cannot verify screen-reader phrasing, keyboard usability inside third-party JS widgets, image alt-text semantic accuracy, or PDF/UA tag trees.
- Local site Ed25519 keypairs stored in `wp_options` protect against accidental/external tampering of snapshot exports; for strongest security, configure `LBFSG_SIGNING_SECRET_KEY_B64` in `wp-config.php`.
- Always pair automated compliance evidence with manual audits and qualified legal review.
