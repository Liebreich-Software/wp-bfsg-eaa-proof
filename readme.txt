=== Liebreich BFSG & EAA Proof ===
Contributors: liebreichsoftware
Tags: accessibility, wcag, bfsg, eaa, woocommerce
Requires at least: 6.2
Tested up to: 7.2
Requires PHP: 8.1
Stable tag: 1.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Zero-overlay WCAG 2.2 AA, EU EAA & German BFSG compliance auditor, WooCommerce checkout checker, DE/EN/FR accessibility statement, and tamper-evident proof log.

== Description ==

**Stop installing accessibility overlay bloatware.** Liebreich BFSG & EAA Proof gives WordPress agencies, WooCommerce merchants, and EU compliance teams **real, deterministic HTML/DOM evidence** for WCAG 2.2 AA, EN 301 549, the European Accessibility Act (EAA), and the German *Barrierefreiheitsstärkungsgesetz* (BFSG).

Unlike toolbar overlays or SaaS scanners that hijack your admin menu, inject third-party JavaScript, or phone home with visitor data, this plugin runs **100% locally inside your WordPress PHP server** with **zero external CDNs, zero telemetry, and zero frontend JS bloat**.

= Core Features (Free Forever) =

* **36 Deterministic WCAG 2.2 AA, BFSG & WooCommerce Rules** — Audits missing `<html lang>`, `<title>`, skip links (including broken fragment targets!), `<main>` landmark, skipped heading hierarchy (`h1` to `h4`), missing `<img>` alt text, interactive SVGs without accessible names, empty links/buttons, unlabeled `<input>`/`<select>`/`<textarea>`, duplicate IDs, missing `<th scope>` on data tables, `<iframe title>`, `target="_blank"` missing screen-reader warnings, positive `tabindex`, `outline: none` focus suppression, missing `autocomplete` on personal data fields (WCAG 1.3.5), radio/checkbox groups without `<fieldset><legend>`, inline hex color contrast ratios (with alpha/gradient false-positive guards), PDF format hints, German *Impressum* (DDG § 5) and *Barrierefreiheitserklärung* (§ 14 BFSG) links, and **honest detection of third-party overlay scripts**.
* **WooCommerce Checkout Readiness** — Auto-discovers `/cart/`, `/checkout/`, and `/my-account/` (or German `/warenkorb/`, `/kasse/`, `/mein-konto/`), highlighting critical `billing_*`, `shipping_*`, payment-method, coupon, and terms control failures. Compatible with WooCommerce HPOS.
* **DE / EN / FR *Barrierefreiheitserklärung* Generator** — Structured § 14 / Anlage 3 BFSG & EU EAA statement auto-populated from your real scan results, feedback contact, remediation roadmap, and editable MLBF Magdeburg placeholder. Embed via `[liebreich_bfsg_statement lang="de"]` shortcode or the native Gutenberg block (`liebreich-bfsg/statement`).
* **Tamper-Evident Audit Log & Reports** — Immutable SHA-256 hash-chained snapshots (last 5 included free), CWE-1236 formula-safe CSV export, and a high-contrast printable A4 Client Compliance Report.
* **WCAG AAA Admin UI** — Single clean entry under **Tools → BFSG Proof** with zero menu hijacking, zero nag popups, and zero frontend scripts.

= Optional Pro Upgrades (Instant Offline Ed25519 Key — Endpreise gemäß § 19 UStG) =

The Free Core plugin is genuinely complete for on-demand auditing and publishing your accessibility statement. Optional annual upgrades — available directly at https://liebreichsoftware.com/de/woocommerce-wordpress-bfsg/ with instant offline Ed25519 `LBFSG1` key activation (Endpreise gemäß § 19 UStG, keine Ausweisung der Umsatzsteuer, 1-year license with zero auto-renewal, zero telemetry SDK bundled) — unlock:

* **Site Pro (149 €/Jahr · 12,42 €/Mo · Endpreis gemäß § 19 UStG):** Scheduled WP-Cron weekly & post-update drift alerts (dashboard notice + opt-in `wp_mail()`), full 100-snapshot ring buffer with Ed25519 detached signatures (`sodium_crypto_sign_detached`), and up to 15 pages per scan.
* **Agency 10-Site (399 €/Jahr · 33,25 €/Mo · Endpreis gemäß § 19 UStG):** Everything in Site Pro + White-Label A4 Client Compliance Reports + up to 25 pages per scan across 10 sites.
* **Agency 50-Site (899 €/Jahr · 74,92 €/Mo · Endpreis gemäß § 19 UStG):** Everything in Agency 10 + bulk agency compliance export across 50 sites.

Air-gapped enterprise and agency environments activate Pro 100% offline using an **Ed25519-signed `LBFSG1` license key** verified locally in PHP `ext-sodium` against the pinned Liebreich Software public verification key — zero outbound network calls and zero `wp-config.php` edits required.

= Honest Scope & Legal Disclaimer =

Automated DOM inspection cannot detect every accessibility barrier (such as screen-reader phrasing quality, dynamic SPA keyboard traps, or PDF/UA document tag trees). This plugin provides reproducible engineering evidence and **never claims 100% lawsuit immunity** or automated legal compliance.

== Installation ==

1. Upload the `liebreich-bfsg-proof` folder to `/wp-content/plugins/`, or install it through the WordPress **Plugins → Add New** screen.
2. Activate the plugin.
3. Open **Tools → BFSG Proof** and click **Run Quick Scan**.
4. Configure your contact details under the **Statement (DE/EN/FR)** tab and place `[liebreich_bfsg_statement lang="de"]` (or the Gutenberg block) on your accessibility statement page.

== Frequently Asked Questions ==

= Why is this NOT an accessibility overlay widget? =

Accessibility overlay widgets inject a third-party JavaScript toolbar over broken HTML without fixing semantic DOM structure, missing WooCommerce checkout labels, keyboard traps, broken skip links, or missing legal statements. European accessibility guidelines (EN 301 549 / BFSG) and disability advocacy groups consistently warn that overlays do **not** make non-compliant sites compliant — and often add privacy/GDPR exposure and bloat. Liebreich BFSG & EAA Proof audits your actual HTML so you can fix the real source defects and prove remediation over time.

= Does this plugin send my site data or visitor data to external servers? =

**No.** Scanning runs 100% locally in WordPress PHP (`DOMDocument` / `DOMXPath` + `wp_safe_remote_get()` restricted strictly to your own `home_url()` origin). The free WordPress.org version contains zero external API calls, zero CDNs, zero Google Fonts, and zero tracking scripts.

= Does it slow down my storefront or checkout? =

**No.** Zero JavaScript or CSS is loaded on normal visitor, product, cart, or checkout pages. A minimal `<2 KB` accessible stylesheet is enqueued *only* on the specific page containing the `[liebreich_bfsg_statement]` shortcode or Gutenberg block.

= How does WooCommerce compatibility work? =

When WooCommerce is active (including HPOS / custom order tables), the plugin automatically discovers your Shop, Cart, Checkout, and My Account URLs and applies dedicated WooCommerce checkout control checks (`billing_*`, `shipping_*`, payment radios, terms checkbox, coupon input).

= Does this guarantee immunity from BFSG warnings or lawsuits? =

**No.** No automated plugin can honestly make that guarantee. Combine deterministic DOM checks with manual keyboard/screen-reader testing, PDF/UA checks, and qualified legal review.

= Does the plugin include external services or telemetry? =

**No.** Neither the Free Core nor Pro activation connects to any external service. Optional Pro licenses are purchased directly at https://liebreichsoftware.com/de/woocommerce-wordpress-bfsg/ (EUR Endpreise gemäß § 19 UStG) and activated 100% offline via Ed25519 `LBFSG1` cryptographic license keys without any outbound request.

== Screenshots ==

1. Overview dashboard with WCAG 2.2 AA score, WooCommerce Checkout Readiness pill, and <60s Quick Local Scan.
2. Deterministic WCAG 2.2 AA & WooCommerce findings table with evidence snippets and one-click Copy Fix buttons.
3. Legally structured DE / EN / FR Barrierefreiheitserklärung (§ 14 BFSG / EAA) generator and live preview.
4. Tamper-evident SHA-256 hash chain, Ed25519 signing status, and printable A4 Client Compliance Report.
5. Local-first privacy architecture and transparent 0 € Free Core vs. optional Pro (149 € / 399 € / 899 €/Jahr, Endpreise gemäß § 19 UStG) offline Ed25519 plans.

== Changelog ==

= 1.0.0 =
* Initial public release.
* 36 deterministic WCAG 2.2 AA, EN 301 549, EU EAA, German BFSG, DDG § 5, and WooCommerce checkout rules.
* Same-origin SSRF-hardened scanner with XXE-safe `DOMDocument` (`LIBXML_NONET`) and client-rendered JS shell guard.
* DE / EN / FR *Barrierefreiheitserklärung* generator (`[liebreich_bfsg_statement]` shortcode + Gutenberg block `liebreich-bfsg/statement`).
* Tamper-evident SHA-256 hash chain (capped ring buffer), optional Ed25519 signing (`ext-sodium`), CWE-1236-safe CSV export, and printable A4 Client Report.
* Zero-config offline Ed25519 `LBFSG1` license verification (pinned official Liebreich Software verification key, fail-closed, EUR Endpreise gemäß § 19 UStG).
* WooCommerce HPOS compatibility declaration and clean `uninstall.php`.

== Upgrade Notice ==

= 1.0.0 =
Initial public release of Liebreich BFSG & EAA Proof. Requires PHP 8.1+ (ext-dom, ext-sodium) and WordPress 6.2+ (tested up to WordPress 7.2 and WooCommerce 11.4, HPOS compatible).
