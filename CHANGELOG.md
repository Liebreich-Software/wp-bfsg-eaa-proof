# Changelog

All notable changes to **Liebreich BFSG & EAA Proof** are documented here.

## [1.0.0] — 2026-12-30
### Added
- Complete WordPress 6.2–7.2 & WooCommerce 7.0–11.4 plugin (HPOS compatible, PHP 8.1+).
- 36 deterministic WCAG 2.2 AA, EN 301 549, EU EAA, German BFSG, DDG § 5, and WooCommerce checkout rules (full parity with all 26 BarrierPulse core rules + 10 WP/Woo/BFSG rules).
- Same-origin SSRF-hardened scanner (`wp_safe_remote_get`, manual redirect validation, cloud metadata block) and XXE-safe `DOMDocument`/`DOMXPath` parser (`LIBXML_NONET`, 2 MiB guard).
- DE / EN / FR *Barrierefreiheitserklärung* generator (§ 14 / Anlage 3 BFSG & EAA) with `[liebreich_bfsg_statement]` shortcode and `liebreich-bfsg/statement` Gutenberg block.
- Tamper-evident SHA-256 hash-chained audit snapshot ring buffer (`<= 100` Pro / `<= 5` Free), optional Ed25519 detached signatures (`liebreich-attestation-v1`), CWE-1236-safe CSV export, and printable A4 Client Compliance Report.
- Zero-config offline Ed25519 `LBFSG1` license verification with pinned Liebreich Software verification key (`DEFAULT_PUBLIC_KEY_HEX`, fail-closed) and transparent annual EUR pricing (`149 € / 399 € / 899 €/Jahr`, Endpreise gemäß § 19 UStG).
- Scheduled WP-Cron weekly & post-update regression drift detector (Pro, opt-in local `wp_mail()`).
- WCAG AAA zero-dependency admin dashboard under **Tools → BFSG Proof** and clean `uninstall.php`.
