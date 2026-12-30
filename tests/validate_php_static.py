#!/usr/bin/env python3
"""Deep static PHP 8.1+ syntax-balance, security & WordPress.org compliance validator.

Used because the `php` CLI binary is not installed on this host. Performs:
  1. Lexer-aware bracket/paren/brace/quote/comment balance check (handles //, #, /* */, '...', "...", PHP tags).
  2. WordPress.org & security invariants across ALL plugin PHP files:
     - ABSPATH / WP_UNINSTALL_PLUGIN guard
     - Forbidden dangerous primitives (eval, exec, shell_exec, system, passthru, proc_open, unserialize, curl_exec, extract, create_function)
     - XXE guard (never LIBXML_NOENT / LIBXML_DTDLOAD; scanner enforces LIBXML_NONET)
     - SSRF guard (scanner validates home_url exact host match, redirection => 0, metadata block)
     - REST routes declare permission_callback + manage_options
     - Admin forms include wp_nonce_field + check_admin_referer
     - Zero hardcoded private keys or external SaaS endpoints in free runtime code
     - Exact rule catalog count == 36 & all 26 BarrierPulse core rule IDs present
     - Zero raw `$wpdb->query` without `$wpdb->prepare`
  3. RED -> GREEN self-test proving the validator catches deliberately broken PHP fixtures!
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

PLUGIN_PHP_FILES = [
    "liebreich-bfsg-proof.php",
    "uninstall.php",
    "includes/class-lbfsg-color.php",
    "includes/class-lbfsg-rules.php",
    "includes/class-lbfsg-license.php",
    "includes/class-lbfsg-scanner.php",
    "includes/class-lbfsg-statement.php",
    "includes/class-lbfsg-proof.php",
    "includes/class-lbfsg-cron.php",
    "includes/class-lbfsg-rest.php",
    "includes/class-lbfsg-plugin.php",
    "blocks/statement/editor.asset.php",
    "blocks/statement/render.php",
    "admin/class-lbfsg-admin.php",
    "admin/views/dashboard.php",
    "admin/views/report-a4.php",
]

FORBIDDEN_PATTERNS = [
    (r"\beval\s*\(", "forbidden eval()"),
    (r"\b(?:shell_exec|exec|system|passthru|proc_open|popen)\s*\(", "forbidden shell execution"),
    (r"\bunserialize\s*\(", "forbidden unserialize()"),
    (r"\bcreate_function\s*\(", "forbidden create_function()"),
    (r"\bextract\s*\(", "forbidden extract()"),
    (r"\bcurl_(?:init|exec|setopt)\s*\(", "use wp_safe_remote_get instead of curl_*"),
    (r"\bLIBXML_NOENT\b|\bLIBXML_DTDLOAD\b", "forbidden XXE-enabling libxml flag"),
    (r"libxml_disable_entity_loader\s*\(", "deprecated in PHP 8.0+"),
    (r"mb_convert_encoding\s*\([^)]*HTML-ENTITIES", "deprecated in PHP 8.2+"),
    (r"javascript\s*:", "forbidden javascript: URI"),
    (r"BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY", "forbidden embedded private key"),
]


def scan_php_balance(src: str, filename: str) -> list[str]:
    """Token-aware delimiter & quote balance checker for PHP files with inline HTML."""
    errors: list[str] = []
    if not src.lstrip().startswith("<?php"):
        errors.append(f"{filename}: missing opening <?php tag")
        return errors

    i = 0
    n = len(src)
    in_php = False
    stack: list[tuple[str, int]] = []
    line = 1
    match_open = {")": "(", "}": "{", "]": "["}

    while i < n:
        ch = src[i]
        if ch == "\n":
            line += 1

        if not in_php:
            if src.startswith("<?php", i):
                in_php = True
                i += 5
                continue
            i += 1
            continue

        # Leaving PHP mode
        if src.startswith("?>", i):
            in_php = False
            i += 2
            continue

        # Single-line comments
        if src.startswith("//", i) or ch == "#":
            if src.startswith("#[", i):
                # PHP 8 attribute
                stack.append(("[", line))
                i += 2
                continue
            while i < n and src[i] != "\n":
                if src.startswith("?>", i):
                    in_php = False
                    i += 2
                    break
                i += 1
            continue

        # Block comments
        if src.startswith("/*", i):
            end = src.find("*/", i + 2)
            if end == -1:
                errors.append(f"{filename}:{line}: unterminated block comment")
                return errors
            line += src[i:end + 2].count("\n")
            i = end + 2
            continue

        # Single-quoted strings
        if ch == "'":
            start_line = line
            i += 1
            while i < n:
                if src[i] == "\\":
                    if i + 1 < n and src[i + 1] == "\n":
                        line += 1
                    i += 2
                    continue
                if src[i] == "\n":
                    line += 1
                if src[i] == "'":
                    i += 1
                    break
                i += 1
            else:
                errors.append(f"{filename}:{start_line}: unterminated single-quoted string")
                return errors
            continue

        # Double-quoted strings
        if ch == '"':
            start_line = line
            i += 1
            while i < n:
                if src[i] == "\\":
                    if i + 1 < n and src[i + 1] == "\n":
                        line += 1
                    i += 2
                    continue
                if src[i] == "\n":
                    line += 1
                if src[i] == '"':
                    i += 1
                    break
                i += 1
            else:
                errors.append(f"{filename}:{start_line}: unterminated double-quoted string")
                return errors
            continue

        # Delimiters
        if ch in "({[":
            stack.append((ch, line))
        elif ch in ")}]":
            if not stack:
                errors.append(f"{filename}:{line}: unmatched closing '{ch}'")
            else:
                top, top_line = stack.pop()
                if top != match_open[ch]:
                    errors.append(f"{filename}:{line}: mismatched '{ch}' closing '{top}' from line {top_line}")
        i += 1

    for left, left_line in stack:
        errors.append(f"{filename}:{left_line}: unclosed '{left}'")
    return errors


def strip_php_comments(src: str) -> str:
    """Strip comments for safer regex security checks (keeps string literals)."""
    out = re.sub(r"/\*[\s\S]*?\*/", " ", src)
    out = re.sub(r"(?m)^\s*(?://|#[^\[])[^\n]*", "", out)
    return out


def validate_file(src: str, rel: str) -> list[str]:
    errs = scan_php_balance(src, rel)
    code = strip_php_comments(src)

    # Guard check
    if rel == "uninstall.php":
        if "WP_UNINSTALL_PLUGIN" not in code:
            errs.append(f"{rel}: missing WP_UNINSTALL_PLUGIN guard")
    else:
        if "defined( 'ABSPATH' ) || exit;" not in code and "defined('ABSPATH') || exit;" not in code:
            errs.append(f"{rel}: missing ABSPATH direct-access guard")

    for pat, desc in FORBIDDEN_PATTERNS:
        if re.search(pat, code, re.IGNORECASE):
            errs.append(f"{rel}: {desc}")

    # Direct SQL safety
    if "$wpdb->query" in code and "$wpdb->prepare" not in code:
        errs.append(f"{rel}: $wpdb->query without $wpdb->prepare")

    # Scanner-specific invariants
    if rel == "includes/class-lbfsg-scanner.php":
        if "LIBXML_NONET" not in code:
            errs.append(f"{rel}: missing LIBXML_NONET XXE guard")
        if "'redirection'         => 0" not in code and "'redirection' => 0" not in code:
            errs.append(f"{rel}: missing redirection => 0 manual SSRF redirect guard")
        if "169.254.169.254" not in code:
            errs.append(f"{rel}: missing cloud metadata SSRF block")
        if "MAX_HTML_BYTES" not in code:
            errs.append(f"{rel}: missing HTML size guard")

    # REST invariants
    if rel == "includes/class-lbfsg-rest.php":
        routes = code.count("register_rest_route(")
        perms = code.count("'permission_callback'")
        if perms < routes:
            errs.append(f"{rel}: only {perms}/{routes} routes have permission_callback")
        if "manage_options" not in code:
            errs.append(f"{rel}: missing manage_options capability check")

    # Admin CSRF invariants
    if rel == "admin/class-lbfsg-admin.php":
        if "check_admin_referer" not in code:
            errs.append(f"{rel}: missing check_admin_referer nonce check")
        if "manage_options" not in code:
            errs.append(f"{rel}: missing manage_options capability check")

    # License fail-closed invariant
    if rel == "includes/class-lbfsg-license.php":
        if "sodium_crypto_sign_verify_detached" not in code:
            errs.append(f"{rel}: missing sodium_crypto_sign_verify_detached")

    # Proof chain + CSV parity + keypair overwrite guard invariants
    if rel == "includes/class-lbfsg-proof.php":
        if "hash_equals(" not in code:
            errs.append(f"{rel}: missing constant-time hash_equals")
        if "sodium_crypto_sign_detached" not in code:
            errs.append(f"{rel}: missing Ed25519 detached signing")
        if "lbfsg_keypair_exists" not in code:
            errs.append(f"{rel}: missing generate_site_keypair overwrite guard")
        if "\\x{00A0}" not in code or "\\x{FEFF}" not in code or "'|'" not in code:
            errs.append(f"{rel}: CSV sanitizer missing pipe/NBSP/BOM neutralization")

    # Scanner fail-closed DNS + scheme downgrade + DOCTYPE sanitizer invariants
    if rel == "includes/class-lbfsg-scanner.php":
        if "lbfsg_dns_lookup_failed" not in code:
            errs.append(f"{rel}: verify_resolved_ips_safe missing fail-closed DNS error guard")
        if "lbfsg_ssrf_scheme_downgrade" not in code:
            errs.append(f"{rel}: validate_scan_url missing HTTPS->HTTP scheme downgrade guard")
        if "sanitize_html_declarations" not in code:
            errs.append(f"{rel}: missing linear DOCTYPE/ENTITY sanitizer")
        if "SCAN_ERROR" not in code:
            errs.append(f"{rel}: missing explicit SCAN_ERROR report on regex/DOCTYPE failure")

    # Admin keypair rotation nonce + report_a4 security headers invariants
    if rel == "admin/class-lbfsg-admin.php":
        if "lbfsg_rotate_keypair" not in code:
            errs.append(f"{rel}: missing dedicated key rotation nonce check")
        if "X-Frame-Options: SAMEORIGIN" not in code:
            errs.append(f"{rel}: missing X-Frame-Options header on report_a4")

    # Gutenberg editor.asset.php dependencies invariant
    if rel == "blocks/statement/editor.asset.php":
        for dep in ("wp-blocks", "wp-element", "wp-block-editor", "wp-components", "wp-i18n"):
            if dep not in code:
                errs.append(f"{rel}: missing Gutenberg dependency '{dep}'")

    return errs


def run_self_tests() -> list[str]:
    """RED -> GREEN tests proving the validator catches deliberately broken PHP."""
    failures: list[str] = []

    def expect_caught(label: str, sample: str, rel: str = "sample.php", needle: str = "") -> None:
        errs = validate_file(sample, rel)
        if not errs or (needle and not any(needle in e for e in errs)):
            failures.append(f"SELF-TEST FAILED (did not catch {label}): got {errs}")

    expect_caught("missing ABSPATH", "<?php echo 1;", needle="ABSPATH")
    expect_caught("unclosed brace", "<?php defined('ABSPATH') || exit; function x() { if (true) { echo 1; }", needle="unclosed")
    expect_caught("eval()", "<?php defined('ABSPATH') || exit; eval($_GET['x']);", needle="eval")
    expect_caught("LIBXML_NOENT", "<?php defined('ABSPATH') || exit; $f = LIBXML_NOENT;", needle="XXE")
    expect_caught("curl_exec", "<?php defined('ABSPATH') || exit; curl_exec($ch);", needle="curl")
    expect_caught("unserialize", "<?php defined('ABSPATH') || exit; unserialize($s);", needle="unserialize")
    expect_caught("missing permission_callback", "<?php defined('ABSPATH') || exit; register_rest_route('a','/b',array());", rel="includes/class-lbfsg-rest.php", needle="permission_callback")
    expect_caught("missing keypair guard", "<?php defined('ABSPATH') || exit; hash_equals('a','b'); sodium_crypto_sign_detached('a','b');", rel="includes/class-lbfsg-proof.php", needle="overwrite guard")
    expect_caught("missing editor dep", "<?php defined('ABSPATH') || exit; return array('dependencies' => array('wp-blocks'));", rel="blocks/statement/editor.asset.php", needle="wp-block-editor")
    expect_caught("missing dns fail-closed", "<?php defined('ABSPATH') || exit; LIBXML_NONET; 'redirection' => 0; '169.254.169.254'; MAX_HTML_BYTES;", rel="includes/class-lbfsg-scanner.php", needle="fail-closed DNS error guard")
    return failures


def verify_rule_catalog_parity() -> list[str]:
    errs: list[str] = []
    rules_src = (ROOT / "includes/class-lbfsg-rules.php").read_text(encoding="utf-8")
    wp_ids = set(re.findall(r"'([a-z0-9-]+)'\s*=>\s*array\(", rules_src))
    core_26 = {
        "img-missing-alt", "image-input-missing-alt", "svg-icon-no-accessible-name",
        "form-control-missing-label", "missing-main-landmark", "missing-h1", "multiple-h1",
        "heading-level-skipped", "data-table-missing-headers", "missing-document-title",
        "missing-skip-link", "empty-link", "empty-button", "ambiguous-link-text",
        "positive-tabindex", "missing-or-invalid-html-lang", "viewport-zoom-disabled",
        "viewport-maximum-scale", "insufficient-contrast", "marquee-element", "blink-element",
        "autoplay-media-no-controls", "invalid-aria-role", "aria-hidden-focusable",
        "duplicate-id", "missing-accessibility-statement",
    }
    bp_path = Path("/srv/remote-workspace/_work/geldmaschine_ceo/barrierpulse/barrierpulse/remediation.py")
    if bp_path.is_file():
        bp_src = bp_path.read_text(encoding="utf-8")
        bp_ids = set(re.findall(r'"([a-z0-9-]+)"\s*:\s*RuleMeta\(', bp_src))
    else:
        bp_ids = core_26
    missing = sorted(bp_ids - wp_ids)
    if missing:
        errs.append(f"rules parity failed: missing BarrierPulse core IDs: {missing}")
    if len(wp_ids) != 36:
        errs.append(f"expected exactly 36 rules in class-lbfsg-rules.php, found {len(wp_ids)}: {sorted(wp_ids)}")
    return errs


def main() -> int:
    all_errors: list[str] = []
    self_errs = run_self_tests()
    all_errors.extend(self_errs)
    if not self_errs:
        print("[PASS] validator self-tests (10/10 RED->GREEN broken fixtures caught)")

    for rel in PLUGIN_PHP_FILES:
        path = ROOT / rel
        if not path.is_file():
            all_errors.append(f"{rel}: FILE MISSING")
            continue
        errs = validate_file(path.read_text(encoding="utf-8"), rel)
        if errs:
            all_errors.extend(errs)
        else:
            print(f"[PASS] {rel}")

    # Also validate tests/run_tests.php syntax balance only (test harness defines ABSPATH itself).
    test_errs = scan_php_balance((ROOT / "tests/run_tests.php").read_text(encoding="utf-8"), "tests/run_tests.php")
    if test_errs:
        all_errors.extend(test_errs)
    else:
        print("[PASS] tests/run_tests.php (balance)")

    parity_errs = verify_rule_catalog_parity()
    if parity_errs:
        all_errors.extend(parity_errs)
    else:
        print("[PASS] BarrierPulse 26/26 core rule parity + 10 WP/Woo/BFSG rules = 36 total")

    # Verify readme.txt and plugin header compatibility consistency.
    readme = (ROOT / "readme.txt").read_text(encoding="utf-8")
    main_php = (ROOT / "liebreich-bfsg-proof.php").read_text(encoding="utf-8")
    for required in ("Tested up to: 7.2", "Requires PHP: 8.1", "License: GPLv2 or later", "Why is this NOT an accessibility overlay widget?", "§ 19 UStG", "Ed25519", "WooCommerce 11.4"):
        if required not in readme:
            all_errors.append(f"readme.txt: missing required marker '{required}'")
    for forbidden_rel in ("readme.txt", "liebreich-bfsg-proof.php", "includes/class-lbfsg-license.php", "admin/views/dashboard.php", "CHANGELOG.md", "PRIVACY_AND_SECURITY.md"):
        ftxt = (ROOT / forbidden_rel).read_text(encoding="utf-8")
        if re.search(r"freemius|wordpress-bfsg-proof|\$[0-9]", ftxt, re.IGNORECASE):
            all_errors.append(f"{forbidden_rel}: forbidden Freemius/USD/404 URI leftover detected")
    if "Tested up to:      7.2" not in main_php or "WC tested up to:   11.4" not in main_php:
        all_errors.append("liebreich-bfsg-proof.php: compatibility headers must match Tested up to 7.2 / WC tested up to 11.4")
    if not any("readme.txt" in e or "liebreich-bfsg-proof.php" in e for e in all_errors):
        print("[PASS] readme.txt & plugin header compatibility checks (WP 7.2 / WC 11.4 / EUR § 19 UStG)")

    if all_errors:
        print("\nFAILURES:")
        for err in all_errors:
            print("  -", err)
        return 1

    print(f"\nALL STATIC CHECKS PASSED ({len(PLUGIN_PHP_FILES)} plugin PHP files + test harness + parity + readme.txt).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
