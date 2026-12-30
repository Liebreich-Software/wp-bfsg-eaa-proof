<?php
/**
 * Standalone PHP 8.1+ test harness for Liebreich BFSG & EAA Proof.
 *
 * Run with: `php tests/run_tests.php`
 * Exits 0 on full pass, 1 on any failure. Mocks minimal WordPress globals cleanly
 * with zero external dependencies or PHPUnit installation required.
 *
 * @package LiebreichBfsgProof\Tests
 */

declare( strict_types=1 );

define( 'ABSPATH', __DIR__ . '/../' );
define( 'WP_UNINSTALL_PLUGIN', true );
define( 'HOUR_IN_SECONDS', 3600 );

// Minimal in-memory WordPress mock store.
$GLOBALS['__lbfsg_options']    = array();
$GLOBALS['__lbfsg_transients'] = array();
$GLOBALS['__lbfsg_cron']       = array();
$GLOBALS['__lbfsg_filters']    = array();
$GLOBALS['__lbfsg_home']       = 'https://shop.example.de/';
$GLOBALS['__lbfsg_logged_in']  = true;
$GLOBALS['__lbfsg_can_manage'] = true;

if ( ! class_exists( 'WP_Error' ) ) {
	class WP_Error {
		public string $code;
		public string $message;
		public mixed $data;
		public function __construct( string $code = '', string $message = '', mixed $data = '' ) {
			$this->code    = $code;
			$this->message = $message;
			$this->data    = $data;
		}
		public function get_error_code(): string { return $this->code; }
		public function get_error_message(): string { return $this->message; }
	}
}
if ( ! class_exists( 'WP_REST_Server' ) ) {
	class WP_REST_Server {
		public const READABLE  = 'GET';
		public const CREATABLE = 'POST';
	}
}
if ( ! class_exists( 'WP_REST_Response' ) ) {
	class WP_REST_Response {
		public mixed $data;
		public int $status;
		public function __construct( mixed $data = null, int $status = 200 ) {
			$this->data   = $data;
			$this->status = $status;
		}
	}
}
if ( ! class_exists( 'WP_REST_Request' ) ) {
	class WP_REST_Request {
		private array $params;
		public function __construct( array $params = array() ) { $this->params = $params; }
		public function get_param( string $key ): mixed { return $this->params[ $key ] ?? null; }
		public function get_json_params(): array { return $this->params; }
		public function get_body_params(): array { return $this->params; }
	}
}

function is_wp_error( mixed $thing ): bool { return $thing instanceof WP_Error; }
function __( string $text, string $domain = 'default' ): string { unset( $domain ); return $text; }
function esc_html( string $text ): string { return htmlspecialchars( $text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8' ); }
function esc_attr( string $text ): string { return htmlspecialchars( $text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8' ); }
function esc_url( string $url ): string { return filter_var( $url, FILTER_SANITIZE_URL ) ?: ''; }
function esc_url_raw( string $url ): string { return trim( $url ); }
function sanitize_text_field( string $str ): string { return trim( strip_tags( $str ) ); }
function sanitize_textarea_field( string $str ): string { return trim( strip_tags( $str ) ); }
function sanitize_email( string $email ): string { return filter_var( trim( $email ), FILTER_SANITIZE_EMAIL ) ?: ''; }
function sanitize_key( string $key ): string { return strtolower( (string) preg_replace( '/[^a-z0-9_\-]/i', '', $key ) ); }
function wp_strip_all_tags( string $text ): string { return strip_tags( $text ); }
function wp_parse_url( string $url, int $component = -1 ): mixed { return parse_url( $url, $component ); }
function wp_json_encode( mixed $data, int $flags = 0 ): string|false { return json_encode( $data, $flags ); }
function home_url( string $path = '' ): string { return rtrim( $GLOBALS['__lbfsg_home'], '/' ) . '/' . ltrim( $path, '/' ); }
function admin_url( string $path = '' ): string { return home_url( 'wp-admin/' . ltrim( $path, '/' ) ); }
function get_bloginfo( string $show = '' ): string { unset( $show ); return 'Musterhandel GmbH'; }
function get_option( string $name, mixed $default = false ): mixed { return $GLOBALS['__lbfsg_options'][ $name ] ?? $default; }
function update_option( string $name, mixed $val, mixed $autoload = null ): bool { unset( $autoload ); $GLOBALS['__lbfsg_options'][ $name ] = $val; return true; }
function delete_option( string $name ): bool { unset( $GLOBALS['__lbfsg_options'][ $name ] ); return true; }
function delete_site_option( string $name ): bool { unset( $GLOBALS['__lbfsg_options'][ $name ] ); return true; }
function delete_transient( string $name ): bool { unset( $GLOBALS['__lbfsg_transients'][ $name ] ); return true; }
function delete_site_transient( string $name ): bool { unset( $GLOBALS['__lbfsg_transients'][ $name ] ); return true; }
function wp_clear_scheduled_hook( string $hook ): int { unset( $GLOBALS['__lbfsg_cron'][ $hook ] ); return 1; }
function is_user_logged_in(): bool { return (bool) $GLOBALS['__lbfsg_logged_in']; }
function current_user_can( string $cap ): bool { return 'manage_options' === $cap && (bool) $GLOBALS['__lbfsg_can_manage']; }
function wp_get_environment_type(): string { return 'production'; }
function apply_filters( string $tag, mixed $val ): mixed { return $GLOBALS['__lbfsg_filters'][ $tag ] ?? $val; }
function add_action( string $tag, callable $cb ): bool { unset( $tag, $cb ); return true; }
function register_rest_route( string $ns, string $route, array $args ): bool { unset( $ns, $route, $args ); return true; }

require_once ABSPATH . 'includes/class-lbfsg-color.php';
require_once ABSPATH . 'includes/class-lbfsg-rules.php';
require_once ABSPATH . 'includes/class-lbfsg-license.php';
require_once ABSPATH . 'includes/class-lbfsg-scanner.php';
require_once ABSPATH . 'includes/class-lbfsg-statement.php';
require_once ABSPATH . 'includes/class-lbfsg-proof.php';
require_once ABSPATH . 'includes/class-lbfsg-cron.php';
require_once ABSPATH . 'includes/class-lbfsg-rest.php';

$pass = 0;
$fail = 0;

function t( string $name, bool $cond, string $detail = '' ): void {
	global $pass, $fail;
	if ( $cond ) {
		++$pass;
		echo "[PASS] {$name}\n";
	} else {
		++$fail;
		echo "[FAIL] {$name}" . ( '' !== $detail ? " :: {$detail}" : '' ) . "\n";
	}
}

function has_rule( array $report, string $rule_id ): bool {
	return in_array( $rule_id, $report['ruleIds'], true );
}

// 1. Rules catalog count & BarrierPulse core parity.
$all_rules = LBFSG_Rules::all();
t( 'rules_catalog_has_36_rules', count( $all_rules ) === 36, 'Got ' . count( $all_rules ) );
$core_26 = array(
	'img-missing-alt', 'image-input-missing-alt', 'svg-icon-no-accessible-name',
	'form-control-missing-label', 'missing-main-landmark', 'missing-h1', 'multiple-h1',
	'heading-level-skipped', 'data-table-missing-headers', 'missing-document-title',
	'missing-skip-link', 'empty-link', 'empty-button', 'ambiguous-link-text',
	'positive-tabindex', 'missing-or-invalid-html-lang', 'viewport-zoom-disabled',
	'viewport-maximum-scale', 'insufficient-contrast', 'marquee-element', 'blink-element',
	'autoplay-media-no-controls', 'invalid-aria-role', 'aria-hidden-focusable',
	'duplicate-id', 'missing-accessibility-statement',
);
$missing_core = array_diff( $core_26, array_keys( $all_rules ) );
t( 'rules_core_26_barrierpulse_parity', empty( $missing_core ), implode( ',', $missing_core ) );

// 2. Color contrast math & alpha guard.
$bw = LBFSG_Color::contrast_ratio( '#000000', '#ffffff' );
t( 'color_black_white_21_1', null !== $bw && abs( $bw - 21.0 ) < 0.01 );
$low = LBFSG_Color::contrast_ratio( '#999999', '#ffffff' );
t( 'color_999_on_fff_below_4_5', null !== $low && $low < 4.5 );
$alpha = LBFSG_Color::parse_color_alpha( 'rgba(0, 0, 0, 0.5)' );
t( 'color_alpha_rgba_parsed', null !== $alpha && abs( $alpha['alpha'] - 0.5 ) < 0.001 );
t( 'color_var_returns_null', null === LBFSG_Color::parse_color( 'var(--brand-fg)' ) );
t( 'color_gradient_returns_null', null === LBFSG_Color::extract_background_color( 'linear-gradient(#000,#fff)' ) );
t( 'color_large_text_24px', LBFSG_Color::is_large_text( 24.0, 400 ) === true );
t( 'color_large_text_18_7_bold', LBFSG_Color::is_large_text( 19.0, 'bold' ) === true );
t( 'color_normal_text_16px', LBFSG_Color::is_large_text( 16.0, 700 ) === false );

// 3. Clean compliant baseline HTML yields 100/100 A+.
$clean_html = '<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Startseite — Musterhandel</title></head>'
	. '<body><a class="skip-link" href="#main">Zum Hauptinhalt springen</a>'
	. '<main id="main"><h1>Musterhandel Online-Shop</h1><p>Willkommen in unserem barrierefreien Shop mit geprueften Produkten und klaren Versandinformationen fuer alle Besucherinnen und Besucher.</p>'
	. '<img src="hero.jpg" alt="Produktfoto"><img src="deco.png" alt="" role="presentation">'
	. '<form><label for="billing_email">E-Mail</label><input id="billing_email" name="billing_email" type="email" autocomplete="email"></form>'
	. '<table><tr><th scope="col">Produkt</th><th scope="col">Preis</th></tr><tr><td>A</td><td>10 EUR</td></tr></table>'
	. '<p style="color:#111111;background-color:#ffffff;">Guter Kontrast.</p></main>'
	. '<footer><a href="/barrierefreiheit/">Erklärung zur Barrierefreiheit</a> <a href="/impressum/">Impressum</a> <a href="/kontakt/">Kontakt</a></footer></body></html>';
$clean_rep = LBFSG_Scanner::audit_html( $clean_html, 'https://shop.example.de/' );
t( 'clean_html_score_100', $clean_rep['accessibilityScore'] === 100 && $clean_rep['grade'] === 'A+', 'Score=' . $clean_rep['accessibilityScore'] . ' rules=' . implode( ',', $clean_rep['ruleIds'] ) );
t( 'clean_html_zero_findings', $clean_rep['findingCount'] === 0 );
t( 'clean_html_has_statement_and_impressum', $clean_rep['hasAccessibilityStatement'] === true && $clean_rep['hasImpressumLink'] === true );

// 4. All failure rules triggered on targeted bad HTML fixtures (RED -> GREEN coverage).
$kitchen_sink_bad = '<html><head><meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no">'
	. '<style>a:focus { outline: none; }</style></head>'
	. '<body>'
	. '<a href="#doesnotexist">Skip to main content</a>'
	. '<h1>First H1</h1><h1>Second H1</h1><h4>Skipped to H4</h4>'
	. '<img src="noalt.jpg">'
	. '<input type="image" src="go.png">'
	. '<a href="/x"><svg><path d="M0 0"/></svg></a>'
	. '<a href="/y"></a>'
	. '<a href="/more">mehr</a>'
	. '<a href="https://ext.example" target="_blank">External Docs</a>'
	. '<a href="/agb.pdf">AGB herunterladen</a>'
	. '<button></button>'
	. '<input type="text" name="unlabeled_field" tabindex="5">'
	. '<input type="radio" name="pay" value="a"><input type="radio" name="pay" value="b">'
	. '<table><tr><td>No Header</td></tr></table>'
	. '<iframe src="https://maps.example/embed"></iframe>'
	. '<p style="color:#cccccc;background-color:#ffffff;">Low contrast text</p>'
	. '<p style="outline:none;">No outline</p>'
	. '<marquee>Scroll</marquee><blink>Flash</blink>'
	. '<video autoplay src="intro.mp4"></video>'
	. '<div role="totally-invalid">X</div>'
	. '<div aria-hidden="true"><button>Hidden focusable</button></div>'
	. '<span id="dup">1</span><span id="dup">2</span>'
	. '<script src="https://cdn.userway.org/widget.js"></script>'
	. '<p>Extra body text words to ensure this fixture is never treated as a client rendered JavaScript shell by our shell detector heuristic.</p>'
	. '<p>Second paragraph block with enough realistic German and English text content for static evaluation.</p>'
	. '</body></html>';
$bad_rep = LBFSG_Scanner::audit_html( $kitchen_sink_bad, 'https://shop.example.de/', array( 'require_impressum' => true ) );
foreach ( array(
	'missing-or-invalid-html-lang', 'missing-document-title', 'viewport-zoom-disabled',
	'viewport-maximum-scale', 'skip-link-broken-target', 'multiple-h1', 'heading-level-skipped',
	'img-missing-alt', 'image-input-missing-alt', 'svg-icon-no-accessible-name', 'empty-link',
	'ambiguous-link-text', 'link-new-window-no-warning', 'pdf-link-no-accessibility-hint',
	'empty-button', 'form-control-missing-label', 'positive-tabindex', 'missing-form-fieldset-legend',
	'data-table-missing-headers', 'iframe-missing-title', 'insufficient-contrast',
	'inline-focus-outline-none', 'marquee-element', 'blink-element', 'autoplay-media-no-controls',
	'invalid-aria-role', 'aria-hidden-focusable', 'duplicate-id', 'overlay-widget-detected',
	'missing-accessibility-statement', 'missing-impressum-link', 'missing-main-landmark',
) as $expected_rule ) {
	t( 'bad_fixture_detects_' . $expected_rule, has_rule( $bad_rep, $expected_rule ), 'Missing in: ' . implode( ',', $bad_rep['ruleIds'] ) );
}

// 5. Missing skip link & missing H1 separately.
$no_skip_h1 = '<html lang="en"><head><title>Test</title></head><body><main><p>Real content block number one with enough words.</p><p>Real content block number two with enough words.</p></main><a href="/accessibility">Accessibility Statement</a></body></html>';
$r_nosh = LBFSG_Scanner::audit_html( $no_skip_h1, 'https://shop.example.de/' );
t( 'detects_missing_skip_link', has_rule( $r_nosh, 'missing-skip-link' ) );
t( 'detects_missing_h1', has_rule( $r_nosh, 'missing-h1' ) );

// 6. WooCommerce checkout specific rules & autocomplete.
$woo_html = '<html lang="de"><head><title>Kasse</title></head><body class="woocommerce-checkout"><a href="#main">Zum Inhalt</a><main id="main"><h1>Kasse</h1>'
	. '<input id="billing_first_name" name="billing_first_name" type="text">'
	. '<label for="billing_email">E-Mail</label><input id="billing_email" name="billing_email" type="email">'
	. '<p>Checkout copy block one describing payment terms and shipping.</p><p>Checkout copy block two describing order review.</p>'
	. '<a href="/barrierefreiheit">Barrierefreiheit</a><a href="/impressum">Impressum</a></main></body></html>';
$woo_rep = LBFSG_Scanner::audit_html( $woo_html, 'https://shop.example.de/checkout/', array( 'page_type' => 'woocommerce_checkout' ) );
t( 'woo_checkout_detects_unlabeled_billing_first_name', has_rule( $woo_rep, 'woocommerce-checkout-control-issue' ) );
t( 'woo_checkout_detects_missing_autocomplete', has_rule( $woo_rep, 'personal-input-missing-autocomplete' ) );

// 7. Client-rendered shell guard suppresses absence rules.
$shell_html = '<!DOCTYPE html><html lang="de"><head><title>App</title></head><body><div id="root"></div><script src="/bundle.js"></script></body></html>';
$shell_rep  = LBFSG_Scanner::audit_html( $shell_html, 'https://shop.example.de/' );
t( 'shell_sets_client_rendered_limited', $shell_rep['clientRendered'] === true && $shell_rep['bfsgComplianceStatus'] === LBFSG_Scanner::CLIENT_RENDERED_STATUS );
t( 'shell_suppresses_missing_h1', ! has_rule( $shell_rep, 'missing-h1' ) );
t( 'shell_suppresses_missing_statement', ! has_rule( $shell_rep, 'missing-accessibility-statement' ) );

// 8. XXE / entity bomb safety.
$xxe_html = '<!DOCTYPE html [ <!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;"> ]><html lang="de"><head><title>XXE</title></head><body><main><h1>Test</h1><p>&lol2; safe content paragraph one.</p><p>Second paragraph block.</p></main></body></html>';
$xxe_rep  = LBFSG_Scanner::audit_html( $xxe_html, 'https://shop.example.de/' );
t( 'xxe_entity_bomb_neutralized', $xxe_rep['findingCount'] >= 0 && ! str_contains( json_encode( $xxe_rep ) ?: '', 'lollollol' ) );

// 9. Strict SSRF blocking tests.
t( 'ssrf_allows_same_origin_url', ! is_wp_error( LBFSG_Scanner::validate_scan_url( 'https://shop.example.de/checkout/', 'https://shop.example.de/' ) ) );
t( 'ssrf_allows_relative_path', ! is_wp_error( LBFSG_Scanner::validate_scan_url( '/cart/', 'https://shop.example.de/' ) ) );
t( 'ssrf_blocks_external_host', is_wp_error( LBFSG_Scanner::validate_scan_url( 'https://evil.example/page', 'https://shop.example.de/' ) ) );
t( 'ssrf_blocks_prefix_spoof', is_wp_error( LBFSG_Scanner::validate_scan_url( 'https://shop.example.de.evil.com/', 'https://shop.example.de/' ) ) );
t( 'ssrf_blocks_file_scheme', is_wp_error( LBFSG_Scanner::validate_scan_url( 'file:///etc/passwd', 'https://shop.example.de/' ) ) );
t( 'ssrf_blocks_aws_metadata', is_wp_error( LBFSG_Scanner::validate_scan_url( 'http://169.254.169.254/latest/meta-data/', 'https://shop.example.de/' ) ) );
t( 'ssrf_blocks_credentials', is_wp_error( LBFSG_Scanner::validate_scan_url( 'https://admin:pw@shop.example.de/', 'https://shop.example.de/' ) ) );
t( 'ssrf_blocks_cross_port', is_wp_error( LBFSG_Scanner::validate_scan_url( 'https://shop.example.de:8443/', 'https://shop.example.de/' ) ) );
t( 'ssrf_blocks_crlf', is_wp_error( LBFSG_Scanner::validate_scan_url( "https://shop.example.de/\r\nX-Inject: 1", 'https://shop.example.de/' ) ) );
t( 'ssrf_blocks_localhost_prod', is_wp_error( LBFSG_Scanner::validate_scan_url( 'http://127.0.0.1/admin', 'https://shop.example.de/' ) ) );

// 10. REST capability fail-closed.
$GLOBALS['__lbfsg_logged_in']  = false;
$GLOBALS['__lbfsg_can_manage'] = false;
t( 'rest_denies_anonymous', is_wp_error( LBFSG_REST::check_admin_permission() ) );
$GLOBALS['__lbfsg_logged_in']  = true;
$GLOBALS['__lbfsg_can_manage'] = false;
t( 'rest_denies_non_admin', is_wp_error( LBFSG_REST::check_admin_permission() ) );
$GLOBALS['__lbfsg_can_manage'] = true;
t( 'rest_allows_manage_options', LBFSG_REST::check_admin_permission() === true );

// 11. Ed25519 offline license verification (fail-closed!).
$kp      = sodium_crypto_sign_keypair();
$sec     = sodium_crypto_sign_secretkey( $kp );
$pub_hex = bin2hex( sodium_crypto_sign_publickey( $kp ) );
$valid_payload = json_encode(
	array(
		'plan'  => 'agency_10',
		'hosts' => array( 'shop.example.de' ),
		'exp'   => time() + 86400,
	),
	JSON_UNESCAPED_SLASHES
);
$sig       = sodium_crypto_sign_detached( LBFSG_License::LICENSE_DOMAIN_TAG . "\n" . $valid_payload, $sec );
$valid_key = 'LBFSG1.' . LBFSG_License::base64url_encode( $valid_payload ) . '.' . LBFSG_License::base64url_encode( $sig );

$ok_lic = LBFSG_License::verify_offline_key( $valid_key, $pub_hex, 'shop.example.de' );
t( 'license_valid_key_accepted', $ok_lic['valid'] === true && $ok_lic['plan'] === 'agency_10' );
t( 'license_empty_key_fails_closed', LBFSG_License::verify_offline_key( '', $pub_hex, 'shop.example.de' )['valid'] === false );
t( 'license_missing_pubkey_fails_closed', LBFSG_License::verify_offline_key( $valid_key, '', 'shop.example.de' )['valid'] === false );
t( 'license_wrong_host_rejected', LBFSG_License::verify_offline_key( $valid_key, $pub_hex, 'other.example.de' )['reason'] === 'host_mismatch' );
t( 'license_tampered_sig_rejected', LBFSG_License::verify_offline_key( $valid_key . 'A', $pub_hex, 'shop.example.de' )['valid'] === false );
$exp_payload = json_encode( array( 'plan' => 'site_pro', 'hosts' => array( 'shop.example.de' ), 'exp' => time() - 60 ) );
$exp_sig     = sodium_crypto_sign_detached( LBFSG_License::LICENSE_DOMAIN_TAG . "\n" . $exp_payload, $sec );
$exp_key     = 'LBFSG1.' . LBFSG_License::base64url_encode( $exp_payload ) . '.' . LBFSG_License::base64url_encode( $exp_sig );
t( 'license_expired_rejected', LBFSG_License::verify_offline_key( $exp_key, $pub_hex, 'shop.example.de' )['reason'] === 'expired' );
t( 'license_default_pubkey_pinned', LBFSG_License::get_public_key_hex() === LBFSG_License::DEFAULT_PUBLIC_KEY_HEX && strlen( LBFSG_License::DEFAULT_PUBLIC_KEY_HEX ) === 64 );
$plans_check = LBFSG_License::plans();
t(
	'license_plans_eur_only_no_usd',
	$plans_check['free']['price_yearly'] === '0 €/Jahr'
		&& $plans_check['site_pro']['price_yearly'] === '149 €/Jahr'
		&& $plans_check['agency_10']['price_yearly'] === '399 €/Jahr'
		&& $plans_check['agency_50']['price_yearly'] === '899 €/Jahr'
);

// 12. DE / EN / FR statement rendering & honest non-immunity wording.
$stmt_de = LBFSG_Statement::render( array( 'lang' => 'de' ), $woo_rep );
$stmt_en = LBFSG_Statement::render( array( 'lang' => 'en' ), $woo_rep );
$stmt_fr = LBFSG_Statement::render( array( 'lang' => 'fr' ), $woo_rep );
t( 'statement_de_has_bfsg_and_mlbf', str_contains( $stmt_de, '§ 14 BFSG' ) && str_contains( $stmt_de, 'MLBF' ) && ! str_contains( strtolower( $stmt_de ), '100% lawsuit' ) );
t( 'statement_en_has_eaa_and_disclaimer', str_contains( $stmt_en, 'EU EAA' ) && str_contains( $stmt_en, 'no claim of lawsuit immunity' ) );
t( 'statement_fr_has_eaa_and_declaration', str_contains( $stmt_fr, 'Déclaration d’accessibilité' ) && str_contains( $stmt_fr, 'EAA' ) );
t( 'statement_escapes_xss_in_org', ! str_contains( LBFSG_Statement::render( array( 'lang' => 'en' ), null, array_merge( LBFSG_Statement::defaults(), array( 'organization_name' => '<script>alert(1)</script>' ) ) ), '<script>alert(1)</script>' ) );

// 13. SHA-256 hash chain + Ed25519 proof + tamper detection.
$proof_kp  = array(
	'kid'        => LBFSG_Proof::derive_kid( sodium_crypto_sign_publickey( $kp ) ),
	'public_raw' => sodium_crypto_sign_publickey( $kp ),
	'secret_raw' => $sec,
);
$snap1 = LBFSG_Proof::build_snapshot( array_merge( $clean_rep, array( 'siteUrl' => 'https://shop.example.de/', 'pagesScanned' => 1 ) ), LBFSG_Proof::GENESIS_PREV_HASH, 1, $proof_kp, 'manual' );
$snap2 = LBFSG_Proof::build_snapshot( array_merge( $woo_rep, array( 'siteUrl' => 'https://shop.example.de/', 'pagesScanned' => 2 ) ), $snap1['proof']['entryHash'], 2, $proof_kp, 'cron_weekly' );
$ver_ok = LBFSG_Proof::verify_chain( array( $snap1, $snap2 ), $proof_kp['public_raw'] );
t( 'proof_chain_valid_with_ed25519', $ver_ok['valid'] === true && $ver_ok['signaturesVerified'] === 2 );
$tampered = $snap2;
$tampered['accessibilityScore'] = 99;
$ver_bad = LBFSG_Proof::verify_chain( array( $snap1, $tampered ), $proof_kp['public_raw'] );
t( 'proof_chain_detects_tampering', $ver_bad['valid'] === false && $ver_bad['reason'] === 'payload_tampered' );

// 14. Cron drift diff.
$drift = LBFSG_Cron::compare_snapshots( $snap2, $snap1 );
t( 'cron_drift_detects_regression', $drift['hasDrift'] === true && $drift['scoreDelta'] < 0 && ! empty( $drift['newRules'] ) );

// 15. CWE-1236 CSV neutralization (OWASP full-matrix parity).
t( 'csv_neutralizes_equals', str_starts_with( LBFSG_Proof::sanitize_csv_cell( '=CMD()' ), "'" ) );
t( 'csv_neutralizes_plus_after_space', str_starts_with( LBFSG_Proof::sanitize_csv_cell( ' +1+1' ), "'" ) );
t( 'csv_neutralizes_at', str_starts_with( LBFSG_Proof::sanitize_csv_cell( '@SUM(1,1)' ), "'" ) );
t( 'csv_neutralizes_minus', str_starts_with( LBFSG_Proof::sanitize_csv_cell( '-2+3' ), "'" ) );
t( 'csv_neutralizes_pipe', str_starts_with( LBFSG_Proof::sanitize_csv_cell( '|calc' ), "'" ) );
t( 'csv_neutralizes_tab', str_starts_with( LBFSG_Proof::sanitize_csv_cell( "\t=1+1" ), "'" ) );
t( 'csv_neutralizes_bom_nbsp', str_starts_with( LBFSG_Proof::sanitize_csv_cell( "\xEF\xBB\xBF=1+1" ), "'" ) && str_starts_with( LBFSG_Proof::sanitize_csv_cell( "\xC2\xA0=1+1" ), "'" ) );
t( 'csv_neutralizes_multiline_dde', str_contains( LBFSG_Proof::sanitize_csv_cell( "ok\n=CMD()" ), "\n'=CMD()" ) );
t( 'csv_neutralizes_leading_newline', str_starts_with( LBFSG_Proof::sanitize_csv_cell( "\n=1+1" ), "'" ) );

// 15b. Security & Gutenberg hardening regression tests (RED -> GREEN).
// P1-1: Gutenberg editor.asset.php exists and declares required wp dependencies.
$editor_asset_path = ABSPATH . 'blocks/statement/editor.asset.php';
$editor_asset      = file_exists( $editor_asset_path ) ? require $editor_asset_path : null;
t( 'block_editor_asset_declares_deps', is_array( $editor_asset ) && in_array( 'wp-blocks', $editor_asset['dependencies'] ?? array(), true ) && in_array( 'wp-block-editor', $editor_asset['dependencies'] ?? array(), true ) );

// P1-2: generate_site_keypair() refuses silent overwrite without explicit force_rotate=true.
unset( $GLOBALS['__lbfsg_options'][ LBFSG_Proof::OPTION_KEYS ] );
$kp_first = LBFSG_Proof::generate_site_keypair();
t( 'keypair_initial_create_succeeds', is_array( $kp_first ) && ! empty( $kp_first['kid'] ) );
$kp_replay = LBFSG_Proof::generate_site_keypair();
t( 'keypair_replay_fails_closed', is_wp_error( $kp_replay ) && $kp_replay->get_error_code() === 'lbfsg_keypair_exists' );
$kp_after_replay = LBFSG_Proof::public_key_info();
t( 'keypair_original_preserved_on_replay', $kp_after_replay['kid'] === $kp_first['kid'] );
$kp_rotated = LBFSG_Proof::generate_site_keypair( true );
t( 'keypair_explicit_force_rotate_succeeds', is_array( $kp_rotated ) && $kp_rotated['kid'] !== $kp_first['kid'] );

// P1-4 + P2: verify_resolved_ips_safe() fails closed on DNS error/empty + blocks HTTPS->HTTP downgrade on custom ports.
t( 'ssrf_dns_false_fails_closed', is_wp_error( LBFSG_Scanner::verify_resolved_ips_safe( 'https://shop.example.de/', static fn( string $h ) => false ) ) );
t( 'ssrf_dns_empty_fails_closed', is_wp_error( LBFSG_Scanner::verify_resolved_ips_safe( 'https://shop.example.de/', static fn( string $h ) => array() ) ) );
t( 'ssrf_dns_private_ip_blocked', is_wp_error( LBFSG_Scanner::verify_resolved_ips_safe( 'https://shop.example.de/', static fn( string $h ) => array( array( 'ip' => '10.0.0.5' ) ) ) ) );
t( 'ssrf_dns_public_ip_allowed', LBFSG_Scanner::verify_resolved_ips_safe( 'https://shop.example.de/', static fn( string $h ) => array( array( 'ip' => '93.184.216.34' ) ) ) === true );
t( 'ssrf_blocks_https_to_http_downgrade_nondefault_port', is_wp_error( LBFSG_Scanner::validate_scan_url( 'http://shop.example.de:8443/', 'https://shop.example.de:8443/' ) ) );

// P1-6 + P2: Nested DOCTYPE internal subset + unclosed DOCTYPE error + :focus box-shadow order fix.
$nested_dt_html = '<!DOCTYPE html [ <!ENTITY test "a>b[c]"> <!ELEMENT foo (bar)> ]><html lang="de"><head><title>Nested</title></head><body><a href="#main">Zum Inhalt</a><main id="main"><h1>Ok</h1><p>Valid body content text for static evaluation without triggering client rendered shell detector heuristics.</p></main><footer><a href="/barrierefreiheit/">Barrierefreiheit</a> <a href="/impressum/">Impressum</a></footer></body></html>';
$nested_rep     = LBFSG_Scanner::audit_html( $nested_dt_html, 'https://shop.example.de/' );
t( 'nested_doctype_sanitized_cleanly', $nested_rep['accessibilityScore'] === 100 && ! isset( $nested_rep['error'] ), 'status=' . ( $nested_rep['bfsgComplianceStatus'] ?? '' ) );
$unclosed_dt_rep = LBFSG_Scanner::audit_html( '<!DOCTYPE html [ <!ENTITY broken "x"', 'https://shop.example.de/' );
t( 'malformed_doctype_returns_scan_error', ( $unclosed_dt_rep['bfsgComplianceStatus'] ?? '' ) === 'SCAN_ERROR' && ! empty( $unclosed_dt_rep['error'] ) );

$focus_before_html = '<html lang="de"><head><title>Focus</title><style>a:focus { box-shadow: 0 0 0 3px #0b57d0; outline: none; }</style></head><body><a href="#main">Zum Inhalt</a><main id="main"><h1>Focus OK</h1><p>Sufficient readable text content block for the static accessibility scanner to avoid shell classification.</p></main><footer><a href="/barrierefreiheit/">Barrierefreiheit</a> <a href="/impressum/">Impressum</a></footer></body></html>';
$focus_before_rep  = LBFSG_Scanner::audit_html( $focus_before_html, 'https://shop.example.de/' );
t( 'focus_box_shadow_before_outline_none_passes', ! has_rule( $focus_before_rep, 'inline-focus-outline-none' ) );
$focus_none_html = str_replace( 'box-shadow: 0 0 0 3px #0b57d0;', 'box-shadow: none;', $focus_before_html );
$focus_none_rep  = LBFSG_Scanner::audit_html( $focus_none_html, 'https://shop.example.de/' );
t( 'focus_box_shadow_none_still_flagged', has_rule( $focus_none_rep, 'inline-focus-outline-none' ) );
$focus_imp_html = str_replace( 'box-shadow: 0 0 0 3px #0b57d0; outline: none;', 'box-shadow: none !important; outline: none !important;', $focus_before_html );
$focus_imp_rep  = LBFSG_Scanner::audit_html( $focus_imp_html, 'https://shop.example.de/' );
t( 'focus_box_shadow_none_important_flagged', has_rule( $focus_imp_rep, 'inline-focus-outline-none' ) );
$inline_bs_none_html = '<html lang="de"><head><title>Inline</title></head><body><a href="#main">Zum Inhalt</a><main id="main"><h1>Inline</h1><p style="outline: none; box-shadow: none !important;">Sufficient readable text content block for the static accessibility scanner to avoid shell classification.</p></main><footer><a href="/barrierefreiheit/">Barrierefreiheit</a> <a href="/impressum/">Impressum</a></footer></body></html>';
$inline_bs_none_rep  = LBFSG_Scanner::audit_html( $inline_bs_none_html, 'https://shop.example.de/' );
t( 'inline_style_outline_none_box_shadow_none_flagged', has_rule( $inline_bs_none_rep, 'inline-focus-outline-none' ) );
$inline_bs_ok_html = str_replace( 'box-shadow: none !important;', 'box-shadow: 0 0 0 3px #0b57d0;', $inline_bs_none_html );
$inline_bs_ok_rep  = LBFSG_Scanner::audit_html( $inline_bs_ok_html, 'https://shop.example.de/' );
t( 'inline_style_outline_none_visible_box_shadow_passes', ! has_rule( $inline_bs_ok_rep, 'inline-focus-outline-none' ) );
$inline_bs_zero_html = str_replace( 'box-shadow: none !important;', 'box-shadow: 0 0 0 0 #000;', $inline_bs_none_html );
$inline_bs_zero_rep  = LBFSG_Scanner::audit_html( $inline_bs_zero_html, 'https://shop.example.de/' );
t( 'inline_style_outline_none_zero_box_shadow_flagged', has_rule( $inline_bs_zero_rep, 'inline-focus-outline-none' ) );

// 16. Uninstall removes only lbfsg_* options and keeps unrelated data intact.
$GLOBALS['__lbfsg_options']['lbfsg_settings']   = array( 'a' => 1 );
$GLOBALS['__lbfsg_options']['lbfsg_snapshots']  = array( $snap1 );
$GLOBALS['__lbfsg_options']['unrelated_option'] = 'keep_me';
require ABSPATH . 'uninstall.php';
t( 'uninstall_removes_lbfsg_options', ! isset( $GLOBALS['__lbfsg_options']['lbfsg_settings'] ) && ! isset( $GLOBALS['__lbfsg_options']['lbfsg_snapshots'] ) );
t( 'uninstall_keeps_unrelated_option', ( $GLOBALS['__lbfsg_options']['unrelated_option'] ?? '' ) === 'keep_me' );

echo "\nSUMMARY: {$pass} passed, {$fail} failed.\n";
exit( $fail > 0 ? 1 : 0 );
