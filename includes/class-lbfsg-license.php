<?php
/**
 * Offline Ed25519 signed license key verification (`LBFSG1`).
 *
 * WordPress.org compliance:
 * - Zero mandatory phone-home or bundled telemetry SDK in the free WordPress.org build.
 * - Free core stays genuinely useful forever (no crippleware, no nag popups).
 * - Pro verification fails closed: missing, empty, tampered, expired, or wrong-domain
 *   license keys always resolve to `free`.
 *
 * Plans (transparent annual EUR final prices pursuant to § 19 UStG — zero auto-renewal,
 * instant offline Ed25519 `LBFSG1` key via https://liebreichsoftware.com/de/woocommerce-wordpress-bfsg/):
 * - Free Core (0 €/Jahr): On-demand 36-rule scan + WooCommerce check + DE/EN/FR statement + CSV + 5 snapshots
 * - Site Pro (149 €/Jahr): Scheduled WP-Cron drift alerts + 100 signed snapshots + up to 15 pages/scan
 * - Agency 10-Site (399 €/Jahr): Site Pro + White-Label A4 Client Report + up to 25 pages/scan across 10 sites
 * - Agency 50-Site (899 €/Jahr): Agency 10 + 50 sites + bulk agency compliance export
 *
 * @package LiebreichBfsgProof
 */

defined( 'ABSPATH' ) || exit;

/**
 * Class LBFSG_License
 */
final class LBFSG_License {

	public const OPTION_KEY             = 'lbfsg_license_key';
	public const OPTION_STATE           = 'lbfsg_license_state';
	public const LICENSE_DOMAIN_TAG     = 'liebreich-wp-license-v1';
	public const DEFAULT_PUBLIC_KEY_HEX = '617a039230d0fcbd99c468b7c9c2f96d2ca49befd45d98aceeebab697e0fe67f';

	/**
	 * Plan definitions (transparent annual EUR final prices pursuant to § 19 UStG).
	 *
	 * @return array<string, array{label:string, price_yearly:string, price_monthly_equiv:string, sites:int, max_snapshots:int, max_pages:int, features:array<int,string>}>
	 */
	public static function plans(): array {
		return array(
			'free'      => array(
				'label'               => 'Free Core',
				'price_yearly'        => '0 €/Jahr',
				'price_monthly_equiv' => '0 €/Mo',
				'sites'               => 1,
				'max_snapshots'       => 5,
				'max_pages'           => 4,
				'features'            => array( 'on_demand_scan', 'statement_generator', 'csv_export', 'a4_report_standard' ),
			),
			'site_pro'  => array(
				'label'               => 'Site Pro',
				'price_yearly'        => '149 €/Jahr',
				'price_monthly_equiv' => '12,42 €/Mo',
				'sites'               => 1,
				'max_snapshots'       => 100,
				'max_pages'           => 15,
				'features'            => array( 'on_demand_scan', 'statement_generator', 'csv_export', 'a4_report_standard', 'cron_drift_alerts', 'ed25519_full_ring', 'multi_page_crawl' ),
			),
			'agency_10' => array(
				'label'               => 'Agency 10-Site',
				'price_yearly'        => '399 €/Jahr',
				'price_monthly_equiv' => '33,25 €/Mo',
				'sites'               => 10,
				'max_snapshots'       => 100,
				'max_pages'           => 25,
				'features'            => array( 'on_demand_scan', 'statement_generator', 'csv_export', 'a4_report_standard', 'cron_drift_alerts', 'ed25519_full_ring', 'multi_page_crawl', 'white_label_a4' ),
			),
			'agency_50' => array(
				'label'               => 'Agency 50-Site',
				'price_yearly'        => '899 €/Jahr',
				'price_monthly_equiv' => '74,92 €/Mo',
				'sites'               => 50,
				'max_snapshots'       => 100,
				'max_pages'           => 25,
				'features'            => array( 'on_demand_scan', 'statement_generator', 'csv_export', 'a4_report_standard', 'cron_drift_alerts', 'ed25519_full_ring', 'multi_page_crawl', 'white_label_a4', 'bulk_agency_export' ),
			),
		);
	}

	/**
	 * Public Ed25519 verification key in hex (64 hex chars = 32 raw bytes).
	 * Defaults to the official Liebreich Software production verification key
	 * (published at https://liebreichsoftware.com/api/v1/pro-license/pubkey — zero secret)
	 * so paid LBFSG1 keys activate out of the box without editing wp-config.php.
	 * Override via `LBFSG_LICENSE_PUBLIC_KEY_HEX` in wp-config.php or filter `lbfsg_license_public_key_hex`.
	 * Returns empty string if an override is malformed so verification still fails closed.
	 *
	 * @return string
	 */
	public static function get_public_key_hex(): string {
		$hex = defined( 'LBFSG_LICENSE_PUBLIC_KEY_HEX' ) ? (string) LBFSG_LICENSE_PUBLIC_KEY_HEX : self::DEFAULT_PUBLIC_KEY_HEX;
		if ( function_exists( 'apply_filters' ) ) {
			$hex = (string) apply_filters( 'lbfsg_license_public_key_hex', $hex );
		}
		$hex = strtolower( trim( $hex ) );
		return ( 1 === preg_match( '/^[0-9a-f]{64}$/', $hex ) ) ? $hex : '';
	}

	/**
	 * Verify an offline Ed25519-signed license key formatted as:
	 * `LBFSG1.<base64url(payload_json)>.<base64url(ed25519_sig)>`
	 *
	 * Signature input is UTF-8: `liebreich-wp-license-v1\n<payload_json_exact>`.
	 *
	 * @param string      $license_key Raw key string.
	 * @param string|null $pub_hex     Optional 64-char hex Ed25519 public key override.
	 * @param string|null $site_host   Optional expected host override.
	 * @param int|null    $now_ts      Optional UNIX timestamp for deterministic testing.
	 * @return array{valid:bool, plan:string, reason:string, payload:array<string,mixed>|null}
	 */
	public static function verify_offline_key(
		string $license_key,
		?string $pub_hex = null,
		?string $site_host = null,
		?int $now_ts = null
	): array {
		$key = trim( $license_key );
		if ( '' === $key ) {
			return array(
				'valid'   => false,
				'plan'    => 'free',
				'reason'  => 'empty_key',
				'payload' => null,
			);
		}

		$resolved_pub = null !== $pub_hex ? strtolower( trim( $pub_hex ) ) : self::get_public_key_hex();
		if ( 1 !== preg_match( '/^[0-9a-f]{64}$/', $resolved_pub ) ) {
			return array(
				'valid'   => false,
				'plan'    => 'free',
				'reason'  => 'public_key_not_configured',
				'payload' => null,
			);
		}

		if ( ! function_exists( 'sodium_crypto_sign_verify_detached' ) ) {
			return array(
				'valid'   => false,
				'plan'    => 'free',
				'reason'  => 'sodium_unavailable',
				'payload' => null,
			);
		}

		$parts = explode( '.', $key );
		if ( 3 !== count( $parts ) || 'LBFSG1' !== $parts[0] ) {
			return array(
				'valid'   => false,
				'plan'    => 'free',
				'reason'  => 'invalid_format',
				'payload' => null,
			);
		}

		$payload_raw = self::base64url_decode( $parts[1] );
		$sig_raw     = self::base64url_decode( $parts[2] );
		$pub_raw     = hex2bin( $resolved_pub );

		if ( false === $payload_raw || false === $sig_raw || false === $pub_raw ) {
			return array(
				'valid'   => false,
				'plan'    => 'free',
				'reason'  => 'invalid_encoding',
				'payload' => null,
			);
		}

		if ( 64 !== strlen( $sig_raw ) || 32 !== strlen( $pub_raw ) ) {
			return array(
				'valid'   => false,
				'plan'    => 'free',
				'reason'  => 'invalid_key_or_sig_length',
				'payload' => null,
			);
		}

		$signing_input = self::LICENSE_DOMAIN_TAG . "\n" . $payload_raw;
		try {
			$ok = sodium_crypto_sign_verify_detached( $sig_raw, $signing_input, $pub_raw );
		} catch ( Throwable $e ) {
			$ok = false;
		}
		if ( ! $ok ) {
			return array(
				'valid'   => false,
				'plan'    => 'free',
				'reason'  => 'signature_mismatch',
				'payload' => null,
			);
		}

		$payload = json_decode( $payload_raw, true );
		if ( ! is_array( $payload ) ) {
			return array(
				'valid'   => false,
				'plan'    => 'free',
				'reason'  => 'invalid_payload_json',
				'payload' => null,
			);
		}

		$plan  = (string) ( $payload['plan'] ?? '' );
		$plans = self::plans();
		if ( ! isset( $plans[ $plan ] ) || 'free' === $plan ) {
			return array(
				'valid'   => false,
				'plan'    => 'free',
				'reason'  => 'unknown_plan',
				'payload' => null,
			);
		}

		$now = $now_ts ?? time();
		if ( ! isset( $payload['exp'] ) || ! is_numeric( $payload['exp'] ) || (int) $payload['exp'] <= $now ) {
			return array(
				'valid'   => false,
				'plan'    => 'free',
				'reason'  => 'expired',
				'payload' => $payload,
			);
		}

		// Optional domain binding (mandatory for single-site plans, list or wildcard for agencies).
		$current_host = null !== $site_host
			? strtolower( trim( $site_host ) )
			: strtolower( (string) wp_parse_url( home_url( '/' ), PHP_URL_HOST ) );
		$bound_hosts  = $payload['hosts'] ?? ( isset( $payload['host'] ) ? array( $payload['host'] ) : array() );
		if ( ! is_array( $bound_hosts ) || empty( $bound_hosts ) ) {
			return array(
				'valid'   => false,
				'plan'    => 'free',
				'reason'  => 'missing_host_binding',
				'payload' => $payload,
			);
		}
		$host_ok = false;
		foreach ( $bound_hosts as $allowed ) {
			$allowed_norm = strtolower( trim( (string) $allowed ) );
			if ( '' !== $allowed_norm && $allowed_norm === $current_host ) {
				$host_ok = true;
				break;
			}
		}
		if ( ! $host_ok ) {
			return array(
				'valid'   => false,
				'plan'    => 'free',
				'reason'  => 'host_mismatch',
				'payload' => $payload,
			);
		}

		return array(
			'valid'   => true,
			'plan'    => $plan,
			'reason'  => 'ok',
			'payload' => $payload,
		);
	}

	/**
	 * Return the active entitlement state (fails closed to `free`).
	 *
	 * @return array{active:bool, plan:string, source:string, reason:string, max_snapshots:int, max_pages:int, features:array<int,string>}
	 */
	public static function status(): array {
		$plans      = self::plans();
		$stored_key = function_exists( 'get_option' ) ? (string) get_option( self::OPTION_KEY, '' ) : '';
		if ( '' !== $stored_key ) {
			$res = self::verify_offline_key( $stored_key );
			if ( $res['valid'] && isset( $plans[ $res['plan'] ] ) ) {
				$meta = $plans[ $res['plan'] ];
				return array(
					'active'        => true,
					'plan'          => $res['plan'],
					'source'        => 'ed25519_offline',
					'reason'        => 'ok',
					'max_snapshots' => $meta['max_snapshots'],
					'max_pages'     => $meta['max_pages'],
					'features'      => $meta['features'],
				);
			}
			$free = $plans['free'];
			return array(
				'active'        => false,
				'plan'          => 'free',
				'source'        => 'none',
				'reason'        => $res['reason'],
				'max_snapshots' => $free['max_snapshots'],
				'max_pages'     => $free['max_pages'],
				'features'      => $free['features'],
			);
		}

		$free = $plans['free'];
		return array(
			'active'        => false,
			'plan'          => 'free',
			'source'        => 'none',
			'reason'        => 'no_license',
			'max_snapshots' => $free['max_snapshots'],
			'max_pages'     => $free['max_pages'],
			'features'      => $free['features'],
		);
	}

	/**
	 * Check whether a named capability/feature is entitled on the active plan.
	 *
	 * @param string $feature Feature slug.
	 * @return bool
	 */
	public static function has_feature( string $feature ): bool {
		$st = self::status();
		return in_array( $feature, $st['features'], true );
	}

	/**
	 * Save and validate a license key (rejects invalid keys cleanly without elevating privileges).
	 *
	 * @param string $raw_key Submitted key.
	 * @return array{saved:bool, status:array<string,mixed>, reason:string}
	 */
	public static function activate_key( string $raw_key ): array {
		$key = sanitize_text_field( trim( $raw_key ) );
		if ( '' === $key ) {
			delete_option( self::OPTION_KEY );
			delete_option( self::OPTION_STATE );
			return array(
				'saved'  => true,
				'status' => self::status(),
				'reason' => 'cleared',
			);
		}

		$verify = self::verify_offline_key( $key );
		if ( ! $verify['valid'] ) {
			return array(
				'saved'  => false,
				'status' => self::status(),
				'reason' => $verify['reason'],
			);
		}

		update_option( self::OPTION_KEY, $key, false );
		update_option(
			self::OPTION_STATE,
			array(
				'plan'       => $verify['plan'],
				'checked_at' => gmdate( 'Y-m-d\TH:i:s\Z' ),
			),
			false
		);

		return array(
			'saved'  => true,
			'status' => self::status(),
			'reason' => 'ok',
		);
	}

	/**
	 * RFC 4648 base64url decode.
	 *
	 * @param string $input Base64url string.
	 * @return string|false
	 */
	public static function base64url_decode( string $input ): string|false {
		if ( '' === $input || 1 !== preg_match( '/^[A-Za-z0-9\-_]+=*$/', $input ) ) {
			return false;
		}
		$pad = ( 4 - ( strlen( $input ) % 4 ) ) % 4;
		return base64_decode( strtr( $input, '-_', '+/' ) . str_repeat( '=', $pad ), true );
	}

	/**
	 * RFC 4648 base64url encode (unpadded).
	 *
	 * @param string $raw Raw bytes.
	 * @return string
	 */
	public static function base64url_encode( string $raw ): string {
		return rtrim( strtr( base64_encode( $raw ), '+/', '-_' ), '=' );
	}
}
