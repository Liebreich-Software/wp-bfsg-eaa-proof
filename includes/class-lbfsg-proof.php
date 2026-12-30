<?php
/**
 * Tamper-evident SHA-256 hash-chained audit ring buffer (<= 100 snapshots),
 * optional Ed25519 detached signing (`liebreich-attestation-v1`),
 * CWE-1236-safe CSV exporter, and A4 client report helper.
 *
 * @package LiebreichBfsgProof
 */

defined( 'ABSPATH' ) || exit;

/**
 * Class LBFSG_Proof
 */
final class LBFSG_Proof {

	public const OPTION_SNAPSHOTS    = 'lbfsg_snapshots';
	public const OPTION_LATEST       = 'lbfsg_latest_scan';
	public const OPTION_KEYS         = 'lbfsg_proof_signing_keys';
	public const MAX_RING_SIZE       = 100;
	public const FREE_RING_SIZE      = 5;
	public const GENESIS_PREV_HASH   = '0000000000000000000000000000000000000000000000000000000000000000';
	public const ATTESTATION_DOMAIN  = 'liebreich-attestation-v1';

	/**
	 * Recursively sort associative array keys lexicographically for canonical JSON.
	 *
	 * @param mixed $value Arbitrary JSON-serializable value.
	 * @return mixed
	 */
	public static function canonicalize_value( mixed $value ): mixed {
		if ( is_array( $value ) ) {
			if ( array_is_list( $value ) ) {
				return array_map( array( self::class, 'canonicalize_value' ), $value );
			}
			$out = array();
			foreach ( $value as $k => $v ) {
				$out[ (string) $k ] = self::canonicalize_value( $v );
			}
			ksort( $out, SORT_STRING );
			return $out;
		}
		return $value;
	}

	/**
	 * Serialize payload canonically (sorted keys, compact UTF-8, unescaped slashes/unicode).
	 * Strips top-level `proof` and `cached` to match `liebreich-web-api/attestation.py`.
	 *
	 * @param array<string, mixed> $payload Raw payload array.
	 * @return string Canonical JSON bytes.
	 */
	public static function canonical_json( array $payload ): string {
		unset( $payload['proof'], $payload['cached'] );
		$normalized = self::canonicalize_value( $payload );
		$encoded    = wp_json_encode( $normalized, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
		return is_string( $encoded ) ? $encoded : '{}';
	}

	/**
	 * Compute lowercase SHA-256 hex digest of canonical payload JSON.
	 *
	 * @param array<string, mixed> $payload Snapshot payload.
	 * @return string
	 */
	public static function payload_sha256( array $payload ): string {
		return hash( 'sha256', self::canonical_json( $payload ) );
	}

	/**
	 * Derive a deterministic key ID matching `lb-ed25519-<16hex>`.
	 *
	 * @param string $public_key_raw 32-byte raw Ed25519 public key.
	 * @return string
	 */
	public static function derive_kid( string $public_key_raw ): string {
		$jwk = wp_json_encode(
			array(
				'crv' => 'Ed25519',
				'kty' => 'OKP',
				'x'   => LBFSG_License::base64url_encode( $public_key_raw ),
			),
			JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE
		);
		return 'lb-ed25519-' . substr( hash( 'sha256', is_string( $jwk ) ? $jwk : '' ), 0, 16 );
	}

	/**
	 * Load configured Ed25519 signing keypair (prefers `LBFSG_SIGNING_SECRET_KEY_B64` constant;
	 * falls back to optional local option only if explicitly initialized).
	 * Private key is NEVER exposed via REST, admin UI, CSV, or A4 reports.
	 *
	 * @return array{kid:string, public_raw:string, secret_raw:string, source:string}|null
	 */
	public static function get_signing_keypair(): ?array {
		if ( ! function_exists( 'sodium_crypto_sign_detached' ) ) {
			return null;
		}
		if ( defined( 'LBFSG_SIGNING_SECRET_KEY_B64' ) && is_string( LBFSG_SIGNING_SECRET_KEY_B64 ) && '' !== LBFSG_SIGNING_SECRET_KEY_B64 ) {
			$secret = base64_decode( LBFSG_SIGNING_SECRET_KEY_B64, true );
			if ( is_string( $secret ) && 64 === strlen( $secret ) ) {
				$pub = sodium_crypto_sign_publickey_from_secretkey( $secret );
				return array(
					'kid'        => self::derive_kid( $pub ),
					'public_raw' => $pub,
					'secret_raw' => $secret,
					'source'     => 'wp_config_constant',
				);
			}
			if ( is_string( $secret ) && 32 === strlen( $secret ) ) {
				$kp  = sodium_crypto_sign_seed_keypair( $secret );
				$sec = sodium_crypto_sign_secretkey( $kp );
				$pub = sodium_crypto_sign_publickey( $kp );
				return array(
					'kid'        => self::derive_kid( $pub ),
					'public_raw' => $pub,
					'secret_raw' => $sec,
					'source'     => 'wp_config_seed',
				);
			}
		}

		if ( function_exists( 'get_option' ) ) {
			$stored = get_option( self::OPTION_KEYS, null );
			if ( is_array( $stored ) && ! empty( $stored['secret_b64'] ) && ! empty( $stored['public_b64'] ) ) {
				$sec = base64_decode( (string) $stored['secret_b64'], true );
				$pub = base64_decode( (string) $stored['public_b64'], true );
				if ( is_string( $sec ) && 64 === strlen( $sec ) && is_string( $pub ) && 32 === strlen( $pub ) ) {
					return array(
						'kid'        => self::derive_kid( $pub ),
						'public_raw' => $pub,
						'secret_raw' => $sec,
						'source'     => 'site_keypair',
					);
				}
			}
		}
		return null;
	}

	/**
	 * Optionally initialize a per-site Ed25519 keypair in `wp_options` (`autoload = false`).
	 * Fails closed if a signing keypair already exists unless `$force_rotate === true` is
	 * explicitly passed (never silently destroys active signing keys on replayed POSTs).
	 *
	 * @param bool $force_rotate Explicit confirmation to replace an existing DB-stored keypair.
	 * @return array{kid:string, public_b64u:string}|WP_Error|null
	 */
	public static function generate_site_keypair( bool $force_rotate = false ): array|WP_Error|null {
		$existing = self::get_signing_keypair();
		if ( null !== $existing ) {
			if ( in_array( $existing['source'], array( 'wp_config_constant', 'wp_config_seed' ), true ) ) {
				return new WP_Error(
					'lbfsg_keypair_managed_by_constant',
					__( 'Signing keypair is managed via LBFSG_SIGNING_SECRET_KEY_B64 in wp-config.php and cannot be overwritten.', 'liebreich-bfsg-proof' )
				);
			}
			if ( ! $force_rotate ) {
				return new WP_Error(
					'lbfsg_keypair_exists',
					__( 'An Ed25519 signing keypair already exists. Refusing silent overwrite; explicit key rotation confirmation is required.', 'liebreich-bfsg-proof' )
				);
			}
		}
		if ( ! function_exists( 'sodium_crypto_sign_keypair' ) ) {
			return null;
		}
		$kp  = sodium_crypto_sign_keypair();
		$sec = sodium_crypto_sign_secretkey( $kp );
		$pub = sodium_crypto_sign_publickey( $kp );
		$kid = self::derive_kid( $pub );
		if ( function_exists( 'update_option' ) ) {
			update_option(
				self::OPTION_KEYS,
				array(
					'kid'        => $kid,
					'public_b64' => base64_encode( $pub ),
					'secret_b64' => base64_encode( $sec ),
					'created_at' => gmdate( 'Y-m-d\TH:i:s\Z' ),
				),
				false
			);
		}
		return array(
			'kid'         => $kid,
			'public_b64u' => LBFSG_License::base64url_encode( $pub ),
		);
	}

	/**
	 * Return public-only verification metadata (safe for UI/API/reports).
	 *
	 * @return array{configured:bool, alg:string, kid:string|null, publicJwk:array<string,string>|null, source:string}
	 */
	public static function public_key_info(): array {
		$kp = self::get_signing_keypair();
		if ( null === $kp ) {
			return array(
				'configured' => false,
				'alg'        => 'SHA-256-CHAIN-ONLY',
				'kid'        => null,
				'publicJwk'  => null,
				'source'     => 'none',
			);
		}
		return array(
			'configured' => true,
			'alg'        => 'Ed25519',
			'kid'        => $kp['kid'],
			'publicJwk'  => array(
				'kty' => 'OKP',
				'crv' => 'Ed25519',
				'use' => 'sig',
				'alg' => 'EdDSA',
				'kid' => $kp['kid'],
				'x'   => LBFSG_License::base64url_encode( $kp['public_raw'] ),
			),
			'source'     => $kp['source'],
		);
	}

	/**
	 * Create a signed, hash-chained snapshot record (pure function for easy testing).
	 *
	 * @param array<string, mixed>      $scan       Audit scan summary.
	 * @param string                    $prev_hash  Previous entryHash (or GENESIS_PREV_HASH).
	 * @param int                       $seq        Monotonic snapshot sequence number.
	 * @param array<string, mixed>|null $keypair    Optional Ed25519 keypair.
	 * @param string                    $trigger    manual | cron_weekly | post_update.
	 * @return array<string, mixed>
	 */
	public static function build_snapshot(
		array $scan,
		string $prev_hash,
		int $seq,
		?array $keypair = null,
		string $trigger = 'manual'
	): array {
		$issued_at = gmdate( 'Y-m-d\TH:i:s\Z' );
		$payload   = array(
			'seq'                       => $seq,
			'trigger'                   => $trigger,
			'issuedAt'                  => $issued_at,
			'siteUrl'                   => (string) ( $scan['siteUrl'] ?? '' ),
			'pagesScanned'              => (int) ( $scan['pagesScanned'] ?? 0 ),
			'accessibilityScore'        => (int) ( $scan['accessibilityScore'] ?? 0 ),
			'grade'                     => (string) ( $scan['grade'] ?? '–' ),
			'bfsgComplianceStatus'      => (string) ( $scan['bfsgComplianceStatus'] ?? 'NO_PAGES_SCANNED' ),
			'findingCount'              => (int) ( $scan['findingCount'] ?? 0 ),
			'criticalCount'             => (int) ( $scan['criticalCount'] ?? 0 ),
			'seriousCount'              => (int) ( $scan['seriousCount'] ?? 0 ),
			'moderateCount'             => (int) ( $scan['moderateCount'] ?? 0 ),
			'minorCount'                => (int) ( $scan['minorCount'] ?? 0 ),
			'ruleIds'                   => array_values( $scan['ruleIds'] ?? array() ),
			'hasAccessibilityStatement' => (bool) ( $scan['hasAccessibilityStatement'] ?? false ),
			'woocommerceReadiness'      => (string) ( $scan['woocommerceReadiness'] ?? 'NOT_DETECTED' ),
			'overlayDetected'           => (bool) ( $scan['overlayDetected'] ?? false ),
			'prevHash'                  => $prev_hash,
		);

		$payload_hash = self::payload_sha256( $payload );
		$entry_hash   = hash( 'sha256', $prev_hash . '|' . $payload_hash );
		$proof        = array(
			'spec'          => self::ATTESTATION_DOMAIN,
			'payloadSha256' => $payload_hash,
			'prevHash'      => $prev_hash,
			'entryHash'     => $entry_hash,
			'alg'           => 'SHA-256',
			'kid'           => null,
			'signatureB64u' => null,
			'issuedAt'      => $issued_at,
		);

		if ( is_array( $keypair ) && isset( $keypair['secret_raw'], $keypair['kid'] ) && function_exists( 'sodium_crypto_sign_detached' ) ) {
			$sign_input             = self::ATTESTATION_DOMAIN . "\n" . $keypair['kid'] . "\n" . $issued_at . "\n" . $payload_hash;
			$sig                    = sodium_crypto_sign_detached( $sign_input, (string) $keypair['secret_raw'] );
			$proof['alg']           = 'Ed25519';
			$proof['kid']           = (string) $keypair['kid'];
			$proof['signatureB64u'] = LBFSG_License::base64url_encode( $sig );
		}

		$payload['proof'] = $proof;
		return $payload;
	}

	/**
	 * Append a new snapshot to the capped ring buffer (`<= 100` Pro / `<= 5` Free).
	 *
	 * @param array<string, mixed> $scan    Scan payload.
	 * @param string               $trigger Trigger source.
	 * @return array<string, mixed> Newly appended snapshot.
	 */
	public static function append_snapshot( array $scan, string $trigger = 'manual' ): array {
		$snapshots = self::get_snapshots();
		$prev_hash = self::GENESIS_PREV_HASH;
		$seq       = 1;

		if ( ! empty( $snapshots ) ) {
			$last      = $snapshots[ count( $snapshots ) - 1 ];
			$prev_hash = (string) ( $last['proof']['entryHash'] ?? self::GENESIS_PREV_HASH );
			$seq       = (int) ( $last['seq'] ?? count( $snapshots ) ) + 1;
		}

		$keypair  = LBFSG_License::has_feature( 'ed25519_full_ring' ) ? self::get_signing_keypair() : null;
		$snapshot = self::build_snapshot( $scan, $prev_hash, $seq, $keypair, $trigger );
		$cap      = LBFSG_License::status()['max_snapshots'];

		$snapshots[] = $snapshot;
		if ( count( $snapshots ) > $cap ) {
			$snapshots = array_slice( $snapshots, -$cap );
		}

		if ( function_exists( 'update_option' ) ) {
			update_option( self::OPTION_SNAPSHOTS, array_values( $snapshots ), false );
			update_option( self::OPTION_LATEST, $scan, false );
		}

		return $snapshot;
	}

	/**
	 * Retrieve stored snapshots oldest-first.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	public static function get_snapshots(): array {
		if ( ! function_exists( 'get_option' ) ) {
			return array();
		}
		$raw = get_option( self::OPTION_SNAPSHOTS, array() );
		return is_array( $raw ) ? array_values( $raw ) : array();
	}

	/**
	 * Verify integrity of an entire snapshot hash chain (and Ed25519 signatures when present).
	 * Supports ring buffers whose oldest entry has a non-genesis `prevHash` from eviction.
	 *
	 * @param array<int, array<string, mixed>> $snapshots       Oldest-first snapshots.
	 * @param string|null                      $public_key_raw  Optional raw 32-byte Ed25519 public key.
	 * @return array{valid:bool, checked:int, signaturesVerified:int, brokenAtSeq:int|null, reason:string}
	 */
	public static function verify_chain( array $snapshots, ?string $public_key_raw = null ): array {
		if ( empty( $snapshots ) ) {
			return array(
				'valid'              => true,
				'checked'            => 0,
				'signaturesVerified' => 0,
				'brokenAtSeq'        => null,
				'reason'             => 'empty_chain',
			);
		}

		$resolved_pub = $public_key_raw;
		if ( null === $resolved_pub ) {
			$kp           = self::get_signing_keypair();
			$resolved_pub = $kp['public_raw'] ?? null;
		}

		$expected_prev = null;
		$sigs_verified = 0;

		foreach ( $snapshots as $idx => $entry ) {
			if ( ! is_array( $entry ) || ! isset( $entry['proof'] ) || ! is_array( $entry['proof'] ) ) {
				return array(
					'valid'              => false,
					'checked'            => $idx,
					'signaturesVerified' => $sigs_verified,
					'brokenAtSeq'        => (int) ( $entry['seq'] ?? ( $idx + 1 ) ),
					'reason'             => 'missing_proof_block',
				);
			}

			$proof = $entry['proof'];
			$seq   = (int) ( $entry['seq'] ?? ( $idx + 1 ) );
			$prev  = (string) ( $entry['prevHash'] ?? '' );

			if ( null !== $expected_prev && $prev !== $expected_prev ) {
				return array(
					'valid'              => false,
					'checked'            => $idx,
					'signaturesVerified' => $sigs_verified,
					'brokenAtSeq'        => $seq,
					'reason'             => 'prev_hash_mismatch',
				);
			}

			if ( (string) ( $proof['prevHash'] ?? '' ) !== $prev ) {
				return array(
					'valid'              => false,
					'checked'            => $idx,
					'signaturesVerified' => $sigs_verified,
					'brokenAtSeq'        => $seq,
					'reason'             => 'proof_prev_hash_mismatch',
				);
			}

			$calc_payload = self::payload_sha256( $entry );
			if ( ! hash_equals( $calc_payload, (string) ( $proof['payloadSha256'] ?? '' ) ) ) {
				return array(
					'valid'              => false,
					'checked'            => $idx,
					'signaturesVerified' => $sigs_verified,
					'brokenAtSeq'        => $seq,
					'reason'             => 'payload_tampered',
				);
			}

			$calc_entry = hash( 'sha256', $prev . '|' . $calc_payload );
			if ( ! hash_equals( $calc_entry, (string) ( $proof['entryHash'] ?? '' ) ) ) {
				return array(
					'valid'              => false,
					'checked'            => $idx,
					'signaturesVerified' => $sigs_verified,
					'brokenAtSeq'        => $seq,
					'reason'             => 'entry_hash_tampered',
				);
			}

			if ( 'Ed25519' === ( $proof['alg'] ?? '' ) && ! empty( $proof['signatureB64u'] ) ) {
				if ( null === $resolved_pub || ! function_exists( 'sodium_crypto_sign_verify_detached' ) ) {
					return array(
						'valid'              => false,
						'checked'            => $idx,
						'signaturesVerified' => $sigs_verified,
						'brokenAtSeq'        => $seq,
						'reason'             => 'ed25519_key_missing_for_verification',
					);
				}
				$sig_raw = LBFSG_License::base64url_decode( (string) $proof['signatureB64u'] );
				$input   = self::ATTESTATION_DOMAIN . "\n" . (string) ( $proof['kid'] ?? '' ) . "\n" . (string) ( $proof['issuedAt'] ?? '' ) . "\n" . $calc_payload;
				if ( false === $sig_raw || 64 !== strlen( $sig_raw ) || ! sodium_crypto_sign_verify_detached( $sig_raw, $input, $resolved_pub ) ) {
					return array(
						'valid'              => false,
						'checked'            => $idx,
						'signaturesVerified' => $sigs_verified,
						'brokenAtSeq'        => $seq,
						'reason'             => 'ed25519_signature_invalid',
					);
				}
				++$sigs_verified;
			}

			$expected_prev = $calc_entry;
		}

		return array(
			'valid'              => true,
			'checked'            => count( $snapshots ),
			'signaturesVerified' => $sigs_verified,
			'brokenAtSeq'        => null,
			'reason'             => 'ok',
		);
	}

	/**
	 * Neutralize OWASP CWE-1236 spreadsheet formula-injection characters:
	 * neutralizes `=`, `+`, `-`, `@`, `|`, `\t`, `\r`, `\n`,
	 * leading ASCII control/whitespace/Unicode NBSP/BOM/zero-width marks, and multiline `\n=` DDE.
	 *
	 * @param mixed $value Raw CSV cell value.
	 * @return string Safe CSV cell text.
	 */
	public static function sanitize_csv_cell( mixed $value ): string {
		if ( null === $value ) {
			return '';
		}
		if ( is_bool( $value ) ) {
			return $value ? 'true' : 'false';
		}
		if ( is_array( $value ) ) {
			$text = implode( '; ', array_map( static fn( $v ): string => is_scalar( $v ) ? (string) $v : '', $value ) );
		} else {
			$text = (string) $value;
		}

		$triggers = array( '=', '+', '-', '@', '|', "\t", "\r", "\n" );
		// Normalize CRLF/CR to LF while preserving line boundaries for multiline DDE neutralization.
		$text = str_replace( array( "\r\n", "\r" ), "\n", $text );

		$needs_prefix = false;
		if ( '' !== $text && in_array( $text[0], $triggers, true ) ) {
			$needs_prefix = true;
		} else {
			$stripped = preg_replace( '/^[\x00-\x20\x{00A0}\x{FEFF}\x{200B}-\x{200F}\x{2028}\x{2029}]+/u', '', $text );
			if ( null === $stripped ) {
				// Fail safe if invalid UTF-8 triggers PCRE error: prefix unconditionally.
				$needs_prefix = true;
			} elseif ( '' !== $stripped && in_array( $stripped[0], $triggers, true ) ) {
				$needs_prefix = true;
			}
		}

		if ( $needs_prefix ) {
			$text = "'" . $text;
		}

		// Neutralize embedded newline followed immediately by whitespace/BOM/zero-width + formula trigger.
		$multi = preg_replace( '/\n([\x00-\x20\x{00A0}\x{FEFF}\x{200B}-\x{200F}]*[=+\-@|\t])/u', "\n'$1", $text );
		if ( null === $multi ) {
			// Fallback ASCII-only neutralization if invalid UTF-8 is present.
			$multi = preg_replace( '/\n([\x00-\x20]*[=+\-@|\t])/', "\n'$1", $text );
			if ( null === $multi ) {
				$multi = str_replace( "\n", ' ', $text );
			}
		}

		return $multi;
	}

	/**
	 * Escape a row of cells according to RFC 4180 CSV quoting.
	 *
	 * @param array<int, mixed> $cells Already raw cell values (sanitized inline for CWE-1236).
	 * @return string
	 */
	private static function csv_row( array $cells ): string {
		$escaped = array();
		foreach ( $cells as $cell ) {
			$s         = self::sanitize_csv_cell( $cell );
			$escaped[] = '"' . str_replace( '"', '""', $s ) . '"';
		}
		return implode( ',', $escaped ) . "\n";
	}

	/**
	 * Export findings + proof hash metadata to CWE-1236-safe CSV.
	 *
	 * @param array<string, mixed>      $scan     Latest scan array.
	 * @param array<string, mixed>|null $snapshot Latest proof snapshot.
	 * @return string UTF-8 CSV content.
	 */
	public static function export_findings_csv( array $scan, ?array $snapshot = null ): string {
		$headers = array(
			'auditedAt',
			'pageUrl',
			'ruleId',
			'severity',
			'wcagCriterion',
			'category',
			'message',
			'elementSnippet',
			'remediation',
			'snapshotEntryHash',
		);
		$csv       = self::csv_row( $headers );
		$entryHash = (string) ( $snapshot['proof']['entryHash'] ?? '' );
		$audited   = (string) ( $scan['auditedAt'] ?? '' );

		foreach ( (array) ( $scan['findings'] ?? array() ) as $f ) {
			if ( ! is_array( $f ) ) {
				continue;
			}
			$csv .= self::csv_row(
				array(
					$audited,
					$f['pageUrl'] ?? '',
					$f['ruleId'] ?? '',
					$f['severity'] ?? '',
					$f['wcagCriterion'] ?? '',
					$f['category'] ?? '',
					$f['message'] ?? '',
					$f['elementSnippet'] ?? '',
					$f['remediation'] ?? '',
					$entryHash,
				)
			);
		}
		return $csv;
	}
}
