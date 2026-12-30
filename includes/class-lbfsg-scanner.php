<?php
/**
 * Deterministic PHP DOMDocument/DOMXPath WCAG 2.2 AA, EU EAA, BFSG & WooCommerce auditor.
 *
 * Security invariants:
 * - Zero SSRF: strictly accepts only URLs matching `home_url()` scheme, host, and port.
 * - Cloud metadata IPs/hosts blocked unconditionally; redirects manually re-validated.
 * - XXE-safe: refuses `LIBXML_NOENT`/`LIBXML_DTDLOAD`, strips internal entity DTDs, passes
 *   `LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING`, enforces 2 MB HTML size guard.
 * - Zero external SaaS calls, zero overlay scripts, 100% local PHP execution.
 *
 * @package LiebreichBfsgProof
 */

defined( 'ABSPATH' ) || exit;

/**
 * Class LBFSG_Scanner
 */
final class LBFSG_Scanner {

	public const MAX_HTML_BYTES         = 2097152; // 2 MiB guard against memory exhaustion.
	public const MAX_FINDINGS_PER_RULE  = 50;
	public const MAX_TOTAL_FINDINGS     = 300;
	public const MAX_REDIRECTS          = 3;
	public const REQUEST_TIMEOUT        = 10;
	public const CLIENT_RENDERED_STATUS = 'CLIENT_RENDERED_LIMITED';

	/**
	 * Unconditionally blocked metadata hostnames/IPs.
	 *
	 * @var array<int, string>
	 */
	private const METADATA_HOSTS = array(
		'169.254.169.254',
		'100.100.100.200',
		'metadata.google.internal',
		'metadata.goog',
		'metadata',
		'instance-data',
		'fd00:ec2::254',
		'0.0.0.0',
	);

	/**
	 * Ambiguous link labels flagged under WCAG 2.4.4.
	 *
	 * @var array<int, string>
	 */
	private const AMBIGUOUS_LINK_TEXTS = array(
		'click here', 'here', 'more', 'read more', 'learn more', 'link', 'this', 'continue',
		'hier', 'hier klicken', 'mehr', 'mehr erfahren', 'weiterlesen', 'weiter', 'details',
		'cliquez ici', 'ici', 'en savoir plus', 'lire la suite',
	);

	/**
	 * Statement URL/text detection terms.
	 *
	 * @var array<int, string>
	 */
	private const STATEMENT_PATH_TERMS = array(
		'barrierefreiheit',
		'barrierefreiheitserklaerung',
		'barrierefreiheitserklärung',
		'accessibility',
		'accessibility-statement',
		'accessibility_statement',
		'accessibilite',
		'declaration-accessibilite',
	);

	/**
	 * Statement visible text detection terms.
	 *
	 * @var array<int, string>
	 */
	private const STATEMENT_TEXT_TERMS = array(
		'erklärung zur barrierefreiheit',
		'barrierefreiheitserklärung',
		'erklärung der barrierefreiheit',
		'accessibility statement',
		'accessibility declaration',
		'déclaration d’accessibilité',
		'declaration d\'accessibilite',
		'barrierefreiheit',
	);

	/**
	 * Feedback contact indicators.
	 *
	 * @var array<int, string>
	 */
	private const FEEDBACK_TERMS = array(
		'feedback', 'kontakt', 'contact', 'beschwerde', 'melden', 'report', 'e-mail', 'email', '@',
	);

	/**
	 * Known accessibility overlay script signatures (honest legal-risk advisory).
	 *
	 * @var array<int, string>
	 */
	private const OVERLAY_SIGNATURES = array(
		'cdn.userway.org',
		'acsbapp.com',
		'accessibe.com',
		'audioeye.com',
		'equalweb.com',
		'accessi-way',
		'accessiway',
		'userway-accessibility-widget',
		'accessibility-onetap',
		'pojo-accessibility',
		'ally-widget',
		'eye-able.com',
		'eyeable',
	);

	/**
	 * Validate that a candidate URL is safe to fetch and strictly belongs to `home_url()`.
	 *
	 * @param string      $raw_url Candidate URL or site-relative path.
	 * @param string|null $home    Optional home URL override (used in isolated unit tests).
	 * @return string|WP_Error Normalized safe URL or WP_Error.
	 */
	public static function validate_scan_url( string $raw_url, ?string $home = null ): string|WP_Error {
		$trimmed = trim( $raw_url );
		if ( '' === $trimmed ) {
			return new WP_Error( 'lbfsg_invalid_url', __( 'Scan URL must not be empty.', 'liebreich-bfsg-proof' ) );
		}

		// Reject control characters and CRLF injection attempts.
		if ( 1 === preg_match( '/[\x00-\x1F\x7F]/', $trimmed ) ) {
			return new WP_Error( 'lbfsg_ssrf_blocked', __( 'Scan URL contains invalid control characters.', 'liebreich-bfsg-proof' ) );
		}

		$base_home = $home ?? ( function_exists( 'home_url' ) ? home_url( '/' ) : '' );
		if ( '' === $base_home ) {
			return new WP_Error( 'lbfsg_invalid_home', __( 'Site home URL is unavailable.', 'liebreich-bfsg-proof' ) );
		}

		// Expand leading-slash relative paths strictly against home_url().
		if ( str_starts_with( $trimmed, '/' ) && ! str_starts_with( $trimmed, '//' ) ) {
			$home_parts = wp_parse_url( $base_home );
			if ( ! is_array( $home_parts ) || empty( $home_parts['scheme'] ) || empty( $home_parts['host'] ) ) {
				return new WP_Error( 'lbfsg_invalid_home', __( 'Invalid site home URL.', 'liebreich-bfsg-proof' ) );
			}
			$port_str = isset( $home_parts['port'] ) ? ':' . (int) $home_parts['port'] : '';
			$trimmed  = strtolower( $home_parts['scheme'] ) . '://' . strtolower( $home_parts['host'] ) . $port_str . $trimmed;
		}

		$target_parts = wp_parse_url( $trimmed );
		$home_parts   = wp_parse_url( $base_home );

		if ( ! is_array( $target_parts ) || ! is_array( $home_parts ) ) {
			return new WP_Error( 'lbfsg_ssrf_blocked', __( 'Malformed URL blocked by SSRF policy.', 'liebreich-bfsg-proof' ) );
		}

		$scheme      = strtolower( (string) ( $target_parts['scheme'] ?? '' ) );
		$home_scheme = strtolower( (string) ( $home_parts['scheme'] ?? '' ) );
		if ( ! in_array( $scheme, array( 'http', 'https' ), true ) ) {
			return new WP_Error( 'lbfsg_ssrf_blocked', __( 'Only http and https URLs are permitted.', 'liebreich-bfsg-proof' ) );
		}

		// Reject embedded credentials (e.g. https://user:pass@site.tld).
		if ( isset( $target_parts['user'] ) || isset( $target_parts['pass'] ) ) {
			return new WP_Error( 'lbfsg_ssrf_blocked', __( 'Credentials in URLs are blocked by SSRF policy.', 'liebreich-bfsg-proof' ) );
		}

		$target_host = rtrim( strtolower( (string) ( $target_parts['host'] ?? '' ) ), '.' );
		$home_host   = rtrim( strtolower( (string) ( $home_parts['host'] ?? '' ) ), '.' );
		if ( '' === $target_host || '' === $home_host ) {
			return new WP_Error( 'lbfsg_ssrf_blocked', __( 'Missing hostname blocked by SSRF policy.', 'liebreich-bfsg-proof' ) );
		}

		// Unconditionally block cloud metadata endpoints.
		$bare_host = trim( $target_host, '[]' );
		if ( in_array( $bare_host, self::METADATA_HOSTS, true ) || str_starts_with( $bare_host, '169.254.' ) ) {
			return new WP_Error( 'lbfsg_ssrf_blocked', __( 'Metadata and link-local hosts are strictly blocked.', 'liebreich-bfsg-proof' ) );
		}

		// Forbid HTTPS -> HTTP scheme downgrade unconditionally (including on matching non-default ports!).
		if ( 'https' === $home_scheme && 'http' === $scheme ) {
			return new WP_Error( 'lbfsg_ssrf_scheme_downgrade', __( 'HTTPS-to-HTTP scheme downgrade is blocked by SSRF policy.', 'liebreich-bfsg-proof' ) );
		}

		// Strict same-origin check (host + normalized port).
		if ( $target_host !== $home_host ) {
			return new WP_Error( 'lbfsg_ssrf_blocked', __( 'Only URLs on this WordPress site host may be scanned.', 'liebreich-bfsg-proof' ) );
		}

		$target_port = isset( $target_parts['port'] ) ? (int) $target_parts['port'] : ( 'https' === $scheme ? 443 : 80 );
		$home_port   = isset( $home_parts['port'] ) ? (int) $home_parts['port'] : ( 'https' === $home_scheme ? 443 : 80 );
		if ( $target_port !== $home_port ) {
			return new WP_Error( 'lbfsg_ssrf_blocked', __( 'Cross-port URLs are blocked by SSRF policy.', 'liebreich-bfsg-proof' ) );
		}

		// Block IP-literal targets unless explicitly permitted in local dev (still never metadata).
		if ( false !== filter_var( $bare_host, FILTER_VALIDATE_IP ) ) {
			$is_public_ip = false !== filter_var(
				$bare_host,
				FILTER_VALIDATE_IP,
				FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
			);
			if ( ! $is_public_ip && ! self::is_local_home_scan_allowed() ) {
				return new WP_Error( 'lbfsg_ssrf_blocked', __( 'Private or loopback IP scan targets are blocked.', 'liebreich-bfsg-proof' ) );
			}
		}

		// Also reject internal DNS resolution when host is not explicitly allowed local dev.
		if ( ! self::is_local_home_scan_allowed() && in_array( $bare_host, array( 'localhost', 'localhost.localdomain', 'ip6-localhost', 'ip6-loopback' ), true ) ) {
			return new WP_Error( 'lbfsg_ssrf_blocked', __( 'Loopback hostnames are blocked.', 'liebreich-bfsg-proof' ) );
		}

		$path     = isset( $target_parts['path'] ) ? (string) $target_parts['path'] : '/';
		$query    = isset( $target_parts['query'] ) && '' !== $target_parts['query'] ? '?' . $target_parts['query'] : '';
		$port_out = ( ( 'https' === $scheme && 443 === $target_port ) || ( 'http' === $scheme && 80 === $target_port ) ) ? '' : ':' . $target_port;

		return $scheme . '://' . $target_host . $port_out . $path . $query;
	}

	/**
	 * Determine whether loopback/local `home_url()` self-scans are explicitly enabled.
	 *
	 * @return bool
	 */
	private static function is_local_home_scan_allowed(): bool {
		$env_local = function_exists( 'wp_get_environment_type' ) && 'local' === wp_get_environment_type();
		return function_exists( 'apply_filters' )
			? (bool) apply_filters( 'lbfsg_allow_local_home_scan', $env_local )
			: $env_local;
	}

	/**
	 * Verify resolved DNS records for a hostname do not point to metadata/private ranges
	 * (when not in local dev mode). Strictly FAILS CLOSED when DNS resolution fails or returns empty.
	 *
	 * @param string        $url          Validated URL.
	 * @param callable|null $dns_resolver Optional resolver `(string $host): array|false` for deterministic unit tests.
	 * @return bool|WP_Error
	 */
	public static function verify_resolved_ips_safe( string $url, ?callable $dns_resolver = null ): bool|WP_Error {
		$parts = wp_parse_url( $url );
		$host  = trim( strtolower( (string) ( $parts['host'] ?? '' ) ), '[]' );
		if ( '' === $host ) {
			return new WP_Error( 'lbfsg_ssrf_blocked', __( 'Empty host.', 'liebreich-bfsg-proof' ) );
		}
		if ( false !== filter_var( $host, FILTER_VALIDATE_IP ) ) {
			if ( str_starts_with( $host, '169.254.' ) || in_array( $host, self::METADATA_HOSTS, true ) ) {
				return new WP_Error( 'lbfsg_ssrf_blocked', __( 'Metadata IP blocked.', 'liebreich-bfsg-proof' ) );
			}
			return true;
		}
		if ( self::is_local_home_scan_allowed() ) {
			return true;
		}
		if ( null === $dns_resolver && ! function_exists( 'dns_get_record' ) ) {
			return new WP_Error( 'lbfsg_dns_unavailable', __( 'DNS verification unavailable; failing closed.', 'liebreich-bfsg-proof' ) );
		}
		$records = null !== $dns_resolver
			? $dns_resolver( $host )
			: @dns_get_record( $host, DNS_A | DNS_AAAA ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( ! is_array( $records ) || empty( $records ) ) {
			return new WP_Error( 'lbfsg_dns_lookup_failed', __( 'DNS lookup failed or returned no records; failing closed.', 'liebreich-bfsg-proof' ) );
		}
		$valid_ip_count = 0;
		foreach ( $records as $rec ) {
			$ip = is_array( $rec ) ? (string) ( $rec['ip'] ?? $rec['ipv6'] ?? '' ) : '';
			if ( '' === $ip ) {
				continue;
			}
			if ( false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
				return new WP_Error( 'lbfsg_ssrf_blocked', __( 'DNS returned an invalid IP address.', 'liebreich-bfsg-proof' ) );
			}
			if ( str_starts_with( $ip, '169.254.' ) || in_array( strtolower( $ip ), self::METADATA_HOSTS, true ) ) {
				return new WP_Error( 'lbfsg_ssrf_blocked', __( 'Resolved IP targets metadata service.', 'liebreich-bfsg-proof' ) );
			}
			if ( false === filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
				return new WP_Error( 'lbfsg_ssrf_blocked', __( 'Resolved IP is private or reserved.', 'liebreich-bfsg-proof' ) );
			}
			++$valid_ip_count;
		}
		if ( 0 === $valid_ip_count ) {
			return new WP_Error( 'lbfsg_dns_lookup_failed', __( 'DNS lookup returned zero usable IP addresses; failing closed.', 'liebreich-bfsg-proof' ) );
		}
		return true;
	}

	/**
	 * Discover standard WordPress + WooCommerce URLs strictly on this site.
	 *
	 * @param int $max_pages Maximum URLs to return (free tier = 4, Pro tier <= 25).
	 * @return array<int, array{url:string, label:string, type:string}>
	 */
	public static function discover_site_targets( int $max_pages = 4 ): array {
		$targets = array();
		$seen    = array();

		$add_target = static function ( string $url, string $label, string $type ) use ( &$targets, &$seen, $max_pages ): void {
			if ( count( $targets ) >= $max_pages ) {
				return;
			}
			$valid = self::validate_scan_url( $url );
			if ( is_wp_error( $valid ) ) {
				return;
			}
			$key = rtrim( $valid, '/' );
			if ( isset( $seen[ $key ] ) ) {
				return;
			}
			$seen[ $key ] = true;
			$targets[]    = array(
				'url'   => $valid,
				'label' => $label,
				'type'  => $type,
			);
		};

		$add_target( home_url( '/' ), __( 'Homepage', 'liebreich-bfsg-proof' ), 'home' );

		// WooCommerce core pages (automatically discovered when WooCommerce is active).
		if ( function_exists( 'wc_get_page_permalink' ) ) {
			$wc_pages = array(
				'shop'      => __( 'WooCommerce Shop', 'liebreich-bfsg-proof' ),
				'cart'      => __( 'WooCommerce Cart (/cart/)', 'liebreich-bfsg-proof' ),
				'checkout'  => __( 'WooCommerce Checkout (/checkout/)', 'liebreich-bfsg-proof' ),
				'myaccount' => __( 'WooCommerce My Account (/my-account/)', 'liebreich-bfsg-proof' ),
			);
			foreach ( $wc_pages as $slug => $label ) {
				$perm = wc_get_page_permalink( $slug );
				if ( is_string( $perm ) && '' !== $perm ) {
					$add_target( $perm, $label, 'woocommerce_' . $slug );
				}
			}
		} else {
			// Also detect common WooCommerce URLs if permalink exists as a WP page.
			$fallback_slugs = array(
				'cart'       => 'woocommerce_cart',
				'checkout'   => 'woocommerce_checkout',
				'my-account' => 'woocommerce_myaccount',
				'warenkorb'  => 'woocommerce_cart',
				'kasse'      => 'woocommerce_checkout',
				'mein-konto' => 'woocommerce_myaccount',
			);
			foreach ( $fallback_slugs as $slug => $type ) {
				if ( function_exists( 'get_page_by_path' ) ) {
					$page = get_page_by_path( $slug );
					if ( $page && isset( $page->ID ) && 'publish' === ( $page->post_status ?? '' ) ) {
						$perm = get_permalink( $page->ID );
						if ( is_string( $perm ) ) {
							$add_target( $perm, (string) ( $page->post_title ?: $slug ), $type );
						}
					}
				}
			}
		}

		if ( $max_pages > count( $targets ) && function_exists( 'get_posts' ) ) {
			$pages = get_posts(
				array(
					'post_type'      => array( 'page' ),
					'post_status'    => 'publish',
					'posts_per_page' => max( 0, $max_pages - count( $targets ) ),
					'orderby'        => 'menu_order',
					'order'          => 'ASC',
					'no_found_rows'  => true,
				)
			);
			if ( is_array( $pages ) ) {
				foreach ( $pages as $p ) {
					if ( isset( $p->ID ) ) {
						$perm = get_permalink( $p->ID );
						if ( is_string( $perm ) ) {
							$add_target( $perm, (string) ( $p->post_title ?: 'Page #' . $p->ID ), 'page' );
						}
					}
				}
			}
		}

		return $targets;
	}

	/**
	 * Fetch a single same-origin page safely via `wp_safe_remote_get()` with manual redirect validation.
	 *
	 * @param string $raw_url URL to fetch.
	 * @return array{url:string, httpStatus:int, html:string, truncated:bool}|WP_Error
	 */
	public static function fetch_page( string $raw_url ): array|WP_Error {
		$current = self::validate_scan_url( $raw_url );
		if ( is_wp_error( $current ) ) {
			return $current;
		}

		for ( $hop = 0; $hop <= self::MAX_REDIRECTS; $hop++ ) {
			$dns_check = self::verify_resolved_ips_safe( $current );
			if ( is_wp_error( $dns_check ) ) {
				return $dns_check;
			}

			$args = array(
				'timeout'             => self::REQUEST_TIMEOUT,
				'redirection'         => 0,
				'limit_response_size' => self::MAX_HTML_BYTES,
				'sslverify'           => true,
				'headers'             => array(
					'Accept'     => 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.1',
					'User-Agent' => 'LiebreichBFSGProof/' . ( defined( 'LBFSG_VERSION' ) ? LBFSG_VERSION : '1.0.0' ) . ' (+local-audit)',
				),
			);

			$response = self::is_local_home_scan_allowed()
				? wp_remote_get( $current, $args )
				: wp_safe_remote_get( $current, $args );

			if ( is_wp_error( $response ) ) {
				return $response;
			}

			$status = (int) wp_remote_retrieve_response_code( $response );
			if ( $status >= 300 && $status < 400 ) {
				if ( $hop === self::MAX_REDIRECTS ) {
					return new WP_Error( 'lbfsg_too_many_redirects', __( 'Too many redirects while scanning page.', 'liebreich-bfsg-proof' ) );
				}
				$location = (string) wp_remote_retrieve_header( $response, 'location' );
				if ( '' === $location ) {
					return new WP_Error( 'lbfsg_bad_redirect', __( 'Redirect missing Location header.', 'liebreich-bfsg-proof' ) );
				}
				$resolved = self::resolve_relative_url( $current, $location );
				$next     = self::validate_scan_url( $resolved );
				if ( is_wp_error( $next ) ) {
					return new WP_Error( 'lbfsg_ssrf_redirect', __( 'Redirect target blocked by same-origin SSRF policy.', 'liebreich-bfsg-proof' ) );
				}
				$current = $next;
				continue;
			}

			$content_type = strtolower( (string) wp_remote_retrieve_header( $response, 'content-type' ) );
			if ( '' !== $content_type && ! str_contains( $content_type, 'html' ) ) {
				return new WP_Error( 'lbfsg_not_html', __( 'Target response is not HTML.', 'liebreich-bfsg-proof' ) );
			}

			$body      = (string) wp_remote_retrieve_body( $response );
			$truncated = false;
			if ( strlen( $body ) > self::MAX_HTML_BYTES ) {
				$body      = substr( $body, 0, self::MAX_HTML_BYTES );
				$truncated = true;
			}

			return array(
				'url'        => $current,
				'httpStatus' => $status,
				'html'       => $body,
				'truncated'  => $truncated,
			);
		}

		return new WP_Error( 'lbfsg_fetch_failed', __( 'Unable to fetch page.', 'liebreich-bfsg-proof' ) );
	}

	/**
	 * Fetch and audit a single URL.
	 *
	 * @param string $raw_url  Candidate same-origin URL.
	 * @param string $page_type Page role hint (home, woocommerce_checkout, etc.).
	 * @return array<string, mixed>|WP_Error
	 */
	public static function scan_url( string $raw_url, string $page_type = 'page' ): array|WP_Error {
		$fetched = self::fetch_page( $raw_url );
		if ( is_wp_error( $fetched ) ) {
			return $fetched;
		}
		if ( $fetched['httpStatus'] >= 400 ) {
			return new WP_Error(
				'lbfsg_http_error',
				sprintf(
					/* translators: %d: HTTP status code */
					__( 'Page returned HTTP %d and could not be audited.', 'liebreich-bfsg-proof' ),
					$fetched['httpStatus']
				)
			);
		}
		$report = self::audit_html( $fetched['html'], $fetched['url'], array( 'page_type' => $page_type ) );
		if ( ! empty( $report['error'] ) ) {
			return new WP_Error(
				(string) ( $report['errorCode'] ?? 'lbfsg_scan_error' ),
				(string) $report['error']
			);
		}
		$report['httpStatus'] = $fetched['httpStatus'];
		$report['truncated']  = $fetched['truncated'];
		$report['htmlBytes']  = strlen( $fetched['html'] );
		return $report;
	}

	/**
	 * Audit multiple discovered pages and return an aggregated site snapshot payload.
	 *
	 * @param array<int, array{url:string, label:string, type:string}> $targets Target list.
	 * @return array<string, mixed>
	 */
	public static function scan_site( array $targets ): array {
		$pages         = array();
		$all_findings  = array();
		$errors        = array();
		$score_sum     = 0;
		$scored_count  = 0;
		$woo_readiness = 'NOT_DETECTED';
		$woo_score     = null;
		$has_statement = false;
		$stmt_url      = null;

		foreach ( $targets as $target ) {
			$res = self::scan_url( $target['url'], $target['type'] );
			if ( is_wp_error( $res ) ) {
				$errors[] = array(
					'url'     => $target['url'],
					'label'   => $target['label'],
					'code'    => $res->get_error_code(),
					'message' => $res->get_error_message(),
				);
				continue;
			}
			$pages[] = array(
				'url'                => $res['url'],
				'label'              => $target['label'],
				'type'               => $target['type'],
				'httpStatus'         => $res['httpStatus'],
				'accessibilityScore' => $res['accessibilityScore'],
				'grade'              => $res['grade'],
				'complianceStatus'   => $res['bfsgComplianceStatus'],
				'findingCount'       => $res['findingCount'],
				'criticalCount'      => $res['criticalCount'],
				'seriousCount'       => $res['seriousCount'],
				'hasStatement'       => $res['hasAccessibilityStatement'],
				'clientRendered'     => $res['clientRendered'],
			);
			if ( ! $res['clientRendered'] ) {
				$score_sum += (int) $res['accessibilityScore'];
				++$scored_count;
			}
			if ( $res['hasAccessibilityStatement'] ) {
				$has_statement = true;
				$stmt_url      = $stmt_url ?? $res['accessibilityStatementUrl'];
			}
			if ( str_starts_with( $target['type'], 'woocommerce_checkout' ) ) {
				$woo_score     = (int) $res['accessibilityScore'];
				$woo_readiness = ( $res['criticalCount'] > 0 ) ? 'CRITICAL_GAPS' : ( ( $woo_score >= 90 ) ? 'READY' : 'ACTION_REQUIRED' );
			} elseif ( 'NOT_DETECTED' === $woo_readiness && str_starts_with( $target['type'], 'woocommerce_' ) ) {
				$woo_score     = (int) $res['accessibilityScore'];
				$woo_readiness = ( $res['criticalCount'] > 0 ) ? 'CRITICAL_GAPS' : ( ( $woo_score >= 90 ) ? 'READY' : 'ACTION_REQUIRED' );
			}
			foreach ( $res['findings'] as $finding ) {
				if ( count( $all_findings ) >= self::MAX_TOTAL_FINDINGS ) {
					break;
				}
				$all_findings[] = $finding;
			}
		}

		$avg_score = $scored_count > 0 ? (int) round( $score_sum / $scored_count ) : 0;
		$counts    = self::count_severities( $all_findings );
		$rule_ids  = array_values( array_unique( array_map( static fn( array $f ): string => (string) $f['ruleId'], $all_findings ) ) );
		sort( $rule_ids );

		$compliance = 'NO_PAGES_SCANNED';
		if ( $scored_count > 0 ) {
			if ( $counts['critical'] > 0 || $avg_score < 60 || $counts['serious'] >= 5 ) {
				$compliance = 'HIGH_LAWSUIT_RISK';
			} elseif ( $counts['serious'] > 0 || $counts['moderate'] > 0 || ! $has_statement || $avg_score < 90 ) {
				$compliance = 'ACTION_REQUIRED';
			} else {
				$compliance = 'COMPLIANT_BASELINE';
			}
		}

		return array(
			'schemaVersion'             => '1.0.0',
			'engine'                    => 'liebreich-bfsg-proof-php',
			'auditedAt'                 => gmdate( 'Y-m-d\TH:i:s\Z' ),
			'siteUrl'                   => function_exists( 'home_url' ) ? home_url( '/' ) : '',
			'pagesScanned'              => count( $pages ),
			'pages'                     => $pages,
			'errors'                    => $errors,
			'accessibilityScore'        => $avg_score,
			'grade'                     => $scored_count > 0 ? self::score_to_grade( $avg_score ) : '–',
			'bfsgComplianceStatus'      => $compliance,
			'findingCount'              => count( $all_findings ),
			'criticalCount'             => $counts['critical'],
			'seriousCount'              => $counts['serious'],
			'moderateCount'             => $counts['moderate'],
			'minorCount'                => $counts['minor'],
			'ruleIds'                   => $rule_ids,
			'findings'                  => $all_findings,
			'hasAccessibilityStatement' => $has_statement,
			'accessibilityStatementUrl' => $stmt_url,
			'woocommerceReadiness'      => $woo_readiness,
			'woocommerceScore'          => $woo_score,
			'overlayDetected'           => in_array( 'overlay-widget-detected', $rule_ids, true ),
		);
	}

	/**
	 * Linearly strip `<!DOCTYPE ... [ ... ]>` internal subsets (handling quoted `>` and nested `[...]`)
	 * and stray `<!ENTITY ...>` declarations without backtracking regex truncation.
	 *
	 * @param string $html Raw HTML markup.
	 * @return string|WP_Error Sanitized HTML or WP_Error on malformed declaration / regex failure.
	 */
	public static function sanitize_html_declarations( string $html ): string|WP_Error {
		$len    = strlen( $html );
		$out    = '';
		$pos    = 0;

		while ( $pos < $len ) {
			$lt = strpos( $html, '<!', $pos );
			if ( false === $lt ) {
				$out .= substr( $html, $pos );
				break;
			}
			$out .= substr( $html, $pos, $lt - $pos );
			if ( 0 === strcasecmp( substr( $html, $lt, 4 ), '<!--' ) ) {
				$cend = strpos( $html, '-->', $lt + 4 );
				if ( false === $cend ) {
					$out .= substr( $html, $lt );
					break;
				}
				$out .= substr( $html, $lt, ( $cend + 3 ) - $lt );
				$pos  = $cend + 3;
				continue;
			}
			$head_dt = substr( $html, $lt, 9 );
			$head_en = substr( $html, $lt, 8 );
			$is_dt   = 0 === strcasecmp( $head_dt, '<!DOCTYPE' ) && ( $lt + 9 >= $len || 1 === preg_match( '/[\s\[>]/', $html[ $lt + 9 ] ) );
			$is_en   = 0 === strcasecmp( $head_en, '<!ENTITY' ) && ( $lt + 8 >= $len || 1 === preg_match( '/[\s>]/', $html[ $lt + 8 ] ) );

			if ( ! $is_dt && ! $is_en ) {
				$out .= '<!';
				$pos  = $lt + 2;
				continue;
			}

			// Walk forward tracking quotes and internal DTD bracket depth (`[...]`).
			$scan  = $lt + ( $is_dt ? 9 : 8 );
			$depth = 0;
			$quote = '';
			$end   = -1;
			while ( $scan < $len ) {
				$ch = $html[ $scan ];
				if ( '' !== $quote ) {
					if ( $ch === $quote ) {
						$quote = '';
					}
				} elseif ( '"' === $ch || "'" === $ch ) {
					$quote = $ch;
				} elseif ( '[' === $ch ) {
					++$depth;
				} elseif ( ']' === $ch && $depth > 0 ) {
					--$depth;
				} elseif ( '>' === $ch && 0 === $depth ) {
					$end = $scan;
					break;
				}
				++$scan;
			}

			if ( -1 === $end ) {
				return new WP_Error(
					'lbfsg_malformed_declaration',
					__( 'Malformed or unclosed DOCTYPE/ENTITY declaration blocked during HTML sanitization.', 'liebreich-bfsg-proof' )
				);
			}

			if ( $is_dt ) {
				$out .= '<!DOCTYPE html>';
			}
			$pos = $end + 1;
		}

		$clean = preg_replace( '/^\s*<\?xml[^>]*\?>/i', '', $out );
		if ( null === $clean ) {
			return new WP_Error(
				'lbfsg_pcre_error',
				__( 'HTML sanitization regex failed; refusing empty-document audit.', 'liebreich-bfsg-proof' )
			);
		}
		return $clean;
	}

	/**
	 * Build an explicit error audit response (never masquerades as a clean 0-finding pass!).
	 *
	 * @param string $url        Page URL.
	 * @param string $error_code Machine-readable error code.
	 * @param string $message    Error description.
	 * @return array<string, mixed>
	 */
	private static function build_scan_error_report( string $url, string $error_code, string $message ): array {
		return array(
			'url'                               => $url,
			'pageTitle'                         => null,
			'accessibilityScore'                => 0,
			'grade'                             => '–',
			'bfsgComplianceStatus'              => 'SCAN_ERROR',
			'errorCode'                         => $error_code,
			'error'                             => $message,
			'findingCount'                      => 0,
			'criticalCount'                     => 0,
			'seriousCount'                      => 0,
			'moderateCount'                     => 0,
			'minorCount'                        => 0,
			'ruleIds'                           => array(),
			'passedRuleIds'                     => array(),
			'findings'                          => array(),
			'hasAccessibilityStatement'         => false,
			'accessibilityStatementUrl'         => null,
			'accessibilityStatementHasFeedback' => null,
			'hasImpressumLink'                  => false,
			'clientRendered'                    => false,
			'htmlBytes'                         => 0,
			'truncated'                         => false,
			'auditedAt'                         => gmdate( 'Y-m-d\TH:i:s\Z' ),
		);
	}

	/**
	 * Run the complete 36-rule deterministic WCAG 2.2 AA / BFSG / WooCommerce audit on HTML.
	 *
	 * @param string               $html    Raw HTML markup.
	 * @param string               $url     Page URL for finding metadata and relative links.
	 * @param array<string, mixed> $options Optional keys: page_type, require_impressum (bool|null).
	 * @return array<string, mixed>
	 */
	public static function audit_html( string $html, string $url = '', array $options = array() ): array {
		$truncated = false;
		if ( strlen( $html ) > self::MAX_HTML_BYTES ) {
			$html      = substr( $html, 0, self::MAX_HTML_BYTES );
			$truncated = true;
		}

		// Defense-in-depth against XML entity expansion / nested internal DTD subsets.
		$safe_html = self::sanitize_html_declarations( $html );
		if ( is_wp_error( $safe_html ) ) {
			return self::build_scan_error_report( $url, $safe_html->get_error_code(), $safe_html->get_error_message() );
		}

		$client_rendered = self::detect_client_rendered_shell( $safe_html );
		$dom             = new DOMDocument( '1.0', 'UTF-8' );
		$prev_errors     = libxml_use_internal_errors( true );
		$flags           = LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING;
		// Prefix XML encoding declaration so UTF-8 umlauts/accents parse cleanly in PHP 8.1-8.4.
		$dom->loadHTML( '<?xml encoding="UTF-8" ?>' . $safe_html, $flags );
		libxml_clear_errors();
		libxml_use_internal_errors( $prev_errors );

		$xpath           = new DOMXPath( $dom );
		$findings        = array();
		$per_rule_counts = array();
		$absence_rules   = LBFSG_Rules::absence_rules_unreliable_on_shells();
		$page_type       = (string) ( $options['page_type'] ?? 'page' );
		$is_woo_context  = str_starts_with( $page_type, 'woocommerce_' )
			|| self::html_looks_like_woocommerce( $safe_html, $url );

		$add = static function ( string $rule_id, string $message, ?DOMNode $node = null, string $selector = '' ) use ( &$findings, &$per_rule_counts, $client_rendered, $absence_rules, $url, $dom ): void {
			if ( $client_rendered && in_array( $rule_id, $absence_rules, true ) ) {
				return;
			}
			$current = $per_rule_counts[ $rule_id ] ?? 0;
			if ( $current >= self::MAX_FINDINGS_PER_RULE || count( $findings ) >= self::MAX_TOTAL_FINDINGS ) {
				return;
			}
			$per_rule_counts[ $rule_id ] = $current + 1;
			$snippet                     = $node ? self::node_snippet( $dom, $node ) : 'document';
			$findings[]                  = LBFSG_Rules::make_finding( $rule_id, $message, $snippet, $url, $selector );
		};

		// Index elements by ID once for fast duplicate checking & label/labelledby/skip-link lookup.
		$id_map    = array();
		$id_counts = array();
		$all_nodes = $xpath->query( '//*[@id]' );
		if ( $all_nodes ) {
			foreach ( $all_nodes as $el ) {
				if ( ! $el instanceof DOMElement ) {
					continue;
				}
				$id = $el->getAttribute( 'id' );
				if ( '' === $id ) {
					continue;
				}
				$id_counts[ $id ] = ( $id_counts[ $id ] ?? 0 ) + 1;
				if ( ! isset( $id_map[ $id ] ) ) {
					$id_map[ $id ] = $el;
				}
			}
		}

		// Index <label for="..."> lookup table.
		$labels_by_for = array();
		$label_nodes   = $xpath->query( '//label[@for]' );
		if ( $label_nodes ) {
			foreach ( $label_nodes as $lbl ) {
				if ( ! $lbl instanceof DOMElement ) {
					continue;
				}
				$for_id = trim( $lbl->getAttribute( 'for' ) );
				$txt    = self::clean_text( $lbl->textContent ?? '' );
				if ( '' !== $for_id && '' !== $txt ) {
					$labels_by_for[ $for_id ] = $txt;
				}
			}
		}

		// 1. WCAG 3.1.1 — <html lang>.
		$html_node = self::first_element( $xpath, '//html' );
		$lang      = $html_node ? trim( $html_node->getAttribute( 'lang' ) ) : '';
		if ( ! self::is_valid_lang( $lang ) ) {
			$add( 'missing-or-invalid-html-lang', '<html> element lacks a valid BCP-47 lang attribute (e.g. lang="de").', $html_node, 'html' );
		}

		// 2. WCAG 2.4.2 — <title>.
		$title_node = self::first_element( $xpath, '//head/title | //title' );
		$page_title = $title_node ? self::clean_text( $title_node->textContent ?? '' ) : '';
		if ( '' === $page_title ) {
			$add( 'missing-document-title', 'Document has no non-empty <title> element.', $title_node, 'head > title' );
		}

		// 3. WCAG 1.4.4 / 1.4.10 — viewport zoom locks.
		$meta_nodes = $xpath->query( '//meta[@name]' );
		if ( $meta_nodes ) {
			foreach ( $meta_nodes as $meta ) {
				if ( ! $meta instanceof DOMElement || 'viewport' !== strtolower( trim( $meta->getAttribute( 'name' ) ) ) ) {
					continue;
				}
				$vp = self::parse_viewport( $meta->getAttribute( 'content' ) );
				if ( isset( $vp['user-scalable'] ) && in_array( $vp['user-scalable'], array( 'no', '0', 'false' ), true ) ) {
					$add( 'viewport-zoom-disabled', 'Viewport meta disables pinch zoom via user-scalable=no.', $meta, 'meta[name=viewport]' );
				}
				if ( isset( $vp['maximum-scale'] ) && is_numeric( $vp['maximum-scale'] ) && (float) $vp['maximum-scale'] <= 1.0 ) {
					$add( 'viewport-maximum-scale', 'Viewport meta caps zoom at maximum-scale=' . $vp['maximum-scale'] . '.', $meta, 'meta[name=viewport]' );
				}
			}
		}

		// 4. WCAG 1.1.1 — images, image inputs, SVG icons.
		$img_nodes = $xpath->query( '//img' );
		if ( $img_nodes ) {
			foreach ( $img_nodes as $img ) {
				if ( ! $img instanceof DOMElement ) {
					continue;
				}
				$role = strtolower( trim( $img->getAttribute( 'role' ) ) );
				if ( 'presentation' === $role || 'none' === $role || 'true' === strtolower( trim( $img->getAttribute( 'aria-hidden' ) ) ) ) {
					continue;
				}
				if ( ! $img->hasAttribute( 'alt' ) ) {
					$add( 'img-missing-alt', 'Image is missing the required alt attribute.', $img, 'img' );
				}
			}
		}

		$input_nodes = $xpath->query( '//input | //select | //textarea' );
		$radio_groups = array();
		$auto_map     = LBFSG_Rules::personal_input_autocomplete_map();
		if ( $input_nodes ) {
			foreach ( $input_nodes as $ctrl ) {
				if ( ! $ctrl instanceof DOMElement ) {
					continue;
				}
				$tag  = strtolower( $ctrl->tagName );
				$type = 'input' === $tag ? strtolower( trim( $ctrl->getAttribute( 'type' ) ?: 'text' ) ) : $tag;

				if ( 'input' === $tag && 'image' === $type ) {
					if ( ! $ctrl->hasAttribute( 'alt' ) || '' === trim( $ctrl->getAttribute( 'alt' ) ) ) {
						$add( 'image-input-missing-alt', 'Image submit input is missing alt text.', $ctrl, 'input[type=image]' );
					}
					continue;
				}

				if ( 'input' === $tag && in_array( $type, array( 'hidden', 'submit', 'button', 'reset' ), true ) ) {
					continue;
				}

				$ctrl_id   = trim( $ctrl->getAttribute( 'id' ) );
				$ctrl_name = trim( $ctrl->getAttribute( 'name' ) );
				$has_label = self::control_has_label( $ctrl, $labels_by_for, $id_map );
				$is_woo_field = $is_woo_context && (
					str_starts_with( $ctrl_name, 'billing_' )
					|| str_starts_with( $ctrl_name, 'shipping_' )
					|| str_starts_with( $ctrl_name, 'account_' )
					|| in_array( $ctrl_name, array( 'terms', 'coupon_code', 'payment_method', 'order_comments', 'quantity' ), true )
					|| str_contains( $ctrl_name, 'cart[' )
				);

				if ( ! $has_label ) {
					if ( $is_woo_field ) {
						$add(
							'woocommerce-checkout-control-issue',
							sprintf( 'WooCommerce control "%s" has no programmatically associated label.', $ctrl_name ?: $ctrl_id ?: $tag ),
							$ctrl,
							$ctrl_id ? '#' . $ctrl_id : $tag
						);
					} else {
						$add(
							'form-control-missing-label',
							sprintf( '<%s> form control has no programmatically associated label.', $tag ),
							$ctrl,
							$ctrl_id ? '#' . $ctrl_id : $tag
						);
					}
				}

				// WCAG 1.3.5 Identify Input Purpose (autocomplete).
				if ( in_array( $type, array( 'text', 'email', 'tel', 'search', 'select' ), true ) ) {
					$key_name = strtolower( $ctrl_name );
					$key_id   = strtolower( $ctrl_id );
					$expected = $auto_map[ $key_name ] ?? $auto_map[ $key_id ] ?? null;
					if ( null !== $expected ) {
						$ac = strtolower( trim( $ctrl->getAttribute( 'autocomplete' ) ) );
						if ( '' === $ac || 'off' === $ac ) {
							$add(
								'personal-input-missing-autocomplete',
								sprintf( 'Personal data field "%s" should declare autocomplete="%s".', $ctrl_name ?: $ctrl_id, $expected ),
								$ctrl,
								$ctrl_id ? '#' . $ctrl_id : $tag
							);
						}
					}
				}

				// Collect radio/checkbox groups for fieldset+legend check.
				if ( 'input' === $tag && in_array( $type, array( 'radio', 'checkbox' ), true ) && '' !== $ctrl_name ) {
					$group_key = $type . '::' . $ctrl_name;
					$radio_groups[ $group_key ]['nodes'][] = $ctrl;
					if ( self::has_fieldset_with_legend( $ctrl ) ) {
						$radio_groups[ $group_key ]['has_fieldset'] = true;
					}
				}
			}
		}

		// WCAG 1.3.1 — groups of >= 2 radios/checkboxes with same name need <fieldset><legend>.
		foreach ( $radio_groups as $group_key => $info ) {
			$nodes = $info['nodes'] ?? array();
			if ( count( $nodes ) >= 2 && empty( $info['has_fieldset'] ) ) {
				$name_part = explode( '::', $group_key, 2 )[1] ?? '';
				$add(
					'missing-form-fieldset-legend',
					sprintf( 'Choice group "%s" (%d options) lacks an enclosing <fieldset> with a non-empty <legend>.', $name_part, count( $nodes ) ),
					$nodes[0],
					'input[name=' . $name_part . ']'
				);
			}
		}

		// SVG icons inside links/buttons without accessible name.
		$svg_nodes = $xpath->query( '//svg' );
		if ( $svg_nodes ) {
			foreach ( $svg_nodes as $svg ) {
				if ( ! $svg instanceof DOMElement ) {
					continue;
				}
				if ( 'true' === strtolower( trim( $svg->getAttribute( 'aria-hidden' ) ) ) || 'presentation' === strtolower( trim( $svg->getAttribute( 'role' ) ) ) ) {
					continue;
				}
				$interactive = self::closest_ancestor( $svg, array( 'a', 'button' ) );
				if ( null !== $interactive && '' === self::accessible_name( $interactive, $id_map ) && '' === self::accessible_name( $svg, $id_map ) ) {
					$add( 'svg-icon-no-accessible-name', 'Interactive SVG inside link/button has no accessible name or <title>.', $svg, 'svg' );
				}
			}
		}

		// 5. Landmarks & heading structure.
		$has_main = (bool) self::first_element( $xpath, '//main | //*[@role="main"]' );
		if ( ! $has_main ) {
			$body = self::first_element( $xpath, '//body' );
			$add( 'missing-main-landmark', 'No <main> landmark or role="main" was found.', $body, 'body' );
		}

		$heading_nodes = $xpath->query( '//h1 | //h2 | //h3 | //h4 | //h5 | //h6' );
		$h1_nodes      = array();
		$prev_level    = null;
		if ( $heading_nodes ) {
			foreach ( $heading_nodes as $h ) {
				if ( ! $h instanceof DOMElement ) {
					continue;
				}
				$lvl = (int) substr( strtolower( $h->tagName ), 1 );
				if ( 1 === $lvl && '' !== self::clean_text( $h->textContent ?? '' ) ) {
					$h1_nodes[] = $h;
				}
				if ( null !== $prev_level && $lvl > $prev_level + 1 ) {
					$add( 'heading-level-skipped', sprintf( 'Heading level jumps from h%d to h%d.', $prev_level, $lvl ), $h, 'h' . $lvl );
				}
				$prev_level = $lvl;
			}
		}
		if ( empty( $h1_nodes ) ) {
			$add( 'missing-h1', 'No non-empty <h1> heading was found.', self::first_element( $xpath, '//body' ), 'h1' );
		} elseif ( count( $h1_nodes ) > 1 ) {
			for ( $i = 1; $i < count( $h1_nodes ); $i++ ) {
				$add( 'multiple-h1', 'More than one non-empty <h1> heading was found.', $h1_nodes[ $i ], 'h1' );
			}
		}

		// 6. Data tables lacking <th> or scope attributes.
		$tables = $xpath->query( '//table' );
		if ( $tables ) {
			foreach ( $tables as $table ) {
				if ( ! $table instanceof DOMElement ) {
					continue;
				}
				$role = strtolower( trim( $table->getAttribute( 'role' ) ) );
				if ( in_array( $role, array( 'presentation', 'none' ), true ) ) {
					continue;
				}
				$tds = $xpath->query( './/td', $table );
				$ths = $xpath->query( './/th', $table );
				if ( $tds && $tds->length > 0 && ( ! $ths || 0 === $ths->length ) ) {
					$add( 'data-table-missing-headers', 'Data table contains <td> cells without <th> headers.', $table, 'table' );
				} elseif ( $ths && $ths->length > 0 ) {
					$has_scope = false;
					foreach ( $ths as $th ) {
						if ( $th instanceof DOMElement && in_array( strtolower( trim( $th->getAttribute( 'scope' ) ) ), array( 'col', 'row', 'colgroup', 'rowgroup' ), true ) ) {
							$has_scope = true;
							break;
						}
					}
					if ( ! $has_scope ) {
						$add( 'data-table-missing-headers', 'Table header cells lack explicit scope="col"/scope="row" attributes.', $ths->item( 0 ), 'table th' );
					}
				}
			}
		}

		// 7. Skip links, links, PDF hints, target=_blank warnings, statement/impressum discovery.
		$links             = $xpath->query( '//a[@href]' );
		$skip_found        = false;
		$has_statement     = self::url_matches_terms( $url, self::STATEMENT_PATH_TERMS );
		$statement_url     = $has_statement ? $url : null;
		$has_impressum     = self::url_matches_terms( $url, array( 'impressum', 'imprint', 'legal-notice' ) );
		$feedback_found    = false;

		if ( $links ) {
			foreach ( $links as $a ) {
				if ( ! $a instanceof DOMElement ) {
					continue;
				}
				$href      = trim( $a->getAttribute( 'href' ) );
				$name      = self::accessible_name( $a, $id_map );
				$name_low  = strtolower( $name );
				$href_low  = strtolower( $href );
				$full_href = '' !== $url ? self::resolve_relative_url( $url, $href ) : $href;

				// Skip link detection & broken target verification.
				if ( str_starts_with( $href, '#' ) && strlen( $href ) > 1 && 1 === preg_match( '/skip|zum inhalt|hauptinhalt|main content|contenu principal/i', $name ) ) {
					$skip_found = true;
					$target_id  = substr( $href, 1 );
					if ( ! isset( $id_map[ $target_id ] ) ) {
						$add( 'skip-link-broken-target', sprintf( 'Skip link references #%s, which does not exist on the page.', $target_id ), $a, 'a[href="' . $href . '"]' );
					}
				}

				if ( '' === $name ) {
					$add( 'empty-link', 'Link has no accessible name.', $a, 'a' );
				} else {
					$trimmed_label = trim( $name_low, ".!… \t\n\r" );
					if ( in_array( $trimmed_label, self::AMBIGUOUS_LINK_TEXTS, true ) ) {
						$add( 'ambiguous-link-text', sprintf( 'Ambiguous link text "%s" does not explain its destination.', $trimmed_label ), $a, 'a' );
					}
				}

				// target="_blank" without warning.
				if ( '_blank' === strtolower( trim( $a->getAttribute( 'target' ) ) ) ) {
					$title_attr = strtolower( $a->getAttribute( 'title' ) );
					$warn_text  = $name_low . ' ' . $title_attr;
					if ( 1 !== preg_match( '/new tab|new window|neuem tab|neuen tab|neues fenster|nouvel onglet|nouvelle fen/i', $warn_text ) ) {
						$add( 'link-new-window-no-warning', 'Link opens in a new tab/window without screen-reader warning.', $a, 'a[target=_blank]' );
					}
				}

				// PDF links lacking format hint.
				$path_only = strtolower( (string) wp_parse_url( $href, PHP_URL_PATH ) );
				if ( str_ends_with( $path_only, '.pdf' ) && ! str_contains( $name_low, 'pdf' ) ) {
					$add( 'pdf-link-no-accessibility-hint', 'PDF download link lacks a "(PDF)" format hint for assistive tech users.', $a, 'a[href$=.pdf]' );
				}

				// Statement / Impressum / Feedback discovery.
				$compact_href = str_replace( array( '-', '_' ), '', strtolower( $full_href ) );
				$haystack     = str_replace( array( '-', '_' ), '', strtolower( $full_href . ' ' . $name ) );
				if ( ! $has_statement ) {
					foreach ( self::STATEMENT_PATH_TERMS as $term ) {
						if ( str_contains( $compact_href, str_replace( array( '-', '_' ), '', $term ) ) ) {
							$has_statement = true;
							$statement_url = $full_href;
							break;
						}
					}
					if ( ! $has_statement ) {
						foreach ( self::STATEMENT_TEXT_TERMS as $term ) {
							if ( str_contains( $haystack, str_replace( array( '-', '_' ), '', $term ) ) ) {
								$has_statement = true;
								$statement_url = $full_href;
								break;
							}
						}
					}
				}
				if ( ! $has_impressum && ( str_contains( $compact_href, 'impressum' ) || str_contains( $compact_href, 'imprint' ) || str_contains( $name_low, 'impressum' ) || str_contains( $name_low, 'imprint' ) ) ) {
					$has_impressum = true;
				}
				foreach ( self::FEEDBACK_TERMS as $ft ) {
					if ( str_contains( $haystack, $ft ) || str_starts_with( $href_low, 'mailto:' ) ) {
						$feedback_found = true;
						break;
					}
				}
			}
		}

		if ( ! $skip_found ) {
			$add( 'missing-skip-link', 'No skip-to-content bypass link was found.', self::first_element( $xpath, '//body' ), 'body' );
		}

		// 8. Empty buttons.
		$buttons = $xpath->query( '//button' );
		if ( $buttons ) {
			foreach ( $buttons as $btn ) {
				if ( $btn instanceof DOMElement && '' === self::accessible_name( $btn, $id_map ) ) {
					$add( 'empty-button', 'Button has no accessible name.', $btn, 'button' );
				}
			}
		}

		// 9. Iframes missing title.
		$iframes = $xpath->query( '//iframe' );
		if ( $iframes ) {
			foreach ( $iframes as $iframe ) {
				if ( ! $iframe instanceof DOMElement ) {
					continue;
				}
				if ( 'true' === strtolower( trim( $iframe->getAttribute( 'aria-hidden' ) ) ) ) {
					continue;
				}
				$ititle = self::clean_text( $iframe->getAttribute( 'title' ) );
				$iarial = self::clean_text( $iframe->getAttribute( 'aria-label' ) );
				if ( '' === $ititle && '' === $iarial ) {
					$add( 'iframe-missing-title', 'Embedded <iframe> lacks a descriptive title attribute.', $iframe, 'iframe' );
				}
			}
		}

		// 10. Positive tabindex, inline outline:none, invalid ARIA roles, aria-hidden focusables, inline contrast.
		$valid_roles = array_flip( LBFSG_Rules::valid_aria_roles() );
		$styled_css  = self::collect_style_declarations( $xpath );
		$elements    = $xpath->query( '//*' );
		if ( $elements ) {
			foreach ( $elements as $el ) {
				if ( ! $el instanceof DOMElement ) {
					continue;
				}
				$tag = strtolower( $el->tagName );

				if ( $el->hasAttribute( 'tabindex' ) ) {
					$ti = trim( $el->getAttribute( 'tabindex' ) );
					if ( is_numeric( $ti ) && (int) $ti > 0 ) {
						$add( 'positive-tabindex', sprintf( 'Positive tabindex="%d" disrupts natural keyboard focus order.', (int) $ti ), $el, $tag . '[tabindex]' );
					}
				}

				if ( $el->hasAttribute( 'role' ) ) {
					$role_attr = trim( $el->getAttribute( 'role' ) );
					if ( '' !== $role_attr ) {
						$tokens  = preg_split( '/\s+/', $role_attr );
						$invalid = array();
						if ( is_array( $tokens ) ) {
							foreach ( $tokens as $tk ) {
								if ( '' !== $tk && ! isset( $valid_roles[ strtolower( $tk ) ] ) ) {
									$invalid[] = $tk;
								}
							}
						}
						if ( ! empty( $invalid ) ) {
							$add( 'invalid-aria-role', 'Invalid ARIA role token(s): ' . implode( ', ', $invalid ) . '.', $el, $tag . '[role]' );
						}
					}
				}

				if ( 'true' === strtolower( trim( $el->getAttribute( 'aria-hidden' ) ) ) ) {
					if ( self::is_focusable( $el ) ) {
						$add( 'aria-hidden-focusable', 'aria-hidden="true" is applied directly to a focusable interactive element.', $el, $tag );
					} else {
						$desc = $xpath->query( './/a[@href] | .//button[not(@disabled)] | .//input[not(@disabled) and not(@type="hidden")] | .//select[not(@disabled)] | .//textarea[not(@disabled)]', $el );
						if ( $desc && $desc->length > 0 ) {
							foreach ( $desc as $d ) {
								if ( $d instanceof DOMElement && self::is_focusable( $d ) ) {
									$add( 'aria-hidden-focusable', 'aria-hidden="true" container hides a focusable interactive descendant.', $d, $d->tagName );
									break;
								}
							}
						}
					}
				}

				// Inline style checks: outline:none + deterministic color contrast.
				if ( $el->hasAttribute( 'style' ) ) {
					$style_map = self::parse_inline_style( $el->getAttribute( 'style' ) );
					if ( self::suppresses_focus_outline( $style_map ) && ! self::has_visible_box_shadow( $style_map ) ) {
						$add( 'inline-focus-outline-none', 'Inline style suppresses focus outline (outline: none / 0) without replacement indicator.', $el, $tag );
					}

					$direct_txt = self::direct_text( $el );
					if ( '' !== $direct_txt && isset( $style_map['color'] ) ) {
						$fg_parsed = LBFSG_Color::parse_color_alpha( $style_map['color'] );
						$bg_raw    = $style_map['background-color'] ?? LBFSG_Color::extract_background_color( $style_map['background'] ?? null );
						if ( null === $bg_raw ) {
							$bg_raw = self::inherited_inline_background( $el );
						}
						$bg_parsed = LBFSG_Color::parse_color_alpha( $bg_raw );
						if ( null !== $fg_parsed && $fg_parsed['alpha'] >= 0.95 && null !== $bg_parsed && $bg_parsed['alpha'] >= 0.95 ) {
							$ratio     = LBFSG_Color::contrast_ratio( $fg_parsed['rgb'], $bg_parsed['rgb'] );
							$font_px   = LBFSG_Color::parse_font_size( $style_map['font-size'] ?? null );
							$threshold = LBFSG_Color::required_contrast( $font_px, $style_map['font-weight'] ?? null );
							if ( null !== $ratio && ( $ratio + 1e-9 ) < $threshold ) {
								$add(
									'insufficient-contrast',
									sprintf( 'Inline text contrast is %s, below required %.1f:1 threshold.', LBFSG_Color::format_ratio( $ratio ), $threshold ),
									$el,
									$tag
								);
							}
						}
					}
				}
			}
		}

		// Also inspect embedded <style> blocks for global :focus { outline: none } without visible box-shadow replacement.
		$focus_matches = array();
		$clean_css     = (string) preg_replace( '#/\*[\s\S]*?\*/#', '', $styled_css );
		if ( preg_match_all( '/(:focus\b[^{]*)\{([^}]*)\}/i', $clean_css, $focus_matches, PREG_SET_ORDER ) ) {
			foreach ( $focus_matches as $fm ) {
				$block_map = self::parse_inline_style( (string) ( $fm[2] ?? '' ) );
				if ( self::suppresses_focus_outline( $block_map ) && ! self::has_visible_box_shadow( $block_map ) ) {
					$add( 'inline-focus-outline-none', 'Stylesheet suppresses :focus outline without visible box-shadow replacement.', null, 'style :focus' );
					break;
				}
			}
		}

		// 11. Duplicate IDs.
		ksort( $id_counts );
		foreach ( $id_counts as $dup_id => $count ) {
			if ( $count > 1 ) {
				$add( 'duplicate-id', sprintf( 'Duplicate HTML id "%s" appears %d times.', $dup_id, $count ), $id_map[ $dup_id ] ?? null, '#' . $dup_id );
			}
		}

		// 12. Obsolete moving/blinking media & autoplaying video/audio.
		foreach ( array( 'marquee' => 'marquee-element', 'blink' => 'blink-element' ) as $mtag => $mrule ) {
			$mnodes = $xpath->query( '//' . $mtag );
			if ( $mnodes ) {
				foreach ( $mnodes as $mn ) {
					$add( $mrule, sprintf( 'Obsolete <%s> element violates pause/stop/hide and flash requirements.', $mtag ), $mn, $mtag );
				}
			}
		}
		$media_nodes = $xpath->query( '//video | //audio' );
		if ( $media_nodes ) {
			foreach ( $media_nodes as $med ) {
				if ( $med instanceof DOMElement && $med->hasAttribute( 'autoplay' ) && ! $med->hasAttribute( 'controls' ) && ! $med->hasAttribute( 'muted' ) ) {
					$add( 'autoplay-media-no-controls', sprintf( 'Autoplaying <%s> lacks both controls and muted attributes.', strtolower( $med->tagName ) ), $med, strtolower( $med->tagName ) );
				}
			}
		}

		// 13. Third-party overlay widget detection (honest legal-risk advisory).
		$scripts = $xpath->query( '//script[@src]' );
		if ( $scripts ) {
			foreach ( $scripts as $scr ) {
				if ( ! $scr instanceof DOMElement ) {
					continue;
				}
				$src_low = strtolower( $scr->getAttribute( 'src' ) );
				foreach ( self::OVERLAY_SIGNATURES as $sig ) {
					if ( str_contains( $src_low, $sig ) ) {
						$add(
							'overlay-widget-detected',
							sprintf( 'Detected third-party overlay script matching "%s". Overlays do not remediate semantic DOM defects or fulfill BFSG § 14.', $sig ),
							$scr,
							'script[src]'
						);
						break 2;
					}
				}
			}
		}

		// 14. BFSG § 14 Accessibility Statement & DDG § 5 Impressum.
		if ( ! $has_statement ) {
			$add( 'missing-accessibility-statement', 'No linked Barrierefreiheitserklärung / accessibility statement found on this page.', self::first_element( $xpath, '//footer' ) ?? self::first_element( $xpath, '//body' ), 'footer' );
		}

		$require_impressum = $options['require_impressum'] ?? str_starts_with( strtolower( $lang ), 'de' );
		if ( $require_impressum && ! $has_impressum ) {
			$add( 'missing-impressum-link', 'No Impressum / Imprint link discovered on this German-language page (DDG § 5).', self::first_element( $xpath, '//footer' ) ?? self::first_element( $xpath, '//body' ), 'footer' );
		}

		// Diminishing-returns per-rule deduction (exact BarrierPulse parity!).
		$counts      = self::count_severities( $findings );
		$base_weight = array(
			'critical' => 14,
			'serious'  => 8,
			'moderate' => 4,
			'minor'    => 1,
		);
		$extra_weight = array(
			'critical' => 3,
			'serious'  => 2,
			'moderate' => 1,
			'minor'    => 0,
		);
		$by_rule      = array();
		$rule_sev     = array();
		foreach ( $findings as $f ) {
			$rid             = (string) $f['ruleId'];
			$by_rule[ $rid ] = ( $by_rule[ $rid ] ?? 0 ) + 1;
			$rule_sev[ $rid ] = (string) $f['severity'];
		}
		$deductions = 0;
		foreach ( $by_rule as $rid => $cnt ) {
			$sev         = $rule_sev[ $rid ] ?? 'minor';
			$extra       = min( max( 0, $cnt - 1 ), 4 );
			$deductions += ( $base_weight[ $sev ] ?? 1 ) + ( $extra_weight[ $sev ] ?? 0 ) * $extra;
		}
		$score = max( 0, 100 - $deductions );

		$failed_rules = array_keys( $by_rule );
		sort( $failed_rules );
		$all_rule_ids = array_keys( LBFSG_Rules::all() );
		$passed_rules = array_values( array_diff( $all_rule_ids, $failed_rules ) );
		sort( $passed_rules );

		if ( $client_rendered ) {
			$grade        = '–';
			$compliance   = self::CLIENT_RENDERED_STATUS;
			$passed_rules = array_values( array_intersect( $passed_rules, LBFSG_Rules::rules_evaluable_on_shells() ) );
		} else {
			$grade = self::score_to_grade( $score );
			if ( $counts['critical'] > 0 || $score < 60 || $counts['serious'] >= 5 ) {
				$compliance = 'HIGH_LAWSUIT_RISK';
			} elseif ( $counts['serious'] > 0 || $counts['moderate'] > 0 || ! $has_statement || $score < 90 ) {
				$compliance = 'ACTION_REQUIRED';
			} else {
				$compliance = 'COMPLIANT_BASELINE';
			}
		}

		return array(
			'url'                               => $url,
			'pageTitle'                         => '' !== $page_title ? $page_title : null,
			'accessibilityScore'                => $score,
			'grade'                             => $grade,
			'bfsgComplianceStatus'              => $compliance,
			'findingCount'                      => count( $findings ),
			'criticalCount'                     => $counts['critical'],
			'seriousCount'                      => $counts['serious'],
			'moderateCount'                     => $counts['moderate'],
			'minorCount'                        => $counts['minor'],
			'ruleIds'                           => $failed_rules,
			'passedRuleIds'                     => $passed_rules,
			'findings'                          => $findings,
			'hasAccessibilityStatement'         => $has_statement,
			'accessibilityStatementUrl'         => $statement_url,
			'accessibilityStatementHasFeedback' => $has_statement ? $feedback_found : null,
			'hasImpressumLink'                  => $has_impressum,
			'clientRendered'                    => $client_rendered,
			'htmlBytes'                         => strlen( $html ),
			'truncated'                         => $truncated,
			'auditedAt'                         => gmdate( 'Y-m-d\TH:i:s\Z' ),
		);
	}

	/**
	 * Convert 0..100 score to BarrierPulse letter grade.
	 *
	 * @param int $score Accessibility score.
	 * @return string
	 */
	public static function score_to_grade( int $score ): string {
		return match ( true ) {
			$score >= 95 => 'A+',
			$score >= 90 => 'A',
			$score >= 85 => 'A-',
			$score >= 80 => 'B+',
			$score >= 75 => 'B',
			$score >= 70 => 'B-',
			$score >= 65 => 'C+',
			$score >= 60 => 'C',
			$score >= 50 => 'C-',
			$score >= 40 => 'D',
			default      => 'F',
		};
	}

	/**
	 * Count findings by severity.
	 *
	 * @param array<int, array<string, mixed>> $findings Findings list.
	 * @return array{critical:int, serious:int, moderate:int, minor:int}
	 */
	public static function count_severities( array $findings ): array {
		$counts = array(
			'critical' => 0,
			'serious'  => 0,
			'moderate' => 0,
			'minor'    => 0,
		);
		foreach ( $findings as $f ) {
			$sev = (string) ( $f['severity'] ?? 'minor' );
			if ( isset( $counts[ $sev ] ) ) {
				++$counts[ $sev ];
			}
		}
		return $counts;
	}

	/**
	 * Detect client-rendered JS shells / bot challenges so absence rules are never falsely reported.
	 *
	 * @param string $html Raw HTML.
	 * @return bool
	 */
	public static function detect_client_rendered_shell( string $html ): bool {
		$low = strtolower( $html );
		if ( 1 === preg_match( '/<title[^>]*>[^<]*(just a moment|attention required|client challenge|verify you are human|sicherheitsprüfung|ddos-guard)[^<]*<\/title>/i', $low ) ) {
			return true;
		}
		$stripped = preg_replace( '/<(head|script|style|noscript|template|svg)\b[\s\S]*?<\/\1>/i', ' ', $html );
		if ( null === $stripped ) {
			return false;
		}
		$text     = self::clean_text( wp_strip_all_tags( $stripped ) );
		$words    = '' === $text ? 0 : count( preg_split( '/\s+/', $text ) ?: array() );
		$scripts  = preg_match_all( '/<script\b/i', $html );
		$links    = preg_match_all( '/<a\b[^>]*href=/i', $stripped );
		$blocks   = preg_match_all( '/<(p|h1|h2|h3)\b[^>]*>(?:[^<]{12,})<\/\1>/i', $stripped );
		if ( $words < 60 && $links < 5 && $scripts >= 1 && $blocks <= 1 ) {
			return true;
		}
		return false;
	}

	/**
	 * Detect whether HTML markup belongs to a WooCommerce cart/checkout/account screen.
	 *
	 * @param string $html Raw HTML.
	 * @param string $url  Page URL.
	 * @return bool
	 */
	private static function html_looks_like_woocommerce( string $html, string $url ): bool {
		$low = strtolower( $html . ' ' . $url );
		return str_contains( $low, 'woocommerce-checkout' )
			|| str_contains( $low, 'woocommerce-cart' )
			|| str_contains( $low, 'wc-block-checkout' )
			|| str_contains( $low, 'billing_email' )
			|| str_contains( $low, '/checkout' )
			|| str_contains( $low, '/kasse' );
	}

	/**
	 * Helper: fetch first DOMElement matching XPath expression.
	 *
	 * @param DOMXPath $xpath XPath evaluator.
	 * @param string   $query Query string.
	 * @return DOMElement|null
	 */
	private static function first_element( DOMXPath $xpath, string $query ): ?DOMElement {
		$res = $xpath->query( $query );
		if ( $res && $res->length > 0 ) {
			$node = $res->item( 0 );
			return $node instanceof DOMElement ? $node : null;
		}
		return null;
	}

	/**
	 * Check whether a form control has a programmatic accessible label.
	 *
	 * @param DOMElement               $ctrl          Input/select/textarea element.
	 * @param array<string, string>    $labels_by_for Indexed `<label for>`.
	 * @param array<string, DOMElement> $id_map       Indexed elements by ID.
	 * @return bool
	 */
	private static function control_has_label( DOMElement $ctrl, array $labels_by_for, array $id_map ): bool {
		if ( '' !== self::clean_text( $ctrl->getAttribute( 'aria-label' ) ) ) {
			return true;
		}
		if ( '' !== self::labelledby_text( $ctrl, $id_map ) ) {
			return true;
		}
		if ( '' !== self::clean_text( $ctrl->getAttribute( 'title' ) ) ) {
			return true;
		}
		$id = trim( $ctrl->getAttribute( 'id' ) );
		if ( '' !== $id && isset( $labels_by_for[ $id ] ) ) {
			return true;
		}
		$parent = $ctrl->parentNode;
		while ( $parent instanceof DOMElement ) {
			if ( 'label' === strtolower( $parent->tagName ) && '' !== self::clean_text( $parent->textContent ?? '' ) ) {
				return true;
			}
			$parent = $parent->parentNode;
		}
		return false;
	}

	/**
	 * Compute static accessible name approximation for links, buttons, and SVGs.
	 *
	 * @param DOMElement                $el     Element node.
	 * @param array<string, DOMElement> $id_map Indexed elements by ID.
	 * @return string
	 */
	private static function accessible_name( DOMElement $el, array $id_map ): string {
		$aria_label = self::clean_text( $el->getAttribute( 'aria-label' ) );
		if ( '' !== $aria_label ) {
			return $aria_label;
		}
		$labelled = self::labelledby_text( $el, $id_map );
		if ( '' !== $labelled ) {
			return $labelled;
		}
		$tag = strtolower( $el->tagName );
		if ( 'svg' === $tag ) {
			foreach ( $el->childNodes as $child ) {
				if ( $child instanceof DOMElement && 'title' === strtolower( $child->tagName ) ) {
					$t = self::clean_text( $child->textContent ?? '' );
					if ( '' !== $t ) {
						return $t;
					}
				}
			}
			return '';
		}
		$text = self::clean_text( $el->textContent ?? '' );
		if ( '' !== $text ) {
			return $text;
		}
		// Fallback: wrapped <img alt="..."> or <svg><title>...</title></svg> or aria-label child.
		foreach ( $el->getElementsByTagName( 'img' ) as $img ) {
			$alt = self::clean_text( $img->getAttribute( 'alt' ) );
			if ( '' !== $alt ) {
				return $alt;
			}
		}
		foreach ( $el->getElementsByTagName( 'svg' ) as $svg ) {
			$sal = self::clean_text( $svg->getAttribute( 'aria-label' ) );
			if ( '' !== $sal ) {
				return $sal;
			}
			foreach ( $svg->childNodes as $ch ) {
				if ( $ch instanceof DOMElement && 'title' === strtolower( $ch->tagName ) ) {
					$st = self::clean_text( $ch->textContent ?? '' );
					if ( '' !== $st ) {
						return $st;
					}
				}
			}
		}
		return self::clean_text( $el->getAttribute( 'title' ) );
	}

	/**
	 * Resolve space-separated `aria-labelledby` IDs to text.
	 *
	 * @param DOMElement                $el     Element node.
	 * @param array<string, DOMElement> $id_map Indexed elements by ID.
	 * @return string
	 */
	private static function labelledby_text( DOMElement $el, array $id_map ): string {
		$raw = trim( $el->getAttribute( 'aria-labelledby' ) );
		if ( '' === $raw ) {
			return '';
		}
		$parts = array();
		foreach ( preg_split( '/\s+/', $raw ) ?: array() as $ref ) {
			if ( isset( $id_map[ $ref ] ) ) {
				$t = self::clean_text( $id_map[ $ref ]->textContent ?? '' );
				if ( '' !== $t ) {
					$parts[] = $t;
				}
			}
		}
		return implode( ' ', $parts );
	}

	/**
	 * Check whether element is keyboard focusable.
	 *
	 * @param DOMElement $el Element node.
	 * @return bool
	 */
	private static function is_focusable( DOMElement $el ): bool {
		$tag = strtolower( $el->tagName );
		if ( 'input' === $tag && 'hidden' === strtolower( trim( $el->getAttribute( 'type' ) ) ) ) {
			return false;
		}
		if ( 'a' === $tag || 'area' === $tag ) {
			return $el->hasAttribute( 'href' );
		}
		if ( in_array( $tag, array( 'button', 'select', 'textarea', 'input' ), true ) ) {
			return ! $el->hasAttribute( 'disabled' );
		}
		if ( $el->hasAttribute( 'tabindex' ) ) {
			$ti = trim( $el->getAttribute( 'tabindex' ) );
			return is_numeric( $ti ) && (int) $ti >= 0;
		}
		return false;
	}

	/**
	 * Find whether a control sits inside a `<fieldset>` that contains a non-empty `<legend>`.
	 *
	 * @param DOMElement $el Form control node.
	 * @return bool
	 */
	private static function has_fieldset_with_legend( DOMElement $el ): bool {
		$parent = $el->parentNode;
		while ( $parent instanceof DOMElement ) {
			if ( 'fieldset' === strtolower( $parent->tagName ) ) {
				foreach ( $parent->getElementsByTagName( 'legend' ) as $legend ) {
					if ( '' !== self::clean_text( $legend->textContent ?? '' ) ) {
						return true;
					}
				}
			}
			$parent = $parent->parentNode;
		}
		return false;
	}

	/**
	 * Locate closest ancestor with matching tag name.
	 *
	 * @param DOMElement         $el   Start node.
	 * @param array<int, string> $tags Lowercase tag names.
	 * @return DOMElement|null
	 */
	private static function closest_ancestor( DOMElement $el, array $tags ): ?DOMElement {
		$parent = $el->parentNode;
		while ( $parent instanceof DOMElement ) {
			if ( in_array( strtolower( $parent->tagName ), $tags, true ) ) {
				return $parent;
			}
			$parent = $parent->parentNode;
		}
		return null;
	}

	/**
	 * Determine whether parsed CSS declarations suppress the keyboard focus outline.
	 *
	 * @param array<string, string> $style_map Parsed CSS property map.
	 * @return bool
	 */
	private static function suppresses_focus_outline( array $style_map ): bool {
		$outline = strtolower( trim( $style_map['outline'] ?? '' ) );
		$ow      = strtolower( trim( $style_map['outline-width'] ?? '' ) );
		$os      = strtolower( trim( $style_map['outline-style'] ?? '' ) );
		return in_array( $outline, array( 'none', '0', '0px' ), true )
			|| in_array( $ow, array( '0', '0px' ), true )
			|| 'none' === $os;
	}

	/**
	 * Determine whether parsed CSS declarations include a real, non-suppressed box-shadow replacement.
	 *
	 * @param array<string, string> $style_map Parsed CSS property map.
	 * @return bool
	 */
	private static function has_visible_box_shadow( array $style_map ): bool {
		$bs = strtolower( trim( $style_map['box-shadow'] ?? '' ) );
		if ( '' === $bs || in_array( $bs, array( 'none', 'unset', 'initial', 'inherit', 'revert', 'revert-layer', '0', '0px', 'transparent' ), true ) ) {
			return false;
		}
		if ( 1 === preg_match( '/\btransparent\s*$/i', $bs ) ) {
			return false;
		}
		if ( 1 === preg_match( '/^0(?:px|em|rem|%)?(?:\s+0(?:px|em|rem|%)?){1,3}(?:\s+(?:transparent|none|currentcolor|#[0-9a-f]{3,8}|rgba?\([^)]*\)|hsla?\([^)]*\)|[a-z]+))?$/i', $bs ) ) {
			return false;
		}
		return true;
	}

	/**
	 * Parse inline style attribute into lowercase property => value map.
	 *
	 * @param string $style Raw style attribute string.
	 * @return array<string, string>
	 */
	private static function parse_inline_style( string $style ): array {
		$map = array();
		foreach ( explode( ';', $style ) as $decl ) {
			$pos = strpos( $decl, ':' );
			if ( false === $pos ) {
				continue;
			}
			$prop = strtolower( trim( substr( $decl, 0, $pos ) ) );
			$val  = trim( (string) preg_replace( '/\s*!important\s*$/i', '', trim( substr( $decl, $pos + 1 ) ) ) );
			if ( '' !== $prop && '' !== $val ) {
				$map[ $prop ] = $val;
			}
		}
		return $map;
	}

	/**
	 * Walk ancestors for an explicit solid inline background color.
	 *
	 * @param DOMElement $el Element node.
	 * @return string|null
	 */
	private static function inherited_inline_background( DOMElement $el ): ?string {
		$parent = $el->parentNode;
		while ( $parent instanceof DOMElement ) {
			if ( $parent->hasAttribute( 'style' ) ) {
				$s = self::parse_inline_style( $parent->getAttribute( 'style' ) );
				if ( isset( $s['background-color'] ) ) {
					return $s['background-color'];
				}
				if ( isset( $s['background'] ) ) {
					$extracted = LBFSG_Color::extract_background_color( $s['background'] );
					if ( null !== $extracted ) {
						return $extracted;
					}
					if ( str_contains( strtolower( $s['background'] ), 'gradient' ) || str_contains( strtolower( $s['background'] ), 'url(' ) ) {
						return null;
					}
				}
			}
			$parent = $parent->parentNode;
		}
		return null;
	}

	/**
	 * Extract direct non-empty text owned directly by an element (ignoring descendants).
	 *
	 * @param DOMElement $el Element node.
	 * @return string
	 */
	private static function direct_text( DOMElement $el ): string {
		$buf = '';
		foreach ( $el->childNodes as $child ) {
			if ( XML_TEXT_NODE === $child->nodeType ) {
				$buf .= ' ' . $child->nodeValue;
			}
		}
		return self::clean_text( $buf );
	}

	/**
	 * Concatenate embedded `<style>` tag contents.
	 *
	 * @param DOMXPath $xpath XPath evaluator.
	 * @return string
	 */
	private static function collect_style_declarations( DOMXPath $xpath ): string {
		$styles = $xpath->query( '//style' );
		$out    = '';
		if ( $styles ) {
			foreach ( $styles as $st ) {
				$out .= "\n" . ( $st->textContent ?? '' );
			}
		}
		return $out;
	}

	/**
	 * Parse viewport meta content directives into lowercase key=>value pairs.
	 *
	 * @param string $content Viewport attribute string.
	 * @return array<string, string>
	 */
	private static function parse_viewport( string $content ): array {
		$out = array();
		foreach ( explode( ',', $content ) as $part ) {
			$eq = strpos( $part, '=' );
			if ( false !== $eq ) {
				$k         = strtolower( trim( substr( $part, 0, $eq ) ) );
				$v         = strtolower( trim( substr( $part, $eq + 1 ) ) );
				$out[ $k ] = $v;
			}
		}
		return $out;
	}

	/**
	 * Check BCP-47 language tag validity.
	 *
	 * @param string $lang Raw lang attribute.
	 * @return bool
	 */
	private static function is_valid_lang( string $lang ): bool {
		$token = trim( $lang );
		if ( '' === $token || strlen( $token ) > 35 ) {
			return false;
		}
		if ( 1 !== preg_match( '/^[a-zA-Z]{2,3}(?:-[a-zA-Z0-9]{2,8})*$/', $token ) ) {
			return false;
		}
		$primary = strtolower( explode( '-', $token, 2 )[0] );
		return ! in_array( $primary, array( 'xx', 'zz' ), true );
	}

	/**
	 * Resolve relative redirect or link URLs safely against base URL.
	 *
	 * @param string $base Base URL.
	 * @param string $rel  Relative or absolute target.
	 * @return string
	 */
	public static function resolve_relative_url( string $base, string $rel ): string {
		$rel = trim( $rel );
		if ( '' === $rel ) {
			return $base;
		}
		if ( 1 === preg_match( '#^[a-z][a-z0-9+\-.]*://#i', $rel ) ) {
			return $rel;
		}
		$parts = wp_parse_url( $base );
		if ( ! is_array( $parts ) || empty( $parts['scheme'] ) || empty( $parts['host'] ) ) {
			return $rel;
		}
		$port   = isset( $parts['port'] ) ? ':' . (int) $parts['port'] : '';
		$origin = $parts['scheme'] . '://' . $parts['host'] . $port;
		if ( str_starts_with( $rel, '//' ) ) {
			return $parts['scheme'] . ':' . $rel;
		}
		if ( str_starts_with( $rel, '/' ) ) {
			return $origin . $rel;
		}
		$path = (string) ( $parts['path'] ?? '/' );
		$dir  = rtrim( substr( $path, 0, (int) strrpos( $path, '/' ) + 1 ), '/' );
		return $origin . ( '' === $dir ? '' : $dir ) . '/' . $rel;
	}

	/**
	 * Check whether URL contains any matching keyword.
	 *
	 * @param string             $url   URL string.
	 * @param array<int, string> $terms Keywords.
	 * @return bool
	 */
	private static function url_matches_terms( string $url, array $terms ): bool {
		$compact = str_replace( array( '-', '_' ), '', strtolower( $url ) );
		foreach ( $terms as $term ) {
			if ( str_contains( $compact, str_replace( array( '-', '_' ), '', $term ) ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Safely serialize a DOM node snippet for evidence reporting.
	 *
	 * @param DOMDocument $dom  Document instance.
	 * @param DOMNode     $node Target node.
	 * @return string
	 */
	private static function node_snippet( DOMDocument $dom, DOMNode $node ): string {
		$raw = $dom->saveHTML( $node );
		return LBFSG_Rules::truncate_snippet( is_string( $raw ) ? $raw : $node->nodeName );
	}

	/**
	 * Normalize whitespace in text strings.
	 *
	 * @param string $text Input text.
	 * @return string
	 */
	private static function clean_text( string $text ): string {
		return trim( (string) preg_replace( '/\s+/', ' ', $text ) );
	}
}
