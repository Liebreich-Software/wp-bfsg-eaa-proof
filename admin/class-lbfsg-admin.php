<?php
/**
 * WordPress admin controller for Liebreich BFSG & EAA Proof.
 *
 * Clean, zero-bloat WP citizen:
 * - Single submenu item under Tools -> BFSG Proof (zero Elementor-style menu hijacking!).
 * - Assets strictly enqueued only on this plugin's screen.
 * - Every POST / GET export action verifies `manage_options` and WordPress nonce.
 *
 * @package LiebreichBfsgProof
 */

defined( 'ABSPATH' ) || exit;

/**
 * Class LBFSG_Admin
 */
final class LBFSG_Admin {

	public const SCREEN_SLUG = 'liebreich-bfsg-proof';
	public const NONCE_ACTION = 'lbfsg_admin_action';

	/**
	 * Register admin hooks.
	 */
	public static function register(): void {
		add_action( 'admin_menu', array( self::class, 'add_menu_page' ) );
		add_action( 'admin_enqueue_scripts', array( self::class, 'enqueue_assets' ) );
		add_action( 'admin_init', array( self::class, 'handle_actions' ) );
	}

	/**
	 * Register clean single submenu under Tools (`tools.php?page=liebreich-bfsg-proof`).
	 */
	public static function add_menu_page(): void {
		add_management_page(
			__( 'Liebreich BFSG & EAA Proof', 'liebreich-bfsg-proof' ),
			__( 'BFSG Proof', 'liebreich-bfsg-proof' ),
			'manage_options',
			self::SCREEN_SLUG,
			array( self::class, 'render_dashboard' )
		);
	}

	/**
	 * Enqueue zero-dependency admin CSS/JS strictly on this plugin screen.
	 *
	 * @param string $hook_suffix Current WP admin screen hook.
	 */
	public static function enqueue_assets( string $hook_suffix ): void {
		if ( 'tools_page_' . self::SCREEN_SLUG !== $hook_suffix ) {
			return;
		}
		wp_enqueue_style(
			'lbfsg-admin',
			LBFSG_PLUGIN_URL . 'assets/admin.css',
			array(),
			LBFSG_VERSION
		);
		wp_enqueue_script(
			'lbfsg-admin',
			LBFSG_PLUGIN_URL . 'assets/admin.js',
			array(),
			LBFSG_VERSION,
			true
		);
		wp_localize_script(
			'lbfsg-admin',
			'lbfsgConfig',
			array(
				'restUrl'     => esc_url_raw( rest_url( LBFSG_REST::NAMESPACE ) ),
				'nonce'       => wp_create_nonce( 'wp_rest' ),
				'adminNonce'  => wp_create_nonce( self::NONCE_ACTION ),
				'homeUrl'     => esc_url_raw( home_url( '/' ) ),
				'reportUrl'   => esc_url_raw( wp_nonce_url( admin_url( 'tools.php?page=' . self::SCREEN_SLUG . '&lbfsg_action=report_a4' ), self::NONCE_ACTION ) ),
				'csvUrl'      => esc_url_raw( wp_nonce_url( admin_url( 'tools.php?page=' . self::SCREEN_SLUG . '&lbfsg_action=download_csv' ), self::NONCE_ACTION ) ),
				'i18n'        => array(
					'scanning'     => __( 'Scanning site pages locally…', 'liebreich-bfsg-proof' ),
					'scanDone'     => __( 'Local audit complete. Proof snapshot appended.', 'liebreich-bfsg-proof' ),
					'scanError'    => __( 'Scan failed: ', 'liebreich-bfsg-proof' ),
					'copied'       => __( 'Copied', 'liebreich-bfsg-proof' ),
					'copyFix'      => __( 'Copy Fix', 'liebreich-bfsg-proof' ),
					'chainValid'   => __( 'Integrity Verified: SHA-256 hash chain intact.', 'liebreich-bfsg-proof' ),
					'chainBroken'  => __( 'INTEGRITY ALERT: Tampering detected at snapshot #', 'liebreich-bfsg-proof' ),
					'noIssues'     => __( 'No findings match the current filter.', 'liebreich-bfsg-proof' ),
					'licenseSaved' => __( 'License verified and saved.', 'liebreich-bfsg-proof' ),
					'licenseError' => __( 'License rejected: ', 'liebreich-bfsg-proof' ),
					'stmtSaved'    => __( 'Accessibility statement saved.', 'liebreich-bfsg-proof' ),
				),
			)
		);
	}

	/**
	 * Handle nonce-protected form POSTs and download/print views.
	 */
	public static function handle_actions(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		if ( ! isset( $_REQUEST['page'] ) || self::SCREEN_SLUG !== sanitize_key( wp_unslash( $_REQUEST['page'] ) ) ) {
			return;
		}

		// GET actions: CSV export & printable A4 Client Report.
		if ( isset( $_GET['lbfsg_action'] ) ) {
			$action = sanitize_key( wp_unslash( $_GET['lbfsg_action'] ) );
			if ( ! check_admin_referer( self::NONCE_ACTION ) ) {
				wp_die( esc_html__( 'Security check failed.', 'liebreich-bfsg-proof' ), 403 );
			}
			if ( 'download_csv' === $action ) {
				self::stream_csv_download();
			} elseif ( 'report_a4' === $action ) {
				self::render_a4_report();
			}
		}

		// POST actions: Settings, Statement, License, Site Ed25519 Keypair generation.
		if ( isset( $_POST['lbfsg_post_action'] ) ) {
			if ( ! check_admin_referer( self::NONCE_ACTION, 'lbfsg_nonce' ) ) {
				wp_die( esc_html__( 'Security check failed.', 'liebreich-bfsg-proof' ), 403 );
			}
			$post_action = sanitize_key( wp_unslash( $_POST['lbfsg_post_action'] ) );

			if ( 'save_settings' === $post_action ) {
				$raw_email = isset( $_POST['alert_email'] ) ? sanitize_email( wp_unslash( $_POST['alert_email'] ) ) : '';
				$hex       = isset( $_POST['agency_accent_hex'] ) ? sanitize_hex_color( wp_unslash( $_POST['agency_accent_hex'] ) ) : '#0b57d0';
				$settings  = array(
					'email_alerts'      => ! empty( $_POST['email_alerts'] ) ? 1 : 0,
					'alert_email'       => $raw_email,
					'agency_name'       => isset( $_POST['agency_name'] ) ? sanitize_text_field( wp_unslash( $_POST['agency_name'] ) ) : '',
					'agency_url'        => isset( $_POST['agency_url'] ) ? esc_url_raw( wp_unslash( $_POST['agency_url'] ) ) : '',
					'agency_accent_hex' => $hex ? $hex : '#0b57d0',
				);
				update_option( 'lbfsg_settings', $settings, false );
			} elseif ( 'save_statement' === $post_action ) {
				$input = array(
					'language'            => isset( $_POST['language'] ) ? sanitize_key( wp_unslash( $_POST['language'] ) ) : 'de',
					'organization_name'   => isset( $_POST['organization_name'] ) ? sanitize_text_field( wp_unslash( $_POST['organization_name'] ) ) : '',
					'service_url'         => isset( $_POST['service_url'] ) ? esc_url_raw( wp_unslash( $_POST['service_url'] ) ) : '',
					'service_description' => isset( $_POST['service_description'] ) ? sanitize_textarea_field( wp_unslash( $_POST['service_description'] ) ) : '',
					'feedback_email'      => isset( $_POST['feedback_email'] ) ? sanitize_email( wp_unslash( $_POST['feedback_email'] ) ) : '',
					'feedback_phone'      => isset( $_POST['feedback_phone'] ) ? sanitize_text_field( wp_unslash( $_POST['feedback_phone'] ) ) : '',
					'feedback_url'        => isset( $_POST['feedback_url'] ) ? esc_url_raw( wp_unslash( $_POST['feedback_url'] ) ) : '',
					'response_days'       => isset( $_POST['response_days'] ) ? absint( $_POST['response_days'] ) : 5,
					'remediation_eta'     => isset( $_POST['remediation_eta'] ) ? sanitize_text_field( wp_unslash( $_POST['remediation_eta'] ) ) : '',
					'authority_name'      => isset( $_POST['authority_name'] ) ? sanitize_text_field( wp_unslash( $_POST['authority_name'] ) ) : '',
					'authority_address'   => isset( $_POST['authority_address'] ) ? sanitize_textarea_field( wp_unslash( $_POST['authority_address'] ) ) : '',
					'authority_contact'   => isset( $_POST['authority_contact'] ) ? sanitize_text_field( wp_unslash( $_POST['authority_contact'] ) ) : '',
					'last_reviewed'       => isset( $_POST['last_reviewed'] ) ? sanitize_text_field( wp_unslash( $_POST['last_reviewed'] ) ) : gmdate( 'Y-m-d' ),
				);
				LBFSG_Statement::save_data( $input );
			} elseif ( 'generate_keypair' === $post_action ) {
				$force_rotate = ! empty( $_POST['lbfsg_confirm_rotate'] ) && '1' === sanitize_text_field( wp_unslash( $_POST['lbfsg_confirm_rotate'] ) );
				if ( $force_rotate ) {
					if ( ! check_admin_referer( 'lbfsg_rotate_keypair', 'lbfsg_rotate_nonce' ) ) {
						wp_die( esc_html__( 'Key rotation confirmation nonce failed.', 'liebreich-bfsg-proof' ), 403 );
					}
				}
				$kp_result = LBFSG_Proof::generate_site_keypair( $force_rotate );
				if ( is_wp_error( $kp_result ) ) {
					wp_die( esc_html( $kp_result->get_error_message() ), 409 );
				}
			} elseif ( 'save_license' === $post_action ) {
				$raw_key = isset( $_POST['license_key'] ) ? sanitize_text_field( wp_unslash( $_POST['license_key'] ) ) : '';
				LBFSG_License::activate_key( $raw_key );
			}

			wp_safe_redirect( admin_url( 'tools.php?page=' . self::SCREEN_SLUG . '&lbfsg_updated=1' ) );
			exit;
		}
	}

	/**
	 * Stream CWE-1236-safe CSV export download and exit.
	 */
	private static function stream_csv_download(): void {
		$scan     = get_option( LBFSG_Proof::OPTION_LATEST, array() );
		$snaps    = LBFSG_Proof::get_snapshots();
		$latest   = ! empty( $snaps ) ? $snaps[ count( $snaps ) - 1 ] : null;
		$csv      = LBFSG_Proof::export_findings_csv( is_array( $scan ) ? $scan : array(), $latest );
		$filename = 'liebreich-bfsg-findings-' . gmdate( 'Y-m-d' ) . '.csv';

		nocache_headers();
		header( 'Content-Type: text/csv; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="' . $filename . '"' );
		header( 'X-Content-Type-Options: nosniff' );
		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Properly RFC-4180 + CWE-1236 escaped CSV output.
		echo $csv;
		exit;
	}

	/**
	 * Render standalone printable A4 Client Compliance Report and exit.
	 */
	private static function render_a4_report(): void {
		$scan        = get_option( LBFSG_Proof::OPTION_LATEST, array() );
		$snapshots   = LBFSG_Proof::get_snapshots();
		$latest_snap = ! empty( $snapshots ) ? $snapshots[ count( $snapshots ) - 1 ] : null;
		$chain_check = LBFSG_Proof::verify_chain( $snapshots );
		$settings    = get_option( 'lbfsg_settings', array() );
		$license     = LBFSG_License::status();
		$white_label = in_array( 'white_label_a4', $license['features'], true );
		$pubkey      = LBFSG_Proof::public_key_info();
		nocache_headers();
		header( 'X-Content-Type-Options: nosniff' );
		header( 'X-Frame-Options: SAMEORIGIN' );
		header( 'Referrer-Policy: no-referrer' );
		header( "Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; object-src 'none'; frame-ancestors 'self';" );
		include LBFSG_PLUGIN_DIR . 'admin/views/report-a4.php';
		exit;
	}

	/**
	 * Render main WCAG AAA dashboard view.
	 */
	public static function render_dashboard(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to access this page.', 'liebreich-bfsg-proof' ), 403 );
		}

		$scan        = get_option( LBFSG_Proof::OPTION_LATEST, null );
		$snapshots   = array_reverse( LBFSG_Proof::get_snapshots() );
		$chain_check = LBFSG_Proof::verify_chain( LBFSG_Proof::get_snapshots() );
		$statement   = LBFSG_Statement::get_data();
		$stmt_html   = LBFSG_Statement::render();
		$settings    = get_option( 'lbfsg_settings', array() );
		if ( ! is_array( $settings ) ) {
			$settings = array();
		}
		$license     = LBFSG_License::status();
		$plans       = LBFSG_License::plans();
		$pubkey      = LBFSG_Proof::public_key_info();
		$drift_alert = get_option( LBFSG_Cron::OPTION_DRIFT, null );
		$updated     = isset( $_GET['lbfsg_updated'] );

		include LBFSG_PLUGIN_DIR . 'admin/views/dashboard.php';
	}
}
