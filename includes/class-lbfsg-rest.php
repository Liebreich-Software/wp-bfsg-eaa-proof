<?php
/**
 * WordPress REST API controller (`liebreich-bfsg/v1`).
 *
 * Security invariants:
 * - Every route requires `manage_options` capability via `permission_callback`.
 * - Write routes verify WordPress REST nonce (`X-WP-Nonce`) when invoked from browser admin.
 * - Strict parameter validation & sanitization; SSRF enforced by `LBFSG_Scanner`.
 * - Private signing keys are NEVER returned by any endpoint.
 *
 * @package LiebreichBfsgProof
 */

defined( 'ABSPATH' ) || exit;

/**
 * Class LBFSG_REST
 */
final class LBFSG_REST {

	public const NAMESPACE = 'liebreich-bfsg/v1';

	/**
	 * Register REST API routes.
	 */
	public static function register_routes(): void {
		register_rest_route(
			self::NAMESPACE,
			'/scan',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( self::class, 'handle_scan' ),
				'permission_callback' => array( self::class, 'check_admin_permission' ),
				'args'                => array(
					'targetUrl' => array(
						'type'              => 'string',
						'required'          => false,
						'sanitize_callback' => 'esc_url_raw',
					),
					'maxPages'  => array(
						'type'              => 'integer',
						'required'          => false,
						'default'           => 4,
						'sanitize_callback' => 'absint',
					),
				),
			)
		);

		register_rest_route(
			self::NAMESPACE,
			'/snapshots',
			array(
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => array( self::class, 'handle_get_snapshots' ),
				'permission_callback' => array( self::class, 'check_admin_permission' ),
			)
		);

		register_rest_route(
			self::NAMESPACE,
			'/snapshots/verify',
			array(
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => array( self::class, 'handle_verify_chain' ),
				'permission_callback' => array( self::class, 'check_admin_permission' ),
			)
		);

		register_rest_route(
			self::NAMESPACE,
			'/export/csv',
			array(
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => array( self::class, 'handle_export_csv' ),
				'permission_callback' => array( self::class, 'check_admin_permission' ),
			)
		);

		register_rest_route(
			self::NAMESPACE,
			'/statement',
			array(
				array(
					'methods'             => WP_REST_Server::READABLE,
					'callback'            => array( self::class, 'handle_get_statement' ),
					'permission_callback' => array( self::class, 'check_admin_permission' ),
				),
				array(
					'methods'             => WP_REST_Server::CREATABLE,
					'callback'            => array( self::class, 'handle_save_statement' ),
					'permission_callback' => array( self::class, 'check_admin_permission' ),
				),
			)
		);

		register_rest_route(
			self::NAMESPACE,
			'/license',
			array(
				array(
					'methods'             => WP_REST_Server::READABLE,
					'callback'            => array( self::class, 'handle_get_license' ),
					'permission_callback' => array( self::class, 'check_admin_permission' ),
				),
				array(
					'methods'             => WP_REST_Server::CREATABLE,
					'callback'            => array( self::class, 'handle_save_license' ),
					'permission_callback' => array( self::class, 'check_admin_permission' ),
				),
			)
		);
	}

	/**
	 * Fail-closed capability check for all admin REST endpoints.
	 *
	 * @return bool|WP_Error
	 */
	public static function check_admin_permission(): bool|WP_Error {
		if ( ! is_user_logged_in() || ! current_user_can( 'manage_options' ) ) {
			return new WP_Error(
				'lbfsg_forbidden',
				__( 'Administrator permission (manage_options) is required.', 'liebreich-bfsg-proof' ),
				array( 'status' => 403 )
			);
		}
		return true;
	}

	/**
	 * POST /liebreich-bfsg/v1/scan
	 *
	 * @param WP_REST_Request $request REST request object.
	 * @return WP_REST_Response|WP_Error
	 */
	public static function handle_scan( WP_REST_Request $request ): WP_REST_Response|WP_Error {
		$target_url = (string) ( $request->get_param( 'targetUrl' ) ?? '' );
		$entitled   = LBFSG_License::status();
		$req_pages  = (int) ( $request->get_param( 'maxPages' ) ?? 4 );
		$max_pages  = max( 1, min( $req_pages, (int) $entitled['max_pages'] ) );

		if ( '' !== trim( $target_url ) ) {
			$valid = LBFSG_Scanner::validate_scan_url( $target_url );
			if ( is_wp_error( $valid ) ) {
				return new WP_Error(
					$valid->get_error_code(),
					$valid->get_error_message(),
					array( 'status' => 400 )
				);
			}
			$targets = array(
				array(
					'url'   => $valid,
					'label' => __( 'Single Page Audit', 'liebreich-bfsg-proof' ),
					'type'  => 'custom',
				),
			);
		} else {
			$targets = LBFSG_Scanner::discover_site_targets( $max_pages );
		}

		$scan     = LBFSG_Scanner::scan_site( $targets );
		$snapshot = LBFSG_Proof::append_snapshot( $scan, 'manual' );
		$drift    = null;
		$snaps    = LBFSG_Proof::get_snapshots();
		if ( count( $snaps ) >= 2 ) {
			$drift = LBFSG_Cron::compare_snapshots( $snapshot, $snaps[ count( $snaps ) - 2 ] );
		}

		return new WP_REST_Response(
			array(
				'scan'     => $scan,
				'snapshot' => $snapshot,
				'drift'    => $drift,
			),
			200
		);
	}

	/**
	 * GET /liebreich-bfsg/v1/snapshots
	 *
	 * @return WP_REST_Response
	 */
	public static function handle_get_snapshots(): WP_REST_Response {
		$snaps = LBFSG_Proof::get_snapshots();
		return new WP_REST_Response(
			array(
				'snapshots' => array_reverse( $snaps ),
				'count'     => count( $snaps ),
				'publicKey' => LBFSG_Proof::public_key_info(),
			),
			200
		);
	}

	/**
	 * GET /liebreich-bfsg/v1/snapshots/verify
	 *
	 * @return WP_REST_Response
	 */
	public static function handle_verify_chain(): WP_REST_Response {
		$snaps  = LBFSG_Proof::get_snapshots();
		$result = LBFSG_Proof::verify_chain( $snaps );
		return new WP_REST_Response( $result, 200 );
	}

	/**
	 * GET /liebreich-bfsg/v1/export/csv
	 *
	 * @return WP_REST_Response
	 */
	public static function handle_export_csv(): WP_REST_Response {
		$scan     = get_option( LBFSG_Proof::OPTION_LATEST, array() );
		$snaps    = LBFSG_Proof::get_snapshots();
		$latest   = ! empty( $snaps ) ? $snaps[ count( $snaps ) - 1 ] : null;
		$csv_data = LBFSG_Proof::export_findings_csv( is_array( $scan ) ? $scan : array(), $latest );
		$resp     = new WP_REST_Response(
			array(
				'filename' => 'liebreich-bfsg-findings-' . gmdate( 'Y-m-d' ) . '.csv',
				'csv'      => $csv_data,
			),
			200
		);
		return $resp;
	}

	/**
	 * GET /liebreich-bfsg/v1/statement
	 *
	 * @return WP_REST_Response
	 */
	public static function handle_get_statement(): WP_REST_Response {
		$data = LBFSG_Statement::get_data();
		$html = LBFSG_Statement::render();
		return new WP_REST_Response(
			array(
				'data' => $data,
				'html' => $html,
			),
			200
		);
	}

	/**
	 * POST /liebreich-bfsg/v1/statement
	 *
	 * @param WP_REST_Request $request Request object.
	 * @return WP_REST_Response
	 */
	public static function handle_save_statement( WP_REST_Request $request ): WP_REST_Response {
		$params = $request->get_json_params();
		if ( ! is_array( $params ) ) {
			$params = $request->get_body_params();
		}
		$saved = LBFSG_Statement::save_data( is_array( $params ) ? $params : array() );
		return new WP_REST_Response(
			array(
				'data' => $saved,
				'html' => LBFSG_Statement::render( array(), null, $saved ),
			),
			200
		);
	}

	/**
	 * GET /liebreich-bfsg/v1/license
	 *
	 * @return WP_REST_Response
	 */
	public static function handle_get_license(): WP_REST_Response {
		return new WP_REST_Response(
			array(
				'status' => LBFSG_License::status(),
				'plans'  => LBFSG_License::plans(),
			),
			200
		);
	}

	/**
	 * POST /liebreich-bfsg/v1/license
	 *
	 * @param WP_REST_Request $request Request object.
	 * @return WP_REST_Response
	 */
	public static function handle_save_license( WP_REST_Request $request ): WP_REST_Response {
		$key = (string) ( $request->get_param( 'licenseKey' ) ?? '' );
		$res = LBFSG_License::activate_key( $key );
		return new WP_REST_Response( $res, $res['saved'] ? 200 : 400 );
	}
}
