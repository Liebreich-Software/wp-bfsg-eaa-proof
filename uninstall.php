<?php
/**
 * Uninstall handler for Liebreich BFSG & EAA Proof.
 *
 * Deletes only options, transients, and scheduled hooks owned by this plugin (`lbfsg_*`).
 * Does NOT touch posts, pages, WooCommerce orders, or third-party plugin data.
 *
 * @package LiebreichBfsgProof
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

$lbfsg_options = array(
	'lbfsg_version',
	'lbfsg_settings',
	'lbfsg_snapshots',
	'lbfsg_latest_scan',
	'lbfsg_statement_data',
	'lbfsg_license_key',
	'lbfsg_license_state',
	'lbfsg_proof_signing_keys',
	'lbfsg_drift_alert',
	'lbfsg_baseline_snapshot_id',
	'lbfsg_activated_at',
	'lbfsg_last_cron_run',
	'lbfsg_rate_limit_log',
);

foreach ( $lbfsg_options as $lbfsg_option_name ) {
	delete_option( $lbfsg_option_name );
	delete_site_option( $lbfsg_option_name );
}

delete_transient( 'lbfsg_scan_lock' );
delete_transient( 'lbfsg_admin_drift_notice' );
delete_site_transient( 'lbfsg_scan_lock' );

if ( function_exists( 'wp_clear_scheduled_hook' ) ) {
	wp_clear_scheduled_hook( 'lbfsg_weekly_drift_scan' );
	wp_clear_scheduled_hook( 'lbfsg_deferred_change_scan' );
}
