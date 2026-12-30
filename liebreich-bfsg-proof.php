<?php
/**
 * Plugin Name:       Liebreich BFSG & EAA Proof
 * Plugin URI:        https://liebreichsoftware.com/de/woocommerce-wordpress-bfsg/
 * Description:       Local-first, zero-overlay WCAG 2.2 AA, EU EAA & German BFSG compliance auditor, WooCommerce checkout checker, DE/EN/FR Barrierefreiheitserklärung generator, and tamper-evident SHA-256/Ed25519 proof log.
 * Version:           1.0.0
 * Requires at least: 6.2
 * Requires PHP:      8.1
 * Tested up to:      7.2
 * Author:            Liebreich Software
 * Author URI:        https://liebreichsoftware.com/
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       liebreich-bfsg-proof
 * Domain Path:       /languages
 * WC requires at least: 7.0
 * WC tested up to:   11.4
 *
 * @package LiebreichBfsgProof
 */

defined( 'ABSPATH' ) || exit;

define( 'LBFSG_VERSION', '1.0.0' );
define( 'LBFSG_PLUGIN_FILE', __FILE__ );
define( 'LBFSG_PLUGIN_DIR', plugin_dir_path( __FILE__ ) );
define( 'LBFSG_PLUGIN_URL', plugin_dir_url( __FILE__ ) );
define( 'LBFSG_PLUGIN_BASENAME', plugin_basename( __FILE__ ) );
define( 'LBFSG_OPTION_PREFIX', 'lbfsg_' );
define( 'LBFSG_MIN_PHP_VERSION', '8.1.0' );

if ( version_compare( PHP_VERSION, LBFSG_MIN_PHP_VERSION, '<' ) ) {
	add_action(
		'admin_notices',
		static function (): void {
			if ( ! current_user_can( 'manage_options' ) ) {
				return;
			}
			printf(
				'<div class="notice notice-error"><p>%s</p></div>',
				esc_html(
					sprintf(
						/* translators: %s: required PHP version */
						__( 'Liebreich BFSG & EAA Proof requires PHP %s or higher. Please upgrade PHP to activate the plugin.', 'liebreich-bfsg-proof' ),
						LBFSG_MIN_PHP_VERSION
					)
				)
			);
		}
	);
	return;
}

require_once LBFSG_PLUGIN_DIR . 'includes/class-lbfsg-color.php';
require_once LBFSG_PLUGIN_DIR . 'includes/class-lbfsg-rules.php';
require_once LBFSG_PLUGIN_DIR . 'includes/class-lbfsg-license.php';
require_once LBFSG_PLUGIN_DIR . 'includes/class-lbfsg-scanner.php';
require_once LBFSG_PLUGIN_DIR . 'includes/class-lbfsg-statement.php';
require_once LBFSG_PLUGIN_DIR . 'includes/class-lbfsg-proof.php';
require_once LBFSG_PLUGIN_DIR . 'includes/class-lbfsg-cron.php';
require_once LBFSG_PLUGIN_DIR . 'includes/class-lbfsg-rest.php';
require_once LBFSG_PLUGIN_DIR . 'admin/class-lbfsg-admin.php';
require_once LBFSG_PLUGIN_DIR . 'includes/class-lbfsg-plugin.php';

register_activation_hook( __FILE__, array( 'LBFSG_Plugin', 'activate' ) );
register_deactivation_hook( __FILE__, array( 'LBFSG_Plugin', 'deactivate' ) );

add_action(
	'before_woocommerce_init',
	static function (): void {
		if ( class_exists( '\Automattic\WooCommerce\Utilities\FeaturesUtil' ) ) {
			\Automattic\WooCommerce\Utilities\FeaturesUtil::declare_compatibility( 'custom_order_tables', __FILE__, true );
		}
	}
);

LBFSG_Plugin::instance();
