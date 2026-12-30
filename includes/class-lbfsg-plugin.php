<?php
/**
 * Main plugin coordinator for Liebreich BFSG & EAA Proof.
 *
 * Zero-bloat WordPress.org citizen:
 * - Zero top-level admin sidebar hijacking (single clean entry under Tools -> BFSG Proof).
 * - Zero external CDNs, zero frontend JS bloat on normal visitor pages.
 * - Minimal (< 2 KB) CSS enqueued ONLY on pages rendering `[liebreich_bfsg_statement]` or the block.
 *
 * @package LiebreichBfsgProof
 */

defined( 'ABSPATH' ) || exit;

/**
 * Class LBFSG_Plugin
 */
final class LBFSG_Plugin {

	/**
	 * Singleton instance.
	 *
	 * @var self|null
	 */
	private static ?self $instance = null;

	/**
	 * Return singleton instance.
	 *
	 * @return self
	 */
	public static function instance(): self {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	/**
	 * Wire WordPress hooks cleanly.
	 */
	private function __construct() {
		add_action( 'init', array( $this, 'register_shortcode_and_block' ) );
		add_action( 'rest_api_init', array( 'LBFSG_REST', 'register_routes' ) );
		add_filter( 'plugin_action_links_' . LBFSG_PLUGIN_BASENAME, array( $this, 'add_action_links' ) );

		LBFSG_Cron::register();

		if ( is_admin() ) {
			LBFSG_Admin::register();
		}
	}

	/**
	 * Activation hook — records baseline timestamp without heavy blocking network calls.
	 */
	public static function activate(): void {
		add_option( 'lbfsg_version', LBFSG_VERSION, '', false );
		add_option( 'lbfsg_activated_at', gmdate( 'Y-m-d\TH:i:s\Z' ), '', false );
		add_option(
			'lbfsg_settings',
			array(
				'email_alerts'      => 0,
				'alert_email'       => sanitize_email( (string) get_option( 'admin_email', '' ) ),
				'agency_name'       => '',
				'agency_url'        => '',
				'agency_accent_hex' => '#0b57d0',
			),
			'',
			false
		);
		LBFSG_Cron::schedule();
	}

	/**
	 * Deactivation hook — clears scheduled hooks while keeping audit snapshots intact.
	 */
	public static function deactivate(): void {
		LBFSG_Cron::unschedule();
	}

	/**
	 * Register `[liebreich_bfsg_statement]` shortcode and `liebreich-bfsg/statement` Gutenberg block.
	 */
	public function register_shortcode_and_block(): void {
		add_shortcode( 'liebreich_bfsg_statement', array( $this, 'render_statement_shortcode' ) );

		if ( function_exists( 'register_block_type' ) ) {
			$block_dir = LBFSG_PLUGIN_DIR . 'blocks/statement';
			if ( file_exists( $block_dir . '/block.json' ) ) {
				register_block_type( $block_dir );
			}
		}
	}

	/**
	 * Shortcode callback for `[liebreich_bfsg_statement lang="de|en|fr"]`.
	 *
	 * @param array<string, mixed>|string $atts Shortcode attributes.
	 * @return string
	 */
	public function render_statement_shortcode( array|string $atts = array() ): string {
		wp_enqueue_style(
			'lbfsg-statement',
			LBFSG_PLUGIN_URL . 'assets/frontend-statement.css',
			array(),
			LBFSG_VERSION
		);
		$parsed = shortcode_atts(
			array(
				'lang' => '',
			),
			is_array( $atts ) ? $atts : array(),
			'liebreich_bfsg_statement'
		);
		return LBFSG_Statement::render( $parsed );
	}

	/**
	 * Add direct Settings/Open link on Plugins list screen (zero promo links!).
	 *
	 * @param array<int, string> $links Existing plugin action links.
	 * @return array<int, string>
	 */
	public function add_action_links( array $links ): array {
		$url = admin_url( 'tools.php?page=liebreich-bfsg-proof' );
		array_unshift(
			$links,
			'<a href="' . esc_url( $url ) . '">' . esc_html__( 'Open Scanner', 'liebreich-bfsg-proof' ) . '</a>'
		);
		return $links;
	}
}
