<?php
/**
 * Scheduled WP-Cron & post-update WCAG/BFSG regression drift detector (Pro feature).
 *
 * Strictly local & opt-in: never phones home, never pings external SaaS.
 * Alerts site administrators via dashboard notice and optional `wp_mail()` when a
 * theme switch, plugin update, or weekly cron scan introduces new WCAG rule failures
 * or drops the site accessibility score.
 *
 * @package LiebreichBfsgProof
 */

defined( 'ABSPATH' ) || exit;

/**
 * Class LBFSG_Cron
 */
final class LBFSG_Cron {

	public const HOOK_WEEKLY    = 'lbfsg_weekly_drift_scan';
	public const HOOK_DEFERRED  = 'lbfsg_deferred_change_scan';
	public const OPTION_DRIFT   = 'lbfsg_drift_alert';
	public const OPTION_LAST    = 'lbfsg_last_cron_run';

	/**
	 * Register cron hooks and theme/plugin/post-publish listeners.
	 */
	public static function register(): void {
		add_action( self::HOOK_WEEKLY, array( self::class, 'run_weekly_scan' ) );
		add_action( self::HOOK_DEFERRED, array( self::class, 'run_change_scan' ) );
		add_action( 'switch_theme', array( self::class, 'schedule_change_scan' ) );
		add_action( 'upgrader_process_complete', array( self::class, 'schedule_change_scan' ) );
		add_action( 'admin_notices', array( self::class, 'render_drift_notice' ) );
	}

	/**
	 * Schedule weekly recurring WP-Cron event.
	 */
	public static function schedule(): void {
		if ( function_exists( 'wp_next_scheduled' ) && function_exists( 'wp_schedule_event' ) ) {
			if ( ! wp_next_scheduled( self::HOOK_WEEKLY ) ) {
				wp_schedule_event( time() + HOUR_IN_SECONDS, 'weekly', self::HOOK_WEEKLY );
			}
		}
	}

	/**
	 * Unschedule all plugin cron events cleanly.
	 */
	public static function unschedule(): void {
		if ( function_exists( 'wp_clear_scheduled_hook' ) ) {
			wp_clear_scheduled_hook( self::HOOK_WEEKLY );
			wp_clear_scheduled_hook( self::HOOK_DEFERRED );
		}
	}

	/**
	 * Queue a deferred single drift scan 2 minutes after theme/plugin updates.
	 */
	public static function schedule_change_scan(): void {
		if ( ! LBFSG_License::has_feature( 'cron_drift_alerts' ) ) {
			return;
		}
		if ( function_exists( 'wp_next_scheduled' ) && function_exists( 'wp_schedule_single_event' ) ) {
			if ( ! wp_next_scheduled( self::HOOK_DEFERRED ) ) {
				wp_schedule_single_event( time() + 120, self::HOOK_DEFERRED );
			}
		}
	}

	/**
	 * Compute deterministic regression diff between two snapshots.
	 *
	 * @param array<string, mixed>      $latest   Newest snapshot or scan.
	 * @param array<string, mixed>|null $baseline Previous baseline snapshot or scan.
	 * @return array{hasDrift:bool, scoreDelta:int, newRules:array<int,string>, resolvedRules:array<int,string>, newCritical:int}
	 */
	public static function compare_snapshots( array $latest, ?array $baseline ): array {
		if ( ! is_array( $baseline ) ) {
			return array(
				'hasDrift'      => false,
				'scoreDelta'    => 0,
				'newRules'      => array(),
				'resolvedRules' => array(),
				'newCritical'   => 0,
			);
		}
		$old_rules = array_values( array_unique( array_map( 'strval', (array) ( $baseline['ruleIds'] ?? array() ) ) ) );
		$new_rules = array_values( array_unique( array_map( 'strval', (array) ( $latest['ruleIds'] ?? array() ) ) ) );
		$added     = array_values( array_diff( $new_rules, $old_rules ) );
		$resolved  = array_values( array_diff( $old_rules, $new_rules ) );
		sort( $added );
		sort( $resolved );

		$score_delta  = (int) ( $latest['accessibilityScore'] ?? 0 ) - (int) ( $baseline['accessibilityScore'] ?? 0 );
		$new_critical = max( 0, (int) ( $latest['criticalCount'] ?? 0 ) - (int) ( $baseline['criticalCount'] ?? 0 ) );
		$has_drift    = ( ! empty( $added ) || $score_delta < 0 || $new_critical > 0 );

		return array(
			'hasDrift'      => $has_drift,
			'scoreDelta'    => $score_delta,
			'newRules'      => $added,
			'resolvedRules' => $resolved,
			'newCritical'   => $new_critical,
		);
	}

	/**
	 * Execute weekly drift scan (fail-closed to Pro plans).
	 */
	public static function run_weekly_scan(): void {
		self::execute_drift_scan( 'cron_weekly' );
	}

	/**
	 * Execute post-update drift scan (fail-closed to Pro plans).
	 */
	public static function run_change_scan(): void {
		self::execute_drift_scan( 'post_update' );
	}

	/**
	 * Shared execution routine for scheduled scans.
	 *
	 * @param string $trigger cron_weekly | post_update.
	 * @return array<string, mixed>|null
	 */
	public static function execute_drift_scan( string $trigger ): ?array {
		if ( ! LBFSG_License::has_feature( 'cron_drift_alerts' ) ) {
			return null;
		}
		if ( function_exists( 'get_transient' ) && get_transient( 'lbfsg_scan_lock' ) ) {
			return null;
		}
		if ( function_exists( 'set_transient' ) ) {
			set_transient( 'lbfsg_scan_lock', 1, 120 );
		}

		try {
			$snapshots = LBFSG_Proof::get_snapshots();
			$baseline  = ! empty( $snapshots ) ? $snapshots[ count( $snapshots ) - 1 ] : null;
			$max_pages = LBFSG_License::status()['max_pages'];
			$targets   = LBFSG_Scanner::discover_site_targets( $max_pages );
			$scan      = LBFSG_Scanner::scan_site( $targets );
			$snapshot  = LBFSG_Proof::append_snapshot( $scan, $trigger );
			$diff      = self::compare_snapshots( $snapshot, $baseline );

			if ( function_exists( 'update_option' ) ) {
				update_option( self::OPTION_LAST, gmdate( 'Y-m-d\TH:i:s\Z' ), false );
			}

			if ( $diff['hasDrift'] ) {
				$alert = array(
					'detectedAt' => gmdate( 'Y-m-d\TH:i:s\Z' ),
					'trigger'    => $trigger,
					'seq'        => $snapshot['seq'] ?? 0,
					'diff'       => $diff,
				);
				update_option( self::OPTION_DRIFT, $alert, false );
				self::maybe_send_drift_email( $alert );
			} else {
				delete_option( self::OPTION_DRIFT );
			}
			return $diff;
		} finally {
			if ( function_exists( 'delete_transient' ) ) {
				delete_transient( 'lbfsg_scan_lock' );
			}
		}
	}

	/**
	 * Send opt-in email alert via WordPress `wp_mail()` when regressions occur.
	 *
	 * @param array<string, mixed> $alert Drift alert payload.
	 */
	private static function maybe_send_drift_email( array $alert ): void {
		$settings = get_option( 'lbfsg_settings', array() );
		if ( ! is_array( $settings ) || empty( $settings['email_alerts'] ) ) {
			return;
		}
		$recipient = sanitize_email( (string) ( $settings['alert_email'] ?? get_option( 'admin_email', '' ) ) );
		if ( '' === $recipient || ! function_exists( 'wp_mail' ) ) {
			return;
		}
		$diff    = (array) ( $alert['diff'] ?? array() );
		$subject = sprintf(
			'[%s] WCAG/BFSG Regression Detected (Score %+d)',
			wp_specialchars_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES ),
			(int) ( $diff['scoreDelta'] ?? 0 )
		);
		$rules_txt = ! empty( $diff['newRules'] ) ? implode( ', ', (array) $diff['newRules'] ) : 'none';
		$body      = sprintf(
			"Liebreich BFSG & EAA Proof detected an accessibility regression.\n\nTrigger: %s\nScore delta: %+d\nNew critical findings: %d\nNew failing rules: %s\nSnapshot sequence: #%d\n\nReview in WordPress Admin: %s\n",
			(string) ( $alert['trigger'] ?? 'cron' ),
			(int) ( $diff['scoreDelta'] ?? 0 ),
			(int) ( $diff['newCritical'] ?? 0 ),
			$rules_txt,
			(int) ( $alert['seq'] ?? 0 ),
			admin_url( 'tools.php?page=liebreich-bfsg-proof' )
		);
		wp_mail( $recipient, $subject, $body );
	}

	/**
	 * Render a calm, actionable admin notice ONLY when a real regression drift alert exists.
	 * Never renders promotional/upsell banners.
	 */
	public static function render_drift_notice(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$alert = get_option( self::OPTION_DRIFT, null );
		if ( ! is_array( $alert ) || empty( $alert['diff']['hasDrift'] ) ) {
			return;
		}
		$diff = $alert['diff'];
		printf(
			'<div class="notice notice-warning"><p><strong>%s</strong> %s <a href="%s">%s</a></p></div>',
			esc_html__( 'BFSG Accessibility Regression Detected:', 'liebreich-bfsg-proof' ),
			esc_html(
				sprintf(
					/* translators: 1: score delta, 2: comma-separated rule IDs */
					__( 'Latest scan dropped %1$+d points. New rule findings: %2$s.', 'liebreich-bfsg-proof' ),
					(int) ( $diff['scoreDelta'] ?? 0 ),
					! empty( $diff['newRules'] ) ? implode( ', ', (array) $diff['newRules'] ) : __( 'none', 'liebreich-bfsg-proof' )
				)
			),
			esc_url( admin_url( 'tools.php?page=liebreich-bfsg-proof' ) ),
			esc_html__( 'Open BFSG Proof Report', 'liebreich-bfsg-proof' )
		);
	}
}
