<?php
/**
 * Main admin dashboard template for Liebreich BFSG & EAA Proof.
 *
 * Designed for 4 personas:
 * 1. Harried WP Agency Owner (<60s Quick Scan, zero bloat, White-Label A4 Report)
 * 2. WooCommerce Store Manager (Checkout Readiness pill, billing/payment label checks)
 * 3. Skeptical German Datenschützer/Auditor (100% local-first, SHA-256/Ed25519 chain, honest disclaimer)
 * 4. CFO / Client (calm transparent 0 € vs Pro EUR table per § 19 UStG, zero dark-pattern popups)
 *
 * @package LiebreichBfsgProof
 * @var array<string, mixed>|null       $scan
 * @var array<int, array<string,mixed>> $snapshots
 * @var array<string, mixed>            $chain_check
 * @var array<string, string>           $statement
 * @var string                          $stmt_html
 * @var array<string, mixed>            $settings
 * @var array<string, mixed>            $license
 * @var array<string, array<string,mixed>> $plans
 * @var array<string, mixed>            $pubkey
 * @var array<string, mixed>|null       $drift_alert
 * @var bool                            $updated
 */

defined( 'ABSPATH' ) || exit;

$lbfsg_has_scan = is_array( $scan ) && ! empty( $scan['pagesScanned'] );
$lbfsg_score    = $lbfsg_has_scan ? (int) ( $scan['accessibilityScore'] ?? 0 ) : null;
$lbfsg_grade    = $lbfsg_has_scan ? (string) ( $scan['grade'] ?? '–' ) : '–';
$lbfsg_woo      = $lbfsg_has_scan ? (string) ( $scan['woocommerceReadiness'] ?? 'NOT_DETECTED' ) : 'NOT_SCANNED';
$lbfsg_findings = $lbfsg_has_scan && is_array( $scan['findings'] ?? null ) ? $scan['findings'] : array();
$lbfsg_csv_url  = wp_nonce_url( admin_url( 'tools.php?page=' . LBFSG_Admin::SCREEN_SLUG . '&lbfsg_action=download_csv' ), LBFSG_Admin::NONCE_ACTION );
$lbfsg_a4_url   = wp_nonce_url( admin_url( 'tools.php?page=' . LBFSG_Admin::SCREEN_SLUG . '&lbfsg_action=report_a4' ), LBFSG_Admin::NONCE_ACTION );
$lbfsg_woo_label = match ( $lbfsg_woo ) {
	'READY'           => __( 'WooCommerce Checkout: Baseline Ready', 'liebreich-bfsg-proof' ),
	'ACTION_REQUIRED' => __( 'WooCommerce Checkout: Action Required', 'liebreich-bfsg-proof' ),
	'CRITICAL_GAPS'   => __( 'WooCommerce Checkout: Critical Gaps', 'liebreich-bfsg-proof' ),
	'NOT_DETECTED'    => __( 'WooCommerce Pages Not Detected', 'liebreich-bfsg-proof' ),
	default           => __( 'WooCommerce Checkout: Pending Scan', 'liebreich-bfsg-proof' ),
};
$lbfsg_woo_class = match ( $lbfsg_woo ) {
	'READY'         => 'lbfsg-pill-ok',
	'CRITICAL_GAPS' => 'lbfsg-pill-crit',
	'ACTION_REQUIRED' => 'lbfsg-pill-warn',
	default         => 'lbfsg-pill-muted',
};
?>
<div class="wrap lbfsg-wrap">
	<header class="lbfsg-header">
		<div>
			<h1><?php esc_html_e( 'Liebreich BFSG & EAA Proof', 'liebreich-bfsg-proof' ); ?></h1>
			<p class="lbfsg-subtitle">
				<?php esc_html_e( '100% local-first WCAG 2.2 AA, EU EAA & German BFSG auditor. Zero overlay widgets, zero mandatory cloud accounts, zero telemetry.', 'liebreich-bfsg-proof' ); ?>
			</p>
		</div>
		<div class="lbfsg-header-badges">
			<span class="lbfsg-pill lbfsg-pill-local"><?php esc_html_e( 'Local-First PHP Engine', 'liebreich-bfsg-proof' ); ?></span>
			<span class="lbfsg-pill <?php echo esc_attr( $lbfsg_woo_class ); ?>"><?php echo esc_html( $lbfsg_woo_label ); ?></span>
		</div>
	</header>

	<?php if ( $updated ) : ?>
		<div class="notice notice-success is-dismissible"><p><?php esc_html_e( 'Settings saved cleanly.', 'liebreich-bfsg-proof' ); ?></p></div>
	<?php endif; ?>

	<?php if ( is_array( $drift_alert ) && ! empty( $drift_alert['diff']['hasDrift'] ) ) : ?>
		<div class="notice notice-warning">
			<p>
				<strong><?php esc_html_e( 'Regression Drift Detected:', 'liebreich-bfsg-proof' ); ?></strong>
				<?php
				echo esc_html(
					sprintf(
						/* translators: %+d: score delta */
						__( 'Score changed by %+d points since baseline.', 'liebreich-bfsg-proof' ),
						(int) ( $drift_alert['diff']['scoreDelta'] ?? 0 )
					)
				);
				?>
			</p>
		</div>
	<?php endif; ?>

	<div id="lbfsg-live-status" class="lbfsg-live-status" role="status" aria-live="polite" hidden></div>

	<nav class="lbfsg-tabs" aria-label="<?php esc_attr_e( 'BFSG Proof Sections', 'liebreich-bfsg-proof' ); ?>">
		<a href="#overview" class="lbfsg-tab is-active" data-lbfsg-tab="overview"><?php esc_html_e( 'Overview & Findings', 'liebreich-bfsg-proof' ); ?></a>
		<a href="#statement" class="lbfsg-tab" data-lbfsg-tab="statement"><?php esc_html_e( 'Statement (DE/EN/FR)', 'liebreich-bfsg-proof' ); ?></a>
		<a href="#proof" class="lbfsg-tab" data-lbfsg-tab="proof"><?php esc_html_e( 'Proof Chain & Reports', 'liebreich-bfsg-proof' ); ?></a>
		<a href="#plans" class="lbfsg-tab" data-lbfsg-tab="plans"><?php esc_html_e( 'Plans & Privacy', 'liebreich-bfsg-proof' ); ?></a>
	</nav>

	<section id="lbfsg-panel-overview" class="lbfsg-panel" data-lbfsg-panel="overview">
		<div class="lbfsg-kpi-grid">
			<div class="lbfsg-card lbfsg-kpi">
				<span class="lbfsg-kpi-label"><?php esc_html_e( 'WCAG 2.2 AA Score', 'liebreich-bfsg-proof' ); ?></span>
				<strong class="lbfsg-kpi-value" id="lbfsg-kpi-score"><?php echo esc_html( null !== $lbfsg_score ? $lbfsg_score . '/100' : '–' ); ?></strong>
				<span class="lbfsg-kpi-meta" id="lbfsg-kpi-grade"><?php echo esc_html( sprintf( /* translators: %s: grade */ __( 'Grade %s', 'liebreich-bfsg-proof' ), $lbfsg_grade ) ); ?></span>
			</div>
			<div class="lbfsg-card lbfsg-kpi">
				<span class="lbfsg-kpi-label"><?php esc_html_e( 'Critical Findings', 'liebreich-bfsg-proof' ); ?></span>
				<strong class="lbfsg-kpi-value lbfsg-text-crit" id="lbfsg-kpi-crit"><?php echo esc_html( $lbfsg_has_scan ? (string) (int) ( $scan['criticalCount'] ?? 0 ) : '0' ); ?></strong>
				<span class="lbfsg-kpi-meta"><?php esc_html_e( 'Checkout labels, zoom, empty controls', 'liebreich-bfsg-proof' ); ?></span>
			</div>
			<div class="lbfsg-card lbfsg-kpi">
				<span class="lbfsg-kpi-label"><?php esc_html_e( 'Total Open Findings', 'liebreich-bfsg-proof' ); ?></span>
				<strong class="lbfsg-kpi-value" id="lbfsg-kpi-total"><?php echo esc_html( $lbfsg_has_scan ? (string) count( $lbfsg_findings ) : '0' ); ?></strong>
				<span class="lbfsg-kpi-meta"><?php echo esc_html( $lbfsg_has_scan ? sprintf( /* translators: %d: pages scanned */ __( 'Across %d page(s)', 'liebreich-bfsg-proof' ), (int) $scan['pagesScanned'] ) : __( 'Run your first scan below', 'liebreich-bfsg-proof' ) ); ?></span>
			</div>
			<div class="lbfsg-card lbfsg-kpi">
				<span class="lbfsg-kpi-label"><?php esc_html_e( 'Audit Chain Integrity', 'liebreich-bfsg-proof' ); ?></span>
				<strong class="lbfsg-kpi-value <?php echo esc_attr( ! empty( $chain_check['valid'] ) ? 'lbfsg-text-ok' : 'lbfsg-text-crit' ); ?>">
					<?php echo esc_html( ! empty( $chain_check['valid'] ) ? __( 'VERIFIED', 'liebreich-bfsg-proof' ) : __( 'BROKEN', 'liebreich-bfsg-proof' ) ); ?>
				</strong>
				<span class="lbfsg-kpi-meta"><?php echo esc_html( sprintf( /* translators: %d: count */ __( '%d snapshot(s) · %s', 'liebreich-bfsg-proof' ), count( $snapshots ), (string) ( $pubkey['alg'] ?? 'SHA-256' ) ) ); ?></span>
			</div>
		</div>

		<div class="lbfsg-card lbfsg-action-bar">
			<div class="lbfsg-action-copy">
				<h2><?php esc_html_e( 'Quick Local Site Audit (<60s)', 'liebreich-bfsg-proof' ); ?></h2>
				<p><?php esc_html_e( 'Scans your homepage and auto-detected WooCommerce /cart/, /checkout/, and /my-account/ pages strictly via same-origin WordPress requests.', 'liebreich-bfsg-proof' ); ?></p>
			</div>
			<div class="lbfsg-action-controls">
				<label for="lbfsg-target-url" class="screen-reader-text"><?php esc_html_e( 'Optional single URL on this site', 'liebreich-bfsg-proof' ); ?></label>
				<input type="url" id="lbfsg-target-url" class="regular-text" placeholder="<?php echo esc_attr( home_url( '/checkout/' ) ); ?>" />
				<button type="button" id="lbfsg-run-scan" class="button button-primary button-hero">
					<?php esc_html_e( 'Run Quick Scan', 'liebreich-bfsg-proof' ); ?>
				</button>
			</div>
		</div>

		<div class="lbfsg-card">
			<div class="lbfsg-table-toolbar">
				<h2><?php esc_html_e( 'Deterministic WCAG 2.2 AA & BFSG Findings', 'liebreich-bfsg-proof' ); ?></h2>
				<div class="lbfsg-toolbar-right">
					<label for="lbfsg-filter-sev" class="screen-reader-text"><?php esc_html_e( 'Filter by severity', 'liebreich-bfsg-proof' ); ?></label>
					<select id="lbfsg-filter-sev">
						<option value="all"><?php esc_html_e( 'All Severities', 'liebreich-bfsg-proof' ); ?></option>
						<option value="critical"><?php esc_html_e( 'Critical', 'liebreich-bfsg-proof' ); ?></option>
						<option value="serious"><?php esc_html_e( 'Serious', 'liebreich-bfsg-proof' ); ?></option>
						<option value="moderate"><?php esc_html_e( 'Moderate', 'liebreich-bfsg-proof' ); ?></option>
						<option value="minor"><?php esc_html_e( 'Minor / Advisory', 'liebreich-bfsg-proof' ); ?></option>
					</select>
					<a href="<?php echo esc_url( $lbfsg_csv_url ); ?>" class="button"><?php esc_html_e( 'Export CSV', 'liebreich-bfsg-proof' ); ?></a>
					<a href="<?php echo esc_url( $lbfsg_a4_url ); ?>" target="_blank" rel="noopener noreferrer" class="button"><?php esc_html_e( 'A4 Client Report (new tab)', 'liebreich-bfsg-proof' ); ?></a>
				</div>
			</div>

			<div class="lbfsg-table-scroll">
				<table class="widefat striped lbfsg-table" id="lbfsg-findings-table">
					<thead>
						<tr>
							<th scope="col"><?php esc_html_e( 'Severity', 'liebreich-bfsg-proof' ); ?></th>
							<th scope="col"><?php esc_html_e( 'Rule & WCAG Criterion', 'liebreich-bfsg-proof' ); ?></th>
							<th scope="col"><?php esc_html_e( 'Finding & Evidence', 'liebreich-bfsg-proof' ); ?></th>
							<th scope="col"><?php esc_html_e( 'Page', 'liebreich-bfsg-proof' ); ?></th>
							<th scope="col"><?php esc_html_e( 'Remediation', 'liebreich-bfsg-proof' ); ?></th>
						</tr>
					</thead>
					<tbody id="lbfsg-findings-body">
						<?php if ( empty( $lbfsg_findings ) ) : ?>
							<tr>
								<td colspan="5">
									<?php echo esc_html( $lbfsg_has_scan ? __( 'No automated WCAG 2.2 AA defects found on scanned pages. Manual keyboard, screen-reader, and PDF/UA checks remain necessary.', 'liebreich-bfsg-proof' ) : __( 'No scan recorded yet. Click "Run Quick Scan" above to audit your site.', 'liebreich-bfsg-proof' ) ); ?>
								</td>
							</tr>
						<?php else : ?>
							<?php foreach ( $lbfsg_findings as $lbfsg_f ) : ?>
								<?php
								$lbfsg_sev = (string) ( $lbfsg_f['severity'] ?? 'minor' );
								$lbfsg_fix = (string) ( $lbfsg_f['suggestedHtmlFix'] ?? '' );
								?>
								<tr data-severity="<?php echo esc_attr( $lbfsg_sev ); ?>">
									<td><span class="lbfsg-sev lbfsg-sev-<?php echo esc_attr( $lbfsg_sev ); ?>"><?php echo esc_html( strtoupper( $lbfsg_sev ) ); ?></span></td>
									<td>
										<strong><code><?php echo esc_html( (string) ( $lbfsg_f['ruleId'] ?? '' ) ); ?></code></strong><br>
										<small><?php echo esc_html( (string) ( $lbfsg_f['wcagCriterion'] ?? '' ) ); ?></small>
									</td>
									<td>
										<?php echo esc_html( (string) ( $lbfsg_f['message'] ?? '' ) ); ?><br>
										<code class="lbfsg-snippet"><?php echo esc_html( (string) ( $lbfsg_f['elementSnippet'] ?? '' ) ); ?></code>
									</td>
									<td><small><?php echo esc_html( (string) ( $lbfsg_f['pageUrl'] ?? '' ) ); ?></small></td>
									<td>
										<?php echo esc_html( (string) ( $lbfsg_f['remediation'] ?? '' ) ); ?>
										<?php if ( '' !== $lbfsg_fix ) : ?>
											<div class="lbfsg-fix-row">
												<button type="button" class="button button-small lbfsg-copy-fix" data-fix="<?php echo esc_attr( $lbfsg_fix ); ?>">
													<?php esc_html_e( 'Copy Fix', 'liebreich-bfsg-proof' ); ?>
												</button>
											</div>
										<?php endif; ?>
									</td>
								</tr>
							<?php endforeach; ?>
						<?php endif; ?>
					</tbody>
				</table>
			</div>
		</div>
	</section>

	<section id="lbfsg-panel-statement" class="lbfsg-panel" data-lbfsg-panel="statement" hidden>
		<div class="lbfsg-two-col">
			<div class="lbfsg-card">
				<h2><?php esc_html_e( 'Barrierefreiheitserklärung (§ 14 BFSG / EAA)', 'liebreich-bfsg-proof' ); ?></h2>
				<p><?php esc_html_e( 'Embed via shortcode [liebreich_bfsg_statement lang="de"] or the Gutenberg block "BFSG & EAA Accessibility Statement". Status updates automatically from your latest real scan.', 'liebreich-bfsg-proof' ); ?></p>
				<form method="post" action="">
					<?php wp_nonce_field( LBFSG_Admin::NONCE_ACTION, 'lbfsg_nonce' ); ?>
					<input type="hidden" name="lbfsg_post_action" value="save_statement" />
					<table class="form-table" role="presentation">
						<tr>
							<th scope="row"><label for="lbfsg-stmt-lang"><?php esc_html_e( 'Language', 'liebreich-bfsg-proof' ); ?></label></th>
							<td>
								<select id="lbfsg-stmt-lang" name="language">
									<option value="de" <?php selected( $statement['language'], 'de' ); ?>>Deutsch (BFSG § 14 / Anlage 3)</option>
									<option value="en" <?php selected( $statement['language'], 'en' ); ?>>English (EU EAA / EN 301 549)</option>
									<option value="fr" <?php selected( $statement['language'], 'fr' ); ?>>Français (EAA)</option>
								</select>
							</td>
						</tr>
						<tr>
							<th scope="row"><label for="lbfsg-stmt-org"><?php esc_html_e( 'Organization / Shop Name', 'liebreich-bfsg-proof' ); ?></label></th>
							<td><input id="lbfsg-stmt-org" name="organization_name" type="text" class="regular-text" value="<?php echo esc_attr( $statement['organization_name'] ); ?>" required /></td>
						</tr>
						<tr>
							<th scope="row"><label for="lbfsg-stmt-url"><?php esc_html_e( 'Service URL', 'liebreich-bfsg-proof' ); ?></label></th>
							<td><input id="lbfsg-stmt-url" name="service_url" type="url" class="regular-text" value="<?php echo esc_attr( $statement['service_url'] ); ?>" required /></td>
						</tr>
						<tr>
							<th scope="row"><label for="lbfsg-stmt-desc"><?php esc_html_e( 'Service Description', 'liebreich-bfsg-proof' ); ?></label></th>
							<td><textarea id="lbfsg-stmt-desc" name="service_description" rows="3" class="large-text"><?php echo esc_textarea( $statement['service_description'] ); ?></textarea></td>
						</tr>
						<tr>
							<th scope="row"><label for="lbfsg-stmt-email"><?php esc_html_e( 'Feedback Email', 'liebreich-bfsg-proof' ); ?></label></th>
							<td><input id="lbfsg-stmt-email" name="feedback_email" type="email" class="regular-text" value="<?php echo esc_attr( $statement['feedback_email'] ); ?>" required /></td>
						</tr>
						<tr>
							<th scope="row"><label for="lbfsg-stmt-phone"><?php esc_html_e( 'Feedback Phone (optional)', 'liebreich-bfsg-proof' ); ?></label></th>
							<td><input id="lbfsg-stmt-phone" name="feedback_phone" type="text" class="regular-text" value="<?php echo esc_attr( $statement['feedback_phone'] ); ?>" /></td>
						</tr>
						<tr>
							<th scope="row"><label for="lbfsg-stmt-eta"><?php esc_html_e( 'Remediation Timeline', 'liebreich-bfsg-proof' ); ?></label></th>
							<td><input id="lbfsg-stmt-eta" name="remediation_eta" type="text" class="regular-text" value="<?php echo esc_attr( $statement['remediation_eta'] ); ?>" placeholder="<?php esc_attr_e( 'e.g. Q1 2027 for remaining theme contrast fixes', 'liebreich-bfsg-proof' ); ?>" /></td>
						</tr>
						<tr>
							<th scope="row"><label for="lbfsg-stmt-auth"><?php esc_html_e( 'Market Surveillance Authority', 'liebreich-bfsg-proof' ); ?></label></th>
							<td>
								<input id="lbfsg-stmt-auth" name="authority_name" type="text" class="large-text" value="<?php echo esc_attr( $statement['authority_name'] ); ?>" />
								<textarea name="authority_address" rows="2" class="large-text" aria-label="<?php esc_attr_e( 'Authority address', 'liebreich-bfsg-proof' ); ?>"><?php echo esc_textarea( $statement['authority_address'] ); ?></textarea>
								<input name="authority_contact" type="text" class="regular-text" value="<?php echo esc_attr( $statement['authority_contact'] ); ?>" aria-label="<?php esc_attr_e( 'Authority email or URL', 'liebreich-bfsg-proof' ); ?>" />
							</td>
						</tr>
						<tr>
							<th scope="row"><label for="lbfsg-stmt-days"><?php esc_html_e( 'Response Target (days)', 'liebreich-bfsg-proof' ); ?></label></th>
							<td><input id="lbfsg-stmt-days" name="response_days" type="number" min="1" max="30" value="<?php echo esc_attr( $statement['response_days'] ); ?>" /></td>
						</tr>
						<tr>
							<th scope="row"><label for="lbfsg-stmt-date"><?php esc_html_e( 'Last Reviewed Date', 'liebreich-bfsg-proof' ); ?></label></th>
							<td><input id="lbfsg-stmt-date" name="last_reviewed" type="date" value="<?php echo esc_attr( $statement['last_reviewed'] ); ?>" /></td>
						</tr>
					</table>
					<?php submit_button( __( 'Save Statement Details', 'liebreich-bfsg-proof' ) ); ?>
				</form>
			</div>
			<div class="lbfsg-card">
				<h2><?php esc_html_e( 'Live Rendered Preview', 'liebreich-bfsg-proof' ); ?></h2>
				<div class="lbfsg-statement-preview">
					<?php
					// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Strictly escaped inside LBFSG_Statement::render().
					echo $stmt_html;
					?>
				</div>
			</div>
		</div>
	</section>

	<section id="lbfsg-panel-proof" class="lbfsg-panel" data-lbfsg-panel="proof" hidden>
		<div class="lbfsg-card">
			<div class="lbfsg-table-toolbar">
				<h2><?php esc_html_e( 'Tamper-Evident SHA-256 Hash Chain & Ed25519 Signing', 'liebreich-bfsg-proof' ); ?></h2>
				<div class="lbfsg-toolbar-right">
					<button type="button" id="lbfsg-verify-chain" class="button"><?php esc_html_e( 'Verify Integrity Now', 'liebreich-bfsg-proof' ); ?></button>
					<a href="<?php echo esc_url( $lbfsg_a4_url ); ?>" target="_blank" rel="noopener noreferrer" class="button button-primary"><?php esc_html_e( 'Open Printable A4 Report (new tab)', 'liebreich-bfsg-proof' ); ?></a>
				</div>
			</div>
			<p>
				<?php
				if ( ! empty( $pubkey['configured'] ) ) {
					echo esc_html(
						sprintf(
							/* translators: 1: algorithm, 2: key id */
							__( 'Cryptographic signing active: %1$s (key ID: %2$s). Private keys never leave WordPress or appear in exports.', 'liebreich-bfsg-proof' ),
							(string) $pubkey['alg'],
							(string) $pubkey['kid']
						)
					);
				} else {
					esc_html_e( 'Currently operating in SHA-256 hash-chain mode. Configure LBFSG_SIGNING_SECRET_KEY_B64 in wp-config.php (recommended) or initialize a local Ed25519 signing keypair below for Pro detached signatures.', 'liebreich-bfsg-proof' );
				}
				?>
			</p>
			<?php if ( empty( $pubkey['configured'] ) ) : ?>
				<form method="post" action="">
					<?php wp_nonce_field( LBFSG_Admin::NONCE_ACTION, 'lbfsg_nonce' ); ?>
					<input type="hidden" name="lbfsg_post_action" value="generate_keypair" />
					<button type="submit" class="button"><?php esc_html_e( 'Initialize Local Ed25519 Signing Keypair', 'liebreich-bfsg-proof' ); ?></button>
				</form>
			<?php endif; ?>

			<table class="widefat striped lbfsg-table lbfsg-mt">
				<thead>
					<tr>
						<th scope="col"><?php esc_html_e( 'Seq', 'liebreich-bfsg-proof' ); ?></th>
						<th scope="col"><?php esc_html_e( 'Issued (UTC)', 'liebreich-bfsg-proof' ); ?></th>
						<th scope="col"><?php esc_html_e( 'Trigger', 'liebreich-bfsg-proof' ); ?></th>
						<th scope="col"><?php esc_html_e( 'Score', 'liebreich-bfsg-proof' ); ?></th>
						<th scope="col"><?php esc_html_e( 'Alg', 'liebreich-bfsg-proof' ); ?></th>
						<th scope="col"><?php esc_html_e( 'Entry Hash', 'liebreich-bfsg-proof' ); ?></th>
					</tr>
				</thead>
				<tbody>
					<?php if ( empty( $snapshots ) ) : ?>
						<tr><td colspan="6"><?php esc_html_e( 'No snapshots logged yet.', 'liebreich-bfsg-proof' ); ?></td></tr>
					<?php else : ?>
						<?php foreach ( $snapshots as $lbfsg_s ) : ?>
							<tr>
								<td>#<?php echo esc_html( (string) (int) ( $lbfsg_s['seq'] ?? 0 ) ); ?></td>
								<td><?php echo esc_html( (string) ( $lbfsg_s['issuedAt'] ?? '' ) ); ?></td>
								<td><code><?php echo esc_html( (string) ( $lbfsg_s['trigger'] ?? '' ) ); ?></code></td>
								<td><strong><?php echo esc_html( (string) (int) ( $lbfsg_s['accessibilityScore'] ?? 0 ) . '/100' ); ?></strong></td>
								<td><?php echo esc_html( (string) ( $lbfsg_s['proof']['alg'] ?? 'SHA-256' ) ); ?></td>
								<td><code><?php echo esc_html( substr( (string) ( $lbfsg_s['proof']['entryHash'] ?? '' ), 0, 20 ) . '…' ); ?></code></td>
							</tr>
						<?php endforeach; ?>
					<?php endif; ?>
				</tbody>
			</table>
		</div>

		<div class="lbfsg-card">
			<h2><?php esc_html_e( 'Drift Alerts & Agency White-Label Settings', 'liebreich-bfsg-proof' ); ?></h2>
			<form method="post" action="">
				<?php wp_nonce_field( LBFSG_Admin::NONCE_ACTION, 'lbfsg_nonce' ); ?>
				<input type="hidden" name="lbfsg_post_action" value="save_settings" />
				<table class="form-table" role="presentation">
					<tr>
						<th scope="row"><?php esc_html_e( 'Email Drift Alerts (Pro)', 'liebreich-bfsg-proof' ); ?></th>
						<td>
							<label><input type="checkbox" name="email_alerts" value="1" <?php checked( ! empty( $settings['email_alerts'] ) ); ?> /> <?php esc_html_e( 'Send opt-in local wp_mail() alert when weekly/post-update scans regress', 'liebreich-bfsg-proof' ); ?></label>
						</td>
					</tr>
					<tr>
						<th scope="row"><label for="lbfsg-alert-email"><?php esc_html_e( 'Alert Recipient', 'liebreich-bfsg-proof' ); ?></label></th>
						<td><input id="lbfsg-alert-email" name="alert_email" type="email" class="regular-text" value="<?php echo esc_attr( (string) ( $settings['alert_email'] ?? get_option( 'admin_email', '' ) ) ); ?>" /></td>
					</tr>
					<tr>
						<th scope="row"><label for="lbfsg-agency-name"><?php esc_html_e( 'Agency White-Label Name', 'liebreich-bfsg-proof' ); ?></label></th>
						<td><input id="lbfsg-agency-name" name="agency_name" type="text" class="regular-text" value="<?php echo esc_attr( (string) ( $settings['agency_name'] ?? '' ) ); ?>" /></td>
					</tr>
					<tr>
						<th scope="row"><label for="lbfsg-agency-url"><?php esc_html_e( 'Agency URL', 'liebreich-bfsg-proof' ); ?></label></th>
						<td><input id="lbfsg-agency-url" name="agency_url" type="url" class="regular-text" value="<?php echo esc_attr( (string) ( $settings['agency_url'] ?? '' ) ); ?>" /></td>
					</tr>
					<tr>
						<th scope="row"><label for="lbfsg-agency-accent"><?php esc_html_e( 'Report Accent Hex', 'liebreich-bfsg-proof' ); ?></label></th>
						<td><input id="lbfsg-agency-accent" name="agency_accent_hex" type="text" class="small-text" value="<?php echo esc_attr( (string) ( $settings['agency_accent_hex'] ?? '#0b57d0' ) ); ?>" /></td>
					</tr>
				</table>
				<?php submit_button( __( 'Save Settings', 'liebreich-bfsg-proof' ) ); ?>
			</form>
		</div>
	</section>

	<section id="lbfsg-panel-plans" class="lbfsg-panel" data-lbfsg-panel="plans" hidden>
		<div class="lbfsg-card">
			<h2><?php esc_html_e( 'Transparent 0 € Free Core vs. Optional Pro (Endpreise gemäß § 19 UStG)', 'liebreich-bfsg-proof' ); ?></h2>
			<p><?php esc_html_e( 'The free plugin works completely offline forever — zero nag banners, zero overlay traps, zero forced accounts. Optional annual Pro licenses (Endpreise gemäß § 19 UStG, keine Ausweisung der Umsatzsteuer, zero auto-renewal) unlock automated drift monitoring, full 100-snapshot Ed25519 history, and agency white-label reports.', 'liebreich-bfsg-proof' ); ?></p>
			<div class="lbfsg-plan-grid">
				<?php foreach ( $plans as $lbfsg_slug => $lbfsg_plan ) : ?>
					<div class="lbfsg-plan-card <?php echo esc_attr( $lbfsg_slug === $license['plan'] ? 'is-current' : '' ); ?>">
						<h3><?php echo esc_html( (string) $lbfsg_plan['label'] ); ?></h3>
						<p class="lbfsg-plan-price"><strong><?php echo esc_html( (string) $lbfsg_plan['price_yearly'] ); ?></strong> <span>(<?php echo esc_html( (string) $lbfsg_plan['price_monthly_equiv'] ); ?>)</span></p>
						<ul>
							<li><?php echo esc_html( sprintf( /* translators: %d: sites */ __( 'Sites: %d', 'liebreich-bfsg-proof' ), (int) $lbfsg_plan['sites'] ) ); ?></li>
							<li><?php echo esc_html( sprintf( /* translators: %d: pages */ __( 'Max pages/scan: %d', 'liebreich-bfsg-proof' ), (int) $lbfsg_plan['max_pages'] ) ); ?></li>
							<li><?php echo esc_html( sprintf( /* translators: %d: snapshots */ __( 'Snapshot ring buffer: %d', 'liebreich-bfsg-proof' ), (int) $lbfsg_plan['max_snapshots'] ) ); ?></li>
							<li><?php echo esc_html( in_array( 'cron_drift_alerts', (array) $lbfsg_plan['features'], true ) ? __( 'Scheduled WP-Cron + Ed25519 proofs', 'liebreich-bfsg-proof' ) : __( 'On-demand scan + SHA-256 chain', 'liebreich-bfsg-proof' ) ); ?></li>
							<li><?php echo esc_html( in_array( 'white_label_a4', (array) $lbfsg_plan['features'], true ) ? __( 'White-label A4 client reports', 'liebreich-bfsg-proof' ) : __( 'Standard A4 report + CSV', 'liebreich-bfsg-proof' ) ); ?></li>
						</ul>
						<?php if ( $lbfsg_slug === $license['plan'] ) : ?>
							<span class="lbfsg-pill lbfsg-pill-ok"><?php esc_html_e( 'Active Plan', 'liebreich-bfsg-proof' ); ?></span>
						<?php endif; ?>
					</div>
				<?php endforeach; ?>
			</div>
			<p class="description">
				<?php esc_html_e( 'Endpreise gemäß § 19 UStG (keine Ausweisung der Umsatzsteuer). Pro keys and WordPress/WooCommerce BFSG services:', 'liebreich-bfsg-proof' ); ?>
				<a href="https://liebreichsoftware.com/de/woocommerce-wordpress-bfsg/" target="_blank" rel="noopener noreferrer">liebreichsoftware.com/de/woocommerce-wordpress-bfsg/</a>
			</p>
		</div>

		<div class="lbfsg-card">
			<h2><?php esc_html_e( 'Offline Ed25519 License Key', 'liebreich-bfsg-proof' ); ?></h2>
			<p><?php esc_html_e( 'Pro licenses activate 100% offline using an Ed25519-signed LBFSG1 key verified locally via PHP ext-sodium against the pinned Liebreich Software public verification key — zero phone-home and zero wp-config.php edits required.', 'liebreich-bfsg-proof' ); ?></p>
			<form method="post" action="">
				<?php wp_nonce_field( LBFSG_Admin::NONCE_ACTION, 'lbfsg_nonce' ); ?>
				<input type="hidden" name="lbfsg_post_action" value="save_license" />
				<label for="lbfsg-license-key" class="screen-reader-text"><?php esc_html_e( 'License Key', 'liebreich-bfsg-proof' ); ?></label>
				<input id="lbfsg-license-key" name="license_key" type="text" class="large-text" placeholder="LBFSG1...." autocomplete="off" />
				<p class="description">
					<?php
					echo esc_html(
						sprintf(
							/* translators: 1: plan, 2: source, 3: reason */
							__( 'Current status: %1$s (source: %2$s, check: %3$s).', 'liebreich-bfsg-proof' ),
							(string) $license['plan'],
							(string) $license['source'],
							(string) $license['reason']
						)
					);
					?>
				</p>
				<?php submit_button( __( 'Verify & Save License Key', 'liebreich-bfsg-proof' ), 'secondary' ); ?>
			</form>
		</div>
	</section>

	<footer class="lbfsg-footer">
		<p><?php esc_html_e( 'Honest Scope Notice: Automated DOM inspection cannot detect every accessibility barrier (such as screen-reader phrasing, keyboard traps inside dynamic SPA widgets, or PDF/UA tag trees). Liebreich BFSG & EAA Proof provides reproducible engineering evidence and does not claim 100% lawsuit immunity.', 'liebreich-bfsg-proof' ); ?></p>
	</footer>
</div>
