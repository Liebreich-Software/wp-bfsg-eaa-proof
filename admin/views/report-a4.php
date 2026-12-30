<?php
/**
 * Printable A4 Client Compliance Report (White-Label ready on Agency plans).
 *
 * Strictly zero external fonts/CDNs, strictly escaped HTML, high-contrast WCAG AAA layout.
 *
 * @package LiebreichBfsgProof
 * @var array<string, mixed>|null       $scan
 * @var array<string, mixed>|null       $latest_snap
 * @var array<string, mixed>            $chain_check
 * @var array<string, mixed>            $settings
 * @var bool                            $white_label
 * @var array<string, mixed>            $pubkey
 */

defined( 'ABSPATH' ) || exit;

$lbfsg_report_title = ( $white_label && ! empty( $settings['agency_name'] ) )
	? (string) $settings['agency_name'] . ' — BFSG & WCAG 2.2 AA Report'
	: 'Liebreich BFSG & EAA Proof — Client Compliance Report';
$lbfsg_accent       = ( $white_label && ! empty( $settings['agency_accent_hex'] ) && sanitize_hex_color( (string) $settings['agency_accent_hex'] ) )
	? (string) sanitize_hex_color( (string) $settings['agency_accent_hex'] )
	: '#0b57d0';
$lbfsg_has_scan     = is_array( $scan ) && ! empty( $scan['pagesScanned'] );
$lbfsg_findings     = $lbfsg_has_scan && is_array( $scan['findings'] ?? null ) ? $scan['findings'] : array();
$lbfsg_pages        = $lbfsg_has_scan && is_array( $scan['pages'] ?? null ) ? $scan['pages'] : array();
?>
<!DOCTYPE html>
<html lang="en">
<head>
	<meta charset="utf-8" />
	<meta name="viewport" content="width=device-width, initial-scale=1" />
	<title><?php echo esc_html( $lbfsg_report_title ); ?></title>
	<link rel="stylesheet" href="<?php echo esc_url( LBFSG_PLUGIN_URL . 'assets/admin.css?ver=' . rawurlencode( LBFSG_VERSION ) ); ?>" />
</head>
<body class="lbfsg-a4-body">
	<main class="lbfsg-a4-sheet">
		<header class="lbfsg-a4-header" style="border-bottom-color: <?php echo esc_attr( $lbfsg_accent ); ?>;">
			<div>
				<h1><?php echo esc_html( $lbfsg_report_title ); ?></h1>
				<p><?php echo esc_html( (string) home_url( '/' ) ); ?> &middot; <?php echo esc_html( gmdate( 'Y-m-d H:i' ) . ' UTC' ); ?></p>
			</div>
			<div class="lbfsg-a4-score">
				<strong><?php echo esc_html( $lbfsg_has_scan ? (string) (int) ( $scan['accessibilityScore'] ?? 0 ) . '/100' : '–' ); ?></strong>
				<span><?php echo esc_html( $lbfsg_has_scan ? 'Grade ' . (string) ( $scan['grade'] ?? '–' ) : 'Pending' ); ?></span>
			</div>
		</header>

		<section class="lbfsg-a4-section">
			<h2>Executive Summary</h2>
			<table class="lbfsg-a4-meta">
				<tr>
					<th scope="row">Compliance Baseline</th>
					<td><?php echo esc_html( $lbfsg_has_scan ? (string) ( $scan['bfsgComplianceStatus'] ?? 'UNKNOWN' ) : 'NO_SCAN' ); ?></td>
					<th scope="row">WooCommerce Readiness</th>
					<td><?php echo esc_html( $lbfsg_has_scan ? (string) ( $scan['woocommerceReadiness'] ?? 'NOT_DETECTED' ) : 'PENDING' ); ?></td>
				</tr>
				<tr>
					<th scope="row">Findings (C / S / M / Mi)</th>
					<td>
						<?php
						echo esc_html(
							$lbfsg_has_scan
								? sprintf(
									'%d / %d / %d / %d',
									(int) ( $scan['criticalCount'] ?? 0 ),
									(int) ( $scan['seriousCount'] ?? 0 ),
									(int) ( $scan['moderateCount'] ?? 0 ),
									(int) ( $scan['minorCount'] ?? 0 )
								)
								: '0 / 0 / 0 / 0'
						);
						?>
					</td>
					<th scope="row">Chain Integrity</th>
					<td><?php echo esc_html( ! empty( $chain_check['valid'] ) ? 'VERIFIED (' . (int) ( $chain_check['checked'] ?? 0 ) . ' snapshots)' : 'BROKEN' ); ?></td>
				</tr>
				<tr>
					<th scope="row">Snapshot Entry Hash</th>
					<td colspan="3"><code><?php echo esc_html( (string) ( $latest_snap['proof']['entryHash'] ?? 'N/A' ) ); ?></code></td>
				</tr>
				<tr>
					<th scope="row">Signing Method</th>
					<td colspan="3">
						<?php
						echo esc_html(
							(string) ( $latest_snap['proof']['alg'] ?? $pubkey['alg'] ?? 'SHA-256' )
							. ( ! empty( $latest_snap['proof']['kid'] ) ? ' (kid: ' . (string) $latest_snap['proof']['kid'] . ')' : '' )
						);
						?>
					</td>
				</tr>
			</table>
		</section>

		<section class="lbfsg-a4-section">
			<h2>Audited Pages (<?php echo esc_html( (string) count( $lbfsg_pages ) ); ?>)</h2>
			<table class="lbfsg-a4-table">
				<thead>
					<tr>
						<th scope="col">Page</th>
						<th scope="col">HTTP</th>
						<th scope="col">Score</th>
						<th scope="col">Findings</th>
						<th scope="col">Statement</th>
					</tr>
				</thead>
				<tbody>
					<?php foreach ( $lbfsg_pages as $lbfsg_p ) : ?>
						<tr>
							<td><?php echo esc_html( (string) ( $lbfsg_p['url'] ?? '' ) ); ?></td>
							<td><?php echo esc_html( (string) (int) ( $lbfsg_p['httpStatus'] ?? 0 ) ); ?></td>
							<td><?php echo esc_html( (string) (int) ( $lbfsg_p['accessibilityScore'] ?? 0 ) . '/100' ); ?></td>
							<td><?php echo esc_html( (string) (int) ( $lbfsg_p['findingCount'] ?? 0 ) ); ?></td>
							<td><?php echo esc_html( ! empty( $lbfsg_p['hasStatement'] ) ? 'Detected' : 'Missing' ); ?></td>
						</tr>
					<?php endforeach; ?>
				</tbody>
			</table>
		</section>

		<section class="lbfsg-a4-section">
			<h2>Top Remediation Findings (<?php echo esc_html( (string) min( 40, count( $lbfsg_findings ) ) ); ?> shown)</h2>
			<table class="lbfsg-a4-table">
				<thead>
					<tr>
						<th scope="col">Severity</th>
						<th scope="col">Rule</th>
						<th scope="col">WCAG / BFSG Criterion</th>
						<th scope="col">Recommended Action</th>
					</tr>
				</thead>
				<tbody>
					<?php foreach ( array_slice( $lbfsg_findings, 0, 40 ) as $lbfsg_f ) : ?>
						<tr>
							<td><?php echo esc_html( strtoupper( (string) ( $lbfsg_f['severity'] ?? '' ) ) ); ?></td>
							<td><code><?php echo esc_html( (string) ( $lbfsg_f['ruleId'] ?? '' ) ); ?></code></td>
							<td><?php echo esc_html( (string) ( $lbfsg_f['wcagCriterion'] ?? '' ) ); ?></td>
							<td><?php echo esc_html( (string) ( $lbfsg_f['remediation'] ?? '' ) ); ?></td>
						</tr>
					<?php endforeach; ?>
				</tbody>
			</table>
		</section>

		<footer class="lbfsg-a4-footer">
			<p><strong>Verification &amp; Scope Disclaimer:</strong> This report was generated locally inside WordPress with zero third-party overlay scripts and zero cloud data transfer. Automated DOM verification does not replace manual assistive-technology testing, PDF/UA review, or legal counsel. No guarantee of lawsuit immunity is made.</p>
			<div class="lbfsg-no-print">
				<button type="button" id="lbfsg-print-report" class="button button-primary">Print / Save as PDF</button>
			</div>
		</footer>
	</main>
	<script src="<?php echo esc_url( LBFSG_PLUGIN_URL . 'assets/report-print.js?ver=' . rawurlencode( LBFSG_VERSION ) ); ?>"></script>
</body>
</html>
