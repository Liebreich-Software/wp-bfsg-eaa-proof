<?php
/**
 * Legally structured DE / EN / FR Barrierefreiheitserklärung generator
 * (§ 14 / Anlage 3 BFSG & EU European Accessibility Act).
 *
 * Strictly honest: derives conformance status directly from the latest real scan snapshot,
 * never claims "100% lawsuit immunity" or fake compliance guarantees, and includes the
 * MLBF (Marktüberwachungsstelle der Länder für die Barrierefreiheit von Produkten und
 * Dienstleistungen, Magdeburg) placeholder + feedback mechanism.
 *
 * Exposes `[liebreich_bfsg_statement]` shortcode and `liebreich-bfsg/statement` Gutenberg block.
 *
 * @package LiebreichBfsgProof
 */

defined( 'ABSPATH' ) || exit;

/**
 * Class LBFSG_Statement
 */
final class LBFSG_Statement {

	public const OPTION_DATA = 'lbfsg_statement_data';

	/**
	 * Default editable statement configuration.
	 *
	 * @return array<string, string>
	 */
	public static function defaults(): array {
		$site_name = function_exists( 'get_bloginfo' ) ? (string) get_bloginfo( 'name' ) : 'Your Store Name';
		$site_url  = function_exists( 'home_url' ) ? (string) home_url( '/' ) : 'https://example.com/';
		$email     = function_exists( 'get_option' ) ? (string) get_option( 'admin_email', 'accessibility@example.com' ) : 'accessibility@example.com';

		return array(
			'language'            => 'de',
			'organization_name'   => $site_name,
			'service_url'         => $site_url,
			'service_description' => '',
			'feedback_email'      => $email,
			'feedback_phone'      => '',
			'feedback_url'        => '',
			'response_days'       => '5',
			'remediation_eta'     => '',
			'authority_name'      => 'Marktüberwachungsstelle der Länder für die Barrierefreiheit von Produkten und Dienstleistungen (MLBF)',
			'authority_address'   => 'c/o Ministerium für Arbeit, Soziales, Gesundheit und Gleichstellung Sachsen-Anhalt, Postfach 39 11 55, 39135 Magdeburg, Deutschland',
			'authority_contact'   => 'MLBF@ms.sachsen-anhalt.de',
			'last_reviewed'       => gmdate( 'Y-m-d' ),
		);
	}

	/**
	 * Load saved statement data merged with defaults.
	 *
	 * @return array<string, string>
	 */
	public static function get_data(): array {
		$saved = function_exists( 'get_option' ) ? get_option( self::OPTION_DATA, array() ) : array();
		if ( ! is_array( $saved ) ) {
			$saved = array();
		}
		return array_merge( self::defaults(), $saved );
	}

	/**
	 * Sanitize and persist statement configuration.
	 *
	 * @param array<string, mixed> $input Raw form/REST input.
	 * @return array<string, string>
	 */
	public static function save_data( array $input ): array {
		$defaults = self::defaults();
		$lang     = strtolower( sanitize_text_field( (string) ( $input['language'] ?? $defaults['language'] ) ) );
		if ( ! in_array( $lang, array( 'de', 'en', 'fr' ), true ) ) {
			$lang = 'de';
		}

		$clean = array(
			'language'            => $lang,
			'organization_name'   => sanitize_text_field( (string) ( $input['organization_name'] ?? $defaults['organization_name'] ) ),
			'service_url'         => esc_url_raw( (string) ( $input['service_url'] ?? $defaults['service_url'] ) ),
			'service_description' => sanitize_textarea_field( (string) ( $input['service_description'] ?? '' ) ),
			'feedback_email'      => sanitize_email( (string) ( $input['feedback_email'] ?? $defaults['feedback_email'] ) ),
			'feedback_phone'      => sanitize_text_field( (string) ( $input['feedback_phone'] ?? '' ) ),
			'feedback_url'        => esc_url_raw( (string) ( $input['feedback_url'] ?? '' ) ),
			'response_days'       => (string) max( 1, min( 30, (int) ( $input['response_days'] ?? 5 ) ) ),
			'remediation_eta'     => sanitize_text_field( (string) ( $input['remediation_eta'] ?? '' ) ),
			'authority_name'      => sanitize_text_field( (string) ( $input['authority_name'] ?? $defaults['authority_name'] ) ),
			'authority_address'   => sanitize_textarea_field( (string) ( $input['authority_address'] ?? $defaults['authority_address'] ) ),
			'authority_contact'   => sanitize_text_field( (string) ( $input['authority_contact'] ?? $defaults['authority_contact'] ) ),
			'last_reviewed'       => sanitize_text_field( (string) ( $input['last_reviewed'] ?? gmdate( 'Y-m-d' ) ) ),
		);

		if ( function_exists( 'update_option' ) ) {
			update_option( self::OPTION_DATA, $clean, false );
		}
		return $clean;
	}

	/**
	 * Determine honest conformance tier from scan result (never over-claims full compliance!).
	 *
	 * @param array<string, mixed>|null $scan Latest scan payload.
	 * @return string One of: full_baseline | partial | non_compliant | pending
	 */
	public static function derive_status( ?array $scan ): string {
		if ( ! is_array( $scan ) || empty( $scan['pagesScanned'] ) ) {
			return 'pending';
		}
		$critical = (int) ( $scan['criticalCount'] ?? 0 );
		$serious  = (int) ( $scan['seriousCount'] ?? 0 );
		$score    = (int) ( $scan['accessibilityScore'] ?? 0 );

		// Honest rule: automated scans never cover 100% of manual WCAG checks (screen reader,
		// cognitive clarity, PDFs). Even 0 automated findings is reported accurately as
		// "automated baseline met — manual review required" rather than "100% lawsuit-proof".
		if ( $critical > 0 || $score < 60 ) {
			return 'non_compliant';
		}
		if ( $serious > 0 || $score < 90 ) {
			return 'partial';
		}
		return 'full_baseline';
	}

	/**
	 * Render localized HTML accessibility statement (`[liebreich_bfsg_statement]`).
	 *
	 * @param array<string, mixed>      $atts Optional shortcode/block overrides (lang).
	 * @param array<string, mixed>|null $scan Optional scan override (defaults to latest option).
	 * @param array<string, string>|null $data_override Optional data override for unit tests.
	 * @return string Strictly escaped HTML.
	 */
	public static function render( array $atts = array(), ?array $scan = null, ?array $data_override = null ): string {
		$data = $data_override ?? self::get_data();
		$lang = strtolower( (string) ( $atts['lang'] ?? $data['language'] ?? 'de' ) );
		if ( ! in_array( $lang, array( 'de', 'en', 'fr' ), true ) ) {
			$lang = 'de';
		}

		if ( null === $scan && function_exists( 'get_option' ) ) {
			$stored = get_option( 'lbfsg_latest_scan', null );
			$scan   = is_array( $stored ) ? $stored : null;
		}

		$status     = self::derive_status( $scan );
		$rule_ids   = is_array( $scan['ruleIds'] ?? null ) ? array_values( array_unique( $scan['ruleIds'] ) ) : array();
		$public_ids = array_values(
			array_filter(
				$rule_ids,
				static fn( $id ): bool => is_string( $id ) && 'missing-accessibility-statement' !== $id
			)
		);
		$copy       = self::copy( $lang );

		$status_text = $copy[ 'status_' . $status ];
		$org         = $data['organization_name'];
		$url         = $data['service_url'];
		$reviewed    = $data['last_reviewed'];
		$email       = $data['feedback_email'];
		$phone       = $data['feedback_phone'];
		$fb_url      = $data['feedback_url'];
		$eta         = '' !== $data['remediation_eta'] ? $data['remediation_eta'] : $copy['default_eta'];
		$desc        = '' !== $data['service_description'] ? $data['service_description'] : $copy['default_desc'];

		$issues_html = '';
		if ( ! empty( $public_ids ) ) {
			$items = '';
			foreach ( $public_ids as $rid ) {
				$items .= '<li>' . esc_html( LBFSG_Rules::label( $rid, $lang ) ) . ' <code>(' . esc_html( $rid ) . ')</code></li>';
			}
			$issues_html = '<ul>' . $items . '</ul>';
		} else {
			$issues_html = '<p>' . esc_html( 'pending' === $status ? $copy['issues_pending'] : $copy['issues_none_auto'] ) . '</p>';
		}

		$contact_bits = array();
		if ( '' !== $email ) {
			$contact_bits[] = '<li><strong>' . esc_html( $copy['email_label'] ) . ':</strong> <a href="mailto:' . esc_attr( $email ) . '">' . esc_html( $email ) . '</a></li>';
		}
		if ( '' !== $phone ) {
			$contact_bits[] = '<li><strong>' . esc_html( $copy['phone_label'] ) . ':</strong> ' . esc_html( $phone ) . '</li>';
		}
		if ( '' !== $fb_url ) {
			$contact_bits[] = '<li><strong>' . esc_html( $copy['form_label'] ) . ':</strong> <a href="' . esc_url( $fb_url ) . '">' . esc_html( $fb_url ) . '</a></li>';
		}

		$html  = '<article class="lbfsg-statement" lang="' . esc_attr( $lang ) . '">';
		$html .= '<h2>' . esc_html( $copy['title'] ) . '</h2>';
		$html .= '<p>' . esc_html( sprintf( $copy['intro'], $org, $url ) ) . '</p>';

		$html .= '<h3>' . esc_html( $copy['h_service'] ) . '</h3>';
		$html .= '<p>' . esc_html( $desc ) . '</p>';

		$html .= '<h3>' . esc_html( $copy['h_status'] ) . '</h3>';
		$html .= '<p><strong>' . esc_html( $status_text ) . '</strong></p>';
		if ( is_array( $scan ) && ! empty( $scan['pagesScanned'] ) ) {
			$html .= '<p class="lbfsg-statement-meta">' . esc_html(
				sprintf(
					$copy['scan_summary'],
					(int) ( $scan['accessibilityScore'] ?? 0 ),
					(string) ( $scan['grade'] ?? '–' ),
					(int) ( $scan['pagesScanned'] ?? 0 ),
					(string) ( $scan['auditedAt'] ?? $reviewed )
				)
			) . '</p>';
		}

		$html .= '<h3>' . esc_html( $copy['h_issues'] ) . '</h3>';
		$html .= $issues_html;
		$html .= '<p><strong>' . esc_html( $copy['eta_label'] ) . ':</strong> ' . esc_html( $eta ) . '</p>';

		$html .= '<h3>' . esc_html( $copy['h_feedback'] ) . '</h3>';
		$html .= '<p>' . esc_html( sprintf( $copy['feedback_intro'], $data['response_days'] ) ) . '</p>';
		$html .= '<ul>' . implode( '', $contact_bits ) . '</ul>';

		$html .= '<h3>' . esc_html( $copy['h_authority'] ) . '</h3>';
		$html .= '<p>' . esc_html( $copy['authority_intro'] ) . '</p>';
		$html .= '<p><strong>' . esc_html( $data['authority_name'] ) . '</strong><br>' . nl2br( esc_html( $data['authority_address'] ) );
		if ( '' !== $data['authority_contact'] ) {
			$html .= '<br>' . esc_html( $data['authority_contact'] );
		}
		$html .= '</p>';

		$html .= '<h3>' . esc_html( $copy['h_date'] ) . '</h3>';
		$html .= '<p>' . esc_html( sprintf( $copy['date_text'], $reviewed ) ) . '</p>';
		$html .= '<p class="lbfsg-statement-note"><em>' . esc_html( $copy['honest_disclaimer'] ) . '</em></p>';
		$html .= '</article>';

		return $html;
	}

	/**
	 * Localized DE / EN / FR legal text strings (BFSG § 14 / Anlage 3 & EU EAA).
	 *
	 * @param string $lang Language code (de, en, fr).
	 * @return array<string, string>
	 */
	private static function copy( string $lang ): array {
		return match ( $lang ) {
			'en'    => array(
				'title'                => 'Accessibility Statement (EU EAA / German BFSG § 14)',
				'intro'                => '%s is committed to making its digital services at %s accessible in accordance with the European Accessibility Act (Directive (EU) 2019/882), EN 301 549, WCAG 2.2 Level AA, and the German Barrierefreiheitsstärkungsgesetz (BFSG).',
				'h_service'            => '1. Description of the Service',
				'default_desc'         => 'Online storefront and informational web service (edit this field to describe your specific product catalog, checkout, and customer account workflows).',
				'h_status'             => '2. Conformance Status',
				'status_full_baseline' => 'Substantially conformant (automated WCAG 2.2 AA baseline met; ongoing manual assistive-technology verification required).',
				'status_partial'       => 'Partially conformant (some automated WCAG 2.2 AA checks require remediation).',
				'status_non_compliant' => 'Not yet conformant (critical barriers were detected and are scheduled for remediation).',
				'status_pending'       => 'Assessment pending (run a site scan in WordPress Admin to populate verified scan results).',
				'scan_summary'         => 'Latest automated DOM audit: %d/100 (Grade %s) across %d page(s) on %s.',
				'h_issues'             => '3. Known Accessibility Limitations & Remediation Roadmap',
				'issues_pending'       => 'No automated scan has been recorded yet.',
				'issues_none_auto'     => 'No automated WCAG 2.2 AA failures were detected in the latest DOM scan. Manual keyboard, screen-reader, and PDF/UA checks remain necessary.',
				'eta_label'            => 'Planned remediation timeline',
				'default_eta'          => 'Continuous remediation; high-priority items targeted within 30–60 days.',
				'h_feedback'           => '4. Feedback and Contact Mechanism',
				'feedback_intro'       => 'If you encounter accessibility barriers, please contact us using the details below. We aim to respond within %s business day(s).',
				'email_label'          => 'Email',
				'phone_label'          => 'Phone',
				'form_label'           => 'Feedback page',
				'h_authority'          => '5. Responsible Market Surveillance Authority',
				'authority_intro'      => 'If your inquiry is not satisfactorily resolved, you may contact the competent market surveillance authority (replace placeholder if your business is supervised outside Germany):',
				'h_date'               => '6. Preparation & Last Review Date',
				'date_text'            => 'This statement was last reviewed on %s based on a local deterministic WCAG 2.2 AA DOM assessment (non-overlay).',
				'honest_disclaimer'    => 'Notice: Automated scanning does not replace manual audits by accessibility specialists, screen-reader testing, or formal legal counsel. This statement makes no claim of lawsuit immunity.',
			),
			'fr'    => array(
				'title'                => 'Déclaration d’accessibilité (EAA / BFSG § 14)',
				'intro'                => '%s s’engage à rendre son service numérique accessible à l’adresse %s conformément à l’Acte européen sur l’accessibilité (Directive (UE) 2019/882), à la norme EN 301 549, aux WCAG 2.2 niveau AA et au BFSG allemand.',
				'h_service'            => '1. Description du service',
				'default_desc'         => 'Boutique en ligne et site d’information (modifiez ce champ pour décrire vos produits, le tunnel de commande et l’espace client).',
				'h_status'             => '2. État de conformité',
				'status_full_baseline' => 'Substantiellement conforme (base automatisée WCAG 2.2 AA satisfaite ; vérifications manuelles complémentaires requises).',
				'status_partial'       => 'Partiellement conforme (certains critères automatisés WCAG 2.2 AA nécessitent une correction).',
				'status_non_compliant' => 'Non conforme pour le moment (des obstacles critiques ont été détectés et sont planifiés pour correction).',
				'status_pending'       => 'Évaluation en attente (lancez une analyse dans l’administration WordPress).',
				'scan_summary'         => 'Dernier audit DOM automatisé : %d/100 (Note %s) sur %d page(s) le %s.',
				'h_issues'             => '3. Contenus non accessibles et feuille de route',
				'issues_pending'       => 'Aucun audit automatisé n’est encore enregistré.',
				'issues_none_auto'     => 'Aucune erreur automatisée WCAG 2.2 AA n’a été détectée lors du dernier audit DOM. Des tests manuels clavier, lecteur d’écran et PDF/UA restent nécessaires.',
				'eta_label'            => 'Calendrier de correction prévu',
				'default_eta'          => 'Amélioration continue ; corrections prioritaires visées sous 30 à 60 jours.',
				'h_feedback'           => '4. Retour d’information et contact',
				'feedback_intro'       => 'Si vous rencontrez un obstacle d’accessibilité, merci de nous contacter. Nous répondons généralement sous %s jour(s) ouvré(s).',
				'email_label'          => 'E-mail',
				'phone_label'          => 'Téléphone',
				'form_label'           => 'Formulaire de retour',
				'h_authority'          => '5. Autorité de surveillance du marché',
				'authority_intro'      => 'Si votre demande reste sans réponse satisfaisante, vous pouvez contacter l’autorité compétente (adaptez ce modèle selon votre pays) :',
				'h_date'               => '6. Date de rédaction et de révision',
				'date_text'            => 'Déclaration révisée le %s sur la base d’un audit DOM local WCAG 2.2 AA (sans overlay).',
				'honest_disclaimer'    => 'Avertissement : un audit automatisé ne remplace ni un audit manuel complet ni un conseil juridique. Cette déclaration ne garantit aucune immunité juridique.',
			),
			default => array(
				'title'                => 'Erklärung zur Barrierefreiheit (§ 14 BFSG / EU EAA)',
				'intro'                => '%s ist bemüht, das digitale Angebot unter %s im Einklang mit dem Barrierefreiheitsstärkungsgesetz (BFSG), der BFSG-Verordnung (BFSGV), dem European Accessibility Act (RL (EU) 2019/882) sowie der EN 301 549 / WCAG 2.2 Konformitätsstufe AA barrierefrei zugänglich zu machen.',
				'h_service'            => '1. Allgemeine Beschreibung der Dienstleistung',
				'default_desc'         => 'Online-Shop bzw. Webangebot (bitte ergänzen Sie hier die konkrete Beschreibung Ihres Angebots, des Bestellprozesses sowie der Zahlungs- und Kundenkontofunktionen).',
				'h_status'             => '2. Stand der Vereinbarkeit mit den Anforderungen',
				'status_full_baseline' => 'Weitgehend vereinbar (automatisierte WCAG-2.2-AA-Basisprüfung bestanden; fortlaufende manuelle Prüfung mit assistiven Technologien erforderlich).',
				'status_partial'       => 'Teilweise vereinbar (einzelne automatisierte WCAG-2.2-AA-Prüfpunkte befinden sich in der Behebung).',
				'status_non_compliant' => 'Derzeit nicht vereinbar (es wurden kritische Barrieren festgestellt, die priorisiert behoben werden).',
				'status_pending'       => 'Prüfung ausstehend (bitte zuerst einen lokalen Scan im WordPress-Admin ausführen).',
				'scan_summary'         => 'Letzte automatisierte DOM-Prüfung: %d/100 (Note %s) über %d Seite(n) am %s.',
				'h_issues'             => '3. Festgestellte Barrieren & Behebungsplan',
				'issues_pending'       => 'Es liegt noch kein gespeicherter Scan vor.',
				'issues_none_auto'     => 'Im letzten automatisierten DOM-Scan wurden keine offenen WCAG-2.2-AA-Fehler gefunden. Manuelle Prüfungen (Tastaturfokus, Screenreader, PDF/UA) bleiben ergänzend erforderlich.',
				'eta_label'            => 'Geplanter Umsetzungszeitraum',
				'default_eta'          => 'Laufende Behebung; kritische Punkte innerhalb von 30–60 Tagen.',
				'h_feedback'           => '4. Feedback-Möglichkeit und Kontakt',
				'feedback_intro'       => 'Sollten Ihnen Barrieren auf unserer Website auffallen, teilen Sie uns diese bitte über die folgenden Wege mit. Wir bemühen uns um eine Rückmeldung innerhalb von %s Werktag(en).',
				'email_label'          => 'E-Mail',
				'phone_label'          => 'Telefon',
				'form_label'           => 'Feedback-Seite',
				'h_authority'          => '5. Zuständige Marktüberwachungsbehörde',
				'authority_intro'      => 'Sofern Ihre Anfrage nicht zufriedenstellend geklärt wird, können Sie sich an die zuständige Marktüberwachungsbehörde wenden (Platzhalter ggf. an Bundesland/EU-Sitz anpassen):',
				'h_date'               => '6. Erstellung und letzte Überprüfung',
				'date_text'            => 'Diese Erklärung wurde zuletzt am %s auf Basis einer lokalen deterministischen WCAG-2.2-AA-DOM-Prüfung (ohne Overlay-Widget) aktualisiert.',
				'honest_disclaimer'    => 'Hinweis: Eine automatisierte Prüfung ersetzt weder eine vollständige manuelle Barrierefreiheitsprüfung (z. B. Screenreader, kognitive Verständlichkeit, PDF/UA) noch eine Rechtsberatung. Es besteht kein Anspruch auf vollständige Rechtssicherheit.',
			),
		};
	}
}
