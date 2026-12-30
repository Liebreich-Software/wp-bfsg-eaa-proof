<?php
/**
 * Complete catalog of 36 deterministic WCAG 2.2 AA, EN 301 549, EU EAA, German BFSG,
 * and WooCommerce checkout compliance rules.
 *
 * All 26 core rule IDs match Liebreich BarrierPulse (`barrierpulse/remediation.py`) verbatim,
 * extended with 10 WordPress, WooCommerce, and German BFSG/DDG rules.
 *
 * @package LiebreichBfsgProof
 */

defined( 'ABSPATH' ) || exit;

/**
 * Class LBFSG_Rules
 */
final class LBFSG_Rules {

	/**
	 * Maximum snippet length stored per finding.
	 */
	public const MAX_SNIPPET_LENGTH = 180;

	/**
	 * Return all 36 rule definitions keyed by rule ID.
	 *
	 * @return array<string, array{wcag:string, severity:string, bfsg:bool, label_de:string, label_en:string, label_fr:string, remediation:string, fix:string, category:string}>
	 */
	public static function all(): array {
		return array(
			'img-missing-alt'                       => array(
				'wcag'        => 'WCAG 2.2 — 1.1.1 Non-text Content (Level A)',
				'severity'    => 'serious',
				'bfsg'        => true,
				'category'    => 'core',
				'label_de'    => 'Bild ohne alt-Attribut',
				'label_en'    => 'Image missing required alt attribute',
				'label_fr'    => 'Image sans attribut alt requis',
				'remediation' => 'Add a concise alt text; use empty alt="" only for purely decorative images.',
				'fix'         => '<img src="product.jpg" alt="Produktansicht">',
			),
			'image-input-missing-alt'               => array(
				'wcag'        => 'WCAG 2.2 — 1.1.1 Non-text Content (Level A)',
				'severity'    => 'serious',
				'bfsg'        => true,
				'category'    => 'core',
				'label_de'    => 'Bild-Button ohne alt-Text',
				'label_en'    => 'Image submit input missing alt text',
				'label_fr'    => 'Bouton image sans texte alternatif',
				'remediation' => 'Provide alt text describing the image button action.',
				'fix'         => '<input type="image" src="submit.png" alt="Formular absenden">',
			),
			'svg-icon-no-accessible-name'           => array(
				'wcag'        => 'WCAG 2.2 — 1.1.1 Non-text Content (Level A)',
				'severity'    => 'serious',
				'bfsg'        => true,
				'category'    => 'core',
				'label_de'    => 'Interaktives SVG-Icon ohne barrierefreien Namen',
				'label_en'    => 'SVG inside link/button has no accessible name',
				'label_fr'    => 'Icône SVG interactive sans nom accessible',
				'remediation' => 'Give informative SVG icons role="img" plus aria-label or <title>; hide decorative SVGs with aria-hidden="true" focusable="false".',
				'fix'         => '<svg role="img" aria-label="Suche"><title>Suche</title><path d="..."/></svg>',
			),
			'form-control-missing-label'            => array(
				'wcag'        => 'WCAG 2.2 — 1.3.1 Info and Relationships (A) / 3.3.2 Labels or Instructions (A)',
				'severity'    => 'critical',
				'bfsg'        => true,
				'category'    => 'forms',
				'label_de'    => 'Formularfeld ohne verknüpftes Label',
				'label_en'    => 'Form control missing programmatically associated label',
				'label_fr'    => 'Champ de formulaire sans étiquette associée',
				'remediation' => 'Connect every input/select/textarea with a visible <label for="id"> or an explicit aria-label/aria-labelledby.',
				'fix'         => '<label for="email">E-Mail-Adresse</label>' . "\n" . '<input id="email" name="email" type="email" autocomplete="email">',
			),
			'missing-main-landmark'                 => array(
				'wcag'        => 'WCAG 2.2 — 1.3.1 Info and Relationships (Level A)',
				'severity'    => 'moderate',
				'bfsg'        => true,
				'category'    => 'structure',
				'label_de'    => 'Fehlendes <main>-Landmark',
				'label_en'    => 'Missing <main> landmark or role="main"',
				'label_fr'    => 'Repère <main> manquant',
				'remediation' => 'Wrap the primary content in one visible <main> landmark for direct screen-reader navigation.',
				'fix'         => '<main id="main">' . "\n" . '  <!-- primary content -->' . "\n" . '</main>',
			),
			'missing-h1'                            => array(
				'wcag'        => 'WCAG 2.2 — 1.3.1 Info and Relationships (Level A)',
				'severity'    => 'moderate',
				'bfsg'        => true,
				'category'    => 'structure',
				'label_de'    => 'Keine <h1>-Überschrift gefunden',
				'label_en'    => 'No non-empty <h1> heading detected',
				'label_fr'    => 'Aucun titre <h1> détecté',
				'remediation' => 'Provide exactly one descriptive <h1> as the page primary heading.',
				'fix'         => '<h1>Barrierefreier Online-Shop</h1>',
			),
			'multiple-h1'                           => array(
				'wcag'        => 'WCAG 2.2 — 1.3.1 Info and Relationships (Level A)',
				'severity'    => 'moderate',
				'bfsg'        => true,
				'category'    => 'structure',
				'label_de'    => 'Mehrere <h1>-Überschriften auf einer Seite',
				'label_en'    => 'Multiple <h1> headings on a single page',
				'label_fr'    => 'Plusieurs titres <h1> sur la même page',
				'remediation' => 'Use one primary <h1>; demote section headings to <h2>.',
				'fix'         => '<h1>Seitentitel</h1>' . "\n" . '<h2>Abschnitt</h2>',
			),
			'heading-level-skipped'                 => array(
				'wcag'        => 'WCAG 2.2 — 1.3.1 Info and Relationships (Level A)',
				'severity'    => 'moderate',
				'bfsg'        => true,
				'category'    => 'structure',
				'label_de'    => 'Übersprungene Überschriften-Ebene (z. B. h1 → h4)',
				'label_en'    => 'Skipped heading hierarchy level (e.g. h1 to h4)',
				'label_fr'    => 'Niveau de titre sauté (ex. h1 vers h4)',
				'remediation' => 'Keep a logical nested heading order without jumping levels (h1 -> h2 -> h3).',
				'fix'         => '<h1>Produkt</h1>' . "\n" . '<h2>Funktionen</h2>' . "\n" . '<h3>Details</h3>',
			),
			'data-table-missing-headers'            => array(
				'wcag'        => 'WCAG 2.2 — 1.3.1 Info and Relationships (Level A)',
				'severity'    => 'serious',
				'bfsg'        => true,
				'category'    => 'structure',
				'label_de'    => 'Datentabelle ohne <th scope>',
				'label_en'    => 'Data table missing <th> or scope attributes',
				'label_fr'    => 'Tableau de données sans en-têtes <th scope>',
				'remediation' => 'Add <th scope="col"> or <th scope="row"> for data-table headers; mark layout tables with role="presentation".',
				'fix'         => '<table><tr><th scope="col">Leistung</th><th scope="col">Preis</th></tr><tr><td>Audit</td><td>99 €</td></tr></table>',
			),
			'missing-document-title'                => array(
				'wcag'        => 'WCAG 2.2 — 2.4.2 Page Titled (Level A)',
				'severity'    => 'serious',
				'bfsg'        => true,
				'category'    => 'navigation',
				'label_de'    => 'Fehlendes oder leeres <title>-Element',
				'label_en'    => 'Document missing non-empty <title>',
				'label_fr'    => 'Élément <title> manquant ou vide',
				'remediation' => 'Add a concise, unique <title> identifying page purpose and site name.',
				'fix'         => '<title>Kasse — Mein Shop</title>',
			),
			'missing-skip-link'                     => array(
				'wcag'        => 'WCAG 2.2 — 2.4.1 Bypass Blocks (Level A)',
				'severity'    => 'serious',
				'bfsg'        => true,
				'category'    => 'navigation',
				'label_de'    => 'Fehlender Skip-Link („Zum Hauptinhalt springen“)',
				'label_en'    => 'Missing skip-to-content bypass link',
				'label_fr'    => 'Lien d’évitement vers le contenu principal manquant',
				'remediation' => 'Place a visible-on-focus skip link as the first focusable element pointing to the <main> id.',
				'fix'         => '<a class="skip-link screen-reader-text" href="#main">Zum Hauptinhalt springen</a>',
			),
			'skip-link-broken-target'               => array(
				'wcag'        => 'WCAG 2.2 — 2.4.1 Bypass Blocks (Level A)',
				'severity'    => 'serious',
				'bfsg'        => true,
				'category'    => 'navigation',
				'label_de'    => 'Skip-Link zeigt auf nicht vorhandene ID',
				'label_en'    => 'Skip link fragment points to a missing target ID',
				'label_fr'    => 'Le lien d’évitement pointe vers un ID inexistant',
				'remediation' => 'Ensure the target ID referenced by the skip link exists on the <main> element.',
				'fix'         => '<a class="skip-link" href="#main">Zum Inhalt</a>' . "\n" . '<main id="main" tabindex="-1">...</main>',
			),
			'empty-link'                            => array(
				'wcag'        => 'WCAG 2.2 — 2.4.4 Link Purpose (In Context) (Level A)',
				'severity'    => 'critical',
				'bfsg'        => true,
				'category'    => 'navigation',
				'label_de'    => 'Leerer Link ohne zugänglichen Namen',
				'label_en'    => 'Link without an accessible name',
				'label_fr'    => 'Lien sans nom accessible',
				'remediation' => 'Give every link readable text, an aria-label, or descriptive alt text on a wrapped image.',
				'fix'         => '<a href="/kontakt">Kontakt aufnehmen</a>',
			),
			'empty-button'                          => array(
				'wcag'        => 'WCAG 2.2 — 4.1.2 Name, Role, Value (Level A)',
				'severity'    => 'critical',
				'bfsg'        => true,
				'category'    => 'navigation',
				'label_de'    => 'Leerer Button ohne Beschriftung',
				'label_en'    => 'Button without an accessible label',
				'label_fr'    => 'Bouton sans étiquette accessible',
				'remediation' => 'Every button requires visible text or an aria-label/aria-labelledby accessible name.',
				'fix'         => '<button type="button" aria-label="Menü öffnen"><svg aria-hidden="true">...</svg></button>',
			),
			'ambiguous-link-text'                   => array(
				'wcag'        => 'WCAG 2.2 — 2.4.4 Link Purpose (A) / 2.4.6 Headings and Labels (AA)',
				'severity'    => 'moderate',
				'bfsg'        => true,
				'category'    => 'navigation',
				'label_de'    => 'Uneindeutiger Linktext (z. B. „hier“, „mehr“)',
				'label_en'    => 'Ambiguous link text (e.g. "read more", "here")',
				'label_fr'    => 'Libellé de lien ambigu (ex. « lire plus », « ici »)',
				'remediation' => 'Replace generic text with a link description naming the destination or action.',
				'fix'         => '<a href="/versand">Versandkosten &amp; Lieferzeiten ansehen</a>',
			),
			'link-new-window-no-warning'            => array(
				'wcag'        => 'WCAG 2.2 — 3.2.5 Change on Request / G201',
				'severity'    => 'moderate',
				'bfsg'        => true,
				'category'    => 'navigation',
				'label_de'    => 'Link mit target="_blank" ohne Hinweis auf neuen Tab',
				'label_en'    => 'Link opens in a new window/tab without screen-reader warning',
				'label_fr'    => 'Lien ouvrant un nouvel onglet sans avertissement',
				'remediation' => 'Warn users visually or with screen-reader text when target="_blank" opens a new tab, and include rel="noopener noreferrer".',
				'fix'         => '<a href="https://example.org" target="_blank" rel="noopener noreferrer">Dokumentation <span class="screen-reader-text">(öffnet in neuem Tab)</span></a>',
			),
			'positive-tabindex'                     => array(
				'wcag'        => 'WCAG 2.2 — 2.4.3 Focus Order (Level A)',
				'severity'    => 'serious',
				'bfsg'        => true,
				'category'    => 'focus',
				'label_de'    => 'Positiver tabindex zerstört die Fokusreihenfolge',
				'label_en'    => 'Positive tabindex disrupts natural keyboard focus order',
				'label_fr'    => 'Attribut tabindex positif perturbant l’ordre du focus',
				'remediation' => 'Remove positive tabindex values and rely on semantic DOM order or tabindex="0".',
				'fix'         => '<button type="button" tabindex="0">Speichern</button>',
			),
			'inline-focus-outline-none'             => array(
				'wcag'        => 'WCAG 2.2 — 2.4.7 Focus Visible (Level AA)',
				'severity'    => 'serious',
				'bfsg'        => true,
				'category'    => 'focus',
				'label_de'    => 'Fokusrahmen per outline: none unterdrückt',
				'label_en'    => 'Focus indicator suppressed via outline: none / outline: 0',
				'label_fr'    => 'Indicateur de focus supprimé (outline: none)',
				'remediation' => 'Keep a visible high-contrast focus indicator using :focus-visible { outline: 2px solid #0b57d0; outline-offset: 2px; }.',
				'fix'         => 'a:focus-visible, button:focus-visible { outline: 2px solid #0b57d0; outline-offset: 2px; }',
			),
			'missing-or-invalid-html-lang'          => array(
				'wcag'        => 'WCAG 2.2 — 3.1.1 Language of Page (Level A)',
				'severity'    => 'serious',
				'bfsg'        => true,
				'category'    => 'core',
				'label_de'    => 'Fehlendes oder ungültiges <html lang>-Attribut',
				'label_en'    => 'Missing or invalid BCP-47 <html lang> attribute',
				'label_fr'    => 'Attribut <html lang> manquant ou invalide',
				'remediation' => 'Set a valid BCP-47 language tag such as lang="de", lang="en", or lang="fr" on <html>.',
				'fix'         => '<html lang="de">',
			),
			'viewport-zoom-disabled'                => array(
				'wcag'        => 'WCAG 2.2 — 1.4.4 Resize Text (AA) / 1.4.10 Reflow (AA)',
				'severity'    => 'critical',
				'bfsg'        => true,
				'category'    => 'visual',
				'label_de'    => 'Zoom-Sperre über user-scalable=no',
				'label_en'    => 'Viewport disables pinch zoom (user-scalable=no)',
				'label_fr'    => 'Zoom désactivé dans la balise viewport',
				'remediation' => 'Remove user-scalable=no so mobile visitors can zoom up to 200%+.',
				'fix'         => '<meta name="viewport" content="width=device-width, initial-scale=1">',
			),
			'viewport-maximum-scale'                => array(
				'wcag'        => 'WCAG 2.2 — 1.4.4 Resize Text (AA) / 1.4.10 Reflow (AA)',
				'severity'    => 'critical',
				'bfsg'        => true,
				'category'    => 'visual',
				'label_de'    => 'Zoom-Deckel maximum-scale <= 1',
				'label_en'    => 'Viewport caps zoom at maximum-scale <= 1',
				'label_fr'    => 'Zoom plafonné à maximum-scale <= 1',
				'remediation' => 'Remove maximum-scale=1 (or any cap below 2) from the viewport meta tag.',
				'fix'         => '<meta name="viewport" content="width=device-width, initial-scale=1">',
			),
			'insufficient-contrast'                 => array(
				'wcag'        => 'WCAG 2.2 — 1.4.3 Contrast (Minimum) (Level AA)',
				'severity'    => 'serious',
				'bfsg'        => true,
				'category'    => 'visual',
				'label_de'    => 'Unzureichender Farbkontrast (< 4,5:1 bzw. < 3,0:1)',
				'label_en'    => 'Insufficient text contrast ratio (< 4.5:1 normal / < 3.0:1 large)',
				'label_fr'    => 'Contraste de texte insuffisant (< 4,5:1)',
				'remediation' => 'Use at least 4.5:1 contrast for normal text and 3.0:1 for large text against opaque backgrounds.',
				'fix'         => '<p style="color: #333333; background-color: #ffffff;">Lesbarer Text (12,6:1)</p>',
			),
			'marquee-element'                       => array(
				'wcag'        => 'WCAG 2.2 — 2.2.2 Pause, Stop, Hide (A) / 2.3.1 Three Flashes (A)',
				'severity'    => 'serious',
				'bfsg'        => true,
				'category'    => 'visual',
				'label_de'    => 'Veraltetes <marquee>-Element ohne Pause-Funktion',
				'label_en'    => 'Obsolete <marquee> creates moving content without pause control',
				'label_fr'    => 'Élément <marquee> obsolète sans contrôle de pause',
				'remediation' => 'Replace <marquee> with static text or a user-controlled component respecting prefers-reduced-motion.',
				'fix'         => '<p class="notice">Wichtiger Hinweis ohne automatische Bewegung</p>',
			),
			'blink-element'                         => array(
				'wcag'        => 'WCAG 2.2 — 2.2.2 Pause, Stop, Hide (A) / 2.3.1 Three Flashes (A)',
				'severity'    => 'serious',
				'bfsg'        => true,
				'category'    => 'visual',
				'label_de'    => 'Veraltetes <blink>-Element',
				'label_en'    => 'Obsolete <blink> creates flashing content',
				'label_fr'    => 'Élément <blink> obsolète',
				'remediation' => 'Remove blinking text to prevent distraction and photosensitive triggers.',
				'fix'         => '<p class="notice">Statischer Hinweis</p>',
			),
			'autoplay-media-no-controls'            => array(
				'wcag'        => 'WCAG 2.2 — 2.2.2 Pause, Stop, Hide (Level A)',
				'severity'    => 'serious',
				'bfsg'        => true,
				'category'    => 'visual',
				'label_de'    => 'Autoplay-Video/Audio ohne Steuerung oder Stummschaltung',
				'label_en'    => 'Autoplaying media lacks controls and muted attributes',
				'label_fr'    => 'Média en lecture automatique sans contrôles ni mode muet',
				'remediation' => 'Add controls and mute ambient autoplaying video by default.',
				'fix'         => '<video controls muted playsinline><source src="intro.mp4" type="video/mp4"></video>',
			),
			'invalid-aria-role'                     => array(
				'wcag'        => 'WCAG 2.2 — 4.1.2 Name, Role, Value (Level A)',
				'severity'    => 'serious',
				'bfsg'        => true,
				'category'    => 'aria',
				'label_de'    => 'Ungültige WAI-ARIA-Rolle',
				'label_en'    => 'Invalid ARIA role token',
				'label_fr'    => 'Rôle ARIA invalide',
				'remediation' => 'Use only valid WAI-ARIA 1.2 role tokens; prefer native semantic HTML elements.',
				'fix'         => '<nav aria-label="Hauptnavigation">...</nav>',
			),
			'aria-hidden-focusable'                 => array(
				'wcag'        => 'WCAG 2.2 — 4.1.2 Name, Role, Value (Level A)',
				'severity'    => 'critical',
				'bfsg'        => true,
				'category'    => 'aria',
				'label_de'    => 'Fokussierbares Element innerhalb von aria-hidden="true"',
				'label_en'    => 'Focusable element hidden with aria-hidden="true"',
				'label_fr'    => 'Élément focalisable dans aria-hidden="true"',
				'remediation' => 'Remove aria-hidden="true" from interactive controls or make them non-focusable (tabindex="-1" / inert).',
				'fix'         => '<button type="button">Speichern</button>',
			),
			'duplicate-id'                          => array(
				'wcag'        => 'WCAG 2.2 — 4.1.2 Name, Role, Value (Level A)',
				'severity'    => 'moderate',
				'bfsg'        => true,
				'category'    => 'aria',
				'label_de'    => 'Doppelte HTML-ID im DOM',
				'label_en'    => 'Duplicate HTML id attribute in the DOM',
				'label_fr'    => 'Attribut id HTML dupliqué dans le DOM',
				'remediation' => 'Ensure every id is unique so labels and aria-labelledby references bind reliably.',
				'fix'         => '<label for="billing_email_checkout">E-Mail</label><input id="billing_email_checkout" type="email">',
			),
			'iframe-missing-title'                  => array(
				'wcag'        => 'WCAG 2.2 — 4.1.2 Name, Role, Value (A) / 2.4.1 Bypass Blocks (A)',
				'severity'    => 'serious',
				'bfsg'        => true,
				'category'    => 'core',
				'label_de'    => 'Eingebettetes <iframe> ohne title-Attribut',
				'label_en'    => 'Embedded <iframe> missing descriptive title attribute',
				'label_fr'    => 'Balise <iframe> intégrée sans attribut title',
				'remediation' => 'Add a clear title attribute describing embedded maps, videos, or payment frames.',
				'fix'         => '<iframe src="https://example.org/map" title="Standortkarte Musterfirma"></iframe>',
			),
			'personal-input-missing-autocomplete'   => array(
				'wcag'        => 'WCAG 2.2 — 1.3.5 Identify Input Purpose (Level AA)',
				'severity'    => 'moderate',
				'bfsg'        => true,
				'category'    => 'forms',
				'label_de'    => 'Fehlendes autocomplete-Attribut bei personenbezogenen Feldern',
				'label_en'    => 'Personal-data input missing valid autocomplete token',
				'label_fr'    => 'Champ de données personnelles sans attribut autocomplete',
				'remediation' => 'Add WCAG 1.3.5 autocomplete tokens (e.g. given-name, family-name, email, street-address, postal-code, tel) to customer inputs.',
				'fix'         => '<input id="billing_email" name="billing_email" type="email" autocomplete="email">',
			),
			'missing-form-fieldset-legend'          => array(
				'wcag'        => 'WCAG 2.2 — 1.3.1 Info and Relationships (Level A)',
				'severity'    => 'moderate',
				'bfsg'        => true,
				'category'    => 'forms',
				'label_de'    => 'Radio-/Checkbox-Gruppe ohne <fieldset> und <legend>',
				'label_en'    => 'Related radio/checkbox group missing <fieldset> with <legend>',
				'label_fr'    => 'Groupe radio/case à cocher sans <fieldset> et <legend>',
				'remediation' => 'Wrap related radio or checkbox groups (such as WooCommerce payment or shipping methods) inside <fieldset><legend>...</legend>...</fieldset>.',
				'fix'         => '<fieldset><legend>Zahlungsart</legend><label><input type="radio" name="payment_method" value="sepa"> SEPA</label></fieldset>',
			),
			'woocommerce-checkout-control-issue'    => array(
				'wcag'        => 'WCAG 2.2 — 1.3.1 / 3.3.2 / BFSG E-Commerce Checkout',
				'severity'    => 'critical',
				'bfsg'        => true,
				'category'    => 'woocommerce',
				'label_de'    => 'Kritisches WooCommerce-Checkout-Feld ohne Label oder korrekte Auszeichnung',
				'label_en'    => 'WooCommerce checkout/cart control missing accessible label or required cue',
				'label_fr'    => 'Champ de commande WooCommerce sans étiquette accessible',
				'remediation' => 'Ensure every billing, shipping, coupon, quantity, and terms control in WooCommerce has a programmatic <label> and autocomplete token.',
				'fix'         => '<label for="billing_first_name">Vorname <abbr title="erforderlich">*</abbr></label>' . "\n" . '<input id="billing_first_name" name="billing_first_name" type="text" autocomplete="given-name" required>',
			),
			'pdf-link-no-accessibility-hint'        => array(
				'wcag'        => 'EN 301 549 / BFSG — Document Format & Link Purpose',
				'severity'    => 'minor',
				'bfsg'        => true,
				'category'    => 'legal',
				'label_de'    => 'PDF-Link ohne Format-/Barrierefreiheitshinweis',
				'label_en'    => 'PDF download link lacks format hint (e.g. "PDF")',
				'label_fr'    => 'Lien PDF sans mention du format (ex. « PDF »)',
				'remediation' => 'Append "(PDF)" and file size/accessibility note where relevant, and verify downloadable PDFs comply with PDF/UA.',
				'fix'         => '<a href="/agb.pdf">AGB herunterladen (PDF, 240 KB)</a>',
			),
			'missing-accessibility-statement'       => array(
				'wcag'        => 'EU EAA / EN 301 549 — German BFSG § 14 / Anlage 3 Statement & Feedback',
				'severity'    => 'serious',
				'bfsg'        => true,
				'category'    => 'legal',
				'label_de'    => 'Kein Link zur Barrierefreiheitserklärung (§ 14 BFSG)',
				'label_en'    => 'No linked accessibility statement discovered (§ 14 BFSG / EAA)',
				'label_fr'    => 'Aucun lien vers la déclaration d’accessibilité (§ 14 BFSG)',
				'remediation' => 'Publish and link a Barrierefreiheitserklärung containing compliance status, remediation timeline, feedback contact, and market surveillance office.',
				'fix'         => '<a href="/barrierefreiheit/">Erklärung zur Barrierefreiheit</a>',
			),
			'missing-impressum-link'                => array(
				'wcag'        => 'German DDG § 5 Legal Imprint (DACH BFSG Store Context)',
				'severity'    => 'serious',
				'bfsg'        => true,
				'category'    => 'legal',
				'label_de'    => 'Kein Impressum-Link auf deutschsprachiger Seite erkannt (DDG § 5)',
				'label_en'    => 'No Impressum/Imprint link found on German-language page',
				'label_fr'    => 'Aucun lien vers les mentions légales (Impressum) détecté',
				'remediation' => 'Link your legally required Impressum clearly from the site footer on all public and checkout pages.',
				'fix'         => '<a href="/impressum/">Impressum</a>',
			),
			'overlay-widget-detected'               => array(
				'wcag'        => 'BFSG Legal Advisory — Third-Party Overlay Script Detected',
				'severity'    => 'minor',
				'bfsg'        => true,
				'category'    => 'advisory',
				'label_de'    => 'Drittanbieter-Overlay-Widget erkannt (ersetzt keine DOM-Behebung)',
				'label_en'    => 'Third-party accessibility overlay detected (does not fix semantic DOM)',
				'label_fr'    => 'Widget d’overlay détecté (ne remplace pas la correction du DOM)',
				'remediation' => 'Do not rely on JavaScript overlay widgets for BFSG/EAA compliance. Fix the underlying HTML/ARIA markup and publish an honest statement.',
				'fix'         => '<!-- Remove third-party overlay scripts after fixing semantic theme/checkout issues -->',
			),
		);
	}

	/**
	 * Fetch a single rule definition or null.
	 *
	 * @param string $rule_id Rule identifier.
	 * @return array{wcag:string, severity:string, bfsg:bool, label_de:string, label_en:string, label_fr:string, remediation:string, fix:string, category:string}|null
	 */
	public static function get( string $rule_id ): ?array {
		$rules = self::all();
		return $rules[ $rule_id ] ?? null;
	}

	/**
	 * Rules that report the ABSENCE of content and are unreliable on JS shells / bot challenges.
	 *
	 * @return array<int, string>
	 */
	public static function absence_rules_unreliable_on_shells(): array {
		return array(
			'missing-accessibility-statement',
			'missing-impressum-link',
			'missing-h1',
			'missing-main-landmark',
			'missing-skip-link',
			'missing-document-title',
		);
	}

	/**
	 * Rules that remain valid to evaluate on served <html>/<head> shells.
	 *
	 * @return array<int, string>
	 */
	public static function rules_evaluable_on_shells(): array {
		return array(
			'missing-or-invalid-html-lang',
			'viewport-zoom-disabled',
			'viewport-maximum-scale',
		);
	}

	/**
	 * Get localized rule label.
	 *
	 * @param string $rule_id Rule ID.
	 * @param string $lang    One of de, en, fr.
	 * @return string
	 */
	public static function label( string $rule_id, string $lang = 'en' ): string {
		$meta = self::get( $rule_id );
		if ( null === $meta ) {
			return $rule_id;
		}
		return match ( strtolower( substr( $lang, 0, 2 ) ) ) {
			'de'    => $meta['label_de'],
			'fr'    => $meta['label_fr'],
			default => $meta['label_en'],
		};
	}

	/**
	 * Return valid WAI-ARIA 1.2 role tokens.
	 *
	 * @return array<int, string>
	 */
	public static function valid_aria_roles(): array {
		return array(
			'alert', 'alertdialog', 'application', 'article', 'banner', 'button', 'caption',
			'cell', 'checkbox', 'code', 'columnheader', 'combobox', 'complementary', 'contentinfo',
			'definition', 'deletion', 'dialog', 'directory', 'document', 'emphasis', 'feed',
			'figure', 'form', 'generic', 'grid', 'gridcell', 'group', 'heading', 'img',
			'insertion', 'link', 'list', 'listbox', 'listitem', 'log', 'main', 'marquee',
			'math', 'menu', 'menubar', 'menuitem', 'menuitemcheckbox', 'menuitemradio', 'meter',
			'navigation', 'none', 'note', 'option', 'paragraph', 'presentation', 'progressbar',
			'radio', 'radiogroup', 'region', 'row', 'rowgroup', 'rowheader', 'scrollbar',
			'search', 'searchbox', 'separator', 'slider', 'spinbutton', 'status', 'strong',
			'subscript', 'superscript', 'switch', 'tab', 'table', 'tablist', 'tabpanel',
			'term', 'textbox', 'timer', 'toolbar', 'tooltip', 'tree', 'treegrid', 'treeitem',
		);
	}

	/**
	 * Map common field names/IDs (including WooCommerce checkout fields) to WCAG 1.3.5 autocomplete tokens.
	 *
	 * @return array<string, string>
	 */
	public static function personal_input_autocomplete_map(): array {
		return array(
			'billing_first_name'  => 'given-name',
			'shipping_first_name' => 'given-name',
			'first_name'          => 'given-name',
			'fname'               => 'given-name',
			'vorname'             => 'given-name',
			'billing_last_name'   => 'family-name',
			'shipping_last_name'  => 'family-name',
			'last_name'           => 'family-name',
			'lname'               => 'family-name',
			'nachname'            => 'family-name',
			'billing_email'       => 'email',
			'account_email'       => 'email',
			'user_email'          => 'email',
			'email'               => 'email',
			'billing_phone'       => 'tel',
			'shipping_phone'      => 'tel',
			'phone'               => 'tel',
			'telefon'             => 'tel',
			'billing_address_1'   => 'address-line1',
			'shipping_address_1'  => 'address-line1',
			'billing_city'        => 'address-level2',
			'shipping_city'       => 'address-level2',
			'billing_postcode'    => 'postal-code',
			'shipping_postcode'   => 'postal-code',
			'postcode'            => 'postal-code',
			'zip'                 => 'postal-code',
			'plz'                 => 'postal-code',
			'billing_country'     => 'country',
			'shipping_country'    => 'country',
			'billing_company'     => 'organization',
			'shipping_company'    => 'organization',
		);
	}

	/**
	 * Build a normalized finding array with truncated <= 180 character HTML snippet.
	 *
	 * @param string $rule_id Rule identifier.
	 * @param string $message Human-readable issue detail.
	 * @param string $snippet Raw outer HTML snippet.
	 * @param string $page_url Audited page URL.
	 * @param string $selector Optional CSS-like hint.
	 * @return array<string, mixed>
	 */
	public static function make_finding(
		string $rule_id,
		string $message,
		string $snippet = 'document',
		string $page_url = '',
		string $selector = ''
	): array {
		$meta = self::get( $rule_id );
		if ( null === $meta ) {
			$meta = array(
				'wcag'        => 'WCAG 2.2 AA',
				'severity'    => 'moderate',
				'bfsg'        => true,
				'remediation' => 'Inspect element manually and fix semantic HTML.',
				'fix'         => '',
				'category'    => 'core',
			);
		}
		return array(
			'ruleId'           => $rule_id,
			'wcagCriterion'    => $meta['wcag'],
			'bfsgRelevant'     => $meta['bfsg'],
			'severity'         => $meta['severity'],
			'category'         => $meta['category'],
			'message'          => $message,
			'elementSnippet'   => self::truncate_snippet( $snippet ),
			'suggestedHtmlFix' => $meta['fix'],
			'remediation'      => $meta['remediation'],
			'pageUrl'          => $page_url,
			'selector'         => $selector,
		);
	}

	/**
	 * Compact whitespace and truncate snippet to MAX_SNIPPET_LENGTH chars.
	 *
	 * @param string $text Raw snippet text.
	 * @return string
	 */
	public static function truncate_snippet( string $text ): string {
		$compact = trim( (string) preg_replace( '/\s+/', ' ', $text ) );
		if ( function_exists( 'mb_strlen' ) && function_exists( 'mb_substr' ) ) {
			if ( mb_strlen( $compact, 'UTF-8' ) <= self::MAX_SNIPPET_LENGTH ) {
				return $compact;
			}
			return rtrim( mb_substr( $compact, 0, self::MAX_SNIPPET_LENGTH - 3, 'UTF-8' ) ) . '...';
		}
		if ( strlen( $compact ) <= self::MAX_SNIPPET_LENGTH ) {
			return $compact;
		}
		return rtrim( substr( $compact, 0, self::MAX_SNIPPET_LENGTH - 3 ) ) . '...';
	}
}
