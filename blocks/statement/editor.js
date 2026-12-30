( function ( wp ) {
	'use strict';

	if ( ! wp || ! wp.blocks || ! wp.element || ! wp.blockEditor || ! wp.components ) {
		return;
	}

	var el = wp.element.createElement;
	var InspectorControls = wp.blockEditor.InspectorControls;
	var PanelBody = wp.components.PanelBody;
	var SelectControl = wp.components.SelectControl;
	var useBlockProps = wp.blockEditor.useBlockProps;

	wp.blocks.registerBlockType( 'liebreich-bfsg/statement', {
		edit: function ( props ) {
			var attributes = props.attributes;
			var blockProps = useBlockProps( {
				className: 'lbfsg-block-preview',
			} );

			return el(
				wp.element.Fragment,
				null,
				el(
					InspectorControls,
					null,
					el(
						PanelBody,
						{ title: 'Statement Settings', initialOpen: true },
						el( SelectControl, {
							label: 'Language',
							value: attributes.lang || 'de',
							options: [
								{ label: 'Deutsch (BFSG § 14)', value: 'de' },
								{ label: 'English (EU EAA)', value: 'en' },
								{ label: 'Français (EAA)', value: 'fr' },
							],
							onChange: function ( nextLang ) {
								props.setAttributes( { lang: nextLang } );
							},
						} )
					)
				),
				el(
					'div',
					blockProps,
					el(
						'strong',
						null,
						'Liebreich BFSG & EAA Accessibility Statement (' + String( attributes.lang || 'de' ).toUpperCase() + ')'
					),
					el(
						'p',
						null,
						'Rendered dynamically from your latest verified local WCAG 2.2 AA scan. Edit contact details and MLBF authority under Tools → BFSG Proof.'
					)
				)
			);
		},
		save: function () {
			return null;
		},
	} );
} )( window.wp );
