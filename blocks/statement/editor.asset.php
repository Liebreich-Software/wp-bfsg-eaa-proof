<?php
/**
 * WordPress block editor asset manifest for liebreich-bfsg/statement.
 *
 * Ensures WordPress 6.x / 7.x loads Gutenberg script dependencies before editor.js.
 *
 * @package LiebreichBfsgProof
 */

defined( 'ABSPATH' ) || exit;

return array(
	'dependencies' => array(
		'wp-blocks',
		'wp-element',
		'wp-block-editor',
		'wp-components',
		'wp-i18n',
	),
	'version'      => '1.0.0',
);
