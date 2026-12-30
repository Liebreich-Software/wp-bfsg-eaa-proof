<?php
/**
 * Server-side render callback for the `liebreich-bfsg/statement` Gutenberg block.
 *
 * @package LiebreichBfsgProof
 * @var array<string, mixed> $attributes Block attributes.
 */

defined( 'ABSPATH' ) || exit;

wp_enqueue_style(
	'lbfsg-statement',
	LBFSG_PLUGIN_URL . 'assets/frontend-statement.css',
	array(),
	LBFSG_VERSION
);

$lbfsg_block_lang = isset( $attributes['lang'] ) ? sanitize_key( (string) $attributes['lang'] ) : '';
// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped internally by LBFSG_Statement::render().
echo LBFSG_Statement::render( array( 'lang' => $lbfsg_block_lang ) );
