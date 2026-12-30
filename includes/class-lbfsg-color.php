<?php
/**
 * Deterministic WCAG 2.x color parsing, alpha guarding, and relative-luminance contrast math.
 *
 * Mirrors the Liebreich BarrierPulse color engine (`barrierpulse/color.py`) to guarantee
 * identical contrast ratios and zero false positives on translucent/gradient/var() colors.
 *
 * @package LiebreichBfsgProof
 */

defined( 'ABSPATH' ) || exit;

/**
 * Class LBFSG_Color
 */
final class LBFSG_Color {

	/**
	 * CSS named color lookup table.
	 *
	 * @var array<string, array{0:int, 1:int, 2:int}>
	 */
	private const NAMED_COLORS = array(
		'black'   => array( 0, 0, 0 ),
		'white'   => array( 255, 255, 255 ),
		'red'     => array( 255, 0, 0 ),
		'green'   => array( 0, 128, 0 ),
		'lime'    => array( 0, 255, 0 ),
		'blue'    => array( 0, 0, 255 ),
		'yellow'  => array( 255, 255, 0 ),
		'gray'    => array( 128, 128, 128 ),
		'grey'    => array( 128, 128, 128 ),
		'silver'  => array( 192, 192, 192 ),
		'maroon'  => array( 128, 0, 0 ),
		'purple'  => array( 128, 0, 128 ),
		'fuchsia' => array( 255, 0, 255 ),
		'olive'   => array( 128, 128, 0 ),
		'navy'    => array( 0, 0, 128 ),
		'teal'    => array( 0, 128, 128 ),
		'aqua'    => array( 0, 255, 255 ),
		'orange'  => array( 255, 165, 0 ),
	);

	/**
	 * Clamp an RGB channel into [0, 255].
	 *
	 * @param float $value Numeric channel value.
	 * @return int
	 */
	private static function clamp_channel( float $value ): int {
		return max( 0, min( 255, (int) round( $value ) ) );
	}

	/**
	 * Parse hex, rgb()/rgba(), and named CSS colors into an RGB triplet.
	 * Returns null for unsupported CSS constructs (var(), gradients, hsl(), currentColor).
	 *
	 * @param string|null $value Raw CSS color string.
	 * @return array{0:int, 1:int, 2:int}|null
	 */
	public static function parse_color( ?string $value ): ?array {
		if ( null === $value ) {
			return null;
		}
		$text = strtolower( trim( $value ) );
		if (
			'' === $text
			|| in_array( $text, array( 'inherit', 'initial', 'unset', 'currentcolor', 'transparent' ), true )
			|| str_starts_with( $text, 'var(' )
			|| str_contains( $text, 'gradient' )
			|| str_starts_with( $text, 'url(' )
		) {
			return null;
		}

		if ( str_starts_with( $text, '#' ) ) {
			$raw = substr( $text, 1 );
			if ( 1 === preg_match( '/^[0-9a-f]{3,4}$/', $raw ) ) {
				return array(
					(int) hexdec( $raw[0] . $raw[0] ),
					(int) hexdec( $raw[1] . $raw[1] ),
					(int) hexdec( $raw[2] . $raw[2] ),
				);
			}
			if ( 1 === preg_match( '/^[0-9a-f]{6}(?:[0-9a-f]{2})?$/', $raw ) ) {
				return array(
					(int) hexdec( substr( $raw, 0, 2 ) ),
					(int) hexdec( substr( $raw, 2, 2 ) ),
					(int) hexdec( substr( $raw, 4, 2 ) ),
				);
			}
			return null;
		}

		if ( 1 === preg_match( '/^rgba?\(\s*([^)]+?)\s*\)$/i', $text, $matches ) ) {
			$body  = str_replace( ',', ' ', $matches[1] );
			$slash = strpos( $body, '/' );
			if ( false !== $slash ) {
				$body = substr( $body, 0, $slash );
			}
			$parts = preg_split( '/\s+/', trim( $body ) );
			if ( ! is_array( $parts ) || count( $parts ) < 3 ) {
				return null;
			}
			$channels = array();
			for ( $i = 0; $i < 3; $i++ ) {
				$part = $parts[ $i ];
				if ( str_ends_with( $part, '%' ) ) {
					$num = substr( $part, 0, -1 );
					if ( ! is_numeric( $num ) ) {
						return null;
					}
					$channels[] = self::clamp_channel( ( (float) $num ) * 255.0 / 100.0 );
				} elseif ( is_numeric( $part ) ) {
					$channels[] = self::clamp_channel( (float) $part );
				} else {
					return null;
				}
			}
			return array( $channels[0], $channels[1], $channels[2] );
		}

		return self::NAMED_COLORS[ $text ] ?? null;
	}

	/**
	 * Parse a CSS color and its alpha channel [0.0..1.0].
	 *
	 * @param string|null $value Raw CSS color string.
	 * @return array{rgb:array{0:int,1:int,2:int}, alpha:float}|null
	 */
	public static function parse_color_alpha( ?string $value ): ?array {
		if ( null === $value ) {
			return null;
		}
		$text = strtolower( trim( $value ) );
		if ( '' === $text ) {
			return null;
		}

		if ( str_starts_with( $text, '#' ) ) {
			$rgb = self::parse_color( $text );
			if ( null === $rgb ) {
				return null;
			}
			$raw   = substr( $text, 1 );
			$alpha = 1.0;
			if ( 4 === strlen( $raw ) ) {
				$alpha = hexdec( $raw[3] . $raw[3] ) / 255.0;
			} elseif ( 8 === strlen( $raw ) ) {
				$alpha = hexdec( substr( $raw, 6, 2 ) ) / 255.0;
			}
			return array(
				'rgb'   => $rgb,
				'alpha' => max( 0.0, min( 1.0, (float) $alpha ) ),
			);
		}

		if ( 1 === preg_match( '/^rgba?\(\s*([^)]+?)\s*\)$/i', $text, $matches ) ) {
			$body  = trim( $matches[1] );
			$alpha = 1.0;
			if ( str_contains( $body, ',' ) ) {
				$parts = array_map( 'trim', explode( ',', $body ) );
				if ( count( $parts ) >= 4 ) {
					$parsed_alpha = self::parse_alpha_token( $parts[3] );
					if ( null === $parsed_alpha ) {
						return null;
					}
					$alpha = $parsed_alpha;
				}
			} elseif ( str_contains( $body, '/' ) ) {
				$segments = explode( '/', $body, 2 );
				$after    = trim( $segments[1] );
				$tokens   = preg_split( '/\s+/', $after );
				if ( ! is_array( $tokens ) || '' === ( $tokens[0] ?? '' ) ) {
					return null;
				}
				$parsed_alpha = self::parse_alpha_token( $tokens[0] );
				if ( null === $parsed_alpha ) {
					return null;
				}
				$alpha = $parsed_alpha;
			}
			$rgb = self::parse_color( $text );
			if ( null === $rgb ) {
				return null;
			}
			return array(
				'rgb'   => $rgb,
				'alpha' => max( 0.0, min( 1.0, $alpha ) ),
			);
		}

		$rgb = self::parse_color( $text );
		if ( null === $rgb ) {
			return null;
		}
		return array(
			'rgb'   => $rgb,
			'alpha' => 1.0,
		);
	}

	/**
	 * Parse an alpha token (decimal or percentage).
	 *
	 * @param string $token Alpha token string.
	 * @return float|null
	 */
	private static function parse_alpha_token( string $token ): ?float {
		if ( str_ends_with( $token, '%' ) ) {
			$num = substr( $token, 0, -1 );
			return is_numeric( $num ) ? ( (float) $num ) / 100.0 : null;
		}
		return is_numeric( $token ) ? (float) $token : null;
	}

	/**
	 * Linearize a single sRGB channel per WCAG 2.x.
	 *
	 * @param int $channel 0..255 channel.
	 * @return float
	 */
	private static function linear_channel( int $channel ): float {
		$c = $channel / 255.0;
		return ( $c <= 0.04045 ) ? ( $c / 12.92 ) : pow( ( $c + 0.055 ) / 1.055, 2.4 );
	}

	/**
	 * Compute WCAG 2.x relative luminance of an RGB triplet.
	 *
	 * @param array{0:int, 1:int, 2:int} $rgb RGB triplet.
	 * @return float
	 */
	public static function relative_luminance( array $rgb ): float {
		$r = self::linear_channel( $rgb[0] );
		$g = self::linear_channel( $rgb[1] );
		$b = self::linear_channel( $rgb[2] );
		return 0.2126 * $r + 0.7152 * $g + 0.0722 * $b;
	}

	/**
	 * Compute WCAG 2.x contrast ratio `(L1 + 0.05) / (L2 + 0.05)`.
	 * Returns null when either color cannot be deterministically parsed.
	 *
	 * @param array{0:int,1:int,2:int}|string $foreground Foreground color.
	 * @param array{0:int,1:int,2:int}|string $background Background color.
	 * @return float|null
	 */
	public static function contrast_ratio( array|string $foreground, array|string $background ): ?float {
		$fg = is_string( $foreground ) ? self::parse_color( $foreground ) : $foreground;
		$bg = is_string( $background ) ? self::parse_color( $background ) : $background;
		if ( null === $fg || null === $bg ) {
			return null;
		}
		$l1      = self::relative_luminance( $fg );
		$l2      = self::relative_luminance( $bg );
		$lighter = max( $l1, $l2 );
		$darker  = min( $l1, $l2 );
		return ( $lighter + 0.05 ) / ( $darker + 0.05 );
	}

	/**
	 * Determine whether a font size / weight combination qualifies as WCAG large text.
	 *
	 * @param float|null      $font_size_px Computed font size in px.
	 * @param string|int|null $font_weight  Computed CSS font weight.
	 * @return bool
	 */
	public static function is_large_text( ?float $font_size_px, string|int|null $font_weight ): bool {
		$size   = $font_size_px ?? 16.0;
		$weight = 400;
		if ( null !== $font_weight ) {
			$token = strtolower( trim( (string) $font_weight ) );
			if ( in_array( $token, array( 'bold', 'bolder' ), true ) ) {
				$weight = 700;
			} elseif ( is_numeric( $token ) ) {
				$weight = (int) round( (float) $token );
			}
		}
		return ( $size >= 24.0 ) || ( $size >= 18.66 && $weight >= 700 );
	}

	/**
	 * Return required contrast threshold (3.0 for large text, 4.5 for normal text).
	 *
	 * @param float|null      $font_size_px Font size in px.
	 * @param string|int|null $font_weight  CSS font weight.
	 * @return float
	 */
	public static function required_contrast( ?float $font_size_px, string|int|null $font_weight ): float {
		return self::is_large_text( $font_size_px, $font_weight ) ? 3.0 : 4.5;
	}

	/**
	 * Parse font size in CSS px, pt, rem, or em (assuming 16px root fallback).
	 *
	 * @param string|null $raw CSS font-size value.
	 * @return float|null
	 */
	public static function parse_font_size( ?string $raw ): ?float {
		if ( null === $raw ) {
			return null;
		}
		$text = strtolower( trim( $raw ) );
		if ( 1 !== preg_match( '/^([0-9]+(?:\.[0-9]+)?)(px|pt|rem|em)$/', $text, $m ) ) {
			return null;
		}
		$val = (float) $m[1];
		return match ( $m[2] ) {
			'pt'    => $val * ( 96.0 / 72.0 ),
			'rem', 'em' => $val * 16.0,
			default => $val,
		};
	}

	/**
	 * Extract the first parseable solid color from a CSS background shorthand.
	 * Ignores gradients and image URLs to avoid false positives.
	 *
	 * @param string|null $value CSS background shorthand.
	 * @return string|null
	 */
	public static function extract_background_color( ?string $value ): ?string {
		if ( null === $value ) {
			return null;
		}
		$token = trim( $value );
		$low   = strtolower( $token );
		if ( '' === $token || str_contains( $low, 'gradient' ) || str_contains( $low, 'url(' ) ) {
			return null;
		}
		if ( null !== self::parse_color( $token ) ) {
			return $token;
		}
		$pieces = preg_split( '/\s+/', $token );
		if ( is_array( $pieces ) ) {
			foreach ( $pieces as $piece ) {
				if ( null !== self::parse_color( $piece ) ) {
					return $piece;
				}
			}
		}
		return null;
	}

	/**
	 * Format a numeric contrast ratio as `X.XX:1`.
	 *
	 * @param float $ratio Contrast ratio.
	 * @return string
	 */
	public static function format_ratio( float $ratio ): string {
		return number_format( $ratio, 2, '.', '' ) . ':1';
	}
}
