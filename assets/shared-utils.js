/**
 * Pure, dependency-free utility functions for Liebreich BFSG & EAA Proof.
 * Used directly by Node test suite (`tests/test_js_utils.mjs`) to verify parity
 * with PHP contrast, CSV formula neutralization, escaping, and filter helpers.
 */

export function sanitizeCsvCell(value) {
	if (value === null || value === undefined) {
		return '';
	}
	if (typeof value === 'boolean') {
		return value ? 'true' : 'false';
	}
	const triggers = new Set(['=', '+', '-', '@', '|', '\t', '\r', '\n']);
	let text = Array.isArray(value) ? value.map((v) => String(v ?? '')).join('; ') : String(value);
	text = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
	const trimmed = text.replace(/^[\x00-\x20\u00A0\uFEFF\u200B-\u200F\u2028\u2029]+/, '');
	if ((text.length > 0 && triggers.has(text[0])) || (trimmed.length > 0 && triggers.has(trimmed[0]))) {
		text = "'" + text;
	}
	text = text.replace(/\n([\x00-\x20\u00A0\uFEFF\u200B-\u200F]*[=+\-@|\t])/g, "\n'$1");
	return text;
}

export function escapeHtml(raw) {
	return String(raw ?? '')
		.replace(/&/g, '&amp;')
		.replace(/</g, '&lt;')
		.replace(/>/g, '&gt;')
		.replace(/"/g, '&quot;')
		.replace(/'/g, '&#39;');
}

function linearChannel(channel) {
	const c = channel / 255.0;
	return c <= 0.04045 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
}

export function relativeLuminance(rgb) {
	return 0.2126 * linearChannel(rgb[0]) + 0.7152 * linearChannel(rgb[1]) + 0.0722 * linearChannel(rgb[2]);
}

export function parseHexColor(hex) {
	if (typeof hex !== 'string') {
		return null;
	}
	const clean = hex.trim().toLowerCase();
	if (!clean.startsWith('#')) {
		return null;
	}
	const body = clean.slice(1);
	if (/^[0-9a-f]{3}$/.test(body)) {
		return [
			parseInt(body[0] + body[0], 16),
			parseInt(body[1] + body[1], 16),
			parseInt(body[2] + body[2], 16),
		];
	}
	if (/^[0-9a-f]{6}$/.test(body)) {
		return [
			parseInt(body.slice(0, 2), 16),
			parseInt(body.slice(2, 4), 16),
			parseInt(body.slice(4, 6), 16),
		];
	}
	return null;
}

export function contrastRatio(fgHex, bgHex) {
	const fg = parseHexColor(fgHex);
	const bg = parseHexColor(bgHex);
	if (!fg || !bg) {
		return null;
	}
	const l1 = relativeLuminance(fg);
	const l2 = relativeLuminance(bg);
	return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

export function filterFindingsBySeverity(findings, severity) {
	if (!Array.isArray(findings)) {
		return [];
	}
	if (!severity || severity === 'all') {
		return findings;
	}
	return findings.filter((item) => String(item?.severity || '') === severity);
}

export function isSameOriginUrl(candidateUrl, homeUrl) {
	try {
		const cand = new URL(candidateUrl);
		const home = new URL(homeUrl);
		if (cand.protocol !== 'http:' && cand.protocol !== 'https:') {
			return false;
		}
		if (cand.username || cand.password) {
			return false;
		}
		if (home.protocol === 'https:' && cand.protocol === 'http:') {
			return false;
		}
		return cand.hostname.toLowerCase() === home.hostname.toLowerCase() && cand.port === home.port;
	} catch {
		return false;
	}
}
