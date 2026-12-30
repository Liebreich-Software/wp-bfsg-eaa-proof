import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
	sanitizeCsvCell,
	escapeHtml,
	relativeLuminance,
	parseHexColor,
	contrastRatio,
	filterFindingsBySeverity,
	isSameOriginUrl,
} from '../assets/shared-utils.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

describe('shared-utils.js parity & security', () => {
	it('neutralizes CWE-1236 formula injection prefixes', () => {
		assert.equal(sanitizeCsvCell('=1+1'), "'=1+1");
		assert.equal(sanitizeCsvCell('+CMD()'), "'+CMD()");
		assert.equal(sanitizeCsvCell('-2+3'), "'-2+3");
		assert.equal(sanitizeCsvCell('@SUM(A1)'), "'@SUM(A1)");
		assert.equal(sanitizeCsvCell('  =HYPERLINK("x")'), "'  =HYPERLINK(\"x\")");
		assert.equal(sanitizeCsvCell('normal text'), 'normal text');
		assert.equal(sanitizeCsvCell("line1\nline2"), "line1\nline2");
		assert.equal(sanitizeCsvCell('|calc'), "'|calc");
		assert.equal(sanitizeCsvCell('\t=1+1'), "'\t=1+1");
		assert.equal(sanitizeCsvCell('\uFEFF=1+1'), "'\uFEFF=1+1");
		assert.equal(sanitizeCsvCell('\u00A0+1'), "'\u00A0+1");
		assert.equal(sanitizeCsvCell("ok\n=CMD()"), "ok\n'=CMD()");
		assert.equal(sanitizeCsvCell('\n=1+1'), "'\n'=1+1");
		assert.equal(sanitizeCsvCell(null), '');
		assert.equal(sanitizeCsvCell(true), 'true');
	});

	it('escapes HTML meta-characters strictly', () => {
		assert.equal(
			escapeHtml('<script>alert("x" & \'y\')</script>'),
			'&lt;script&gt;alert(&quot;x&quot; &amp; &#39;y&#39;)&lt;/script&gt;'
		);
	});

	it('computes exact WCAG 2.x luminance and contrast ratio', () => {
		assert.equal(relativeLuminance([0, 0, 0]), 0);
		assert.equal(relativeLuminance([255, 255, 255]), 1);
		assert.ok(Math.abs(contrastRatio('#000000', '#ffffff') - 21.0) < 0.01);
		assert.ok(Math.abs(contrastRatio('#000', '#fff') - 21.0) < 0.01);
		assert.ok(contrastRatio('#07307c', '#ffffff') > 10.0); // WCAG AAA heading/link contrast
		assert.ok(contrastRatio('#111827', '#ffffff') > 15.0);
		assert.ok(contrastRatio('#999999', '#ffffff') < 4.5);
		assert.equal(parseHexColor('var(--fg)'), null);
		assert.equal(contrastRatio('var(--fg)', '#ffffff'), null);
	});

	it('filters findings by severity cleanly', () => {
		const sample = [
			{ ruleId: 'a', severity: 'critical' },
			{ ruleId: 'b', severity: 'serious' },
			{ ruleId: 'c', severity: 'minor' },
		];
		assert.equal(filterFindingsBySeverity(sample, 'all').length, 3);
		assert.equal(filterFindingsBySeverity(sample, 'critical').length, 1);
		assert.equal(filterFindingsBySeverity(sample, 'moderate').length, 0);
	});

	it('enforces exact same-origin URL matching', () => {
		assert.equal(isSameOriginUrl('https://shop.example.de/checkout/', 'https://shop.example.de/'), true);
		assert.equal(isSameOriginUrl('https://shop.example.de.evil.com/', 'https://shop.example.de/'), false);
		assert.equal(isSameOriginUrl('https://user:pass@shop.example.de/', 'https://shop.example.de/'), false);
		assert.equal(isSameOriginUrl('file:///etc/passwd', 'https://shop.example.de/'), false);
		assert.equal(isSameOriginUrl('https://shop.example.de:8443/', 'https://shop.example.de/'), false);
		assert.equal(isSameOriginUrl('http://shop.example.de:8443/', 'https://shop.example.de:8443/'), false);
	});
});

describe('JS static security & WordPress.org compliance', () => {
	const jsFiles = [
		'assets/admin.js',
		'assets/shared-utils.js',
		'assets/report-print.js',
		'blocks/statement/editor.js',
	];

	for (const rel of jsFiles) {
		it(`${rel} has zero eval, innerHTML, document.write, or external CDNs`, () => {
			const content = fs.readFileSync(path.join(ROOT, rel), 'utf8');
			assert.doesNotMatch(content, /\beval\s*\(/);
			assert.doesNotMatch(content, /\bnew\s+Function\s*\(/);
			assert.doesNotMatch(content, /\.innerHTML\s*=/);
			assert.doesNotMatch(content, /\.outerHTML\s*=/);
			assert.doesNotMatch(content, /document\.write\s*\(/);
			assert.doesNotMatch(content, /https?:\/\/(?!shop\.example)/i);
		});
	}
});
