/* Liebreich BFSG & EAA Proof — Zero-Dependency Admin JS (no innerHTML XSS, no eval, ARIA live updates) */
(function () {
	'use strict';

	var cfg = window.lbfsgConfig || {};
	var i18n = cfg.i18n || {};

	function announce(text, isError) {
		var box = document.getElementById('lbfsg-live-status');
		if (!box) {
			return;
		}
		box.hidden = false;
		box.textContent = text;
		box.style.borderLeftColor = isError ? '#991b1b' : '#07307c';
		box.style.color = isError ? '#7a0916' : '#0f172a';
	}

	function setupTabs() {
		var tabs = document.querySelectorAll('[data-lbfsg-tab]');
		var panels = document.querySelectorAll('[data-lbfsg-panel]');
		if (!tabs.length) {
			return;
		}
		tabs.forEach(function (tab) {
			tab.addEventListener('click', function (ev) {
				ev.preventDefault();
				var target = tab.getAttribute('data-lbfsg-tab');
				tabs.forEach(function (t) {
					t.classList.toggle('is-active', t === tab);
				});
				panels.forEach(function (p) {
					p.hidden = p.getAttribute('data-lbfsg-panel') !== target;
				});
			});
		});
	}

	function filterTableRows() {
		var select = document.getElementById('lbfsg-filter-sev');
		var tbody = document.getElementById('lbfsg-findings-body');
		if (!select || !tbody) {
			return;
		}
		var chosen = select.value;
		var rows = tbody.querySelectorAll('tr[data-severity]');
		var visible = 0;
		rows.forEach(function (row) {
			var show = chosen === 'all' || row.getAttribute('data-severity') === chosen;
			row.hidden = !show;
			if (show) {
				visible += 1;
			}
		});
		var emptyRow = tbody.querySelector('tr.lbfsg-empty-filter');
		if (rows.length > 0 && visible === 0) {
			if (!emptyRow) {
				emptyRow = document.createElement('tr');
				emptyRow.className = 'lbfsg-empty-filter';
				var td = document.createElement('td');
				td.colSpan = 5;
				td.textContent = i18n.noIssues || 'No findings match the current filter.';
				emptyRow.appendChild(td);
				tbody.appendChild(emptyRow);
			}
		} else if (emptyRow) {
			emptyRow.remove();
		}
	}

	function renderFindingsTable(findings) {
		var tbody = document.getElementById('lbfsg-findings-body');
		if (!tbody) {
			return;
		}
		while (tbody.firstChild) {
			tbody.removeChild(tbody.firstChild);
		}
		if (!Array.isArray(findings) || findings.length === 0) {
			var trEmpty = document.createElement('tr');
			var tdEmpty = document.createElement('td');
			tdEmpty.colSpan = 5;
			tdEmpty.textContent = i18n.noIssues || 'No automated findings detected.';
			trEmpty.appendChild(tdEmpty);
			tbody.appendChild(trEmpty);
			return;
		}

		findings.forEach(function (item) {
			var sev = String(item.severity || 'minor');
			var tr = document.createElement('tr');
			tr.setAttribute('data-severity', sev);

			var tdSev = document.createElement('td');
			var badge = document.createElement('span');
			badge.className = 'lbfsg-sev lbfsg-sev-' + sev;
			badge.textContent = sev.toUpperCase();
			tdSev.appendChild(badge);
			tr.appendChild(tdSev);

			var tdRule = document.createElement('td');
			var strong = document.createElement('strong');
			var codeRule = document.createElement('code');
			codeRule.textContent = String(item.ruleId || '');
			strong.appendChild(codeRule);
			tdRule.appendChild(strong);
			tdRule.appendChild(document.createElement('br'));
			var smallCrit = document.createElement('small');
			smallCrit.textContent = String(item.wcagCriterion || '');
			tdRule.appendChild(smallCrit);
			tr.appendChild(tdRule);

			var tdMsg = document.createElement('td');
			tdMsg.appendChild(document.createTextNode(String(item.message || '')));
			tdMsg.appendChild(document.createElement('br'));
			var codeSnip = document.createElement('code');
			codeSnip.className = 'lbfsg-snippet';
			codeSnip.textContent = String(item.elementSnippet || '');
			tdMsg.appendChild(codeSnip);
			tr.appendChild(tdMsg);

			var tdPage = document.createElement('td');
			var smallPage = document.createElement('small');
			smallPage.textContent = String(item.pageUrl || '');
			tdPage.appendChild(smallPage);
			tr.appendChild(tdPage);

			var tdRem = document.createElement('td');
			tdRem.appendChild(document.createTextNode(String(item.remediation || '')));
			if (item.suggestedHtmlFix) {
				var wrap = document.createElement('div');
				wrap.className = 'lbfsg-fix-row';
				var btn = document.createElement('button');
				btn.type = 'button';
				btn.className = 'button button-small lbfsg-copy-fix';
				btn.setAttribute('data-fix', String(item.suggestedHtmlFix));
				btn.textContent = i18n.copyFix || 'Copy Fix';
				wrap.appendChild(btn);
				tdRem.appendChild(wrap);
			}
			tr.appendChild(tdRem);

			tbody.appendChild(tr);
		});
		filterTableRows();
	}

	function setupCopyButtons() {
		document.addEventListener('click', function (ev) {
			var btn = ev.target && ev.target.closest ? ev.target.closest('.lbfsg-copy-fix') : null;
			if (!btn) {
				return;
			}
			var snippet = btn.getAttribute('data-fix') || '';
			if (navigator.clipboard && navigator.clipboard.writeText) {
				navigator.clipboard.writeText(snippet).then(function () {
					var orig = btn.textContent;
					btn.textContent = i18n.copied || 'Copied';
					setTimeout(function () {
						btn.textContent = orig;
					}, 1200);
				}).catch(function () {
					announce(snippet, false);
				});
			} else {
				announce(snippet, false);
			}
		});
	}

	function setupScanButton() {
		var btn = document.getElementById('lbfsg-run-scan');
		if (!btn || !cfg.restUrl) {
			return;
		}
		btn.addEventListener('click', function () {
			var input = document.getElementById('lbfsg-target-url');
			var targetUrl = input ? input.value.trim() : '';
			btn.disabled = true;
			announce(i18n.scanning || 'Scanning…', false);

			fetch(cfg.restUrl + '/scan', {
				method: 'POST',
				credentials: 'same-origin',
				headers: {
					'Content-Type': 'application/json',
					'X-WP-Nonce': cfg.nonce || '',
				},
				body: JSON.stringify(targetUrl ? { targetUrl: targetUrl } : {}),
			})
				.then(function (resp) {
					return resp.json().then(function (data) {
						return { ok: resp.ok, data: data };
					});
				})
				.then(function (res) {
					if (!res.ok) {
						throw new Error((res.data && res.data.message) || 'HTTP error');
					}
					var scan = res.data.scan || {};
					var scoreEl = document.getElementById('lbfsg-kpi-score');
					var gradeEl = document.getElementById('lbfsg-kpi-grade');
					var critEl = document.getElementById('lbfsg-kpi-crit');
					var totalEl = document.getElementById('lbfsg-kpi-total');
					if (scoreEl) {
						scoreEl.textContent = String(scan.accessibilityScore || 0) + '/100';
					}
					if (gradeEl) {
						gradeEl.textContent = 'Grade ' + String(scan.grade || '–');
					}
					if (critEl) {
						critEl.textContent = String(scan.criticalCount || 0);
					}
					if (totalEl) {
						totalEl.textContent = String(scan.findingCount || 0);
					}
					renderFindingsTable(scan.findings || []);
					announce(i18n.scanDone || 'Scan complete.', false);
				})
				.catch(function (err) {
					announce((i18n.scanError || 'Scan failed: ') + String(err.message || err), true);
				})
				.finally(function () {
					btn.disabled = false;
				});
		});
	}

	function setupVerifyChainButton() {
		var btn = document.getElementById('lbfsg-verify-chain');
		if (!btn || !cfg.restUrl) {
			return;
		}
		btn.addEventListener('click', function () {
			btn.disabled = true;
			fetch(cfg.restUrl + '/snapshots/verify', {
				method: 'GET',
				credentials: 'same-origin',
				headers: {
					'X-WP-Nonce': cfg.nonce || '',
				},
			})
				.then(function (r) {
					return r.json();
				})
				.then(function (res) {
					if (res && res.valid) {
						announce((i18n.chainValid || 'Chain verified.') + ' (' + String(res.checked || 0) + ' snapshots)', false);
					} else {
						announce((i18n.chainBroken || 'Broken at #') + String((res && res.brokenAtSeq) || '?') + ' (' + String((res && res.reason) || 'tampered') + ')', true);
					}
				})
				.catch(function (err) {
					announce(String(err.message || err), true);
				})
				.finally(function () {
					btn.disabled = false;
				});
		});
	}

	document.addEventListener('DOMContentLoaded', function () {
		setupTabs();
		setupCopyButtons();
		setupScanButton();
		setupVerifyChainButton();
		var sevSelect = document.getElementById('lbfsg-filter-sev');
		if (sevSelect) {
			sevSelect.addEventListener('change', filterTableRows);
		}
	});
})();
