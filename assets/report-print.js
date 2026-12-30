(function () {
	'use strict';
	document.addEventListener('DOMContentLoaded', function () {
		var btn = document.getElementById('lbfsg-print-report');
		if (btn) {
			btn.addEventListener('click', function () {
				window.print();
			});
		}
	});
})();
