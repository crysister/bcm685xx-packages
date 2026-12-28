// SPDX-License-Identifier: GPL-2.0-or-later
// BCM685xx Shared LuCI Design System — monochrome SVG icons, refined SVG charts,
// and structured layout primitives.
'use strict';
'require baseclass';

var SVG_NS = 'http://www.w3.org/2000/svg';
var CSS_VER = '20261227b';
var cssLoaded = false;
var svgIdSeq = 0;

/* Monochrome 24x24 linear icon paths (stroke-width 1.5, zero emojis). */
var ICONS = {
	activity:     ['M22 12h-4l-3 9L9 3l-3 9H2'],
	alert:        ['M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z', 'M12 9v4', 'M12 17h.01'],
	'arrow-up-right': ['M7 17L17 7', 'M7 7h10v10'],
	chart:        ['M3 3v18h18', 'M7 16l4-4 4 3 5-6'],
	check:        ['M20 6L9 17l-5-5'],
	'chevron-right': ['M9 18l6-6-6-6'],
	clock:        ['M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z', 'M12 6v6l4 2'],
	cpu:          ['M4 4h16v16H4z', 'M9 9h6v6H9z', 'M9 1v3', 'M15 1v3', 'M9 20v3', 'M15 20v3', 'M20 9h3', 'M20 14h3', 'M1 9h3', 'M1 14h3'],
	download:     ['M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4', 'M7 10l5 5 5-5', 'M12 15V3'],
	edit:         ['M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7', 'M18.5 2.5a2.12 2.12 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z'],
	eye:          ['M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z', 'M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z'],
	filter:       ['M22 3H2l8 9.46V19l4 2v-8.54L22 3z'],
	globe:        ['M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z', 'M2 12h20', 'M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z'],
	layers:       ['M12 2L2 7l10 5 10-5-10-5z', 'M2 17l10 5 10-5', 'M2 12l10 5 10-5'],
	lock:         ['M5 11h14v10H5z', 'M7 11V7a5 5 0 0 1 10 0v4'],
	network:      ['M9 3h6v6H9z', 'M2 15h6v6H2z', 'M16 15h6v6h-6z', 'M12 9v3', 'M5 15v-3h14v3'],
	play:         ['M5 3l14 9-14 9V3z'],
	plus:         ['M12 5v14', 'M5 12h14'],
	power:        ['M18.36 6.64a9 9 0 1 1-12.73 0', 'M12 2v10'],
	radio:        ['M12 12m-2 0a2 2 0 1 0 4 0a2 2 0 1 0-4 0', 'M16.24 7.76a6 6 0 0 1 0 8.49', 'M7.76 16.24a6 6 0 0 1 0-8.49', 'M19.07 4.93a10 10 0 0 1 0 14.14', 'M4.93 19.07a10 10 0 0 1 0-14.14'],
	refresh:      ['M23 4v6h-6', 'M1 20v-6h6', 'M3.51 9a9 9 0 0 1 14.85-3.36L23 10', 'M1 14l4.64 4.36A9 9 0 0 0 20.49 15'],
	server:       ['M2 3h20v7H2z', 'M2 14h20v7H2z', 'M6 6.5h.01', 'M6 17.5h.01'],
	shield:       ['M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z'],
	sliders:      ['M4 21v-7', 'M4 10V3', 'M12 21v-9', 'M12 8V3', 'M20 21v-5', 'M20 12V3', 'M1 14h6', 'M9 8h6', 'M17 16h6'],
	terminal:     ['M4 17l6-6-6-6', 'M12 19h8'],
	thermometer:  ['M14 14.76V3.5a2.5 2.5 0 0 0-5 0v11.26a4.5 4.5 0 1 0 5 0z'],
	trash:        ['M3 6h18', 'M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6', 'M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2'],
	tv:           ['M2 7h20v14H2z', 'M17 2l-5 5-5-5'],
	upload:       ['M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4', 'M17 8l-5-5-5 5', 'M12 3v12'],
	wifi:         ['M5 12.55a11 11 0 0 1 14.08 0', 'M1.42 9a16 16 0 0 1 21.16 0', 'M8.53 16.11a6 6 0 0 1 6.95 0', 'M12 20h.01'],
	zap:          ['M13 2L3 14h9l-1 8 10-12h-9l1-8z']
};

function svgEl(tag, attrs, children) {
	var el = document.createElementNS(SVG_NS, tag);
	if (attrs) {
		Object.keys(attrs).forEach(function (k) {
			if (attrs[k] != null)
				el.setAttribute(k, String(attrs[k]));
		});
	}
	if (Array.isArray(children)) {
		children.forEach(function (c) {
			if (c) el.appendChild(c);
		});
	}
	return el;
}

function loadCss() {
	if (cssLoaded || typeof document === 'undefined')
		return;
	var href = ((typeof L !== 'undefined' && L.resource)
		? L.resource('bcm685xx-ui/design.css')
		: '/luci-static/resources/bcm685xx-ui/design.css') + '?v=' + CSS_VER;
	var existing = document.querySelector('link[data-bcm685xx-ui="design"]');
	if (!existing) {
		var link = document.createElement('link');
		link.rel = 'stylesheet';
		link.href = href;
		link.setAttribute('data-bcm685xx-ui', 'design');
		document.head.appendChild(link);
	} else if (existing.getAttribute('href') !== href) {
		existing.setAttribute('href', href);
	}
	cssLoaded = true;
}

/* Preload shared design system CSS immediately on module load to avoid FOUC/CLS. */
loadCss();

function debounce(fn, ms) {
	var timer = null;
	var wait = Math.max(0, Number(ms) || 0);
	function wrapped() {
		var ctx = this;
		var args = arguments;
		if (timer)
			clearTimeout(timer);
		timer = setTimeout(function () {
			timer = null;
			fn.apply(ctx, args);
		}, wait);
	}
	wrapped.cancel = function () {
		if (timer) {
			clearTimeout(timer);
			timer = null;
		}
	};
	return wrapped;
}

function cacheGet(key, maxAgeMs) {
	if (!key || typeof window === 'undefined' || !window.sessionStorage)
		return null;
	try {
		var raw = window.sessionStorage.getItem(key);
		if (!raw) return null;
		var obj = JSON.parse(raw);
		if (!obj || typeof obj !== 'object' || obj.d == null)
			return null;
		if (maxAgeMs && (Date.now() - (obj.ts || 0)) > maxAgeMs)
			return null;
		return obj.d;
	} catch (e) {
		return null;
	}
}

function cacheSet(key, data) {
	if (!key || data == null || typeof window === 'undefined' || !window.sessionStorage)
		return;
	try {
		window.sessionStorage.setItem(key, JSON.stringify({ ts: Date.now(), d: data }));
	} catch (e) {}
}

var _throttledCacheState = {};
var _throttledFlushBound = false;

function _flushAllThrottledCache() {
	var keys = Object.keys(_throttledCacheState);
	for (var i = 0; i < keys.length; i++) {
		var k = keys[i];
		var entry = _throttledCacheState[k];
		if (!entry)
			continue;
		if (entry.timer) {
			clearTimeout(entry.timer);
			entry.timer = null;
		}
		if (entry.dirty) {
			entry.dirty = false;
			entry.lastWrite = Date.now();
			cacheSet(k, entry.val);
		}
	}
}

function _ensureThrottledFlushHooks() {
	if (_throttledFlushBound || typeof window === 'undefined')
		return;
	_throttledFlushBound = true;
	if (window.addEventListener)
		window.addEventListener('pagehide', _flushAllThrottledCache);
	if (typeof document !== 'undefined' && document.addEventListener) {
		document.addEventListener('visibilitychange', function () {
			if (document.hidden)
				_flushAllThrottledCache();
		});
	}
}

function cacheSetThrottled(key, val, intervalMs) {
	if (!key || val == null || typeof window === 'undefined' || !window.sessionStorage)
		return;
	_ensureThrottledFlushHooks();
	var interval = Math.max(1000, Number(intervalMs) || 15000);
	var now = Date.now();
	var entry = _throttledCacheState[key];
	if (!entry) {
		entry = { lastWrite: 0, timer: null, val: val, dirty: false };
		_throttledCacheState[key] = entry;
	}
	entry.val = val;
	var elapsed = now - entry.lastWrite;
	if (entry.lastWrite === 0 || elapsed >= interval) {
		if (entry.timer) {
			clearTimeout(entry.timer);
			entry.timer = null;
		}
		entry.dirty = false;
		entry.lastWrite = now;
		cacheSet(key, val);
		return;
	}
	entry.dirty = true;
	if (!entry.timer) {
		entry.timer = setTimeout(function () {
			entry.timer = null;
			if (entry.dirty) {
				entry.dirty = false;
				entry.lastWrite = Date.now();
				cacheSet(key, entry.val);
			}
		}, interval - elapsed);
	}
}

var _visibilityWatchers = [];

function resolveViewAnchor() {
	if (typeof document === 'undefined')
		return null;
	var host = document.getElementById('view') || document.getElementById('maincontent');
	if (!host)
		return null;
	var bcm = host.querySelector('.bcm-page, .bcmmw');
	if (bcm)
		return bcm;
	var first = host.firstElementChild;
	if (first && (!first.classList || !first.classList.contains('spinning')))
		return first;
	return null;
}

function sweepVisibilityWatchers() {
	var kept = [];
	for (var i = 0; i < _visibilityWatchers.length; i++) {
		var w = _visibilityWatchers[i];
		if (w.cleaned)
			continue;
		if (w.anchor && w.wasConnected && !w.anchor.isConnected) {
			w.cleanup();
			continue;
		}
		kept.push(w);
	}
	_visibilityWatchers = kept;
}

function onVisible(arg1, arg2) {
	if (typeof document === 'undefined')
		return function () {};
	var fn = typeof arg1 === 'function' ? arg1 : (typeof arg2 === 'function' ? arg2 : null);
	var explicitAnchor = (arg1 && typeof arg1 === 'object' && arg1.nodeType === 1) ? arg1
		: ((arg2 && typeof arg2 === 'object' && arg2.nodeType === 1) ? arg2 : null);
	if (!fn)
		return function () {};

	sweepVisibilityWatchers();

	var regPath = (typeof window !== 'undefined' && window.location) ? window.location.pathname : '';
	var state = {
		anchor: explicitAnchor,
		wasConnected: !!(explicitAnchor && explicitAnchor.isConnected),
		cleaned: false,
		cleanup: null
	};

	function cleanup() {
		if (state.cleaned)
			return;
		state.cleaned = true;
		document.removeEventListener('visibilitychange', handler);
	}
	state.cleanup = cleanup;

	function handler() {
		if (state.cleaned)
			return;
		if (!state.anchor) {
			if (regPath && typeof window !== 'undefined' && window.location && window.location.pathname !== regPath) {
				cleanup();
				return;
			}
			state.anchor = resolveViewAnchor();
		}
		if (state.anchor) {
			if (state.anchor.isConnected) {
				state.wasConnected = true;
			} else {
				cleanup();
				return;
			}
		} else if (regPath && typeof window !== 'undefined' && window.location && window.location.pathname !== regPath) {
			cleanup();
			return;
		}
		if (!document.hidden)
			fn();
	}

	document.addEventListener('visibilitychange', handler);
	_visibilityWatchers.push(state);

	setTimeout(function () {
		if (state.cleaned)
			return;
		if (!state.anchor) {
			if (regPath && typeof window !== 'undefined' && window.location && window.location.pathname !== regPath) {
				cleanup();
				return;
			}
			state.anchor = resolveViewAnchor();
		}
		if (state.anchor && state.anchor.isConnected)
			state.wasConnected = true;
	}, 0);

	return cleanup;
}

function icon(name, size, extraClass) {
	var paths = ICONS[name] || ICONS.activity;
	var sz = size || 16;
	var svg = svgEl('svg', {
		width: sz,
		height: sz,
		viewBox: '0 0 24 24',
		fill: 'none',
		stroke: 'currentColor',
		'stroke-width': '1.5',
		'stroke-linecap': 'round',
		'stroke-linejoin': 'round',
		'aria-hidden': 'true',
		'class': extraClass ? ('bcm-ico ' + extraClass) : 'bcm-ico'
	});
	paths.forEach(function (d) {
		svg.appendChild(svgEl('path', { d: d }));
	});
	return svg;
}

function dot(tone) {
	return E('span', {
		'class': tone ? ('bcm-dot bcm-dot-' + tone) : 'bcm-dot',
		'aria-hidden': 'true'
	});
}

function pill(text, tone, opts) {
	opts = opts || {};
	var cls = 'bcm-pill' + (tone ? (' bcm-pill-' + tone) : '');
	var kids = [];
	if (opts.dot !== false)
		kids.push(dot(tone));
	else if (opts.icon)
		kids.push(icon(opts.icon, 13));
	kids.push(document.createTextNode(String(text == null ? '' : text)));
	return E('span', { 'class': cls }, kids);
}

function button(label, opts) {
	opts = opts || {};
	var cls = 'bcm-btn';
	if (opts.kind && opts.kind !== 'secondary')
		cls += ' bcm-btn-' + opts.kind;
	if (opts.small)
		cls += ' bcm-btn-sm';
	if (opts.className)
		cls += ' ' + opts.className;

	var attrs = {
		type: opts.type || 'button',
		'class': cls
	};
	if (opts.disabled) attrs.disabled = 'disabled';
	if (opts.title) attrs.title = opts.title;
	if (opts.onClick) attrs.click = opts.onClick;

	var kids = [];
	if (opts.icon) kids.push(icon(opts.icon, opts.small ? 13 : 15));
	if (label != null && label !== '') kids.push(document.createTextNode(String(label)));
	return E('button', attrs, kids);
}

function page(children, extraClass) {
	loadCss();
	var cls = extraClass ? ('bcm-page ' + extraClass) : 'bcm-page';
	return E('div', { 'class': cls }, Array.isArray(children) ? children : [children]);
}

function header(title, opts) {
	opts = opts || {};
	var leftKids = [];
	if (opts.icon)
		leftKids.push(E('div', { 'class': 'bcm-header-icon' }, [icon(opts.icon, 18)]));
	var titleKids = [E('h2', { 'class': 'bcm-title' }, [String(title || '')])];
	if (opts.subtitle)
		titleKids.push(E('p', { 'class': 'bcm-subtitle' }, [String(opts.subtitle)]));
	leftKids.push(E('div', { 'class': 'bcm-stack', style: 'gap:0' }, titleKids));

	var rightKids = [];
	if (Array.isArray(opts.badges))
		opts.badges.forEach(function (b) { if (b) rightKids.push(b); });
	if (Array.isArray(opts.actions))
		opts.actions.forEach(function (a) { if (a) rightKids.push(a); });

	return E('div', { 'class': 'bcm-header' }, [
		E('div', { 'class': 'bcm-header-main' }, leftKids),
		rightKids.length ? E('div', { 'class': 'bcm-header-meta' }, rightKids) : ''
	]);
}

function card(title, body, opts) {
	opts = opts || {};
	var cls = 'bcm-card' + (opts.compact ? ' bcm-card-compact' : '') + (opts.className ? (' ' + opts.className) : '');
	var kids = [];

	if (title || opts.badge || opts.actions) {
		var left = [];
		if (opts.icon)
			left.push(E('span', { 'class': 'bcm-card-icon' }, [icon(opts.icon, 16)]));
		var titleBlock = [E('h3', { 'class': 'bcm-card-title' }, [String(title || '')])];
		if (opts.subtitle)
			titleBlock.push(E('div', { 'class': 'bcm-card-sub' }, [String(opts.subtitle)]));
		left.push(E('div', {}, titleBlock));

		var right = [];
		if (opts.badge) right.push(opts.badge);
		if (Array.isArray(opts.actions))
			opts.actions.forEach(function (a) { if (a) right.push(a); });

		kids.push(E('div', { 'class': 'bcm-card-head' }, [
			E('div', { 'class': 'bcm-card-title-wrap' }, left),
			right.length ? E('div', { 'class': 'bcm-actions' }, right) : ''
		]));
	}

	if (Array.isArray(body)) {
		body.forEach(function (b) { if (b != null && b !== '') kids.push(b); });
	} else if (body != null && body !== '') {
		kids.push(body);
	}

	var attrs = { 'class': cls };
	if (opts.id) attrs.id = opts.id;
	return E('section', attrs, kids);
}

/* Compute sparkline geometry (shared between sparkline() and updateSparkline()). */
function _sparklineGeometry(values, w, h, opts) {
	opts = opts || {};
	var pts = Array.isArray(values) ? values.filter(function (v) { return isFinite(Number(v)); }).map(Number) : [];
	if (pts.length < 2) pts = [0, 0];
	var padY = Math.min(6, Math.max(4, Math.round(h * 0.12)));
	var minV = opts.min != null ? opts.min : Math.min.apply(null, pts);
	var maxV = opts.max != null ? opts.max : Math.max.apply(null, pts);
	if (maxV <= minV) maxV = minV + 1;

	var coords = pts.map(function (v, idx) {
		var x = (idx / (pts.length - 1)) * w;
		var y = padY + (1 - (v - minV) / (maxV - minV)) * (h - padY * 2);
		return [x, y];
	});

	var pathD = 'M' + coords[0][0].toFixed(1) + ',' + coords[0][1].toFixed(1);
	for (var i = 0; i < coords.length - 1; i++) {
		var p0 = coords[Math.max(0, i - 1)];
		var p1 = coords[i];
		var p2 = coords[i + 1];
		var p3 = coords[Math.min(coords.length - 1, i + 2)];
		var cp1x = p1[0] + (p2[0] - p0[0]) / 6;
		var cp1y = Math.max(padY, Math.min(h - padY, p1[1] + (p2[1] - p0[1]) / 6));
		var cp2x = p2[0] - (p3[0] - p1[0]) / 6;
		var cp2y = Math.max(padY, Math.min(h - padY, p2[1] - (p3[1] - p1[1]) / 6));
		pathD += ' C' + cp1x.toFixed(1) + ',' + cp1y.toFixed(1) + ' ' +
			cp2x.toFixed(1) + ',' + cp2y.toFixed(1) + ' ' +
			p2[0].toFixed(1) + ',' + p2[1].toFixed(1);
	}

	var areaD = pathD + ' L' + coords[coords.length - 1][0].toFixed(1) + ',' + (h - 1) +
		' L' + coords[0][0].toFixed(1) + ',' + (h - 1) + ' Z';
	var last = coords[coords.length - 1];
	return {
		coords: coords,
		pathD: pathD,
		areaD: areaD,
		padY: padY,
		last: last,
		lastXPct: ((last[0] / w) * 100).toFixed(3) + '%',
		lastYPct: ((last[1] / h) * 100).toFixed(3) + '%',
		padYPct: ((padY / h) * 100).toFixed(2) + '%'
	};
}

/* Smooth cubic Bezier SVG sparkline with non-scaling strokes and crisp circular focus dot. */
function sparkline(values, opts) {
	opts = opts || {};
	var w = 1000;
	var h = Math.max(16, Number(opts.height) || 44);
	var geom = _sparklineGeometry(values, w, h, opts);
	var gradId = 'bcm-grad-' + (++svgIdSeq);
	var strokeColor = opts.color || 'var(--bcm-accent)';

	var defs = svgEl('defs', {}, [
		svgEl('linearGradient', { id: gradId, x1: '0', y1: '0', x2: '0', y2: '1' }, [
			svgEl('stop', { offset: '0%', 'stop-color': strokeColor, 'stop-opacity': '0.18' }),
			svgEl('stop', { offset: '100%', 'stop-color': strokeColor, 'stop-opacity': '0' })
		])
	]);

	var svg = svgEl('svg', {
		'class': 'bcm-sparkline',
		viewBox: '0 0 ' + w + ' ' + h,
		preserveAspectRatio: 'none',
		'aria-hidden': 'true'
	}, [
		defs,
		svgEl('path', { d: geom.areaD, fill: 'url(#' + gradId + ')', 'data-bcm-role': 'area' }),
		svgEl('path', {
			d: geom.pathD,
			fill: 'none',
			stroke: strokeColor,
			'stroke-width': '1.75',
			'stroke-linecap': 'round',
			'stroke-linejoin': 'round',
			'vector-effect': 'non-scaling-stroke',
			'data-bcm-role': 'line'
		})
	]);

	return E('div', {
		'class': 'bcm-sparkline-wrap',
		style: 'height:' + h + 'px',
		'aria-hidden': 'true'
	}, [
		E('div', { 'class': 'bcm-sparkline-stage' }, [
			svg,
			E('span', {
				'class': 'bcm-sparkline-guide',
				style: 'left:' + geom.lastXPct + ';top:' + geom.padYPct + ';border-left-color:' + strokeColor
			}),
			E('span', {
				'class': 'bcm-sparkline-dot',
				style: 'left:' + geom.lastXPct + ';top:' + geom.lastYPct + ';border-color:' + strokeColor
			})
		])
	]);
}

/* Update an existing sparkline (<svg> with polyline/polygon or ui.sparkline() node) in place. */
function updateSparkline(targetEl, pts, opts) {
	if (!targetEl)
		return false;
	var isSvg = targetEl.tagName && String(targetEl.tagName).toLowerCase() === 'svg';
	var svg = isSvg ? targetEl : (targetEl.querySelector ? targetEl.querySelector('svg') : null);
	if (!svg)
		return false;

	var vb = String(svg.getAttribute('viewBox') || '').trim().split(/[\s,]+/);
	var w = (vb.length >= 4 && Number(vb[2]) > 0) ? Number(vb[2]) : 1000;
	var h = (vb.length >= 4 && Number(vb[3]) > 0) ? Number(vb[3]) : 44;
	var geom = _sparklineGeometry(pts, w, h, opts);
	var updated = false;

	var poly = svg.querySelector('polyline');
	var areaPoly = svg.querySelector('polygon');
	if (poly || areaPoly) {
		var ptsStr = geom.coords.map(function (c) {
			return c[0].toFixed(1) + ',' + c[1].toFixed(1);
		}).join(' ');
		if (poly) {
			poly.setAttribute('points', ptsStr);
			updated = true;
		}
		if (areaPoly) {
			var first = geom.coords[0];
			var last = geom.last;
			areaPoly.setAttribute('points',
				ptsStr + ' ' + last[0].toFixed(1) + ',' + (h - 1) + ' ' + first[0].toFixed(1) + ',' + (h - 1));
			updated = true;
		}
	}

	var linePath = svg.querySelector('path[data-bcm-role="line"]');
	var areaPath = svg.querySelector('path[data-bcm-role="area"]');
	if (linePath) {
		linePath.setAttribute('d', geom.pathD);
		updated = true;
	}
	if (areaPath) {
		areaPath.setAttribute('d', geom.areaD);
		updated = true;
	}

	var wrap = isSvg ? targetEl.parentNode : targetEl;
	if (wrap && wrap.querySelector) {
		var guide = wrap.querySelector('.bcm-sparkline-guide');
		var dotEl = wrap.querySelector('.bcm-sparkline-dot');
		if (guide) {
			guide.style.left = geom.lastXPct;
			guide.style.top = geom.padYPct;
		}
		if (dotEl) {
			dotEl.style.left = geom.lastXPct;
			dotEl.style.top = geom.lastYPct;
		}
	}
	return updated;
}

/* Capacity / progress bar with true 45-degree diagonal hatch on remaining track. */
function capacityBar(used, total, opts) {
	opts = opts || {};
	var u = Math.max(0, Number(used) || 0);
	var t = Math.max(1, Number(total) || 1);
	var pct = Math.max(0, Math.min(100, (u / t) * 100));
	var fillTone = opts.tone ? ('var(--bcm-' + opts.tone + ')') : 'var(--bcm-accent-fill)';

	var bar = E('div', {
		'class': 'bcm-bar-track',
		role: 'progressbar',
		'aria-valuemin': '0',
		'aria-valuemax': '100',
		'aria-valuenow': pct.toFixed(1)
	}, pct > 0 ? [
		E('div', {
			'class': 'bcm-bar-fill',
			style: 'width:' + pct.toFixed(2) + '%;background:' + fillTone
		})
	] : []);

	if (!opts.label && !opts.rightText)
		return bar;

	return E('div', { 'class': 'bcm-bar-wrap' }, [
		E('div', { 'class': 'bcm-bar-meta' }, [
			E('span', {}, [String(opts.label || '')]),
			E('span', { 'class': 'bcm-num' }, [String(opts.rightText || (pct.toFixed(1) + '%'))])
		]),
		bar
	]);
}

/* Segmented stacked bar with true 45-degree hatch remainder. */
function stackedBar(segments, total, opts) {
	opts = opts || {};
	var t = Math.max(1, Number(total) || 1);
	var usedPct = 0;
	var segEls = [];

	(segments || []).forEach(function (seg) {
		var val = Math.max(0, Number(seg.value) || 0);
		if (!val) return;
		var segPct = Math.min(100 - usedPct, (val / t) * 100);
		if (segPct <= 0) return;
		var color = seg.color || (seg.tone ? ('var(--bcm-' + seg.tone + ')') : 'var(--bcm-accent-fill)');
		var style = 'width:' + segPct.toFixed(2) + '%;background:' + color;
		if (seg.opacity != null)
			style += ';opacity:' + String(seg.opacity);
		segEls.push(E('div', { 'class': 'bcm-bar-seg', style: style }));
		usedPct += segPct;
	});

	var bar = E('div', {
		'class': 'bcm-bar-track bcm-bar-stacked',
		'aria-hidden': 'true'
	}, segEls);

	if (!opts.legend)
		return bar;

	var legendItems = (segments || []).map(function (seg) {
		return E('span', { 'class': 'bcm-row', style: 'gap:6px;font-size:12px;color:var(--bcm-text-2)' }, [
			E('span', {
				'class': 'bcm-dot',
				style: 'background:' + (seg.color || (seg.tone ? ('var(--bcm-' + seg.tone + ')') : 'var(--bcm-accent-fill)'))
			}),
			E('span', {}, [String(seg.label || '')]),
			seg.text != null ? E('span', { 'class': 'bcm-num', style: 'color:var(--bcm-text);font-weight:500' }, [String(seg.text)]) : ''
		]);
	});

	return E('div', { 'class': 'bcm-bar-wrap' }, [
		bar,
		E('div', { 'class': 'bcm-row', style: 'gap:16px' }, legendItems)
	]);
}

function kpiCard(opts) {
	opts = opts || {};
	var valNode = E('div', { 'class': 'bcm-kpi-val-row' }, [
		E('span', { 'class': 'bcm-kpi-val' }, [String(opts.value != null ? opts.value : '-')]),
		opts.unit ? E('span', { 'class': 'bcm-kpi-unit' }, [String(opts.unit)]) : ''
	]);

	var topRight = opts.badge || (opts.icon ? E('span', { 'class': 'bcm-card-icon' }, [icon(opts.icon, 15)]) : '');
	var kids = [
		E('div', { 'class': 'bcm-kpi-top' }, [
			E('span', { 'class': 'bcm-kpi-label' }, [String(opts.label || '')]),
			topRight
		]),
		valNode
	];

	if (opts.bar) kids.push(opts.bar);
	if (opts.sparkline) kids.push(opts.sparkline);
	if (opts.sub || opts.delta) {
		kids.push(E('div', { 'class': 'bcm-kpi-sub' }, [
			E('span', {}, [String(opts.sub || '')]),
			opts.delta ? E('span', { 'class': 'bcm-num' }, [String(opts.delta)]) : ''
		]));
	}
	return E('div', { 'class': 'bcm-kpi' }, kids);
}

function kpiGrid(cards, cols) {
	var cls = 'bcm-grid ' + (cols === 2 ? 'bcm-grid-2' : cols === 3 ? 'bcm-grid-3' : 'bcm-grid-4');
	return E('div', { 'class': cls }, cards || []);
}

function kvList(rows) {
	return E('div', { 'class': 'bcm-kv' }, (rows || []).map(function (r) {
		return E('div', { 'class': 'bcm-kv-row' }, [
			E('span', { 'class': 'bcm-kv-key' }, [String(r[0])]),
			E('span', { 'class': 'bcm-kv-val' + (r[2] ? (' ' + r[2]) : '') }, [
				typeof r[1] === 'object' && r[1] !== null ? r[1] : String(r[1] != null ? r[1] : '-')
			])
		]);
	}));
}

function table(columns, rows, opts) {
	opts = opts || {};
	if (!rows || !rows.length) {
		return E('div', { 'class': 'bcm-empty' }, [String(opts.emptyText || '-')]);
	}
	var thead = E('thead', {}, [
		E('tr', {}, columns.map(function (c) {
			return E('th', { 'class': c.numeric ? 'bcm-num' : '' }, [String(c.label || '')]);
		}))
	]);
	var tbody = E('tbody', {}, rows.map(function (r) {
		return E('tr', {}, columns.map(function (c, idx) {
			var cell = Array.isArray(r) ? r[idx] : r[c.key];
			var cls = (c.numeric ? 'bcm-num' : '') + (c.mono ? ' bcm-mono' : '');
			return E('td', { 'class': cls.trim() }, [
				typeof cell === 'object' && cell !== null ? cell : String(cell != null ? cell : '-')
			]);
		}));
	}));
	return E('div', { 'class': 'bcm-table-wrap' }, [
		E('table', { 'class': 'bcm-table' }, [thead, tbody])
	]);
}

function notice(text, tone, opts) {
	opts = opts || {};
	var cls = 'bcm-notice' + (tone ? (' bcm-notice-' + tone) : '');
	var ic = opts.icon || (tone === 'err' ? 'alert' : tone === 'warn' ? 'alert' : tone === 'ok' ? 'check' : 'activity');
	return E('div', { 'class': cls }, [
		E('span', { style: 'display:inline-flex;margin-top:2px;flex-shrink:0' }, [icon(ic, 15)]),
		E('div', {}, [typeof text === 'object' && text !== null ? text : String(text || '')])
	]);
}

function field(label, control, help) {
	return E('div', { 'class': 'bcm-field' }, [
		E('label', { 'class': 'bcm-field-label' }, [String(label || '')]),
		control,
		help ? E('div', { 'class': 'bcm-field-help' }, [String(help)]) : ''
	]);
}

function tabBar(tabs, activeId, onChange) {
	return E('div', { 'class': 'bcm-tabs', role: 'tablist' }, (tabs || []).map(function (t) {
		var active = t.id === activeId;
		return E('button', {
			type: 'button',
			role: 'tab',
			'aria-selected': active ? 'true' : 'false',
			'class': active ? 'bcm-tab is-active' : 'bcm-tab',
			click: function () { if (onChange) onChange(t.id); }
		}, [
			t.icon ? icon(t.icon, 14) : '',
			document.createTextNode(String(t.label || t.id))
		]);
	}));
}

function fmtBytes(n) {
	var v = Number(n);
	if (!isFinite(v) || v < 0) return '-';
	var units = ['B', 'KB', 'MB', 'GB', 'TB'];
	var i = 0;
	while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
	return (i === 0 ? v.toFixed(0) : v.toFixed(1)) + ' ' + units[i];
}

function fmtKbps(k) {
	var v = Number(k);
	if (!isFinite(v) || v < 0) return '-';
	if (v >= 1000000) return (v / 1000000).toFixed(2) + ' Gbps';
	if (v >= 1000) return (v / 1000).toFixed(1) + ' Mbps';
	return v.toFixed(0) + ' Kbps';
}

function fmtBps(bps) {
	var v = Number(bps);
	if (!isFinite(v) || v < 0) return '-';
	if (v >= 1000000000) return (v / 1000000000).toFixed(2) + ' Gbps';
	if (v >= 1000000) return (v / 1000000).toFixed(1) + ' Mbps';
	if (v >= 1000) return (v / 1000).toFixed(0) + ' Kbps';
	return v.toFixed(0) + ' bps';
}

function fmtNum(n) {
	var v = Number(n);
	if (!isFinite(v)) return '-';
	return v.toLocaleString();
}

function fmtDbm(v) {
	var n = Number(v);
	if (v == null || v === '' || !isFinite(n)) return '-';
	return n.toFixed(2) + ' dBm';
}

/* Accessible pill toggle switch. */
function toggleSwitch(checked, onChange, opts) {
	opts = opts || {};
	var isOn = !!checked;
	var disabled = !!opts.disabled;
	var node = E('button', {
		type: 'button',
		role: 'switch',
		'aria-checked': isOn ? 'true' : 'false',
		disabled: disabled ? 'disabled' : null,
		'class': 'bcm-switch' + (isOn ? ' is-on' : '') + (disabled ? ' is-disabled' : ''),
		style: 'border:0;background:transparent;padding:0;font-family:inherit;color:var(--bcm-text);font-size:13px;',
		click: function () {
			if (disabled) return;
			isOn = !isOn;
			node.setAttribute('aria-checked', isOn ? 'true' : 'false');
			node.classList.toggle('is-on', isOn);
			if (onChange) onChange(isOn, node);
		}
	}, [
		E('span', { 'class': 'bcm-switch-track' }, [
			E('span', { 'class': 'bcm-switch-thumb' })
		]),
		opts.label ? E('span', {}, [String(opts.label)]) : ''
	]);
	return node;
}

/* Collapsible fold card with sessionStorage persistence. */
function fold(title, key, body, opts) {
	opts = opts || {};
	var storeKey = key ? ('bcm_fold_' + key) : null;
	var open = opts.defaultOpen === true;
	if (storeKey && typeof sessionStorage !== 'undefined') {
		try {
			var saved = sessionStorage.getItem(storeKey);
			if (saved === '1') open = true;
			else if (saved === '0') open = false;
		} catch (e) {}
	}
	var headLeft = E('span', { 'class': 'bcm-row', style: 'gap:8px' }, [
		opts.icon ? E('span', { 'class': 'bcm-card-icon' }, [icon(opts.icon, 15)]) : '',
		E('span', {}, [String(title || '')]),
		opts.badge || ''
	]);
	var det = E('details', {
		'class': 'bcm-fold',
		open: open ? 'open' : null,
		toggle: function () {
			if (storeKey && typeof sessionStorage !== 'undefined') {
				try { sessionStorage.setItem(storeKey, det.open ? '1' : '0'); } catch (e) {}
			}
		}
	}, [
		E('summary', { 'class': 'bcm-fold-head' }, [
			headLeft,
			E('span', { 'class': 'bcm-fold-chev' }, [icon('chevron-right', 15)])
		]),
		E('div', { 'class': 'bcm-fold-body' }, Array.isArray(body) ? body : [body])
	]);
	return det;
}

/* Clickable compact preset pills (e.g. 10M / 50M / 100M / 500M / Unlimited). */
function presetPills(presets, currentVal, onSelect) {
	var cur = String(currentVal == null ? '' : currentVal);
	return E('div', { 'class': 'bcm-presets' }, (presets || []).map(function (p) {
		var val = String(p.value);
		return E('button', {
			type: 'button',
			'class': 'bcm-preset-btn' + (cur === val ? ' is-active' : ''),
			click: function () { if (onSelect) onSelect(p.value, p); }
		}, [String(p.label || p.value)]);
	}));
}

/* 8-Queue hardware telemetry bar row (Q7..Q0). */
function queueBar(qIdx, name, pct, rightText, opts) {
	opts = opts || {};
	var p = Math.max(0, Math.min(100, Number(pct) || 0));
	var hi = qIdx >= 6;
	return E('div', { 'class': 'bcm-q-row' }, [
		E('span', { 'class': 'bcm-q-tag' + (hi ? ' is-hi' : '') }, ['Q' + qIdx]),
		E('span', { style: 'font-weight:500;color:var(--bcm-text);white-space:nowrap;overflow:hidden;text-overflow:ellipsis' }, [String(name || ('Queue ' + qIdx))]),
		capacityBar(p, 100, { tone: opts.tone || (hi ? 'accent' : '') }),
		E('span', { 'class': 'bcm-num', style: 'text-align:right;font-size:12px;color:var(--bcm-text-2)' }, [String(rightText || (p.toFixed(0) + '%'))])
	]);
}

/* Clean interactive topology pipeline diagram. */
function topologyFlow(nodes) {
	var kids = [];
	(nodes || []).forEach(function (n, idx) {
		if (idx > 0)
			kids.push(E('div', { 'class': 'bcm-topo-arrow' }, [icon('chevron-right', 16)]));
		kids.push(E('div', { 'class': 'bcm-topo-node' + (n.active ? ' is-active' : '') }, [
			E('div', { 'class': 'bcm-between', style: 'gap:6px' }, [
				E('span', { style: 'font-size:12px;font-weight:600;color:var(--bcm-text)' }, [String(n.title || '')]),
				n.tone ? dot(n.tone) : ''
			]),
			n.value ? E('div', { 'class': 'bcm-mono bcm-num', style: 'font-size:12px;color:var(--bcm-accent);font-weight:500' }, [String(n.value)]) : '',
			n.sub ? E('div', { style: 'font-size:11px;color:var(--bcm-text-3)' }, [String(n.sub)]) : ''
		]));
	});
	return E('div', { 'class': 'bcm-topo' }, kids);
}

/* Physical port strip (eth0..eth3 + pon0). */
function portStrip(ports) {
	return E('div', { 'class': 'bcm-port-strip' }, (ports || []).map(function (p) {
		var up = !!p.up;
		return E('div', { 'class': 'bcm-port-tile' + (up ? ' is-up' : '') }, [
			E('div', { 'class': 'bcm-between' }, [
				E('span', { 'class': 'bcm-mono', style: 'font-weight:600;font-size:13px' }, [String(p.name || '')]),
				pill(up ? (p.speed || _('UP')) : (p.downLabel || _('Down')), up ? 'ok' : 'neutral')
			]),
			p.sub ? E('div', { 'class': 'bcm-num', style: 'font-size:12px;color:var(--bcm-text-3)' }, [String(p.sub)]) : ''
		]);
	}));
}

/* Dual-series smooth Bezier SVG chart with non-scaling guides & circular focus dots. */
function dualChart(seriesA, seriesB, opts) {
	opts = opts || {};
	var a = Array.isArray(seriesA) ? seriesA.map(Number).filter(isFinite) : [];
	var b = Array.isArray(seriesB) ? seriesB.map(Number).filter(isFinite) : [];
	if (a.length < 2) a = [0, 0];
	if (b.length < 2) b = [0, 0];
	var w = 1000;
	var h = Math.max(60, Number(opts.height) || 140);
	var padL = 0, padR = 0, padT = 12, padB = 12;
	var all = a.concat(b);
	var minV = opts.min != null ? opts.min : 0;
	var maxV = opts.max != null ? opts.max : Math.max.apply(null, all);
	if (maxV <= minV) maxV = minV + 1;

	function toPath(arr) {
		var cs = arr.map(function (v, i) {
			var x = padL + (i / (arr.length - 1)) * (w - padL - padR);
			var y = padT + (1 - (v - minV) / (maxV - minV)) * (h - padT - padB);
			return [x, y];
		});
		var d = 'M' + cs[0][0].toFixed(1) + ',' + cs[0][1].toFixed(1);
		for (var i = 0; i < cs.length - 1; i++) {
			var p0 = cs[Math.max(0, i - 1)], p1 = cs[i], p2 = cs[i + 1], p3 = cs[Math.min(cs.length - 1, i + 2)];
			var c1x = p1[0] + (p2[0] - p0[0]) / 6;
			var c1y = Math.max(padT, Math.min(h - padB, p1[1] + (p2[1] - p0[1]) / 6));
			var c2x = p2[0] - (p3[0] - p1[0]) / 6;
			var c2y = Math.max(padT, Math.min(h - padB, p2[1] - (p3[1] - p1[1]) / 6));
			d += ' C' + c1x.toFixed(1) + ',' + c1y.toFixed(1) + ' ' + c2x.toFixed(1) + ',' + c2y.toFixed(1) + ' ' + p2[0].toFixed(1) + ',' + p2[1].toFixed(1);
		}
		var area = d + ' L' + cs[cs.length - 1][0].toFixed(1) + ',' + (h - padB) + ' L' + cs[0][0].toFixed(1) + ',' + (h - padB) + ' Z';
		return { d: d, area: area, last: cs[cs.length - 1] };
	}

	var pA = toPath(a);
	var pB = toPath(b);
	var gidA = 'bcm-dg-' + (++svgIdSeq);
	var colA = opts.colorA || 'var(--bcm-accent)';
	var colB = opts.colorB || 'var(--bcm-ok)';
	var guides = [0.25, 0.5, 0.75].map(function (f) {
		var y = (padT + f * (h - padT - padB)).toFixed(1);
		return svgEl('line', {
			x1: padL, y1: y, x2: w - padR, y2: y,
			stroke: 'var(--bcm-text-3)', 'stroke-width': '1', 'stroke-opacity': '0.12',
			'stroke-dasharray': '3 3', 'vector-effect': 'non-scaling-stroke'
		});
	});

	var svg = svgEl('svg', { 'class': 'bcm-chart-svg', viewBox: '0 0 ' + w + ' ' + h, preserveAspectRatio: 'none', 'aria-hidden': 'true' }, [
		svgEl('defs', {}, [
			svgEl('linearGradient', { id: gidA, x1: '0', y1: '0', x2: '0', y2: '1' }, [
				svgEl('stop', { offset: '0%', 'stop-color': colA, 'stop-opacity': '0.16' }),
				svgEl('stop', { offset: '100%', 'stop-color': colA, 'stop-opacity': '0' })
			])
		])
	].concat(guides, [
		svgEl('path', { d: pA.area, fill: 'url(#' + gidA + ')' }),
		svgEl('path', { d: pA.d, fill: 'none', stroke: colA, 'stroke-width': '1.75', 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'vector-effect': 'non-scaling-stroke' }),
		svgEl('path', { d: pB.d, fill: 'none', stroke: colB, 'stroke-width': '1.5', 'stroke-dasharray': '4 3', 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'vector-effect': 'non-scaling-stroke' })
	]));

	var chartBox = E('div', {
		'class': 'bcm-chart-wrap',
		style: 'height:' + h + 'px',
		'aria-hidden': 'true'
	}, [
		E('div', { 'class': 'bcm-sparkline-stage' }, [
			svg,
			E('span', {
				'class': 'bcm-sparkline-dot',
				style: 'left:' + ((pA.last[0] / w) * 100).toFixed(3) + '%;top:' + ((pA.last[1] / h) * 100).toFixed(3) + '%;border-color:' + colA
			}),
			E('span', {
				'class': 'bcm-sparkline-dot bcm-sparkline-dot-sm',
				style: 'left:' + ((pB.last[0] / w) * 100).toFixed(3) + '%;top:' + ((pB.last[1] / h) * 100).toFixed(3) + '%;border-color:' + colB
			})
		])
	]);

	if (!opts.labelA && !opts.labelB) return chartBox;
	return E('div', { 'class': 'bcm-stack', style: 'gap:8px' }, [
		chartBox,
		E('div', { 'class': 'bcm-between', style: 'font-size:12px;color:var(--bcm-text-2)' }, [
			E('div', { 'class': 'bcm-row', style: 'gap:16px' }, [
				opts.labelA ? E('span', { 'class': 'bcm-row', style: 'gap:6px' }, [E('span', { 'class': 'bcm-dot', style: 'background:' + colA }), E('span', {}, [String(opts.labelA)])]) : '',
				opts.labelB ? E('span', { 'class': 'bcm-row', style: 'gap:6px' }, [E('span', { 'class': 'bcm-dot', style: 'background:' + colB }), E('span', {}, [String(opts.labelB)])]) : ''
			]),
			opts.rightText ? E('span', { 'class': 'bcm-num' }, [String(opts.rightText)]) : ''
		])
	]);
}

return baseclass.extend({
	loadCss: loadCss,
	debounce: debounce,
	cacheGet: cacheGet,
	cacheSet: cacheSet,
	cacheSetThrottled: cacheSetThrottled,
	onVisible: onVisible,
	icon: icon,
	dot: dot,
	pill: pill,
	button: button,
	page: page,
	header: header,
	card: card,
	sparkline: sparkline,
	updateSparkline: updateSparkline,
	capacityBar: capacityBar,
	stackedBar: stackedBar,
	dualChart: dualChart,
	kpiCard: kpiCard,
	kpiGrid: kpiGrid,
	kvList: kvList,
	table: table,
	notice: notice,
	field: field,
	tabBar: tabBar,
	toggleSwitch: toggleSwitch,
	fold: fold,
	presetPills: presetPills,
	queueBar: queueBar,
	topologyFlow: topologyFlow,
	portStrip: portStrip,
	fmtBytes: fmtBytes,
	fmtKbps: fmtKbps,
	fmtBps: fmtBps,
	fmtNum: fmtNum,
	fmtDbm: fmtDbm
});
