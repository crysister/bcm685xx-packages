// SPDX-License-Identifier: GPL-2.0-or-later
// Broadcom BCM68560_B1 Unified Multi-Theme LuCI UI Library (Vantage / Argon / Bootstrap / Dark / Light).
'use strict';
'require baseclass';
'require rpc';
'require ui';

var SVG_NS = 'http://www.w3.org/2000/svg';
var CSS_VER = '20261228a';
var svgIdSeq = 0;

/* Shared RPC declarations */
var callStatus = rpc.declare({ object: 'luci.bcm6856-rnr', method: 'status', params: ['scope'] });
var callSysStatus = rpc.declare({ object: 'luci.bcm6856-rnr', method: 'sys_status', params: [] });
var callSetEnabled = rpc.declare({ object: 'luci.bcm6856-rnr', method: 'set_enabled', params: ['enabled'] });
var callSetFeature = rpc.declare({ object: 'luci.bcm6856-rnr', method: 'set_feature', params: ['id', 'enabled'] });
var callFlush = rpc.declare({ object: 'luci.bcm6856-rnr', method: 'flush', params: [] });
var callSelftest = rpc.declare({ object: 'luci.bcm6856-rnr', method: 'selftest', params: [] });
var callSetCoreRole = rpc.declare({ object: 'luci.bcm6856-rnr', method: 'set_core_role', params: ['core', 'role'] });
var callCoreAction = rpc.declare({ object: 'luci.bcm6856-rnr', method: 'core_action', params: ['core', 'action'] });
var callSleepIdleCores = rpc.declare({ object: 'luci.bcm6856-rnr', method: 'sleep_idle_cores', params: [] });
var callSetBpcmGate = rpc.declare({ object: 'luci.bcm6856-rnr', method: 'set_bpcm_gate', params: ['domain', 'on'] });
var callSetSlicReset = rpc.declare({ object: 'luci.bcm6856-rnr', method: 'set_slic_reset', params: ['hold'] });
var callSetCpuFreq = rpc.declare({ object: 'luci.bcm6856-rnr', method: 'set_cpu_freq', params: ['mhz'] });
var callSetFpPolicy = rpc.declare({ object: 'luci.bcm6856-rnr', method: 'set_fp_policy', params: ['flag', 'enabled'] });
var callSetProfile = rpc.declare({ object: 'luci.bcm6856-rnr', method: 'set_profile', params: ['profile'] });
var callRunBench = rpc.declare({ object: 'luci.bcm6856-rnr', method: 'run_bench', params: ['core'] });
var callQosStatus = rpc.declare({ object: 'luci.bcm6856-rnr', method: 'qos_status', params: [] });
var callSetQosPolicer = rpc.declare({ object: 'luci.bcm6856-rnr', method: 'set_qos_policer', params: ['port', 'cir_kbps', 'pir_kbps', 'burst_kb'] });
var callCnplSelftest = rpc.declare({ object: 'luci.bcm6856-rnr', method: 'cnpl_selftest', params: [] });
var callHashStatus = rpc.declare({ object: 'luci.bcm6856-rnr', method: 'hash_status', params: [] });
var callHashSelftest = rpc.declare({ object: 'luci.bcm6856-rnr', method: 'hash_selftest', params: [] });
var callTcamStatus = rpc.declare({ object: 'luci.bcm6856-rnr', method: 'tcam_status', params: [] });
var callTcamSetEnabled = rpc.declare({ object: 'luci.bcm6856-rnr', method: 'tcam_set_enabled', params: ['enabled'] });
var callTcamAddRule = rpc.declare({
	object: 'luci.bcm6856-rnr',
	method: 'tcam_add_rule',
	params: ['slot', 'enabled', 'action', 'q', 'dscp_rmk', 'port', 'vlan', 'et', 'proto', 'dscp', 'src', 'dst', 'sport', 'dport', 'smac', 'dmac', 'name']
});
var callTcamDelRule = rpc.declare({ object: 'luci.bcm6856-rnr', method: 'tcam_del_rule', params: ['slot'] });
var callTcamToggleRule = rpc.declare({ object: 'luci.bcm6856-rnr', method: 'tcam_toggle_rule', params: ['slot', 'enabled'] });
var callTcamFlush = rpc.declare({ object: 'luci.bcm6856-rnr', method: 'tcam_flush', params: [] });
var callTcamClearHits = rpc.declare({ object: 'luci.bcm6856-rnr', method: 'tcam_clear_hits', params: [] });
var callTcamSelftest = rpc.declare({ object: 'luci.bcm6856-rnr', method: 'tcam_selftest', params: [] });

/* Monochrome 24x24 linear SVG icons (1.5px stroke, zero emojis) */
var ICONS = {
	activity:        ['M22 12h-4l-3 9L9 3l-3 9H2'],
	alert:           ['M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z', 'M12 9v4', 'M12 17h.01'],
	'arrow-up-right':['M7 17L17 7', 'M7 7h10v10'],
	check:           ['M20 6L9 17l-5-5'],
	'chevron-right': ['M9 18l6-6-6-6'],
	cpu:             ['M4 4h16v16H4z', 'M9 9h6v6H9z', 'M9 1v3', 'M15 1v3', 'M9 20v3', 'M15 20v3', 'M20 9h3', 'M20 14h3', 'M1 9h3', 'M1 14h3'],
	download:        ['M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4', 'M7 10l5 5 5-5', 'M12 15V3'],
	layers:          ['M12 2L2 7l10 5 10-5-10-5z', 'M2 17l10 5 10-5', 'M2 12l10 5 10-5'],
	lock:            ['M5 11h14v10H5z', 'M7 11V7a5 5 0 0 1 10 0v4'],
	network:         ['M9 3h6v6H9z', 'M2 15h6v6H2z', 'M16 15h6v6h-6z', 'M12 9v3', 'M5 15v-3h14v3'],
	power:           ['M18.36 6.64a9 9 0 1 1-12.73 0', 'M12 2v10'],
	refresh:         ['M23 4v6h-6', 'M1 20v-6h6', 'M3.51 9a9 9 0 0 1 14.85-3.36L23 10', 'M1 14l4.64 4.36A9 9 0 0 0 20.49 15'],
	server:          ['M2 3h20v7H2z', 'M2 14h20v7H2z', 'M6 6.5h.01', 'M6 17.5h.01'],
	shield:          ['M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z'],
	sliders:         ['M4 21v-7', 'M4 10V3', 'M12 21v-9', 'M12 8V3', 'M20 21v-5', 'M20 12V3', 'M1 14h6', 'M9 8h6', 'M17 16h6'],
	terminal:        ['M4 17l6-6-6-6', 'M12 19h8'],
	thermometer:     ['M14 14.76V3.5a2.5 2.5 0 0 0-5 0v11.26a4.5 4.5 0 1 0 5 0z'],
	trash:           ['M3 6h18', 'M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6', 'M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2'],
	zap:             ['M13 2L3 14h9l-1 8 10-12h-9l1-8z']
};

function svgEl(tag, attrs, children) {
	var el = document.createElementNS(SVG_NS, tag);
	if (attrs) {
		Object.keys(attrs).forEach(function (k) {
			if (attrs[k] != null) el.setAttribute(k, String(attrs[k]));
		});
	}
	if (Array.isArray(children)) {
		children.forEach(function (c) { if (c) el.appendChild(c); });
	}
	return el;
}

function loadCss() {
	if (typeof document === 'undefined') return;
	var href = ((typeof L !== 'undefined' && L.resource)
		? L.resource('bcm6856-rnr/rnr.css')
		: '/luci-static/resources/bcm6856-rnr/rnr.css') + '?v=' + CSS_VER;
	var existing = document.getElementById('bcm6856-rnr-css');
	if (!existing) {
		var link = document.createElement('link');
		link.id = 'bcm6856-rnr-css';
		link.rel = 'stylesheet';
		link.href = href;
		document.head.appendChild(link);
	} else if (existing.getAttribute('href') !== href) {
		existing.setAttribute('href', href);
	}
}

function cacheGet(key, maxAgeMs) {
	if (!key || typeof window === 'undefined' || !window.sessionStorage) return null;
	try {
		var raw = window.sessionStorage.getItem(key);
		if (!raw) return null;
		var obj = JSON.parse(raw);
		if (!obj || typeof obj !== 'object' || obj.d == null) return null;
		if (maxAgeMs && (Date.now() - (obj.ts || 0)) > maxAgeMs) return null;
		return obj.d;
	} catch (e) { return null; }
}

var _pendingCache = {};
var _lastCacheWrite = {};
var _cacheFlushBound = false;

function flushPendingCaches() {
	if (typeof window === 'undefined' || !window.sessionStorage) return;
	Object.keys(_pendingCache).forEach(function (k) {
		var d = _pendingCache[k];
		delete _pendingCache[k];
		if (d == null) return;
		try {
			window.sessionStorage.setItem(k, JSON.stringify({ ts: Date.now(), d: d }));
			_lastCacheWrite[k] = Date.now();
		} catch (e) {}
	});
}

function cacheSet(key, data) {
	if (!key || data == null || typeof window === 'undefined' || !window.sessionStorage) return;
	delete _pendingCache[key];
	try {
		window.sessionStorage.setItem(key, JSON.stringify({ ts: Date.now(), d: data }));
		_lastCacheWrite[key] = Date.now();
	} catch (e) {}
}

function cacheSetThrottled(key, data, intervalMs) {
	if (!key || data == null || typeof window === 'undefined' || !window.sessionStorage) return;
	var minGap = (intervalMs != null) ? intervalMs : 15000;
	var now = Date.now();
	var last = _lastCacheWrite[key] || 0;
	if (!_cacheFlushBound && window.addEventListener) {
		_cacheFlushBound = true;
		window.addEventListener('pagehide', flushPendingCaches);
	}
	if (now - last >= minGap) {
		cacheSet(key, data);
	} else {
		_pendingCache[key] = data;
	}
}

function callSafe(fn) {
	return Promise.resolve().then(fn).then(null, function (err) {
		return { __rpcError: (err && err.message) ? err.message : String(err || '') };
	});
}

function isSet(v) { return v !== null && v !== undefined && v !== ''; }
function toNum(v) {
	if (!isSet(v) || typeof v === 'boolean') return null;
	if (typeof v === 'string' && /^0x[0-9a-f]+$/i.test(v.trim())) return parseInt(v.trim(), 16);
	var n = Number(v);
	return isFinite(n) ? n : null;
}
function isNum(v) { return typeof v === 'number' && isFinite(v); }
function fmtNum(v) { var n = toNum(v); return n === null ? '—' : Math.round(n).toLocaleString(); }
function fmtBytes(v) {
	var n = toNum(v);
	if (n === null || n < 0) return '—';
	var units = ['B', 'KB', 'MB', 'GB', 'TB'];
	var i = 0;
	while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
	return (i === 0 ? n.toFixed(0) : n.toFixed(1)) + ' ' + units[i];
}
function fmtHex(v, pad) {
	if (!isSet(v)) return '—';
	if (typeof v === 'string' && /^0x/i.test(v.trim())) return v.trim();
	var n = toNum(v);
	if (n === null) return String(v);
	var h = (n >>> 0).toString(16);
	if (pad && h.length < pad) h = h.padStart(pad, '0');
	return '0x' + h;
}
function fmtProto(p) {
	if (p === 6 || p === '6') return 'TCP';
	if (p === 17 || p === '17') return 'UDP';
	if (p === 47 || p === '47') return 'GRE';
	return isSet(p) ? String(p) : '—';
}
function fmtNatRewrite(f) {
	var nf = (typeof f.nat_flags === 'string') ? parseInt(f.nat_flags, 16) : (f.nat_flags || 0);
	var parts = [];
	if (nf & 0x05) parts.push('SNAT ' + (f.snat || '—'));
	if (nf & 0x0a) parts.push('DNAT ' + (f.dnat || '—'));
	if (f.dmac && f.dmac !== '00:00:00:00:00:00') parts.push('dmac=' + f.dmac);
	if (f.vlan && f.vlan > 0) parts.push('vlan=' + f.vlan);
	if (f.pppoe && f.pppoe > 0) parts.push('pppoe=' + f.pppoe);
	return parts.length ? parts.join(' · ') : _('L3 Forward');
}
function fmtCompactHex(v) {
	var n = toNum(v);
	if (n === null) return isSet(v) ? String(v) : '—';
	return '0x' + (n >>> 0).toString(16);
}
function popcount8(v) {
	var n = toNum(v);
	if (n === null) return 0;
	n = n & 0xff;
	var c = 0;
	while (n) { c += n & 1; n >>= 1; }
	return c;
}
function popcount16(v) {
	var n = (toNum(v) || 0) & 0xffff;
	var c = 0;
	while (n) { c += n & 1; n >>= 1; }
	return c;
}
function tempTone(c) {
	if (c == null || !isFinite(c)) return '';
	if (c >= 90) return 'err';
	if (c >= 75) return 'warn';
	return 'ok';
}

function icon(name, size, extraClass) {
	var paths = ICONS[name] || ICONS.activity;
	var sz = size || 16;
	var svg = svgEl('svg', {
		width: sz, height: sz, viewBox: '0 0 24 24',
		fill: 'none', stroke: 'currentColor', 'stroke-width': '1.5',
		'stroke-linecap': 'round', 'stroke-linejoin': 'round',
		'aria-hidden': 'true',
		'class': extraClass ? ('rnr-ico ' + extraClass) : 'rnr-ico'
	});
	paths.forEach(function (d) { svg.appendChild(svgEl('path', { d: d })); });
	return svg;
}

function dot(tone) {
	return E('span', { 'class': tone ? ('rnr-dot rnr-dot-' + tone) : 'rnr-dot', 'aria-hidden': 'true' });
}

function pill(text, tone, opts) {
	opts = opts || {};
	var cls = 'rnr-pill' + (tone ? (' rnr-pill-' + tone) : '');
	var kids = [];
	if (opts.dot !== false) kids.push(dot(tone));
	else if (opts.icon) kids.push(icon(opts.icon, 13));
	kids.push(E('span', { 'class': 'rnr-pill-txt' }, [String(text == null ? '' : text)]));
	var attrs = { 'class': cls };
	if (opts.title) attrs.title = opts.title;
	return E('span', attrs, kids);
}

function updatePill(el, text, tone, title) {
	if (!el) return;
	el.className = 'rnr-pill' + (tone ? (' rnr-pill-' + tone) : '');
	if (title != null) {
		if (title) el.setAttribute('title', String(title));
		else el.removeAttribute('title');
	}
	var d = el.querySelector('.rnr-dot');
	if (d) d.className = tone ? ('rnr-dot rnr-dot-' + tone) : 'rnr-dot';
	var txt = el.querySelector('.rnr-pill-txt');
	if (txt) txt.textContent = String(text == null ? '' : text);
}

function button(label, opts) {
	opts = opts || {};
	var cls = 'rnr-btn';
	if (opts.kind && opts.kind !== 'secondary') cls += ' rnr-btn-' + opts.kind;
	if (opts.small) cls += ' rnr-btn-sm';
	if (opts.className) cls += ' ' + opts.className;
	var attrs = { type: opts.type || 'button', 'class': cls };
	if (opts.disabled) attrs.disabled = 'disabled';
	if (opts.title) attrs.title = opts.title;
	if (opts.onClick) attrs.click = opts.onClick;
	var kids = [];
	if (opts.icon) kids.push(icon(opts.icon, opts.small ? 13 : 15));
	if (label != null && label !== '') kids.push(document.createTextNode(String(label)));
	return E('button', attrs, kids);
}

function toggleSwitch(checked, onToggle, opts) {
	opts = opts || {};
	var cls = 'rnr-switch' + (checked ? ' is-on' : '') + (opts.disabled ? ' is-disabled' : '');
	var attrs = {
		type: 'button', role: 'switch',
		'aria-checked': checked ? 'true' : 'false',
		'class': cls
	};
	if (opts.label) attrs['aria-label'] = opts.label;
	if (opts.disabled) attrs.disabled = 'disabled';
	var btn = E('button', attrs, [
		E('span', { 'class': 'rnr-switch-track' }, [E('span', { 'class': 'rnr-switch-thumb' })])
	]);
	btn._checked = !!checked;
	if (typeof onToggle === 'function') {
		btn.addEventListener('click', function () {
			if (btn.disabled) return;
			onToggle(!btn._checked);
		});
	}
	return btn;
}

function updateToggleSwitch(btn, checked, disabled) {
	if (!btn) return;
	btn._checked = !!checked;
	btn.setAttribute('aria-checked', btn._checked ? 'true' : 'false');
	btn.disabled = !!disabled;
	if (btn.classList) {
		btn.classList.toggle('is-on', btn._checked);
		btn.classList.toggle('is-disabled', !!disabled);
	}
}

function header(title, opts) {
	opts = opts || {};
	var leftKids = [];
	if (opts.icon) leftKids.push(E('div', { 'class': 'rnr-header-icon' }, [icon(opts.icon, 18)]));
	var titleKids = [E('h2', { 'class': 'rnr-title' }, [String(title || '')])];
	if (opts.subtitle) titleKids.push(E('p', { 'class': 'rnr-subtitle' }, [String(opts.subtitle)]));
	leftKids.push(E('div', { 'class': 'rnr-stack', style: 'gap:0' }, titleKids));
	var rightKids = [];
	(opts.badges || []).forEach(function (b) { if (b) rightKids.push(b); });
	(opts.actions || []).forEach(function (a) { if (a) rightKids.push(a); });
	return E('div', { 'class': 'rnr-header' }, [
		E('div', { 'class': 'rnr-header-main' }, leftKids),
		rightKids.length ? E('div', { 'class': 'rnr-header-meta' }, rightKids) : ''
	]);
}

function card(title, body, opts) {
	opts = opts || {};
	var cls = 'rnr-card' + (opts.compact ? ' rnr-card-compact' : '') + (opts.className ? (' ' + opts.className) : '');
	var kids = [];
	if (title || opts.badge || opts.actions) {
		var left = [];
		if (opts.icon) left.push(E('span', { 'class': 'rnr-card-icon' }, [icon(opts.icon, 16)]));
		var tb = [E('h3', { 'class': 'rnr-card-title' }, [String(title || '')])];
		if (opts.subtitle) tb.push(E('div', { 'class': 'rnr-card-sub' }, [String(opts.subtitle)]));
		left.push(E('div', {}, tb));
		var right = [];
		if (opts.badge) right.push(opts.badge);
		(opts.actions || []).forEach(function (a) { if (a) right.push(a); });
		kids.push(E('div', { 'class': 'rnr-card-head' }, [
			E('div', { 'class': 'rnr-card-title-wrap' }, left),
			right.length ? E('div', { 'class': 'rnr-actions' }, right) : ''
		]));
	}
	if (Array.isArray(body)) body.forEach(function (b) { if (b != null && b !== '') kids.push(b); });
	else if (body != null && body !== '') kids.push(body);
	return E('section', { 'class': cls }, kids);
}

function kpiCard(opts) {
	opts = opts || {};
	var kids = [
		E('div', { 'class': 'rnr-kpi-top' }, [
			E('span', { 'class': 'rnr-kpi-label' }, [String(opts.label || '')]),
			opts.badge || (opts.icon ? E('span', { 'class': 'rnr-card-icon' }, [icon(opts.icon, 15)]) : '')
		]),
		E('div', { 'class': 'rnr-kpi-val-row' }, [
			E('span', { 'class': 'rnr-kpi-val' }, [String(opts.value != null ? opts.value : '—')]),
			opts.unit ? E('span', { 'class': 'rnr-kpi-unit' }, [String(opts.unit)]) : ''
		])
	];
	if (opts.bar) kids.push(opts.bar);
	if (opts.sparkline) kids.push(opts.sparkline);
	if (opts.sub || opts.delta) {
		kids.push(E('div', { 'class': 'rnr-kpi-sub' }, [
			E('span', {}, [String(opts.sub || '')]),
			opts.delta ? E('span', { 'class': 'rnr-num' }, [String(opts.delta)]) : ''
		]));
	}
	return E('div', { 'class': 'rnr-kpi' }, kids);
}

function kpiGrid(cards, cols) {
	var cls = 'rnr-grid ' + (cols === 2 ? 'rnr-grid-2' : cols === 3 ? 'rnr-grid-3' : 'rnr-grid-4');
	return E('div', { 'class': cls }, cards || []);
}

function capacityBar(used, total, opts) {
	opts = opts || {};
	var u = Math.max(0, Number(used) || 0);
	var t = Math.max(1, Number(total) || 1);
	var pct = Math.max(0, Math.min(100, (u / t) * 100));
	var frac = pct / 100;
	var fillColor = opts.color || (opts.tone ? ('var(--rnr-' + opts.tone + ')') : 'var(--rnr-accent-fill)');
	var bar = E('div', {
		'class': 'rnr-bar-track', role: 'progressbar',
		'aria-valuemin': '0', 'aria-valuemax': '100', 'aria-valuenow': pct.toFixed(1)
	}, [
		E('div', {
			'class': 'rnr-bar-fill',
			style: 'transform:scaleX(' + frac.toFixed(4) + ');background:' + fillColor
		})
	]);
	if (!opts.label && !opts.rightText) return bar;
	return E('div', { 'class': 'rnr-bar-wrap' }, [
		E('div', { 'class': 'rnr-bar-meta' }, [
			E('span', {}, [String(opts.label || '')]),
			E('span', { 'class': 'rnr-num' }, [String(opts.rightText || (pct.toFixed(1) + '%'))])
		]),
		bar
	]);
}

function topologyFlow(nodes) {
	var kids = [];
	(nodes || []).forEach(function (n, idx) {
		if (idx > 0)
			kids.push(E('div', { 'class': 'rnr-topo-arrow' }, [icon('chevron-right', 16)]));
		kids.push(E('div', { 'class': 'rnr-topo-node' + (n.active ? ' is-active' : '') }, [
			E('div', { 'class': 'rnr-between', style: 'gap:6px' }, [
				E('span', { style: 'font-size:12px;font-weight:600;color:var(--rnr-text)' }, [String(n.title || '')]),
				n.tone ? dot(n.tone) : ''
			]),
			n.value ? E('div', { 'class': 'rnr-mono rnr-num', style: 'font-size:12px;color:var(--rnr-accent);font-weight:500' }, [String(n.value)]) : '',
			n.sub ? E('div', { style: 'font-size:11px;color:var(--rnr-text-3)' }, [String(n.sub)]) : ''
		]));
	});
	return E('div', { 'class': 'rnr-topo' }, kids);
}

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
		var color = seg.color || (seg.tone ? ('var(--rnr-' + seg.tone + ')') : 'var(--rnr-accent-fill)');
		var style = 'width:' + segPct.toFixed(2) + '%;background:' + color;
		if (seg.opacity != null) style += ';opacity:' + String(seg.opacity);
		segEls.push(E('div', { 'class': 'rnr-bar-seg', style: style }));
		usedPct += segPct;
	});
	var bar = E('div', { 'class': 'rnr-bar-track', 'aria-hidden': 'true' }, segEls);
	if (!opts.legend) return bar;
	var legendItems = (segments || []).map(function (seg) {
		return E('span', { 'class': 'rnr-row', style: 'gap:6px;font-size:12px;color:var(--rnr-text-2)' }, [
			E('span', { 'class': 'rnr-dot', style: 'background:' + (seg.color || (seg.tone ? ('var(--rnr-' + seg.tone + ')') : 'var(--rnr-accent-fill)')) }),
			E('span', {}, [String(seg.label || '')]),
			seg.text != null ? E('span', { 'class': 'rnr-num', style: 'color:var(--rnr-text);font-weight:500' }, [String(seg.text)]) : ''
		]);
	});
	return E('div', { 'class': 'rnr-bar-wrap' }, [bar, E('div', { 'class': 'rnr-row', style: 'gap:14px' }, legendItems)]);
}

function sparkline(values, opts) {
	opts = opts || {};
	var pts = Array.isArray(values) ? values.filter(function (v) { return isFinite(Number(v)); }).map(Number) : [];
	if (pts.length < 2) pts = [0, 0];
	var w = 1000;
	var h = Math.max(18, Number(opts.height) || 40);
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
		var p0 = coords[Math.max(0, i - 1)], p1 = coords[i], p2 = coords[i + 1], p3 = coords[Math.min(coords.length - 1, i + 2)];
		var cp1x = p1[0] + (p2[0] - p0[0]) / 6;
		var cp1y = Math.max(padY, Math.min(h - padY, p1[1] + (p2[1] - p0[1]) / 6));
		var cp2x = p2[0] - (p3[0] - p1[0]) / 6;
		var cp2y = Math.max(padY, Math.min(h - padY, p2[1] - (p3[1] - p1[1]) / 6));
		pathD += ' C' + cp1x.toFixed(1) + ',' + cp1y.toFixed(1) + ' ' + cp2x.toFixed(1) + ',' + cp2y.toFixed(1) + ' ' + p2[0].toFixed(1) + ',' + p2[1].toFixed(1);
	}
	var areaD = pathD + ' L' + coords[coords.length - 1][0].toFixed(1) + ',' + (h - 1) + ' L' + coords[0][0].toFixed(1) + ',' + (h - 1) + ' Z';
	var last = coords[coords.length - 1];
	var gradId = 'rnr-g-' + (++svgIdSeq);
	var strokeColor = opts.color || 'var(--rnr-accent)';

	var svg = svgEl('svg', { 'class': 'rnr-sparkline', viewBox: '0 0 ' + w + ' ' + h, preserveAspectRatio: 'none', 'aria-hidden': 'true' }, [
		svgEl('defs', {}, [
			svgEl('linearGradient', { id: gradId, x1: '0', y1: '0', x2: '0', y2: '1' }, [
				svgEl('stop', { offset: '0%', 'stop-color': strokeColor, 'stop-opacity': '0.18' }),
				svgEl('stop', { offset: '100%', 'stop-color': strokeColor, 'stop-opacity': '0' })
			])
		]),
		svgEl('path', { d: areaD, fill: 'url(#' + gradId + ')' }),
		svgEl('path', {
			d: pathD, fill: 'none', stroke: strokeColor, 'stroke-width': '1.75',
			'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'vector-effect': 'non-scaling-stroke'
		})
	]);
	return E('div', { 'class': 'rnr-sparkline-wrap', style: 'height:' + h + 'px', 'aria-hidden': 'true' }, [
		E('div', { 'class': 'rnr-sparkline-stage' }, [
			svg,
			E('span', { 'class': 'rnr-sparkline-guide', style: 'left:' + ((last[0] / w) * 100).toFixed(3) + '%;top:' + ((padY / h) * 100).toFixed(2) + '%;border-left-color:' + strokeColor }),
			E('span', { 'class': 'rnr-sparkline-dot', style: 'left:' + ((last[0] / w) * 100).toFixed(3) + '%;top:' + ((last[1] / h) * 100).toFixed(3) + '%;border-color:' + strokeColor })
		])
	]);
}

/* Reusable in-place SVG sparkline (updates <polyline>/<polygon> points with zero DOM churn) */
function createSparkline(opts) {
	opts = opts || {};
	var w = 1000;
	var h = Math.max(16, Number(opts.height) || 36);
	var padY = Math.min(6, Math.max(4, Math.round(h * 0.12)));
	var gradId = 'rnr-g-' + (++svgIdSeq);
	var curColor = opts.color || 'var(--rnr-accent)';

	var stop0 = svgEl('stop', { offset: '0%', 'stop-color': curColor, 'stop-opacity': '0.18' });
	var stop1 = svgEl('stop', { offset: '100%', 'stop-color': curColor, 'stop-opacity': '0' });
	var areaPoly = svgEl('polygon', { points: '0,' + (h - 1) + ' ' + w + ',' + (h - 1), fill: 'url(#' + gradId + ')' });
	var linePoly = svgEl('polyline', {
		points: '0,' + (h - padY) + ' ' + w + ',' + (h - padY),
		fill: 'none', stroke: curColor, 'stroke-width': '1.75',
		'stroke-linecap': 'round', 'stroke-linejoin': 'round',
		'vector-effect': 'non-scaling-stroke'
	});
	var svg = svgEl('svg', {
		'class': 'rnr-sparkline',
		viewBox: '0 0 ' + w + ' ' + h,
		preserveAspectRatio: 'none',
		'aria-hidden': 'true'
	}, [
		svgEl('defs', {}, [svgEl('linearGradient', { id: gradId, x1: '0', y1: '0', x2: '0', y2: '1' }, [stop0, stop1])]),
		areaPoly,
		linePoly
	]);
	var guideEl = E('span', {
		'class': 'rnr-sparkline-guide',
		style: 'left:100%;top:' + ((padY / h) * 100).toFixed(2) + '%;border-left-color:' + curColor
	});
	var dotEl = E('span', {
		'class': 'rnr-sparkline-dot',
		style: 'left:100%;top:' + (((h - padY) / h) * 100).toFixed(2) + '%;border-color:' + curColor
	});
	var el = E('div', { 'class': 'rnr-sparkline-wrap', style: 'height:' + h + 'px', 'aria-hidden': 'true' }, [
		E('div', { 'class': 'rnr-sparkline-stage' }, [svg, guideEl, dotEl])
	]);

	function update(values, nextColor) {
		var pts = Array.isArray(values) ? values.filter(function (v) { return isFinite(Number(v)); }).map(Number) : [];
		if (pts.length < 2) pts = pts.length === 1 ? [pts[0], pts[0]] : [0, 0];
		var minV = opts.min != null ? opts.min : Math.min.apply(null, pts);
		var maxV = opts.max != null ? opts.max : Math.max.apply(null, pts);
		if (maxV <= minV) maxV = minV + 1;
		var span = h - padY * 2;
		var denom = pts.length - 1;
		var pairs = [];
		var lastY = h - padY;
		for (var i = 0; i < pts.length; i++) {
			var x = (i / denom) * w;
			var y = padY + (1 - Math.max(0, Math.min(1, (pts[i] - minV) / (maxV - minV)))) * span;
			pairs.push(x.toFixed(1) + ',' + y.toFixed(1));
			lastY = y;
		}
		var ptsStr = pairs.join(' ');
		linePoly.setAttribute('points', ptsStr);
		areaPoly.setAttribute('points', ptsStr + ' ' + w + ',' + (h - 1) + ' 0,' + (h - 1));
		dotEl.style.top = ((lastY / h) * 100).toFixed(2) + '%';
		if (nextColor && nextColor !== curColor) {
			curColor = nextColor;
			stop0.setAttribute('stop-color', curColor);
			stop1.setAttribute('stop-color', curColor);
			linePoly.setAttribute('stroke', curColor);
			guideEl.style.borderLeftColor = curColor;
			dotEl.style.borderColor = curColor;
		}
	}

	return { el: el, update: update };
}

function kvList(rows) {
	return E('div', { 'class': 'rnr-kv' }, (rows || []).map(function (r) {
		return E('div', { 'class': 'rnr-kv-row' }, [
			E('span', { 'class': 'rnr-kv-key' }, [String(r[0])]),
			E('span', { 'class': 'rnr-kv-val' + (r[2] ? (' ' + r[2]) : '') }, [
				typeof r[1] === 'object' && r[1] !== null ? r[1] : String(r[1] != null ? r[1] : '—')
			])
		]);
	}));
}

function table(columns, rows, opts) {
	opts = opts || {};
	if (!rows || !rows.length) return E('div', { 'class': 'rnr-empty' }, [String(opts.emptyText || _('No data'))]);
	var thead = E('thead', {}, [
		E('tr', {}, columns.map(function (c) {
			var cls = (c.numeric ? 'rnr-num' : '') + (c.mono ? ' rnr-mono' : '');
			return E('th', { 'class': cls.trim() || null }, [String(c.label || '')]);
		}))
	]);
	var tbody = E('tbody', {}, rows.map(function (r) {
		return E('tr', {}, columns.map(function (c, i) {
			var cls = (c.numeric ? 'rnr-num' : '') + (c.mono ? ' rnr-mono' : '');
			var cell = r[i];
			return E('td', { 'class': cls.trim() || null }, [
				(typeof cell === 'object' && cell !== null) ? cell : String(cell != null ? cell : '—')
			]);
		}));
	}));
	return E('div', { 'class': 'rnr-table-wrap' }, [E('table', { 'class': 'rnr-table' }, [thead, tbody])]);
}

function notice(text, tone) {
	var ic = tone === 'err' || tone === 'warn' ? 'alert' : (tone === 'ok' ? 'check' : 'activity');
	return E('div', { 'class': 'rnr-notice' + (tone ? (' rnr-notice-' + tone) : '') }, [
		E('span', { style: 'flex-shrink:0;margin-top:2px;display:inline-flex' }, [icon(ic, 15)]),
		E('div', { style: 'min-width:0;flex:1' }, [typeof text === 'object' && text !== null ? text : String(text || '')])
	]);
}

function fold(title, persistKey, body, opts) {
	opts = opts || {};
	var lsKey = persistKey ? ('rnr_fold_' + persistKey) : null;
	var open = opts.defaultOpen === true;
	if (lsKey && typeof window !== 'undefined' && window.localStorage) {
		try {
			var saved = window.localStorage.getItem(lsKey);
			if (saved === '1') open = true;
			else if (saved === '0') open = false;
		} catch (e) {}
	}
	var headLeft = E('span', { 'class': 'rnr-row', style: 'gap:8px' }, [
		opts.icon ? E('span', { 'class': 'rnr-card-icon' }, [icon(opts.icon, 15)]) : '',
		E('span', {}, [String(title || '')])
	]);
	var det = E('details', { 'class': 'rnr-fold', open: open ? 'open' : null }, [
		E('summary', { 'class': 'rnr-fold-head' }, [
			headLeft,
			E('span', { 'class': 'rnr-fold-chev' }, [icon('chevron-right', 15)])
		]),
		E('div', { 'class': 'rnr-fold-body' }, Array.isArray(body) ? body : [body])
	]);
	if (lsKey && typeof window !== 'undefined' && window.localStorage) {
		det.addEventListener('toggle', function () {
			try { window.localStorage.setItem(lsKey, det.open ? '1' : '0'); } catch (e) {}
		});
	}
	return det;
}

function confirmModal(title, body, opts) {
	opts = opts || {};
	return new Promise(function (resolve) {
		var settled = false;
		var obs = null;
		var overlay = null;
		var content = null;

		function cleanup() {
			if (obs) {
				try { obs.disconnect(); } catch (e) {}
				obs = null;
			}
			if (typeof document !== 'undefined' && document.removeEventListener)
				document.removeEventListener('keydown', onKeyDown, true);
			if (overlay && overlay.removeEventListener)
				overlay.removeEventListener('click', onBackdropClick);
		}

		function done(val) {
			if (settled) return;
			settled = true;
			cleanup();
			if (!content || content.isConnected)
				ui.hideModal();
			resolve(val);
		}

		function onKeyDown(ev) {
			if (ev && (ev.key === 'Escape' || ev.keyCode === 27))
				done(false);
		}

		function onBackdropClick(ev) {
			if (ev && ev.target === overlay)
				done(false);
		}

		var cancelBtn = button(opts.cancelLabel || _('Cancel'), { onClick: function () { done(false); } });
		var okBtn = button(opts.confirmLabel || _('Confirm'), {
			kind: opts.danger ? 'danger' : 'primary',
			onClick: function () { done(true); }
		});
		content = E('div', { 'class': 'rnr-modal-body' }, [
			typeof body === 'string'
				? E('p', { style: 'margin:0;font-size:13px;color:var(--rnr-text-2);line-height:1.5' }, [body])
				: body,
			E('div', { 'class': 'rnr-modal-actions' }, [cancelBtn, okBtn])
		]);
		ui.showModal(title, [content]);

		if (typeof document !== 'undefined') {
			if (document.addEventListener)
				document.addEventListener('keydown', onKeyDown, true);
			overlay = document.getElementById('modal_overlay');
			if (overlay && overlay.addEventListener)
				overlay.addEventListener('click', onBackdropClick);
			if (typeof MutationObserver !== 'undefined') {
				var watchRoot = overlay || document.body;
				if (watchRoot) {
					obs = new MutationObserver(function () {
						if (!content.isConnected ||
							(overlay && document.body && !document.body.classList.contains('modal-overlay-active')))
							done(false);
					});
					obs.observe(watchRoot, { childList: true, subtree: true });
				}
			}
		}
	});
}

function downloadJson(obj, filename) {
	var blob = new Blob([JSON.stringify(obj, null, 2)], { type: 'application/json' });
	var url = URL.createObjectURL(blob);
	var a = document.createElement('a');
	a.href = url;
	a.download = filename || 'bcm6856-snapshot.json';
	document.body.appendChild(a);
	a.click();
	document.body.removeChild(a);
	setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
}

return baseclass.extend({
	loadCss: loadCss,
	cacheGet: cacheGet,
	cacheSet: cacheSet,
	cacheSetThrottled: cacheSetThrottled,
	flushPendingCaches: flushPendingCaches,
	callSafe: callSafe,
	isSet: isSet,
	toNum: toNum,
	isNum: isNum,
	fmtNum: fmtNum,
	fmtBytes: fmtBytes,
	fmtHex: fmtHex,
	fmtCompactHex: fmtCompactHex,
	fmtProto: fmtProto,
	fmtNatRewrite: fmtNatRewrite,
	popcount8: popcount8,
	popcount16: popcount16,
	tempTone: tempTone,
	icon: icon,
	dot: dot,
	pill: pill,
	updatePill: updatePill,
	button: button,
	toggleSwitch: toggleSwitch,
	updateToggleSwitch: updateToggleSwitch,
	header: header,
	card: card,
	kpiCard: kpiCard,
	kpiGrid: kpiGrid,
	capacityBar: capacityBar,
	stackedBar: stackedBar,
	topologyFlow: topologyFlow,
	sparkline: sparkline,
	createSparkline: createSparkline,
	kvList: kvList,
	table: table,
	notice: notice,
	fold: fold,
	confirmModal: confirmModal,
	downloadJson: downloadJson,
	callStatus: callStatus,
	callSysStatus: callSysStatus,
	callSetEnabled: callSetEnabled,
	callSetFeature: callSetFeature,
	callFlush: callFlush,
	callSelftest: callSelftest,
	callSetCoreRole: callSetCoreRole,
	callCoreAction: callCoreAction,
	callSleepIdleCores: callSleepIdleCores,
	callSetBpcmGate: callSetBpcmGate,
	callSetSlicReset: callSetSlicReset,
	callSetCpuFreq: callSetCpuFreq,
	callSetFpPolicy: callSetFpPolicy,
	callSetProfile: callSetProfile,
	callRunBench: callRunBench,
	callQosStatus: callQosStatus,
	callSetQosPolicer: callSetQosPolicer,
	callCnplSelftest: callCnplSelftest,
	callHashStatus: callHashStatus,
	callHashSelftest: callHashSelftest,
	callTcamStatus: callTcamStatus,
	callTcamSetEnabled: callTcamSetEnabled,
	callTcamAddRule: callTcamAddRule,
	callTcamDelRule: callTcamDelRule,
	callTcamToggleRule: callTcamToggleRule,
	callTcamFlush: callTcamFlush,
	callTcamClearHits: callTcamClearHits,
	callTcamSelftest: callTcamSelftest
});
