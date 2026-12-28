// SPDX-License-Identifier: GPL-2.0-or-later
'use strict';
'require baseclass';
'require dom';
'require rpc';
'require uci';
'require ui';

/* ===== RPC Declarations ===== */
var callStatus = rpc.declare({
	object: 'luci.bcm6856-pon',
	method: 'status',
	expect: { '': {} },
	reject: true
});

var callOptical = rpc.declare({
	object: 'luci.bcm6856-pon',
	method: 'optical',
	expect: { '': {} },
	reject: true
});

var callFactoryIdentity = rpc.declare({
	object: 'luci.bcm6856-pon',
	method: 'factory_identity',
	expect: { '': {} },
	reject: true
});

var callSetLaser = rpc.declare({
	object: 'luci.bcm6856-pon',
	method: 'set_laser',
	params: [ 'enable', 'confirm_eye_safety' ],
	expect: { '': {} },
	reject: true
});

var callApply = rpc.declare({
	object: 'luci.bcm6856-pon',
	method: 'apply',
	expect: { '': {} },
	reject: true
});

var callEvents = rpc.declare({
	object: 'luci.bcm6856-pon',
	method: 'events',
	expect: { '': {} },
	reject: true
});

var callClearEvents = rpc.declare({
	object: 'luci.bcm6856-pon',
	method: 'clear_events',
	expect: { '': {} },
	reject: true
});

var callDiagnostics = rpc.declare({
	object: 'luci.bcm6856-pon',
	method: 'diagnostics',
	expect: { '': {} },
	reject: true
});

var callDiagnose = rpc.declare({
	object: 'luci.bcm6856-pon',
	method: 'diagnose',
	expect: { '': {} },
	reject: true
});

var callMibDump = rpc.declare({
	object: 'luci.bcm6856-pon',
	method: 'mib_dump',
	expect: { '': {} },
	reject: true
});

var callSelftest = rpc.declare({
	object: 'luci.bcm6856-pon',
	method: 'selftest',
	expect: { '': {} },
	reject: true
});

var callOmciStatus = rpc.declare({
	object: 'luci.bcm6856-pon',
	method: 'omci_status',
	expect: { '': {} },
	reject: true
});

var callBoard = rpc.declare({
	object: 'system',
	method: 'board',
	expect: { '': {} },
	reject: true
});

var callInterfaces = rpc.declare({
	object: 'network.interface',
	method: 'dump',
	expect: { 'interface': [] },
	reject: true
});

var callNetworkDevices = rpc.declare({
	object: 'luci-rpc',
	method: 'getNetworkDevices',
	expect: { '': {} },
	reject: true
});

var callRnrStatus = rpc.declare({
	object: 'luci.bcm6856-rnr',
	method: 'status',
	expect: { '': {} },
	reject: true
});

var callRnrFlows = rpc.declare({
	object: 'luci.bcm6856-rnr',
	method: 'flows',
	expect: { '': {} },
	reject: true
});

/* ===== Constants & Persistent UI State ===== */
var SVG_NS = 'http://www.w3.org/2000/svg';
var PON_CSS_VER = '20261228a';

var PON_MODES = {
	'auto': _('Auto Detect'),
	'xgpon': 'XG-PON',
	'epon-d10g': _('10G EPON (Asymmetric)'),
	'gpon': 'GPON',
	'epon': 'EPON',
	'xgspon': _('XGS-PON (Unsupported TX)')
};

var SHORT_MODES = {
	'auto': _('Auto'),
	'xgpon': 'XG-PON',
	'epon-d10g': '10G EPON',
	'gpon': 'GPON',
	'epon': 'EPON',
	'xgspon': 'XGS-PON'
};

var SECRET_KEYS = {
	'ploam_password': true,
	'registration_id': true,
	'loid_password': true,
	'omci_psk': true,
	'oam_auth_info': true,
	'password': true,
	'psk': true,
	'secret': true
};

var lanRateSample = null;

var rnrFlowUiState = {
	proto: 'all',
	filter: '',
	loading: false,
	page: 1,
	pageSize: 50
};

/* ===== SWR Session Cache Helpers ===== */
function cacheGet(key, maxAgeMs) {
	if (typeof window === 'undefined' || !window.sessionStorage)
		return null;
	try {
		var raw = window.sessionStorage.getItem(key);
		if (!raw)
			return null;
		var obj = JSON.parse(raw);
		if (!obj || typeof obj !== 'object' || !obj.ts)
			return null;
		if (maxAgeMs > 0 && (Date.now() - obj.ts) > maxAgeMs)
			return null;
		return obj.data;
	} catch (e) {
		return null;
	}
}

function cacheSet(key, data) {
	if (typeof window === 'undefined' || !window.sessionStorage)
		return;
	try {
		window.sessionStorage.setItem(key, JSON.stringify({ ts: Date.now(), data: data }));
	} catch (e) {}
}

/* ===== Low-Level Helpers ===== */
function ensureCss() {
	if (typeof document === 'undefined')
		return;
	var href = L.resource('bcm6856-pon/pon.css') + '?v=' + PON_CSS_VER;
	var existing = document.getElementById('bcm6856-pon-css');
	if (!existing) {
		var link = document.createElement('link');
		link.id = 'bcm6856-pon-css';
		link.rel = 'stylesheet';
		link.href = href;
		document.head.appendChild(link);
	} else if (existing.getAttribute('href') !== href) {
		existing.setAttribute('href', href);
	}
}

function isSet(v) {
	return v !== null && v !== undefined && v !== '';
}

function value(v) {
	return !isSet(v) ? '—' : String(v);
}

function textVal(v, fallback) {
	return isSet(v) ? String(v) : (fallback != null ? fallback : '—');
}

function toNum(v) {
	if (!isSet(v) || typeof v === 'boolean')
		return null;
	if (typeof v === 'string' && /^0x[0-9a-f]+$/i.test(v.trim()))
		return parseInt(v.trim(), 16);
	var n = Number(v);
	return isFinite(n) ? n : null;
}

function flag(v) {
	return v === true || v === 1 || v === '1' || v === 'true';
}

function hasFlag(coll, name) {
	if (!coll)
		return false;
	if (Array.isArray(coll))
		return coll.indexOf(name) !== -1;
	if (typeof coll === 'object')
		return flag(coll[name]);
	return false;
}

function pick(obj, keys) {
	if (!obj || typeof obj !== 'object')
		return undefined;
	for (var i = 0; i < keys.length; i++) {
		if (obj[keys[i]] !== undefined && obj[keys[i]] !== null && obj[keys[i]] !== '')
			return obj[keys[i]];
	}
	return undefined;
}

function parseKvRaw(raw) {
	var out = {};
	if (!raw || typeof raw !== 'string')
		return out;
	raw.split(/[\r\n]+/).forEach(function(line) {
		var t = line.trim();
		if (!t || t.charAt(0) === '#')
			return;
		t.split(/\s+/).forEach(function(tok) {
			var idx = tok.indexOf('=');
			if (idx > 0)
				out[tok.slice(0, idx)] = tok.slice(idx + 1);
		});
	});
	return out;
}

function popcount8(v) {
	var n = toNum(v);
	if (n === null) return 0;
	n = n & 0xff;
	var c = 0;
	while (n) {
		c += n & 1;
		n >>= 1;
	}
	return c;
}

function fmtHex(v, pad) {
	if (!isSet(v)) return '—';
	if (typeof v === 'string' && /^0x/i.test(v.trim()))
		return v.trim();
	var n = toNum(v);
	if (n === null) return String(v);
	var h = (n >>> 0).toString(16);
	if (pad && h.length < pad)
		h = h.padStart(pad, '0');
	return '0x' + h;
}

function fmtInt(v) {
	var n = toNum(v);
	return n === null ? '—' : Math.round(n).toLocaleString();
}

function modeLabel(mode) {
	if (!isSet(mode))
		return _('Not provided');
	var key = String(mode).toLowerCase();
	return PON_MODES[key] || String(mode);
}

function shortModeLabel(mode) {
	if (!isSet(mode))
		return 'PON';
	var key = String(mode).toLowerCase();
	return SHORT_MODES[key] || String(mode);
}

function supportedModesFrom(stRes, facRes) {
	var valid = { 'auto': true, 'xgpon': true, 'epon-d10g': true, 'gpon': true, 'epon': true };
	var raw = (stRes && stRes.supported_modes) ||
		(facRes && facRes.supported_modes) ||
		(stRes && stRes.factory_identity && stRes.factory_identity.supported_modes) ||
		(facRes && facRes.defaults && facRes.defaults.modes);
	if (typeof raw === 'string' && raw.trim())
		raw = raw.split(/[, \t]+/);
	if (Array.isArray(raw) && raw.length) {
		var out = [];
		raw.forEach(function(item) {
			var k = String(item || '').trim().toLowerCase();
			if (valid[k] && out.indexOf(k) === -1)
				out.push(k);
		});
		if (out.length)
			return out;
	}
	var chip = String(
		(facRes && (facRes.bob_chiptype || facRes.bob_chip_type || (facRes.factory && facRes.factory.bob_chiptype))) ||
		(stRes && stRes.factory_identity && stRes.factory_identity.bob_chiptype) ||
		''
	).toUpperCase();
	if (/COMBO|DUAL|WDM|MULTI/.test(chip))
		return [ 'auto', 'xgpon', 'epon-d10g', 'gpon', 'epon' ];
	if (/28L97|28L96|28L95|28L|XXPON|XGPON|NGPON|10G/.test(chip))
		return [ 'auto', 'xgpon', 'epon-d10g' ];
	if (/25L|3320|7570|5177|GPON|EPON|2\.5G|2G5|1G/.test(chip))
		return [ 'auto', 'gpon', 'epon' ];
	return [ 'auto', 'xgpon', 'epon-d10g', 'gpon', 'epon' ];
}

function txHwCapLabel(cap, wavelength) {
	var key = String(cap || '').toLowerCase();
	if (key === '2.5g_asym_1577_1270nm' || key === '2.5g_us_1577_1270nm' || key === '2.5g_asym')
		return _('1577/1270 nm · 10G DS / 2.5G Max US (Asymmetric)');
	if (key === '1.25g_1490_1310nm')
		return _('1490/1310 nm · 2.5G DS / 1.25G US');
	if (key === '2.5g_asym_combo')
		return _('Dual-WDM 1577/1270 + 1490/1310 nm · 2.5G Max US');
	if (wavelength)
		return String(wavelength) + (cap ? (' · ' + String(cap)) : '');
	return value(cap);
}

function fmtDbm(v, fallback) {
	var n = toNum(v);
	if (n === null || n <= -40.0)
		return fallback != null ? fallback : '—';
	return n.toFixed(2) + ' dBm';
}

function fmtTemp(v) {
	var n = toNum(v);
	return n === null ? '—' : (n.toFixed(1) + ' °C');
}

function fmtVolt(v) {
	var n = toNum(v);
	return n === null ? '—' : (n.toFixed(3) + ' V');
}

function fmtMa(v) {
	var n = toNum(v);
	return n === null ? '—' : (n.toFixed(2) + ' mA');
}

function formatBytes(b) {
	if (b == null || b === '' || !isFinite(Number(b)))
		return '—';
	var n = Number(b);
	var units = [ 'B', 'KiB', 'MiB', 'GiB', 'TiB' ];
	var i = 0;
	while (n >= 1024 && i < units.length - 1) {
		n /= 1024;
		i++;
	}
	return n.toFixed(i ? 1 : 0) + ' ' + units[i];
}

function formatRate(bps) {
	if (bps == null || !isFinite(bps) || bps < 0)
		return null;
	var units = [ 'B/s', 'KiB/s', 'MiB/s', 'GiB/s' ];
	var v = bps;
	var i = 0;
	while (v >= 1024 && i < units.length - 1) {
		v /= 1024;
		i++;
	}
	return v.toFixed(i ? 1 : 0) + ' ' + units[i];
}

function fmtCompactNum(v) {
	var n = Number(v || 0);
	if (!isFinite(n) || n < 0)
		return '0';
	if (n >= 1e9)
		return (n / 1e9).toFixed(2) + 'G';
	if (n >= 1e6)
		return (n / 1e6).toFixed(2) + 'M';
	if (n >= 1e3)
		return (n / 1e3).toFixed(1) + 'K';
	return String(Math.round(n));
}

function formatTimestampMs(tsMs) {
	var n = toNum(tsMs);
	if (n === null || n <= 0)
		return '';
	var d = new Date(n);
	if (isNaN(d.getTime()))
		return '';
	var pad = function(x) { return (x < 10 ? '0' : '') + x; };
	return pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
}

function fmtBlockReason(reason) {
	if (!isSet(reason))
		return _('None');
	var raw = String(reason).trim();
	var key = raw.toLowerCase();
	var map = {
		'none': _('None (TX Permitted)'),
		'ok': _('None (TX Permitted)'),
		'armed_ok': _('Armed (TX Permitted on OLT Grant)'),
		'los_dark_fiber': _('Dark fiber (LOS=1)'),
		'dark_fiber': _('Dark fiber (LOS=1)'),
		'los': _('Dark fiber (LOS=1)'),
		'rx_los': _('Dark fiber (LOS=1)'),
		'user_disabled': _('User disabled'),
		'disabled_by_user': _('User disabled'),
		'disabled': _('User disabled'),
		'boot_safe_off': _('Boot eye-safety lock (Default OFF)'),
		'pon_disabled': _('Optical PON disabled'),
		'bob_not_calibrated': _('BOSA calibration missing or invalid'),
		'bob_not_present': _('BOSA transceiver not present'),
		'tdma_not_ready': _('No TDMA MAC (Anti-Rogue-ONU)'),
		'no_tdma_mac': _('No TDMA MAC (Anti-Rogue-ONU)'),
		'no_tdma': _('No TDMA MAC (Anti-Rogue-ONU)'),
		'rogue_onu': _('Anti-Rogue-ONU interlock active'),
		'anti_rogue': _('Anti-Rogue-ONU interlock active'),
		'tx_fault': _('Optical TX Fault latched'),
		'critical_alarm': _('Critical SFF-8472 optical alarm active'),
		'o7_emergency_stop': _('O7 Emergency Stop (OLT Disabled ONU)'),
		'unarmed_hw_tx_detected': _('Unarmed hardware TX detected (Safety Trip)'),
		'i2c_enable_err': _('BOSA I2C laser enable error'),
		'eye_safety': _('Eye-safety lock engaged'),
		'safety_lock': _('Eye-safety lock engaged'),
		'unconfirmed': _('Eye-safety confirmation required'),
		'driver_unavailable': _('Kernel driver unavailable'),
		'uncalibrated': _('BOSA calibration missing or invalid'),
		'no_signal': _('No downstream optical signal')
	};
	return map[key] || raw;
}

function fmtVlanId(v) {
	if (!isSet(v))
		return '—';
	var n = toNum(v);
	if (n === null)
		return String(v);
	if (n === 4096)
		return _('Any');
	if (n === 4095)
		return _('None / Untagged');
	if (n === 0)
		return _('Untagged (0)');
	return String(n);
}

function fmtAllocId(v) {
	if (!isSet(v))
		return '—';
	var n = toNum(v);
	if (n === null)
		return String(v);
	if (n === 0xffff || n === 0x00ff)
		return _('Unassigned');
	return String(n);
}

function activeModeValue(st) {
	st = st || {};
	if (isSet(st.active_mode) && String(st.active_mode).toLowerCase() !== 'none')
		return String(st.active_mode);
	return st.mode;
}

/* ===== 1:1 tyf-pon UI Primitives ===== */
function note(text) {
	return E('p', { class: 'tyf-note' }, [ text ]);
}

function link(label, path) {
	return E('a', { class: 'cbi-button tyf-link', href: L.url.apply(L, path.split('/')) }, [ label ]);
}

function badge(text, tone) {
	return E('span', { class: 'tyf-badge tyf-' + (tone || 'muted') }, [ String(text == null ? '—' : text) ]);
}

function rows(items) {
	return E('dl', { class: 'tyf-facts' }, items.reduce(function(nodes, item) {
		return nodes.concat([
			E('dt', {}, [ item[0] ]),
			E('dd', {}, [ item[1] == null ? '—' : item[1] ])
		]);
	}, []));
}

function card(title, state, content) {
	return E('section', { class: 'tyf-card' }, [
		E('div', { class: 'tyf-card-head' }, [ E('h3', {}, [ title ]), state || null ])
	].concat(content == null ? [] : (Array.isArray(content) ? content : [ content ])));
}

function tile(label, val, hint) {
	return E('div', { class: 'tyf-tile' }, [
		E('dt', {}, [ label ]),
		E('dd', {}, [ value(val) ]),
		hint ? note(hint) : null
	]);
}

function grid(items) {
	return E('div', { class: 'tyf-grid' }, items);
}

function fold(title, key, contents) {
	return E('details', { class: 'tyf-fold', 'data-tyf-fold': key }, [
		E('summary', {}, [ title ]),
		E('div', {}, contents)
	]);
}

function pageHeader(model, title, description, updatedNode, onRefresh, extraControls) {
	var eyebrowStr = (model ? String(model) : 'Broadcom BCM685xx') + ' / ONU';
	var controls = [];
	if (updatedNode) {
		controls.push(typeof updatedNode === 'string'
			? E('span', { class: 'tyf-updated' }, [ updatedNode ])
			: updatedNode);
	}
	if (Array.isArray(extraControls)) {
		extraControls.forEach(function(n) { if (n) controls.push(n); });
	}
	if (typeof onRefresh === 'function') {
		controls.push(E('button', {
			type: 'button',
			class: 'cbi-button',
			click: onRefresh
		}, [ _('Refresh Status') ]));
	}
	return E('div', { class: 'tyf-page-header' }, [
		E('div', {}, [
			E('p', { class: 'tyf-eyebrow' }, [ eyebrowStr ]),
			E('h2', {}, [ title ]),
			description ? note(description) : null
		]),
		controls.length ? E('div', { class: 'tyf-refresh-controls' }, controls) : null
	]);
}

/* ===== Laser State & Mandatory Eye-Safety Modal ===== */
function getLaserState(ponData, optData) {
	var st = ponData || {};
	var laser = (st.laser && typeof st.laser === 'object') ? st.laser : {};
	var hw = (st.hardware && typeof st.hardware === 'object') ? st.hardware : {};
	var serdes = (st.serdes && typeof st.serdes === 'object') ? st.serdes : {};
	var opt = Object.assign({}, st.optical || {}, optData || {});

	var emitting = st.laser_tx_enabled !== undefined ? flag(st.laser_tx_enabled) :
		(laser.tx_enabled !== undefined ? flag(laser.tx_enabled) : false);
	var allow = st.laser_tx_allow !== undefined ? flag(st.laser_tx_allow) :
		(laser.armed !== undefined ? flag(laser.armed) || emitting : false);
	var armed = !emitting && allow;

	var softDis = pick(laser, [ 'soft_tx_disable', 'tx_disable' ]);
	if (softDis === undefined)
		softDis = pick(opt, [ 'tx_disable', 'soft_tx_disable', 'tx_disabled' ]);
	if (softDis === undefined)
		softDis = pick(hw, [ 'soft_tx_disable', 'tx_disable', 'bob_tx_disable' ]);

	var gpio12 = pick(laser, [ 'gpio12', 'tx_en_gpio', 'tx_power_gpio', 'gpio_tx_en' ]);
	if (gpio12 === undefined)
		gpio12 = pick(hw, [ 'gpio12', 'tx_en_gpio', 'gpio_tx_en', 'gpio12_value', 'laser_gpio' ]);

	var laserOe = pick(laser, [ 'laser_oe', 'wan_top_laser_oe' ]);
	if (laserOe === undefined)
		laserOe = pick(serdes, [ 'laser_oe', 'wan_top_laser_oe' ]);
	if (laserOe === undefined)
		laserOe = pick(hw, [ 'laser_oe', 'wan_top_laser_oe' ]);

	var blockReason = st.tx_block_reason || laser.tx_block_reason || hw.tx_block_reason || (emitting ? 'none' : 'user_disabled');

	return {
		emitting: emitting,
		armed: armed,
		allow: allow,
		gpio12: gpio12,
		softTxDisable: softDis,
		laserOe: laserOe,
		blockReason: blockReason
	};
}

function disableLaserSafe(onDone) {
	return callSetLaser(false, false).then(function() {
		ui.addNotification(null, E('p', {}, [ _('Laser TX safely disabled and locked OFF.') ]), 'info');
		if (typeof onDone === 'function')
			return onDone();
	}).catch(function(err) {
		ui.addNotification(_('Laser Shutoff Error'), E('p', {}, [ String((err && err.message) || err) ]), 'danger');
		if (typeof onDone === 'function')
			return onDone();
	});
}

function openLaserConfirmModal(onDone) {
	var confirmed = false;

	var checkbox = E('input', {
		type: 'checkbox',
		change: function(ev) {
			confirmed = !!ev.target.checked;
			confirmBtn.disabled = !confirmed;
		}
	});

	var confirmBtn = E('button', {
		type: 'button',
		class: 'cbi-button cbi-button-negative',
		disabled: true,
		click: ui.createHandlerFn(null, function() {
			if (!confirmed)
				return;
			return callSetLaser(true, true).then(function(res) {
				ui.hideModal();
				if (res && (res.ok === false || res.blocked || res.rejected || res.error)) {
					var reason = res.tx_block_reason || res.reason || res.error || res.message || _('Hardware interlock rejected TX enable');
					var detail = res.error && res.tx_block_reason
						? (fmtBlockReason(res.tx_block_reason) + ' (' + res.error + ')')
						: fmtBlockReason(reason);
					ui.addNotification(
						_('Laser TX Blocked by Hardware Interlock'),
						E('p', {}, [ _('Hardware interlock prevented laser emission: %s').format(detail) ]),
						'danger'
					);
				} else {
					ui.addNotification(
						null,
						E('p', {}, [ _('Laser TX enable command accepted. Check live interlock status below.') ]),
						'info'
					);
				}
				if (typeof onDone === 'function')
					return onDone();
			}).catch(function(err) {
				ui.hideModal();
				var msg = (err && err.message) ? err.message : String(err);
				ui.addNotification(
					_('Laser TX Enable Rejected'),
					E('p', {}, [ _('Kernel/hardware safety interlock rejected the request: %s').format(msg) ]),
					'danger'
				);
				if (typeof onDone === 'function')
					return onDone();
			});
		})
	}, [ _('Enable 1270 nm Laser TX') ]);

	var cancelBtn = E('button', {
		type: 'button',
		class: 'cbi-button',
		click: ui.hideModal
	}, [ _('Cancel (Keep Eye-Safe OFF)') ]);

	ui.showModal(_('10G PON Laser Eye-Safety Warning'), [
		E('div', { class: 'tyf-modal' }, [
			E('div', { class: 'tyf-hazard-box' }, [
				E('strong', {}, [ _('CLASS 1 / 1M INVISIBLE LASER RADIATION (1270 nm)') ]),
				E('p', { style: 'margin:6px 0 0' }, [
					_('Enabling optical TX energizes the Semtech GN28L97B 1270 nm upstream burst laser. Invisible infrared radiation can cause permanent eye injury. NEVER inspect an unterminated fiber end-face or open SC/APC receptacle with the naked eye or optical magnifiers.')
				])
			]),
			E('p', { style: 'font-size:13px;line-height:1.6' }, [
				_('Anti-Rogue-ONU Protection: Even after confirming here, the kernel safety interlock will automatically refuse emission on dark fiber (LOS=1) or without valid OLT TDMA MAC timing so a rogue continuous wave cannot disrupt other subscribers on the PON splitter.')
			]),
			E('label', { class: 'tyf-confirm-check' }, [
				checkbox,
				E('span', {}, [
					_('I acknowledge the Class 1/1M 1270 nm invisible laser hazard, confirm the SC/APC fiber is securely connected to a live OLT port, and authorize arming optical TX.')
				])
			]),
			E('div', { class: 'tyf-modal-footer' }, [ cancelBtn, confirmBtn ])
		])
	]);
}

/* ===== PON State & Hero Optical Link Panel ===== */
function ponState(ponData, optData) {
	var st = ponData || {};
	var opt = Object.assign({}, st.optical || {}, optData || {});
	var omci = st.omci || {};
	var oam = (omci && typeof omci.oam === 'object') ? omci.oam : {};
	var stateCode = String(st.onu_state || 'O1').toUpperCase();
	var los = st.los !== undefined ? flag(st.los) : (opt.los !== undefined ? flag(opt.los) : null);
	var txFault = flag(st.tx_fault) || flag(opt.tx_fault);
	var rogue = flag(st.rogue_alarm);
	var o7Stop = flag(st.o7_emergency_stop) || stateCode === 'O7';
	var enabled = st.enabled === undefined ? true : flag(st.enabled);
	var effMode = String(activeModeValue(st) || 'auto').toLowerCase();

	if (!Object.keys(st).length) {
		return {
			code: '—',
			text: _('Status Unavailable'),
			tone: 'muted',
			los: null,
			txFault: false,
			o7Stop: false,
			help: _('Driver has not provided a valid link state yet. Check the system log.')
		};
	}
	if (!enabled) {
		return {
			code: stateCode,
			text: _('Disabled'),
			tone: 'muted',
			los: los,
			txFault: txFault,
			o7Stop: false,
			help: _('Optical PON is administratively disabled in configuration.')
		};
	}
	if (rogue) {
		return {
			code: stateCode,
			text: _('Rogue ONU Alarm'),
			tone: 'danger',
			los: los,
			txFault: txFault,
			o7Stop: o7Stop,
			help: _('Hardware anti-rogue-ONU protection tripped and locked optical TX OFF. Check Diagnostics.')
		};
	}
	if (o7Stop) {
		return {
			code: 'O7',
			text: _('O7 Emergency Stop'),
			tone: 'danger',
			los: los,
			txFault: txFault,
			o7Stop: true,
			help: _('OLT deactivated this ONU via Disable_SN (O7 Emergency Stop). Verify SN, Vendor ID, and OLT authorization.')
		};
	}
	if (txFault) {
		return {
			code: stateCode,
			text: _('Optical TX Fault'),
			tone: 'danger',
			los: los,
			txFault: true,
			o7Stop: false,
			help: _('Optical module reported TX Fault. Check Diagnostics.')
		};
	}
	if (los === true) {
		return {
			code: stateCode,
			text: _('RX LOS'),
			tone: 'danger',
			los: true,
			txFault: false,
			o7Stop: false,
			help: _('No incoming optical signal detected. Check the fiber and uplink.')
		};
	}
	if (flag(st.link_up) || flag(st.registered) || stateCode === 'O5' || stateCode === 'E3') {
		var isEpon = /^epon/.test(effMode) || stateCode === 'E3';
		var svcReady = flag(st.service_ready) || flag(omci.service_ready);
		if (isEpon) {
			var eponSvc = svcReady || Number(oam.vlan_count || 0) > 0;
			return {
				code: stateCode,
				text: eponSvc ? _('Registered · Services Configured') : _('Registered · OLT Authenticated'),
				tone: 'good',
				los: false,
				txFault: false,
				o7Stop: false,
				help: _('Line registration and authentication do not guarantee Internet connectivity; check WAN status in Interfaces.')
			};
		}
		var hasSvc = svcReady || Number(omci.gem_count || 0) > 0;
		return {
			code: stateCode,
			text: hasSvc ? _('Activated · Services Configured') : _('Activated · Awaiting Services'),
			tone: hasSvc ? 'good' : 'warn',
			los: false,
			txFault: false,
			o7Stop: false,
			help: _('O5 means the optical link is activated; service usability still depends on OLT provisioning and WAN configuration.')
		};
	}
	return {
		code: stateCode,
		text: _('Awaiting Activation'),
		tone: 'warn',
		los: los,
		txFault: false,
		o7Stop: false,
		help: _('Activation state: %s').format(stateCode)
	};
}

function ponLinkPanel(ponData, optData, opts) {
	opts = opts || {};
	var st = ponData || {};
	var opt = Object.assign({}, st.optical || {}, optData || {});
	var omci = st.omci || {};
	var state = ponState(st, opt);
	var lsr = getLaserState(st, opt);

	var losText = state.los === true ? _('RX LOS') :
		(state.los === false ? _('No LOS') : _('Not provided'));
	var txAlarmText = (opt.tx_fault == null && st.tx_fault == null)
		? _('Not provided')
		: (state.txFault ? _('TX Fault') : _('No TX Fault'));

	var actMode = isSet(st.active_mode) && String(st.active_mode).toLowerCase() !== 'none'
		? String(st.active_mode) : null;
	var cfgMode = isSet(st.configured_mode) ? String(st.configured_mode) : (isSet(st.mode) ? String(st.mode) : null);
	var protoText = actMode
		? (cfgMode && cfgMode !== actMode ? (modeLabel(actMode) + ' (' + modeLabel(cfgMode) + ')') : modeLabel(actMode))
		: modeLabel(cfgMode);

	var svcReady = flag(st.service_ready) || flag(omci.service_ready);
	var svcBadge = state.o7Stop
		? badge(_('O7 Emergency Stop'), 'danger')
		: (svcReady ? badge(_('Service Ready'), 'good') : badge(_('Awaiting Provisioning'), 'muted'));

	var laserRow = null;
	if (opts.showLaserControl !== false) {
		var lsrBadgeText = lsr.emitting
			? _('Laser TX: Emitting (1270 nm)')
			: (lsr.armed
				? _('Laser TX: Armed (%s)').format(fmtBlockReason(lsr.blockReason))
				: _('Laser TX: Shut Off (Eye-Safe · %s)').format(fmtBlockReason(lsr.blockReason)));
		var lsrTone = lsr.emitting ? 'warn' : (lsr.armed ? 'warn' : 'good');
		var lsrBtn = (lsr.emitting || lsr.armed)
			? E('button', {
				type: 'button',
				class: 'cbi-button cbi-button-negative',
				click: ui.createHandlerFn(null, function() { return disableLaserSafe(opts.onRefresh); })
			}, [ _('Shut Off Laser TX') ])
			: E('button', {
				type: 'button',
				class: 'cbi-button',
				click: function() { openLaserConfirmModal(opts.onRefresh); }
			}, [ _('Laser TX Control') ]);

		laserRow = E('div', { class: 'tyf-laser-row' }, [
			badge(lsrBadgeText, lsrTone),
			lsrBtn
		]);
	}

	return E('section', { class: 'tyf-link-panel', 'data-tone': state.tone }, [
		E('div', { class: 'tyf-link-state' }, [
			E('p', { class: 'tyf-eyebrow' }, [ _('PON / LIVE OPTICAL LINK') ]),
			E('h3', {}, [
				E('span', { class: 'tyf-state-dot', 'aria-hidden': 'true' }),
				state.text
			]),
			E('p', { class: 'tyf-note' }, [
				state.help || _('Line registration and authentication do not guarantee Internet connectivity; check WAN status in Interfaces.')
			]),
			laserRow
		]),
		E('div', { class: 'tyf-link-facts' }, [
			rows([
				[ _('Active Protocol'), protoText ],
				[ _('Service State'), svcBadge ],
				[ _('Rx Signal'), losText ],
				[ _('TX Alarm'), txAlarmText ],
				[ _('Temperature'), fmtTemp(opt.temperature_c) ],
				[ _('Voltage'), fmtVolt(opt.voltage_v) ],
				[ _('Tx Bias'), fmtMa(opt.tx_bias_ma) ],
				[ _('Tx Optical Power'), fmtDbm(opt.tx_power_dbm) ],
				[ _('Rx Optical Power'), fmtDbm(opt.rx_power_dbm) ]
			])
		])
	]);
}

/* ==========================================================================
   BCM68560_B1 XRDP Silicon Hardware Acceleration & Offload Diagram
   ========================================================================== */
function svgEl(tag, attrs, children) {
	var el = document.createElementNS(SVG_NS, tag);
	if (attrs) {
		Object.keys(attrs).forEach(function(k) {
			if (attrs[k] != null)
				el.setAttribute(k, String(attrs[k]));
		});
	}
	if (children != null) {
		(Array.isArray(children) ? children : [ children ]).forEach(function(child) {
			if (child == null)
				return;
			el.appendChild(typeof child === 'string' || typeof child === 'number'
				? document.createTextNode(String(child))
				: child);
		});
	}
	return el;
}

function flowSpeedCls(bps, hasActivity, active) {
	if (!active)
		return 'is-off';
	if (bps != null && bps >= 5 * 1024 * 1024)
		return 'is-fast';
	if (bps != null && bps >= 256 * 1024)
		return 'is-med';
	return (hasActivity || (bps != null && bps > 128)) ? 'is-slow' : 'is-idle';
}

function durationForSpeed(cls) {
	return cls === 'is-fast' ? 850 : cls === 'is-med' ? 1300 : cls === 'is-slow' ? 2000 : 0;
}

function phaseStyle(ms) {
	if (!ms)
		return null;
	var delay = -(Date.now() % ms);
	return 'animation-duration:' + ms + 'ms;animation-delay:' + delay + 'ms';
}

function conduitTrack(dirCls, speedCls, label) {
	var ms = durationForSpeed(speedCls);
	var styleStr = phaseStyle(ms);
	return E('div', { class: 'tyf-fe-track ' + dirCls + ' ' + speedCls }, [
		label ? E('span', { class: 'tyf-fe-track-lbl', title: label }, [ label ]) : null,
		E('div', { class: 'tyf-fe-rail-line' }, [
			E('span', { class: 'tyf-fe-rail-track' }, [
				styleStr ? E('span', { class: 'tyf-fe-comet', style: styleStr }) : null
			]),
			E('span', { class: 'tyf-fe-arrow-tip' })
		])
	]);
}

function verticalConduit(dirCls, colorCls, speedCls, extraCls) {
	var ms = durationForSpeed(speedCls);
	var styleStr = phaseStyle(ms);
	var cls = 'tyf-fe-vtrack ' + dirCls + ' ' + colorCls + ' ' + speedCls + (extraCls ? (' ' + extraCls) : '');
	return E('div', { class: cls }, [
		E('span', { class: 'tyf-fe-vrail' }, [
			styleStr ? E('span', { class: 'tyf-fe-vcomet', style: styleStr }) : null
		]),
		E('span', { class: 'tyf-fe-varrow' })
	]);
}

function cpuBridgeSvg(cpuCls, ms) {
	var svg = svgEl('svg', {
		class: 'tyf-fe-cpu-svg ' + cpuCls,
		viewBox: '0 0 1000 64',
		preserveAspectRatio: 'none',
		'aria-hidden': 'true'
	});
	var styleStr = phaseStyle(ms);
	[
		'M 220 64 L 220 26 C 220 10, 234 4, 254 4 L 340 4',
		'M 660 4 L 746 4 C 766 4, 780 10, 780 26 L 780 60'
	].forEach(function(d) {
		svg.appendChild(svgEl('path', { d: d, class: 'tyf-fe-cpu-rail' }));
		if (styleStr)
			svg.appendChild(svgEl('path', { d: d, class: 'tyf-fe-cpu-flow', style: styleStr }));
	});
	return svg;
}

function collectPorts(netDevs, rnrStatus) {
	var devs = (netDevs && typeof netDevs === 'object') ? netDevs : {};
	var rnrIfaces = {};
	((rnrStatus && rnrStatus.unimac && rnrStatus.unimac.interfaces) || []).forEach(function(item) {
		if (item && item.name)
			rnrIfaces[item.name] = item;
	});

	var portRoles = {
		eth0: '2.5G YT8821C',
		eth1: '1G EGPHY',
		eth2: '1G EGPHY',
		eth3: '1G EGPHY',
		pon0: '10G PON'
	};

	var names = [ 'eth0', 'eth1', 'eth2', 'eth3' ];
	Object.keys(devs).sort().forEach(function(k) {
		if (/^(eth|lan|pon)[0-9]+$/.test(k) && names.indexOf(k) === -1)
			names.push(k);
	});
	Object.keys(rnrIfaces).sort().forEach(function(k) {
		if (/^(eth|lan|pon)[0-9]+$/.test(k) && names.indexOf(k) === -1)
			names.push(k);
	});

	return names.map(function(name) {
		var dev = devs[name] || null;
		var ri = rnrIfaces[name] || null;
		var present = !!(dev || ri);
		var linkObj = (dev && dev.link) || {};
		var flagsObj = (dev && dev.flags) || {};
		var statsObj = (dev && dev.stats) || {};

		var carrier = ri && ri.carrier !== undefined
			? !!ri.carrier
			: (linkObj.connected !== undefined ? !!linkObj.connected :
				(linkObj.carrier !== undefined ? !!linkObj.carrier : !!(flagsObj.lower_up || flagsObj.running)));
		var speed = (toNum(linkObj.speed) > 0 ? toNum(linkObj.speed) : null) ||
			(ri && toNum(ri.speed_mbps) > 0 ? toNum(ri.speed_mbps) : null);

		return {
			name: name,
			role: portRoles[name] || '',
			present: present,
			up: present && carrier,
			speed: speed,
			mtu: dev && dev.mtu != null ? dev.mtu : null,
			mac: (dev && dev.mac) || null,
			rx_bytes: statsObj.rx_bytes != null ? Number(statsObj.rx_bytes) : (ri && ri.rx_bytes != null ? Number(ri.rx_bytes) : null),
			tx_bytes: statsObj.tx_bytes != null ? Number(statsObj.tx_bytes) : (ri && ri.tx_bytes != null ? Number(ri.tx_bytes) : null),
			rx_dropped: statsObj.rx_dropped != null ? statsObj.rx_dropped : (ri ? ri.rx_dropped : null),
			tx_dropped: statsObj.tx_dropped != null ? statsObj.tx_dropped : (ri ? ri.tx_dropped : null)
		};
	}).filter(function(p) { return p.present || /^eth[0-3]$/.test(p.name); });
}

function sampleLanRates(portList) {
	var lanPorts = portList.filter(function(p) { return /^(eth|lan)[0-9]+$/.test(p.name); });
	var rxSum = 0;
	var txSum = 0;
	var hasStats = false;
	lanPorts.forEach(function(p) {
		if (p.rx_bytes != null && isFinite(p.rx_bytes)) { rxSum += p.rx_bytes; hasStats = true; }
		if (p.tx_bytes != null && isFinite(p.tx_bytes)) { txSum += p.tx_bytes; hasStats = true; }
	});

	var nowMs = Date.now();
	var curr = {
		ts: nowMs,
		rx: hasStats ? rxSum : null,
		tx: hasStats ? txSum : null,
		rates: lanRateSample ? lanRateSample.rates : { lanRxBps: null, lanTxBps: null }
	};

	if (lanRateSample && nowMs > lanRateSample.ts) {
		var dt = (nowMs - lanRateSample.ts) / 1000;
		if (dt >= 0.4 && dt <= 120) {
			curr.rates = {
				lanRxBps: (curr.rx != null && lanRateSample.rx != null && curr.rx >= lanRateSample.rx) ? (curr.rx - lanRateSample.rx) / dt : null,
				lanTxBps: (curr.tx != null && lanRateSample.tx != null && curr.tx >= lanRateSample.tx) ? (curr.tx - lanRateSample.tx) / dt : null
			};
			lanRateSample = curr;
		} else if (dt > 120) {
			curr.rates = { lanRxBps: null, lanTxBps: null };
			lanRateSample = curr;
		}
	} else if (!lanRateSample) {
		lanRateSample = curr;
	}
	return curr.rates;
}

function lanSummaryFromPorts(portList, rates) {
	var lanPorts = portList.filter(function(p) { return /^(eth|lan)[0-9]+$/.test(p.name); });
	var upPorts = lanPorts.filter(function(p) { return p.up; });
	var topLine = _('Disconnected');
	var subLine = _('No physical link');

	var fmtSpd = function(s) {
		if (!s) return null;
		return s >= 1000 ? (s / 1000).toFixed(s % 1000 ? 1 : 0) + 'G' : (s + 'M');
	};

	if (upPorts.length === 1) {
		var p = upPorts[0];
		topLine = p.name + ' ' + (fmtSpd(p.speed) || _('Link Up'));
	} else if (upPorts.length === 2) {
		topLine = upPorts.map(function(p) {
			return p.name + ' ' + (fmtSpd(p.speed) || _('Link Up'));
		}).join(' · ');
	} else if (upPorts.length > 2) {
		topLine = _('%d ports up').format(upPorts.length);
	}

	var rxR = rates && rates.lanRxBps != null ? formatRate(rates.lanRxBps) : null;
	var txR = rates && rates.lanTxBps != null ? formatRate(rates.lanTxBps) : null;
	if (rxR || txR) {
		subLine = '↑' + (rxR || '0 B/s') + ' ↓' + (txR || '0 B/s');
	} else if (upPorts.length) {
		subLine = upPorts.map(function(p) { return p.name + (p.role ? (' ' + p.role.split(' ')[0]) : ''); }).slice(0, 2).join(' · ');
	}

	var tip = lanPorts.map(function(p) {
		return p.name + ': ' + (p.up ? (fmtSpd(p.speed) || _('Link Up')) : _('Link Down')) +
			(p.role ? (' · ' + p.role) : '');
	}).join('\n');

	return {
		top: topLine,
		sub: subLine,
		tip: tip || null,
		upCount: upPorts.length
	};
}

function coreTooltip(c) {
	if (!c) return _('No core telemetry');
	return 'Core ' + c.id + ': ' + (c.en ? _('RUN') : _('HALT')) +
		' · PC=' + value(c.pc) + ' RET=' + value(c.ret) +
		' · thr=' + value(c.thr) + ' idle_nt=' + value(c.idle_nt) +
		' · stalls(ld/acc/st)=' + value(c.ld_stall) + '/' + value(c.acc_stall) + '/' + value(c.st_stall) +
		' · overrun=' + value(c.overrun);
}

function buildRunnerHeartPanel(rnr, fp, cores, coreMap) {
	var totalCores = 8;
	var onlineCores = 0;
	for (var i = 0; i < totalCores; i++) {
		if (coreMap[i] && coreMap[i].en)
			onlineCores++;
	}

	var hits = toNum(fp.hits) || 0;
	var freed = toNum(fp.freed) || 0;
	var miss = toNum(fp.miss) || 0;
	var nonip = toNum(fp.nonip) || 0;
	var txfull = toNum(fp.txfull) || 0;
	var zeroLeak = hits === freed;

	var c0 = coreMap[0] || { id: 0, en: fp.enabled ? 1 : 0, pc: fp.core0_pc, thr: 16 };
	var c0Running = !!(c0.en || fp.enabled);
	var c0Pc = c0.pc || fp.core0_pc || '0x0000';
	var c0Thr = c0.thr != null ? c0.thr : 16;
	var c0Overrun = toNum(c0.overrun) || 0;
	var hitRatioPct = c0Running
		? ((hits + miss) > 0 ? Math.min(100, Math.max(8, (hits / (hits + miss)) * 100)) : 12)
		: 0;
	var c0Tone = !c0Running ? '' : ((c0Overrun > 0 || !zeroLeak) ? 'is-warn' : 'is-online');
	var c0BarTone = !c0Running ? '' : ((c0Overrun > 0 || !zeroLeak) ? 'is-warn' : 'is-good');
	var c0Tip = coreTooltip(c0) +
		'\nfw=' + (fp.fw_source || 'rnr_natc_fastpath.bin') +
		' · hits=' + hits + ' freed=' + freed + ' miss=' + miss + ' nonip=' + nonip + ' txfull=' + txfull;

	var fwLabel = (fp.fw_source || 'rnr_natc_fastpath.bin') + ' (555W / 2220B)';

	var roleHints = {
		1: 'WAN/PON',
		2: 'WAN/PON',
		3: 'QoS/M2U',
		4: 'QoS/M2U',
		5: 'Tunnel/FXS',
		6: 'Tunnel/FXS',
		7: 'Tunnel/FXS'
	};

	var poolTiles = [];
	for (var cid = 1; cid <= 7; cid++) {
		var c = coreMap[cid] || { id: cid, en: 0 };
		var hasWarn = (toNum(c.overrun) || 0) > 0;
		var tileCls = 'tyf-xrdp-core-tile' + (hasWarn ? ' is-warn' : (c.en ? ' is-online' : ''));
		poolTiles.push(E('div', { class: tileCls, title: coreTooltip(c) }, [
			E('div', { class: 'tyf-xrdp-ctop' }, [
				E('span', {}, [ _('Core %d').format(cid) ]),
				E('span', { class: 'tyf-xrdp-cstate' }, [
					E('i', { class: 'tyf-core-dot', 'aria-hidden': 'true' }),
					c.en ? _('RUN') : _('IDLE')
				])
			]),
			E('div', { class: 'tyf-xrdp-cbot' }, [
				E('span', {}, [ '16T' ]),
				E('span', { class: 'tyf-xrdp-crole', title: roleHints[cid] }, [ roleHints[cid] ])
			])
		]));
	}
	poolTiles.push(E('div', {
		class: 'tyf-xrdp-core-tile is-summary',
		title: _('8× Runner GEN4 v41 @ 1.4 GHz · 16 HW threads/core = 128 threads')
	}, [
		E('div', { class: 'tyf-xrdp-ctop' }, [ '8C · 128T' ]),
		E('div', { class: 'tyf-xrdp-cbot' }, [ 'GEN4 v41' ])
	]));

	var heartTone = !rnr.driver_loaded ? '' : (onlineCores > 0 ? (zeroLeak ? 'is-good' : 'is-warn') : 'is-accent');
	var headerTitle = _('8-Core Runner GEN4 v41 Programmable Cluster (%d/8 Online · 1.4 GHz)').format(onlineCores);

	return E('div', { class: 'tyf-xrdp-heart ' + heartTone }, [
		E('div', { class: 'tyf-xrdp-heart-head' }, [
			E('div', { class: 'tyf-fe-rnr-title-wrap' }, [
				E('span', { class: 'tyf-xrdp-heart-title' }, [ headerTitle ]),
				E('span', { class: 'tyf-off-tag ' + (c0Running ? 'is-accent' : '') }, [ fwLabel ])
			]),
			E('a', { class: 'tyf-fe-rnr-link', href: L.url('admin/network/bcm6856_rnr') }, [ _('Manage Runner Offload') + ' →' ])
		]),
		E('div', { class: 'tyf-xrdp-heart-grid' }, [
			/* Left (~45%): Hero Active Core 0 Card */
			E('div', { class: 'tyf-xrdp-core0 ' + c0Tone, title: c0Tip }, [
				E('div', { class: 'tyf-fe-mod-top' }, [
					E('span', { class: 'tyf-fe-mod-name' }, [ _('Core 0 · NATC Fastpath Engine') ]),
					E('span', { class: 'tyf-core-status ' + c0Tone }, [
						E('i', { class: 'tyf-core-dot', 'aria-hidden': 'true' }),
						c0Running ? _('ONLINE') : _('HALTED')
					])
				]),
				E('div', { class: 'tyf-xrdp-core0-pc' }, [
					_('PC %s · Thr %s').format(c0Pc, value(c0Thr))
				]),
				E('div', { class: 'tyf-xrdp-pipe' }, [
					'L2/L3 Parse → NATC Lookup → Rewrite (MAC/IP/Port/TTL/CSUM) → BBH_TX + FP_FREE_RING'
				]),
				E('div', { class: 'tyf-fe-cap-bar' }, [
					E('span', { class: 'tyf-fe-cap-fill ' + c0BarTone, style: 'width:' + hitRatioPct.toFixed(1) + '%' })
				]),
				E('div', { class: 'tyf-xrdp-core0-stats' }, [
					_('Hits %s · Freed %s · Miss %s · Non-IP %s · TX-Full %s').format(
						fmtCompactNum(hits),
						fmtCompactNum(freed),
						fmtCompactNum(miss),
						fmtCompactNum(nonip),
						fmtCompactNum(txfull)
					)
				])
			]),

			/* Right (~55%): Cores 1-7 Programmable Pool */
			E('div', { class: 'tyf-xrdp-pool' }, [
				E('div', { class: 'tyf-fe-mod-top' }, [
					E('span', { class: 'tyf-fe-mod-name' }, [ _('Cores 1–7 Programmable Pool') ]),
					E('span', { class: 'tyf-fe-mod-tag' }, [ _('112 HW Threads') ])
				]),
				E('div', { class: 'tyf-xrdp-core-matrix' }, poolTiles),
				E('div', { class: 'tyf-xrdp-pool-note' }, [
					_('100% pure-source assembled microcode · 16 HW threads/core (128 total)')
				])
			])
		])
	]);
}

function buildCapabilitiesStrip(rnr, fp) {
	var features = Array.isArray(rnr.features) ? rnr.features : [];
	var shortNames = {
		'natc_l3': 'NATC L3 IPv4',
		'natc_l2b': 'L2B',
		'ipv6_offload': 'IPv6',
		'vlan_rewrite': 'VLAN',
		'pppoe_offload': 'PPPoE',
		'hw_counters': _('HW Counters')
	};
	var enabledCount = features.filter(function(f) { return !!f.enabled; }).length;
	var totalFeats = features.length || 6;

	var leftNodes = [
		E('span', { class: 'tyf-fe-mod-name' }, [ _('XRDP Capabilities & Board Peripherals') ])
	];
	if (features.length) {
		features.forEach(function(f) {
			leftNodes.push(E('span', {
				class: 'tyf-off-tag ' + (f.enabled ? 'is-accent' : ''),
				title: f.desc || f.name
			}, [ shortNames[f.id] || f.name ]));
		});
	} else {
		[ 'NATC L3 IPv4', 'L2B', 'IPv6', 'VLAN', 'PPPoE', _('HW Counters') ].forEach(function(lbl) {
			leftNodes.push(E('span', { class: 'tyf-off-tag' }, [ lbl ]));
		});
	}
	leftNodes.push(E('span', { class: 'tyf-off-tag is-ok' }, [ 'YT8821C 2.5G' ]));
	leftNodes.push(E('span', { class: 'tyf-off-tag is-ok' }, [ 'GN28L97B 10G AXPON' ]));
	var voicePresent = rnr.voice && rnr.voice.dt_present;
	leftNodes.push(E('span', { class: 'tyf-off-tag' + (voicePresent ? ' is-ok' : '') }, [ 'Si32192 FXS' ]));

	var hits = toNum(fp.hits) || 0;
	var freed = toNum(fp.freed) || 0;
	var zeroLeak = hits === freed;

	var rightNodes = [
		E('span', { class: 'tyf-off-tag ' + (zeroLeak ? 'is-ok' : 'is-warn') }, [
			zeroLeak ? _('SBPM Zero-Leak (Hits == Freed)') : _('SBPM Delta (%s / %s)').format(fmtCompactNum(hits), fmtCompactNum(freed))
		]),
		E('span', { class: 'tyf-off-stat' }, [ _('%d/%d Features Active').format(enabledCount, totalFeats) ])
	];

	return E('div', { class: 'tyf-fe-cap ' + (zeroLeak && enabledCount > 0 ? 'is-good' : (zeroLeak ? '' : 'is-warn')) }, [
		E('div', { class: 'tyf-fe-cap-left' }, leftNodes),
		E('div', { class: 'tyf-fe-cap-right' }, rightNodes)
	]);
}

function fmtProto(p) {
	if (p === 6 || p === '6') return 'TCP';
	if (p === 17 || p === '17') return 'UDP';
	if (p === 47 || p === '47') return 'GRE';
	return value(p);
}

function fmtNatRewrite(f) {
	var nf = (typeof f.nat_flags === 'string') ? parseInt(f.nat_flags, 16) : (f.nat_flags || 0);
	var parts = [];
	if (nf & 0x05) parts.push('SNAT ' + value(f.snat));
	if (nf & 0x0a) parts.push('DNAT ' + value(f.dnat));
	if (f.dmac && f.dmac !== '00:00:00:00:00:00') parts.push('dmac=' + f.dmac);
	if (f.vlan) parts.push('vlan+' + f.vlan);
	if (f.vpop) parts.push('vlan-');
	if (f.pppoe) parts.push('pppoe=' + f.pppoe);
	if (f.ttl_dec) parts.push('ttl-1');
	return parts.length ? parts.join(' ') : '—';
}

function matchFlowFilter(f, proto, query) {
	var pStr = fmtProto(f.proto).toLowerCase();
	var tup = String(f.tuple || '').toLowerCase();
	var isV6 = tup.indexOf('[') !== -1 || (tup.split(':').length > 3);

	if (proto === 'tcp' && pStr !== 'tcp') return false;
	if (proto === 'udp' && pStr !== 'udp') return false;
	if (proto === 'ipv6' && !isV6) return false;
	if (proto === 'ipv4' && isV6) return false;

	if (query) {
		var hay = (pStr + ' ' + tup + ' ' + fmtNatRewrite(f) + ' ' + String(f.egress_iface || '') + ' p' + String(f.port != null ? f.port : '')).toLowerCase();
		if (hay.indexOf(query) === -1)
			return false;
	}
	return true;
}

function buildFlowTableBody(allFlows) {
	var proto = rnrFlowUiState.proto || 'all';
	var query = String(rnrFlowUiState.filter || '').trim().toLowerCase();
	var filtered = allFlows.filter(function(f) { return matchFlowFilter(f, proto, query); });
	var pageSize = rnrFlowUiState.pageSize || 50;
	var totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
	var page = rnrFlowUiState.page || 1;
	if (page < 1) page = 1;
	if (page > totalPages) page = totalPages;
	rnrFlowUiState.page = page;

	if (!filtered.length) {
		return {
			count: 0,
			shownStart: 0,
			shownEnd: 0,
			total: allFlows.length,
			page: 1,
			totalPages: 1,
			node: note(
				allFlows.length
					? _('No NATC hardware flow entries match the current filter.')
					: _('The NATC hardware flow table is currently empty (0 active flows). Flows appear automatically once routed/NAT traffic is offloaded via TC_SETUP_FT.')
			)
		};
	}

	var start = (page - 1) * pageSize;
	var pageRows = filtered.slice(start, start + pageSize);

	return {
		count: filtered.length,
		shownStart: start + 1,
		shownEnd: start + pageRows.length,
		total: allFlows.length,
		page: page,
		totalPages: totalPages,
		node: E('div', { class: 'tyf-fe-table-wrap' }, [
			E('table', { class: 'tyf-fe-table' }, [
				E('thead', {}, [
					E('tr', {}, [
						E('th', {}, [ _('Proto') ]),
						E('th', {}, [ _('5-Tuple') ]),
						E('th', {}, [ _('NAT / Rewrite') ]),
						E('th', {}, [ _('Egress Port') ]),
						E('th', {}, [ _('DDR Idx') ]),
						E('th', {}, [ _('Hit Packets') ]),
						E('th', {}, [ _('Hit Bytes') ])
					])
				]),
				E('tbody', {}, pageRows.map(function(f) {
					var eg = f.egress_iface ? (f.egress_iface + ' (p' + f.port + ')') : ('port ' + value(f.port));
					return E('tr', {}, [
						E('td', {}, [ E('span', { class: 'tyf-off-tag is-accent' }, [ fmtProto(f.proto) ]) ]),
						E('td', { class: 'tyf-mono' }, [ value(f.tuple) ]),
						E('td', { class: 'tyf-mono' }, [ fmtNatRewrite(f) ]),
						E('td', {}, [ eg ]),
						E('td', { class: 'tyf-mono' }, [ value(f.idx) ]),
						E('td', {}, [ fmtInt(f.pkts) ]),
						E('td', {}, [ f.bytes != null ? formatBytes(f.bytes) : '—' ])
					]);
				}))
			])
		])
	};
}

function buildInteractiveFlowsInspector(initialFlows) {
	var currentFlows = Array.isArray(initialFlows) ? initialFlows : [];
	var searchTimer = null;

	var summaryEl = E('summary', {});
	var countEl = E('span', { class: 'tyf-flow-count' });
	var tableHost = E('div', {});
	var pagerHost = E('div', { class: 'tyf-flow-pager' });

	function updateSummary() {
		summaryEl.textContent = currentFlows.length
			? _('Inspect Hardware Flow Table (%d active entries)').format(currentFlows.length)
			: _('Inspect Hardware Flow Table (0 active flows)');
	}

	function redraw() {
		updateSummary();
		var res = buildFlowTableBody(currentFlows);
		if (rnrFlowUiState.loading) {
			countEl.textContent = _('Refreshing…');
		} else if (res.totalPages > 1) {
			countEl.textContent = _('Showing %d–%d of %d (%d total)').format(
				res.shownStart, res.shownEnd, res.count, res.total
			);
		} else {
			countEl.textContent = _('Showing %d of %d').format(res.count, res.total);
		}
		dom.content(tableHost, res.node);

		if (res.totalPages > 1) {
			pagerHost.hidden = false;
			dom.content(pagerHost, [
				E('button', {
					type: 'button',
					class: 'cbi-button',
					disabled: res.page <= 1 ? 'disabled' : null,
					click: function() {
						if (rnrFlowUiState.page > 1) {
							rnrFlowUiState.page--;
							redraw();
						}
					}
				}, [ _('← Prev') ]),
				E('span', { class: 'tyf-flow-count' }, [
					_('Page %d / %d').format(res.page, res.totalPages)
				]),
				E('button', {
					type: 'button',
					class: 'cbi-button',
					disabled: res.page >= res.totalPages ? 'disabled' : null,
					click: function() {
						if (rnrFlowUiState.page < res.totalPages) {
							rnrFlowUiState.page++;
							redraw();
						}
					}
				}, [ _('Next →') ])
			]);
		} else {
			pagerHost.hidden = true;
			dom.content(pagerHost, []);
		}
	}

	var protoOpts = [
		[ 'all', _('All Protocols') ],
		[ 'ipv4', 'IPv4' ],
		[ 'ipv6', 'IPv6' ],
		[ 'tcp', 'TCP' ],
		[ 'udp', 'UDP' ]
	];
	var protoSel = E('select', {
		class: 'tyf-flow-select',
		'data-tyf-focus': 'rnr-flow-proto',
		change: function(ev) {
			rnrFlowUiState.proto = ev.target.value || 'all';
			rnrFlowUiState.page = 1;
			redraw();
		}
	}, protoOpts.map(function(opt) {
		return E('option', { value: opt[0], selected: rnrFlowUiState.proto === opt[0] ? 'selected' : null }, [ opt[1] ]);
	}));

	var searchInput = E('input', {
		type: 'search',
		class: 'tyf-flow-search',
		'data-tyf-focus': 'rnr-flow-search',
		placeholder: _('Filter IP / port / iface…'),
		value: rnrFlowUiState.filter,
		input: function(ev) {
			var nextVal = ev.target.value || '';
			if (searchTimer)
				clearTimeout(searchTimer);
			searchTimer = setTimeout(function() {
				searchTimer = null;
				rnrFlowUiState.filter = nextVal;
				rnrFlowUiState.page = 1;
				redraw();
			}, 150);
		}
	});

	var refreshBtn = E('button', {
		type: 'button',
		class: 'cbi-button',
		click: ui.createHandlerFn(null, function() {
			rnrFlowUiState.loading = true;
			redraw();
			return callRnrFlows().then(function(res) {
				currentFlows = (res && Array.isArray(res.flows)) ? res.flows : [];
			}).catch(function() {}).finally(function() {
				rnrFlowUiState.loading = false;
				redraw();
			});
		})
	}, [ _('Refresh Flows') ]);

	var detailsEl = E('details', { class: 'tyf-fe-details', 'data-tyf-fold': 'rnr-flows' }, [
		summaryEl,
		E('div', { class: 'tyf-flow-toolbar' }, [
			E('div', { class: 'tyf-flow-controls' }, [ protoSel, searchInput ]),
			E('div', { class: 'tyf-flow-controls' }, [ countEl, refreshBtn ])
		]),
		tableHost,
		pagerHost
	]);

	detailsEl.addEventListener('toggle', function() {
		if (detailsEl.open)
			redraw();
	});

	updateSummary();
	redraw();

	detailsEl._updateFlows = function(nextFlows) {
		currentFlows = Array.isArray(nextFlows) ? nextFlows : [];
		updateSummary();
		if (detailsEl.open)
			redraw();
	};

	return detailsEl;
}

function buildRunnerOffloadParts(rnrStatus, rnrFlows, ponData, netDevs, fwFlags) {
	var rnr = rnrStatus || {};
	var natc = rnr.natc || {};
	var fp = rnr.fastpath || {};
	var ft = rnr.ft || { bound: false, bindings: 0, mask: '0x0', interfaces: [] };
	var ctrs0 = rnr.natc_ctrs_tbl0 || {};
	var sbpm = (rnr.sbpm && rnr.sbpm.parsed) || {};
	var qm = (rnr.qm && rnr.qm.parsed) || {};
	var fpm = (rnr.fpm && rnr.fpm.parsed) || {};
	var tcam = (rnr.tcam && rnr.tcam.parsed) || {};
	var cnpl = (rnr.cnpl && rnr.cnpl.parsed) || {};
	var cores = (rnr.runner && Array.isArray(rnr.runner.cores)) ? rnr.runner.cores : [];
	var coreMap = {};
	cores.forEach(function(c) { if (c && c.id != null) coreMap[c.id] = c; });

	var loaded = !!rnr.driver_loaded;
	var rnrEnabled = !!rnr.enabled;
	var fpEnabled = !!fp.enabled;
	var hwReady = loaded && rnrEnabled && (fpEnabled || !!natc.tables_ready);
	var swOn = !!(fwFlags && fwFlags.sw);
	var hwOn = !!(fwFlags && fwFlags.hw);

	var portList = collectPorts(netDevs, rnrStatus);
	var rates = sampleLanRates(portList);
	var lanInfo = lanSummaryFromPorts(portList, rates);
	var ponStateInfo = ponState(ponData, null);
	var lsr = getLaserState(ponData, null);
	var ponUp = ponStateInfo.tone === 'good';
	var ponProto = shortModeLabel(activeModeValue(ponData));

	var activeFlows = toNum(natc.active_flows) || 0;
	var maxFlows = 16384;
	var hits = toNum(fp.hits) || 0;
	var freed = toNum(fp.freed) || 0;
	var miss = toNum(fp.miss) || 0;
	var nonip = toNum(fp.nonip) || 0;
	var txfull = toNum(fp.txfull) || 0;
	var zeroLeak = hits === freed;

	var hasAct = activeFlows > 0 || hits > 0;
	var upSpeed = flowSpeedCls(rates.lanRxBps, hasAct, hwReady);
	var downSpeed = flowSpeedCls(rates.lanTxBps, hasAct, hwReady);
	var cpuCls = hwReady ? 'is-subtle' : 'is-active';
	var cpuMs = hwReady ? 3200 : 1650;
	var bindStyle = phaseStyle(hwReady ? 2100 : 0);

	/* Tier 1: DSPTCHR / BBH + SBPM / FPM */
	var boundCnt = toNum(ft.bindings) || 0;
	var boundIfs = (ft.interfaces && ft.interfaces.length) ? ft.interfaces.join(', ') : _('Not Bound');
	var dsptchrTip = [
		'DSPTCHR · BBH_RX/TX · DMA0/1 (16-VIQ Task Dispatch)',
		'BBH_RX_LAN: VIQ 0–5 (UNIMAC eth0 2.5G / eth1–3 1G) · DMA0',
		'BBH_RX_WAN: VIQ 6/13 (PON MAC) · DMA1',
		'TC_SETUP_FT bound: ' + boundCnt + ' (' + boundIfs + ', mask ' + value(ft.mask) + ')'
	].join('\n');

	var glBat = toNum(sbpm.gl_bat) || 2047;
	var glBac = toNum(sbpm.gl_bac);
	var glBacHex = glBac !== null ? ('0x' + (glBac >>> 0).toString(16)) : '—';
	var ug0Bac = toNum(sbpm.ug0_bac);
	var sbpmPct = (glBac !== null && glBat > 0) ? Math.min(100, Math.max(glBac > 0 ? 4 : 0, (glBac / glBat) * 100)) : 0;
	var sbpmHigh = sbpmPct >= 80;
	var fpmTok = toNum(fpm.pool1_tokens_avail);
	var sbpmTone = !loaded ? '' : ((sbpmHigh || !zeroLeak) ? 'is-warn' : 'is-good');
	var sbpmTip = [
		'SBPM (0x82d99000): BAC=' + (glBac !== null ? glBac : '—') + '/' + glBat + ' (' + fmtHex(sbpm.gl_bac, 8) + ') UG0=' + (ug0Bac !== null ? ug0Bac : '—') + ' ISR=' + fmtHex(sbpm.isr, 8),
		'FPM (0x82a00000): pool1_en=' + value(fpm.pool1_en) + ' tokens=' + fmtInt(fpmTok) + ' low_wtmk=' + fmtInt(fpm.low_wtmk) + ' ovrfl=' + value(fpm.ovrfl) + ' undrfl=' + value(fpm.undrfl),
		'FP_FREE_RING: hits=' + hits + ' freed=' + freed + ' (' + (zeroLeak ? 'Zero-Leak' : ('delta ' + (hits - freed))) + ')'
	].join('\n');

	/* Tier 3 Parallel BBUS Hardware Accelerators: NATC / TCAM / CNPL / QM */
	var flowPct = hwReady ? Math.min(100, Math.max(activeFlows > 0 ? 6 : 2, (activeFlows / maxFlows) * 100)) : 0;
	var natcErr = toNum(natc.errors) || 0;
	var natcTone = !loaded ? '' : (natcErr > 0 ? 'is-warn' : (hwReady ? 'is-good' : ''));
	var natcTip = [
		'NATC (0x82e50000): hw_en=' + value(natc.hw_en) + ' ddr_en=' + value(natc.ddr_en) + ' tables_ready=' + value(natc.tables_ready),
		'Flows: active=' + activeFlows + '/16384 added=' + fmtInt(natc.added || 0) + ' deleted=' + fmtInt(natc.deleted || 0) + ' errors=' + natcErr,
		'Cache tbl0: hit=' + fmtInt(ctrs0.cache_hit) + ' miss=' + fmtInt(ctrs0.cache_miss) + ' ddr_req=' + fmtInt(ctrs0.ddr_req) + ' evict=' + fmtInt(ctrs0.ddr_evict)
	].join('\n');

	var bankMask = toNum(tcam.bank_en);
	var tcamBanks = bankMask !== null ? popcount8(bankMask) : 0;
	var tcamPct = bankMask !== null ? Math.round((tcamBanks / 8) * 100) : 0;
	var tcamTone = tcamBanks > 0 ? 'is-accent' : '';
	var tcamTip = [
		'TCAM (0x82e00000): bank_en=' + fmtHex(tcam.bank_en, 2) + ' (' + tcamBanks + '/8 banks)',
		'256b hit/srch=' + fmtInt(tcam.hit_256) + '/' + fmtInt(tcam.srch_256),
		'512b hit/srch=' + fmtInt(tcam.hit_512) + '/' + fmtInt(tcam.srch_512)
	].join('\n');

	var cnplErr = toNum(cnpl.pl_up_err) || 0;
	var cnplArbNum = toNum(cnpl.arb_prm);
	var cnplArbStr = cnplArbNum !== null ? ('0x' + (cnplArbNum >>> 0).toString(16)) : fmtHex(cnpl.arb_prm, 2);
	var cnplTone = !loaded ? '' : (cnplErr > 0 ? 'is-warn' : 'is-accent');
	var cnplPct = !loaded ? 0 : (cnplErr > 0 ? 100 : 100);
	var cnplTip = [
		'CNPL (0x82e48000): arb_prm=' + fmtHex(cnpl.arb_prm, 8) + ' sw_stat=' + fmtHex(cnpl.sw_stat, 8),
		'PM tot_cyc=' + fmtInt(cnpl.pm_tot_cyc) + ' gnt_cyc=' + fmtInt(cnpl.pm_gnt_cyc) + ' pl_up_err=' + cnplErr
	].join('\n');

	var wredDrops = toNum(qm.wred_drops) || 0;
	var fpmDrops = toNum(qm.fpm_congest_drops) || 0;
	var qmCtrlNum = toNum(qm.enable_ctrl);
	var qmCtrlStr = qmCtrlNum !== null ? ('0x' + (qmCtrlNum >>> 0).toString(16)) : fmtHex(qm.enable_ctrl, 2);
	var qmTone = !loaded ? '' : ((wredDrops > 0 || fpmDrops > 0) ? 'is-warn' : 'is-good');
	var qmPct = !loaded ? 0 : ((wredDrops > 0 || fpmDrops > 0) ? 85 : (qmCtrlNum ? 100 : 20));
	var qmTip = [
		'QM (0x82100000): enable_ctrl=' + fmtHex(qm.enable_ctrl, 8) + ' dqm_full=' + value(qm.dqm_full) + ' dqm_not_empty=' + value(qm.dqm_not_empty),
		'LVL1 pkts=' + fmtInt(qm.good_lvl1_pkts) + ' bytes=' + formatBytes(qm.good_lvl1_bytes),
		'wred_drops=' + wredDrops + ' fpm_congest_drops=' + fpmDrops
	].join('\n');

	var upRateStr = rates.lanRxBps != null ? formatRate(rates.lanRxBps) : null;
	var downRateStr = rates.lanTxBps != null ? formatRate(rates.lanTxBps) : null;
	var leftUpLbl = upRateStr ? ('↑ ' + upRateStr) : (activeFlows > 0 ? _('↑ %d flows').format(activeFlows) : _('↑ Upstream'));
	var leftDownLbl = downRateStr ? ('← ' + downRateStr) : '← LAN';
	var rightDownLbl = hits > 0 ? _('↓ %s hits').format(fmtCompactNum(hits)) : _('↓ Downstream');

	var socTone = !loaded ? 'is-muted' : (hwReady ? (zeroLeak ? 'is-good' : 'is-warn') : 'is-muted');
	var chipText = !loaded ? _('Unavailable') : (hwReady ? _('CPU Bypass') : _('Bypassed'));
	var chipTone = hwReady ? (zeroLeak ? 'is-good' : 'is-warn') : '';

	var ponSub = !ponData ? _('Status Unavailable') :
		(ponUp ? _('PON Activated') :
			(ponStateInfo.los === true ? _('RX LOS · Laser OFF') :
				(lsr.emitting ? _('Laser TX Active') : _('Standby · Laser OFF'))));

	var rnrHeart = buildRunnerHeartPanel(rnr, fp, cores, coreMap);
	var capStrip = buildCapabilitiesStrip(rnr, fp);
	var bbusPair = function() {
		return E('div', { class: 'tyf-fe-vpair' }, [
			verticalConduit('is-ttb', 'is-up', upSpeed, 'is-short'),
			verticalConduit('is-btt', 'is-down', downSpeed, 'is-short')
		]);
	};

	var diagram = E('div', { class: 'tyf-fe-visual' }, [
		E('div', { class: 'tyf-fe-scroll' }, [
			E('div', { class: 'tyf-fe-board' }, [
				/* 1. Top CPU Control Plane Bridge */
				E('div', { class: 'tyf-fe-top-row' }, [
					cpuBridgeSvg(cpuCls, cpuMs),
					E('span', { class: 'tyf-fe-cpu-anchor is-rx ' + cpuCls, 'aria-hidden': 'true' }),
					E('span', { class: 'tyf-fe-cpu-tip is-up ' + cpuCls, 'aria-hidden': 'true' }),
					E('span', { class: 'tyf-fe-cpu-tip is-down ' + cpuCls, 'aria-hidden': 'true' }),
					E('div', { class: 'tyf-fe-cpu-pill ' + (hwReady ? '' : 'is-active') }, [
						E('span', { class: 'tyf-fe-cpu-name' }, [ _('CPU · Brahma-B53 ×2 (1.5 GHz) · Linux Netfilter / Control Plane') ]),
						E('span', { class: 'tyf-fe-cpu-desc' }, [
							hwReady
								? _('First-packet learning & TC_SETUP_FT flow programming · Slow-path control frames')
								: (swOn ? _('Software flowtable / CPU forwarding') : _('Standard kernel forwarding (via CPU)'))
						])
					]),
					E('div', { class: 'tyf-fe-top-links' }, [
						E('span', { class: 'tyf-fe-top-tag' }, [ '↑ ' + (hwReady ? _('BBH_RX → CPU_RX Slow-path RX') : _('CPU RX')) ]),
						E('div', { class: 'tyf-fe-bind ' + (hwReady ? 'is-active' : 'is-muted') }, [
							E('span', { class: 'tyf-fe-bind-wrap' }, [
								E('span', { class: 'tyf-fe-bind-line' }, [
									hwReady ? E('span', { class: 'tyf-fe-bind-dot', style: bindStyle }) : null
								]),
								E('span', { class: 'tyf-fe-bind-arrow' })
							]),
							E('span', { class: 'tyf-fe-bind-txt' }, [
								hwReady ? _('TC_SETUP_FT → NATC + Runner IMEM') : _('HW Offload Off')
							])
						]),
						E('span', { class: 'tyf-fe-top-tag' }, [ '↓ ' + (hwReady ? _('CPU_TX → BBH_TX Slow-path TX') : _('CPU TX')) ])
					])
				]),

				/* 2. Main 5-Column Architecture Row */
				E('div', { class: 'tyf-fe-arch-grid' }, [
					/* Left Endpoint: LAN UNIMAC */
					E('div', { class: 'tyf-fe-endpoint ' + (lanInfo.upCount ? 'is-up' : ''), title: lanInfo.tip }, [
						E('div', { class: 'tyf-fe-node-head' }, [ E('i', { class: 'tyf-fe-ndot' }), E('span', {}, [ _('LAN · UNIMAC P0/1/2/5') ]) ]),
						E('div', { class: 'tyf-fe-node-val', title: lanInfo.top }, [ lanInfo.top ]),
						E('div', { class: 'tyf-fe-node-sub', title: lanInfo.sub }, [ lanInfo.sub ]),
						E('div', { class: 'tyf-fe-node-meta' }, [ 'DMA0 · BBH_LAN' ])
					]),

					/* Left Conduits */
					E('div', { class: 'tyf-fe-conduit' }, [
						conduitTrack('is-up is-ltr', upSpeed, leftUpLbl),
						conduitTrack('is-down is-rtl', downSpeed, leftDownLbl)
					]),

					/* Center BCM68560_B1 XRDP Silicon Frame (True 3-Tier Broadcom XRDP Topology) */
					E('div', { class: 'tyf-fe-soc ' + socTone }, [
						E('div', { class: 'tyf-fe-soc-head' }, [
							E('span', { class: 'tyf-fe-soc-title' }, [ 'Broadcom BCM68560_B1 XRDP' ]),
							E('span', { class: 'tyf-fe-core-chip ' + chipTone }, [ chipText ])
						]),

						/* Tier 1: Ingress/Egress Dispatch & Zero-Copy Packet Memory */
						E('div', { class: 'tyf-xrdp-tier1' }, [
							/* Tier 1 Left: DSPTCHR / BBH_RX/TX / DMA0/1 */
							E('div', { class: 'tyf-xrdp-card ' + (hwReady ? 'is-accent' : ''), title: dsptchrTip }, [
								E('div', { class: 'tyf-fe-mod-top' }, [
									E('span', { class: 'tyf-fe-mod-name' }, [ 'DSPTCHR · BBH_RX/TX · DMA0/1' ]),
									E('span', { class: 'tyf-fe-mod-tag' }, [ _('16-VIQ Task Dispatch') ])
								]),
								E('div', { class: 'tyf-fe-mod-sub' }, [
									_('BBH_RX_LAN (VIQ 0–5) · BBH_RX_WAN (VIQ 6/13) → Runner Thread Wakeup · BBH_TX Egress')
								]),
								E('div', { class: 'tyf-xrdp-sbpm-foot' }, [
									E('span', {}, [ _('Bound %d ports (%s)').format(boundCnt, boundIfs) ]),
									E('span', { class: 'tyf-off-tag ' + (boundCnt > 0 ? 'is-accent' : '') }, [ 'DMA0 · DMA1' ])
								])
							]),

							/* Tier 1 Right: SBPM + FPM Zero-Copy Pool */
							E('div', { class: 'tyf-xrdp-card ' + sbpmTone, title: sbpmTip }, [
								E('div', { class: 'tyf-fe-mod-top' }, [
									E('span', { class: 'tyf-fe-mod-name' }, [ _('SBPM + FPM Zero-Copy Pool') ]),
									E('span', { class: 'tyf-fe-mod-tag' }, [ _('2 MiB PSRAM + DDR') ])
								]),
								E('div', { class: 'tyf-fe-mod-meta-line' }, [
									_('SBPM BAC %s / %s (%s)').format(glBac !== null ? glBac : '—', glBat, glBacHex)
								]),
								E('div', { class: 'tyf-fe-cap-bar' }, [
									E('span', { class: 'tyf-fe-cap-fill ' + sbpmTone, style: 'width:' + sbpmPct.toFixed(1) + '%' })
								]),
								E('div', { class: 'tyf-xrdp-sbpm-foot' }, [
									E('span', {}, [
										_('UG0 %s · FPM %s tok').format(ug0Bac !== null ? ug0Bac : '—', fpmTok !== null ? fmtCompactNum(fpmTok) : '—')
									]),
									E('span', { class: 'tyf-off-tag ' + (zeroLeak ? 'is-ok' : 'is-warn') }, [
										zeroLeak ? _('FP_FREE_RING Zero-Leak') : _('FP_FREE_RING Delta %d').format(hits - freed)
									])
								])
							])
						]),

						/* Tier 1 <-> Tier 2 Vertical Conduit Pair */
						E('div', { class: 'tyf-xrdp-t1-links' }, [
							E('div', { class: 'tyf-fe-vpair' }, [
								verticalConduit('is-ttb', 'is-up', upSpeed),
								verticalConduit('is-btt', 'is-down', downSpeed),
								E('span', { class: 'tyf-fe-vlabel' }, [ _('PD Dispatch ↓') ])
							]),
							E('div', { class: 'tyf-fe-vpair' }, [
								verticalConduit('is-ttb', 'is-up', upSpeed),
								verticalConduit('is-btt', 'is-down', downSpeed),
								E('span', { class: 'tyf-fe-vlabel' }, [ _('Zero-Copy PSRAM R/W & Free ↑↓') ])
							])
						]),

						/* Tier 2: THE HEART OF XRDP — 8-Core Runner GEN4 v41 Programmable Cluster */
						rnrHeart,

						/* Vertical BBUS Accelerator Links (Tier 2 <-> Tier 3) */
						E('div', { class: 'tyf-xrdp-bbus' }, [
							E('div', { class: 'tyf-xrdp-bbus-bar' }, [
								_('XRDP BBUS Hardware Accelerator Bus (Runner-Invoked Lookups, Counters & Queue Enqueue)')
							]),
							E('div', { class: 'tyf-xrdp-bbus-links' }, [
								bbusPair(),
								bbusPair(),
								bbusPair(),
								bbusPair()
							])
						]),

						/* Tier 3: 4 Parallel XRDP Hardware Accelerators (Invoked in Parallel by Runner over BBUS) */
						E('div', { class: 'tyf-xrdp-accel-grid' }, [
							/* Card 1: NATC */
							E('div', { class: 'tyf-xrdp-accel ' + natcTone, title: natcTip }, [
								E('div', { class: 'tyf-fe-mod-top' }, [
									E('span', { class: 'tyf-fe-mod-name' }, [ 'NATC' ]),
									E('span', { class: 'tyf-fe-mod-tag' }, [ _('16K Hash + 1K Cache') ])
								]),
								E('div', { class: 'tyf-xrdp-addr' }, [ '0x82e50000' ]),
								E('div', { class: 'tyf-fe-mod-sub' }, [ _('4×4096 DDR Tables · L3/L2B/IPv6/NAT') ]),
								E('div', { class: 'tyf-fe-cap-bar' }, [
									E('span', { class: 'tyf-fe-cap-fill ' + (hwReady ? 'is-good' : ''), style: 'width:' + flowPct.toFixed(1) + '%' })
								]),
								E('div', { class: 'tyf-fe-mod-meta' }, [
									E('span', { class: 'tyf-fe-mod-meta-line' }, [
										_('Active %s · +%s / -%s · Err %s').format(
											fmtCompactNum(activeFlows),
											fmtCompactNum(natc.added || 0),
											fmtCompactNum(natc.deleted || 0),
											natcErr
										)
									])
								])
							]),

							/* Card 2: TCAM */
							E('div', { class: 'tyf-xrdp-accel ' + tcamTone, title: tcamTip }, [
								E('div', { class: 'tyf-fe-mod-top' }, [
									E('span', { class: 'tyf-fe-mod-name' }, [ 'TCAM' ]),
									E('span', { class: 'tyf-fe-mod-tag' }, [ _('8-Bank Key') ])
								]),
								E('div', { class: 'tyf-xrdp-addr' }, [ '0x82e00000' ]),
								E('div', { class: 'tyf-fe-mod-sub' }, [ _('256/512-bit L2/VLAN/PPPoE Classify') ]),
								E('div', { class: 'tyf-fe-cap-bar' }, [
									E('span', { class: 'tyf-fe-cap-fill ' + tcamTone, style: 'width:' + tcamPct + '%' })
								]),
								E('div', { class: 'tyf-fe-mod-meta' }, [
									E('span', { class: 'tyf-fe-mod-meta-line' }, [
										_('%d/8 Banks (%s)').format(tcamBanks, fmtHex(tcam.bank_en, 2))
									]),
									E('span', { class: 'tyf-fe-mod-meta-line' }, [
										_('256b %s/%s · 512b %s/%s').format(
											fmtCompactNum(tcam.hit_256),
											fmtCompactNum(tcam.srch_256),
											fmtCompactNum(tcam.hit_512),
											fmtCompactNum(tcam.srch_512)
										)
									])
								])
							]),

							/* Card 3: CNPL */
							E('div', { class: 'tyf-xrdp-accel ' + cnplTone, title: cnplTip }, [
								E('div', { class: 'tyf-fe-mod-top' }, [
									E('span', { class: 'tyf-fe-mod-name' }, [ 'CNPL' ]),
									E('span', { class: 'tyf-fe-mod-tag' }, [ _('28b/36b Cnt') ])
								]),
								E('div', { class: 'tyf-xrdp-addr' }, [ '0x82e48000' ]),
								E('div', { class: 'tyf-fe-mod-sub' }, [ _('HW Flow Counters & Dual-Bucket Policers') ]),
								E('div', { class: 'tyf-fe-cap-bar' }, [
									E('span', { class: 'tyf-fe-cap-fill ' + cnplTone, style: 'width:' + cnplPct + '%' })
								]),
								E('div', { class: 'tyf-fe-mod-meta' }, [
									E('span', { class: 'tyf-fe-mod-meta-line' }, [
										_('Arb %s · Cyc %s · Err %s').format(cnplArbStr, fmtCompactNum(cnpl.pm_tot_cyc), cnplErr)
									])
								])
							]),

							/* Card 4: QM */
							E('div', { class: 'tyf-xrdp-accel ' + qmTone, title: qmTip }, [
								E('div', { class: 'tyf-fe-mod-top' }, [
									E('span', { class: 'tyf-fe-mod-name' }, [ 'QM' ]),
									E('span', { class: 'tyf-fe-mod-tag' }, [ _('288 Queues') ])
								]),
								E('div', { class: 'tyf-xrdp-addr' }, [ '0x82100000' ]),
								E('div', { class: 'tyf-fe-mod-sub' }, [ _('LAN + 40 T-CONT WAN Shaper / WRED') ]),
								E('div', { class: 'tyf-fe-cap-bar' }, [
									E('span', { class: 'tyf-fe-cap-fill ' + qmTone, style: 'width:' + qmPct + '%' })
								]),
								E('div', { class: 'tyf-fe-mod-meta' }, [
									E('span', { class: 'tyf-fe-mod-meta-line' }, [
										_('Ctrl %s · WRED Drop %s').format(qmCtrlStr, wredDrops)
									])
								])
							])
						]),

						/* Bottom Strip: XRDP Capabilities & Board Peripherals */
						capStrip
					]),

					/* Right Conduits */
					E('div', { class: 'tyf-fe-conduit' }, [
						conduitTrack('is-up is-ltr', upSpeed, 'PON →'),
						conduitTrack('is-down is-rtl', downSpeed, rightDownLbl)
					]),

					/* Right Endpoint: PON BBH_WAN */
					E('div', { class: 'tyf-fe-endpoint ' + (ponUp ? 'is-up' : '') }, [
						E('div', { class: 'tyf-fe-node-head' }, [ E('i', { class: 'tyf-fe-ndot' }), E('span', {}, [ _('PON · BBH_WAN') ]) ]),
						E('div', { class: 'tyf-fe-node-val', title: ponProto }, [ ponProto ]),
						E('div', { class: 'tyf-fe-node-sub', title: ponSub }, [ ponSub ]),
						E('div', { class: 'tyf-fe-node-meta' }, [ 'VIQ 6/13 · DMA1' ])
					])
				])
			])
		]),
		E('div', { class: 'tyf-fe-legend' }, [
			E('span', { class: 'tyf-fe-leg-item' }, [ E('i', { class: 'tyf-fe-swatch is-up' }), _('Upstream: LAN (UNIMAC) → BBH_RX/DSPTCHR → Runner Core 0 (↔ NATC/TCAM/CNPL) → QM/BBH_TX → PON') ]),
			E('span', { class: 'tyf-fe-leg-item' }, [ E('i', { class: 'tyf-fe-swatch is-down' }), _('Downstream: PON (BBH_RX_WAN) → DSPTCHR (VIQ 6/13) → Runner (↔ NATC/SBPM) → UNIMAC → LAN') ]),
			E('span', { class: 'tyf-fe-leg-item' }, [ E('i', { class: 'tyf-fe-swatch is-cpu' }), _('CPU (Brahma-B53 ×2): TC_SETUP_FT → NATC/Runner IMEM · Slow-path RX/TX') ]),
			E('span', { class: 'tyf-fe-leg-item' }, [ E('i', { class: 'tyf-fe-swatch is-rnr' }), _('XRDP BBUS: Parallel HW Accelerators (NATC / TCAM / CNPL / QM) invoked by Runner') ])
		])
	]);

	/* 3. Detailed tyf-facts Summary Rows Below Diagram */
	var features = Array.isArray(rnr.features) ? rnr.features : [];
	var enFeatCnt = features.filter(function(f) { return !!f.enabled; }).length;
	var totFeatCnt = features.length || 6;
	var onlineCores = 0;
	for (var ci = 0; ci < 8; ci++) {
		if (coreMap[ci] && coreMap[ci].en) onlineCores++;
	}
	var c0Pc = (coreMap[0] && coreMap[0].pc) || fp.core0_pc || '—';

	var badgeText = !loaded ? _('Unavailable') :
		(hwReady ? (fpEnabled ? _('NATC Fastpath') : _('NATC Ready')) : _('Disabled'));
	var badgeTone = !loaded ? 'muted' : (hwReady ? (zeroLeak ? 'good' : 'warn') : 'muted');

	var factItems = [
		[ _('Offload Mode'), (swOn ? _('SW On') : _('SW Off')) + ' · ' + (hwOn ? _('HW On') : _('HW Off')) +
			' · ' + (hwReady ? _('NATC Fastpath') : (loaded ? _('Disabled') : _('Unavailable'))) +
			(fp.fw_source ? (' (' + fp.fw_source + ')') : '') +
			' · ' + _('%d/%d Features').format(enFeatCnt, totFeatCnt) ],
		[ _('8-Core Runner GEN4'), E('span', {}, [
			_('%d/8 Online · Core 0 PC %s · Hits %s / Freed %s (%s) · Miss %s · Non-IP %s · TX-Full %s').format(
				onlineCores,
				c0Pc,
				fmtInt(hits),
				fmtInt(freed),
				zeroLeak ? _('Zero-Leak') : _('Delta %d').format(hits - freed),
				fmtInt(miss),
				fmtInt(nonip),
				fmtInt(txfull)
			),
			' · ',
			E('a', { href: L.url('admin/network/bcm6856_rnr') }, [ _('Manage Runner Offload') ])
		]) ],
		[ _('NATC Flow Engine'), _('Active %s / 16,384 · Added +%s / Deleted -%s / Err %s · Bound %d ports (%s)').format(
			fmtInt(activeFlows),
			fmtInt(natc.added || 0),
			fmtInt(natc.deleted || 0),
			fmtInt(natc.errors || 0),
			toNum(ft.bindings) || 0,
			boundIfs
		) ],
		[ _('Up / Down Rates'), '↑ ' + (upRateStr ? (upRateStr + ' LAN RX') : _('Sampling…')) +
			'  |  ↓ ' + (downRateStr ? (downRateStr + ' LAN TX') : _('Sampling…')) ],
		[ _('Hardware Subsystems (SBPM / QM / FPM / TCAM / CNPL)'),
			_('SBPM BAC %s/%s (2 MiB PSRAM) · QM WRED %s · FPM %s tok · TCAM %d/8 Banks (%s) · CNPL %s err').format(
				glBac !== null ? glBac : '—',
				glBat,
				wredDrops,
				fpmTok !== null ? fmtInt(fpmTok) : '—',
				tcamBanks,
				fmtHex(tcam.bank_en, 2),
				cnplErr
			) ]
	];

	var flowList = (rnrFlows && Array.isArray(rnrFlows.flows)) ? rnrFlows.flows : (rnr.flows_parsed || []);

	return {
		badge: badge(badgeText, badgeTone),
		diagram: diagram,
		facts: rows(factItems),
		flows: flowList
	};
}

function createRunnerOffloadCard(rnrStatus, rnrFlows, ponData, netDevs, fwFlags) {
	var parts = buildRunnerOffloadParts(rnrStatus, rnrFlows, ponData, netDevs, fwFlags);
	var badgeSlot = E('span', {}, [ parts.badge ]);
	var diagramSlot = E('div', {}, [ parts.diagram ]);
	var factsSlot = E('div', {}, [ parts.facts ]);
	var flowsInspector = buildInteractiveFlowsInspector(parts.flows);

	var el = E('section', { class: 'tyf-card' }, [
		E('div', { class: 'tyf-card-head' }, [
			E('h3', {}, [ _('Hardware Acceleration & Offload') ]),
			badgeSlot
		]),
		diagramSlot,
		factsSlot,
		flowsInspector
	]);

	return {
		el: el,
		update: function(nextRnr, nextFlows, nextPon, nextNetDevs, nextFw) {
			var next = buildRunnerOffloadParts(nextRnr, nextFlows, nextPon, nextNetDevs, nextFw);
			dom.content(badgeSlot, next.badge);
			dom.content(diagramSlot, next.diagram);
			dom.content(factsSlot, next.facts);
			if (typeof flowsInspector._updateFlows === 'function')
				flowsInspector._updateFlows(next.flows);
		}
	};
}

function runnerOffloadCard(rnrStatus, rnrFlows, ponData, netDevs, fwFlags) {
	return createRunnerOffloadCard(rnrStatus, rnrFlows, ponData, netDevs, fwFlags).el;
}

/* ===== Service Networks & Physical Ports Grids ===== */
function networksGrid(interfacesList) {
	if (interfacesList == null)
		return note(_('Failed to read network status; historical data is not shown as live state.'));
	var nets = (Array.isArray(interfacesList) ? interfacesList : []).filter(function(net) {
		return net && net.interface !== 'loopback';
	});
	if (!nets.length)
		return note(_('No service network interfaces configured.'));

	return grid(nets.map(function(net) {
		var addrs = function(key) {
			return (net[key] || []).map(function(a) { return a.address + '/' + a.mask; });
		};
		var ipv4 = addrs('ipv4-address');
		var ipv6 = addrs('ipv6-address');
		(net['ipv6-prefix-assignment'] || []).forEach(function(pfx) {
			var loc = pfx && pfx['local-address'];
			if (loc)
				ipv6.push(loc.address + '/' + loc.mask);
		});
		var dev = net.l3_device || net.device;
		return card(net.interface, badge(net.up ? _('Interface Up') : _('Disconnected'), net.up ? 'good' : 'muted'), rows([
			[ _('Protocol / Device'), (net.proto || '—') + ' / ' + value(dev) ],
			[ 'IPv4', ipv4.length ? ipv4.join(' · ') : '—' ],
			[ 'IPv6', ipv6.length ? Array.from(new Set(ipv6)).join(' · ') : '—' ]
		]));
	}));
}

function portsGrid(netDevs, rnrStatus) {
	var list = collectPorts(netDevs, rnrStatus);
	if (!list.length)
		return note(_('No physical network ports reported.'));
	return grid(list.map(function(p) {
		var title = p.role ? (p.name + ' (' + p.role + ')') : p.name;
		var stBadge = badge(!p.present ? _('Not Present') : (p.up ? _('Connected') : _('Disconnected')), p.up ? 'good' : 'muted');
		return card(title, stBadge, rows([
			[ _('Speed'), p.up && p.speed ? (p.speed + ' Mbps') : '—' ],
			[ 'MTU', value(p.mtu) ],
			[ _('RX / TX'), formatBytes(p.rx_bytes) + ' / ' + formatBytes(p.tx_bytes) ],
			[ _('Dropped RX / TX'), value(p.rx_dropped) + ' / ' + value(p.tx_dropped) ]
		]));
	}));
}

/* ===== Selftest Normalizer (Aligned with pon.uc + bcm6856-omcid) ===== */
function normalizeSelftestChecks(res) {
	if (!res || typeof res !== 'object')
		return [];
	if (Array.isArray(res.checks) && res.checks.length)
		return res.checks;

	var list = [];

	if (res.kernel) {
		var k = res.kernel;
		var kOut = String(k.output || '');
		var lines = kOut.split(/[\r\n]+/).map(function(l) { return l.trim(); }).filter(Boolean);
		var parsedSub = false;
		if (k.available && lines.length > 1) {
			lines.forEach(function(line) {
				var m = line.match(/^([^:=]+)[:=]\s*(PASS|FAIL|SKIP|WARN)\b(.*)$/i);
				if (m) {
					parsedSub = true;
					list.push({
						name: m[1].trim(),
						category: 'kernel',
						status: m[2].toLowerCase(),
						detail: m[3].trim() || m[2].toUpperCase()
					});
				}
			});
		}
		if (!parsedSub) {
			list.push({
				name: _('Kernel PON Driver Self-Test'),
				category: 'kernel',
				status: k.skipped ? 'skip' : (k.passed ? 'pass' : 'fail'),
				detail: kOut || (k.skipped ? _('Kernel sysfs selftest unavailable') : (k.passed ? 'PASS' : 'FAIL'))
			});
		}
	}

	if (res.omci) {
		var om = res.omci;
		if (om.mock_olt && typeof om.mock_olt === 'object') {
			var mo = om.mock_olt;
			list.push({
				name: _('OMCI MIB Reset (ME 2)'),
				category: 'omci',
				status: mo.mib_reset ? 'pass' : 'fail',
				detail: 'mib_data_sync=' + textVal(mo.mib_data_sync, '0')
			});
			list.push({
				name: _('OMCI Get ONU-G (ME 256)'),
				category: 'omci',
				status: mo.get_onu_g ? 'pass' : 'fail',
				detail: 'me_count=' + textVal(mo.me_count, '0')
			});
			list.push({
				name: _('OMCI Get ONU2-G (ME 257)'),
				category: 'omci',
				status: mo.get_onu2_g ? 'pass' : 'fail',
				detail: 'T-CONT/GEM capability verified'
			});
			list.push({
				name: _('OMCI MIB Upload + Next'),
				category: 'omci',
				status: mo.mib_upload ? 'pass' : 'fail',
				detail: _('Uploaded %s ME records').format(textVal(mo.mib_upload_records, '0'))
			});
			list.push({
				name: _('OMCI Create/Get GEM CTP (ME 268)'),
				category: 'omci',
				status: mo.create_gem_ctp ? 'pass' : 'fail',
				detail: 'gem_count=' + textVal(mo.gem_count, '0')
			});
			list.push({
				name: _('OMCI CTC LOID Auth (ME 65300)'),
				category: 'omci',
				status: mo.set_ctc_loid ? 'pass' : 'fail',
				detail: 'loid_auth_state=' + textVal(mo.loid_auth_state)
			});
			list.push({
				name: _('OMCI Corrupted CRC32 Reject'),
				category: 'omci',
				status: mo.crc32_reject ? 'pass' : 'fail',
				detail: mo.crc32_reject ? _('Bad CRC32 frame dropped') : _('Bad CRC32 frame not rejected')
			});
		} else {
			list.push({
				name: _('OMCI Stack Self-Test'),
				category: 'omci',
				status: !om.available ? 'skip' : (om.passed ? 'pass' : 'fail'),
				detail: textVal(om.error || om.raw, om.passed ? 'PASS' : 'FAIL')
			});
		}

		if (om.crypto && typeof om.crypto === 'object') {
			list.push({
				name: _('Pure-C Crypto Vectors (AES-CMAC / HMAC-SHA-256 / MD5 / CRC32)'),
				category: 'crypto',
				status: om.crypto.passed ? 'pass' : 'fail',
				detail: textVal(om.crypto.detail || om.crypto.reason, om.crypto.passed ? 'PASS' : 'FAIL')
			});
		}

		if (om.extended_omci && typeof om.extended_omci === 'object') {
			list.push({
				name: _('Extended OMCI (0x0B) Framing & Get/GetNext Suite'),
				category: 'omci',
				status: om.extended_omci.passed ? 'pass' : 'fail',
				detail: textVal(om.extended_omci.detail || om.extended_omci.reason, om.extended_omci.passed ? 'PASS' : 'FAIL')
			});
		}

		if (om.me332_security && typeof om.me332_security === 'object') {
			list.push({
				name: _('OMCI ME 332 Enhanced Security (ITU-16 / ZTE-17 / Dual-Algo)'),
				category: 'omci',
				status: om.me332_security.passed ? 'pass' : 'fail',
				detail: textVal(om.me332_security.detail || om.me332_security.reason, om.me332_security.passed ? 'PASS' : 'FAIL')
			});
		}

		if (om.epon_oam && typeof om.epon_oam === 'object') {
			list.push({
				name: _('EPON IEEE 802.3ah / CTC 3.0 / Huawei 0xE7 OAM Suite'),
				category: 'oam',
				status: om.epon_oam.passed ? 'pass' : 'fail',
				detail: textVal(om.epon_oam.detail || om.epon_oam.reason, om.epon_oam.passed ? 'PASS' : 'FAIL')
			});
		}

		if (om.kernel_loopback && typeof om.kernel_loopback === 'object') {
			var lb = om.kernel_loopback;
			list.push({
				name: _('Kernel /dev/bcm6856_omci Loopback'),
				category: 'omci',
				status: lb.skipped ? 'skip' : (lb.passed ? 'pass' : 'fail'),
				detail: textVal(lb.reason, lb.passed ? 'ok' : '—')
			});
		}

		if (om.oam_loopback && typeof om.oam_loopback === 'object') {
			var olb = om.oam_loopback;
			list.push({
				name: _('Kernel /dev/bcm6856_oam Loopback'),
				category: 'oam',
				status: olb.skipped ? 'skip' : (olb.passed ? 'pass' : 'fail'),
				detail: textVal(olb.reason, olb.passed ? 'ok' : '—')
			});
		}
	}

	if (res.eye_safety) {
		var es = res.eye_safety;
		list.push({
			name: _('Eye-Safety Confirmation Interlock'),
			category: 'safety',
			status: es.unconfirmed_rejected ? 'pass' : 'fail',
			detail: es.unconfirmed_rejected
				? _('Unconfirmed TX enable rejected as required')
				: _('Unconfirmed TX enable was not rejected')
		});
		list.push({
			name: _('Idle Laser TX Safe-OFF Verification'),
			category: 'safety',
			status: es.idle_laser_off ? 'pass' : 'fail',
			detail: 'laser_tx_enabled=' + String(!!es.laser_tx_enabled) +
				' reason=' + fmtBlockReason(es.tx_block_reason)
		});
	}

	return list;
}

/* ===== UCI Factory Field Binding ===== */
function bindFactoryField(opt, key, fac, defs, opts) {
	opts = opts || {};
	fac = fac || {};
	defs = defs || {};
	var facKey = opts.factoryKey || key;
	var facVal = String(fac[facKey] != null ? fac[facKey] : (fac[key] != null ? fac[key] : '')).trim();
	var defVal = String(defs[key] != null ? defs[key] : '').trim();
	var ci = !!opts.caseInsensitive;
	var norm = opts.normalize || function(v) { return v; };
	var facNorm = facVal ? norm(facVal) : '';

	function sameAsFactory(val) {
		if (!facNorm)
			return false;
		var nv = norm(String(val || '').trim());
		return ci ? (nv.toLowerCase() === facNorm.toLowerCase()) : (nv === facNorm);
	}

	opt.rmempty = true;
	opt.retain = true;
	opt.cfgvalue = function(section_id) {
		var uciVal = uci.get('pon', section_id, key);
		if (uciVal != null && String(uciVal).trim() !== '')
			return String(uciVal);
		return opts.showFactoryValue ? (facVal || '') : '';
	};
	opt.write = function(section_id, val) {
		var v = String(val || '').trim();
		if (!v || sameAsFactory(v))
			uci.unset('pon', section_id, key);
		else
			uci.set('pon', section_id, key, norm(v));
	};
	opt.remove = function(section_id) {
		uci.unset('pon', section_id, key);
	};

	if (facVal)
		opt.placeholder = _('Factory: %s').format(facVal);
	else if (defVal)
		opt.placeholder = _('Fallback: %s').format(defVal);
	else if (opts.placeholder)
		opt.placeholder = opts.placeholder;

	var curUci = uci.get('pon', opts.section || 'pon', key);
	var hasOverride = curUci != null && String(curUci).trim() !== '' && !sameAsFactory(curUci);
	var badgeTag = hasOverride ? _('[Overridden]') : _('[Factory]');
	var sourceNote = hasOverride
		? (facVal
			? _('%s Custom override (Factory: %s). Clear or restore factory value to use the factory partition.').format(badgeTag, facVal)
			: _('%s Custom override. Clear to restore default.').format(badgeTag))
		: (facVal
			? _('%s Loaded from factory partition (%s). Edit to override.').format(badgeTag, facVal)
			: (defVal
				? _('Not present in factory partition; using fallback: %s.').format(defVal)
				: (opts.emptyNote || '')));

	var parts = [ sourceNote, opts.extraDesc ].filter(Boolean);
	if (parts.length)
		opt.description = parts.join(' ');

	return {
		factoryValue: facVal,
		defaultValue: defVal,
		overridden: hasOverride
	};
}

/* ===== Secret Redaction & Snapshot Export ===== */
function redactObject(obj) {
	if (obj === null || obj === undefined || typeof obj !== 'object')
		return obj;
	if (Array.isArray(obj))
		return obj.map(redactObject);
	var out = {};
	Object.keys(obj).forEach(function(k) {
		var lower = k.toLowerCase();
		if (SECRET_KEYS[lower] || (/(password|passwd|secret|psk|reg_?id)/.test(lower) && !/(_len|_source|_state|_mode|_code)$/.test(lower))) {
			out[k] = obj[k] ? '[REDACTED]' : '';
		} else {
			out[k] = redactObject(obj[k]);
		}
	});
	return out;
}

function downloadJson(data, prefix) {
	var safe = redactObject(data || {});
	var now = new Date();
	var pad = function(n) { return (n < 10 ? '0' : '') + n; };
	var ts = '' + now.getFullYear() + pad(now.getMonth() + 1) + pad(now.getDate()) + '-' +
		pad(now.getHours()) + pad(now.getMinutes()) + pad(now.getSeconds());
	var name = (prefix || 'bcm6856-pon-diagnostics') + '-' + ts + '.json';
	var blob = new Blob([ JSON.stringify(safe, null, 2) + '\n' ], { type: 'application/json;charset=utf-8' });
	var url = URL.createObjectURL(blob);
	var a = document.createElement('a');
	a.href = url;
	a.download = name;
	document.body.appendChild(a);
	a.click();
	document.body.removeChild(a);
	setTimeout(function() { URL.revokeObjectURL(url); }, 1000);
	return name;
}

return baseclass.extend({
	callStatus: callStatus,
	callOptical: callOptical,
	callFactoryIdentity: callFactoryIdentity,
	callSetLaser: callSetLaser,
	callApply: callApply,
	callEvents: callEvents,
	callClearEvents: callClearEvents,
	callDiagnostics: callDiagnostics,
	callDiagnose: callDiagnose,
	callMibDump: callMibDump,
	callSelftest: callSelftest,
	callOmciStatus: callOmciStatus,
	callBoard: callBoard,
	callInterfaces: callInterfaces,
	callNetworkDevices: callNetworkDevices,
	callRnrStatus: callRnrStatus,
	callRnrFlows: callRnrFlows,
	PON_MODES: PON_MODES,
	SHORT_MODES: SHORT_MODES,
	ensureCss: ensureCss,
	cacheGet: cacheGet,
	cacheSet: cacheSet,
	isSet: isSet,
	value: value,
	textVal: textVal,
	toNum: toNum,
	flag: flag,
	hasFlag: hasFlag,
	pick: pick,
	parseKvRaw: parseKvRaw,
	modeLabel: modeLabel,
	shortModeLabel: shortModeLabel,
	supportedModesFrom: supportedModesFrom,
	txHwCapLabel: txHwCapLabel,
	fmtDbm: fmtDbm,
	fmtTemp: fmtTemp,
	fmtVolt: fmtVolt,
	fmtMa: fmtMa,
	fmtInt: fmtInt,
	formatBytes: formatBytes,
	formatRate: formatRate,
	fmtCompactNum: fmtCompactNum,
	formatTimestampMs: formatTimestampMs,
	fmtBlockReason: fmtBlockReason,
	fmtVlanId: fmtVlanId,
	fmtAllocId: fmtAllocId,
	activeModeValue: activeModeValue,
	note: note,
	link: link,
	badge: badge,
	rows: rows,
	card: card,
	tile: tile,
	grid: grid,
	fold: fold,
	pageHeader: pageHeader,
	getLaserState: getLaserState,
	disableLaserSafe: disableLaserSafe,
	openLaserConfirmModal: openLaserConfirmModal,
	ponState: ponState,
	ponLinkPanel: ponLinkPanel,
	collectPorts: collectPorts,
	createRunnerOffloadCard: createRunnerOffloadCard,
	runnerOffloadCard: runnerOffloadCard,
	networksGrid: networksGrid,
	portsGrid: portsGrid,
	normalizeSelftestChecks: normalizeSelftestChecks,
	bindFactoryField: bindFactoryField,
	redactObject: redactObject,
	downloadJson: downloadJson
});
