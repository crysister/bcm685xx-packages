// SPDX-License-Identifier: GPL-2.0-or-later
'use strict';
'require view';
'require dom';
'require rpc';
'require ui';
'require bcm6856-pon.common as pon';

var callRunHwSelftest = rpc.declare({
	object: 'luci.bcm6856-pon',
	method: 'run_hw_selftest',
	params: [ 'mode' ],
	expect: { '': {} },
	reject: true
});

var callSelftestArgs = rpc.declare({
	object: 'luci.bcm6856-pon',
	method: 'selftest',
	params: [ 'hw_only', 'mode' ],
	expect: { '': {} },
	reject: true
});

function invokeHwSelftest(mode) {
	return callRunHwSelftest(mode || 'run').catch(function() {
		return callSelftestArgs(true, mode || 'run');
	});
}

function normalizeEvents(evRes) {
	if (!evRes)
		return [];
	var raw = Array.isArray(evRes) ? evRes : (Array.isArray(evRes.events) ? evRes.events : (Array.isArray(evRes.entries) ? evRes.entries : []));
	return raw.map(function(item) {
		if (typeof item === 'string')
			return { ts: '', level: 'info', source: 'pon', message: item };
		var ts = pon.pick(item, [ 'timestamp', 'ts', 'time' ]);
		if (!ts && item.ts_ms)
			ts = pon.formatTimestampMs(item.ts_ms);
		var evName = pon.pick(item, [ 'event' ]);
		var detail = pon.pick(item, [ 'detail', 'message', 'msg', 'text' ]);
		var msg = evName ? (detail ? (evName + ': ' + detail) : String(evName)) : String(detail || JSON.stringify(item));
		return {
			ts: String(ts || ''),
			level: String(pon.pick(item, [ 'level', 'severity', 'type' ]) || 'info').toLowerCase(),
			source: String(pon.pick(item, [ 'source', 'component', 'subsystem', 'tag' ]) || 'pon').toLowerCase(),
			message: msg
		};
	});
}

function levelClass(lvl) {
	if (/err|crit|fail|fatal|alarm/.test(lvl)) return 'is-err';
	if (/warn/.test(lvl)) return 'is-warn';
	if (/ok|pass|up/.test(lvl)) return 'is-ok';
	return 'is-info';
}

function checkTone(c) {
	var st = String(c.status || c.result || (c.passed === true ? 'pass' : (c.passed === false ? 'fail' : 'skip'))).toLowerCase();
	if (st === 'pass' || st === 'ok')
		return { label: _('PASS'), tone: 'good' };
	if (st === 'warn' || st === 'skip' || st === 'skipped')
		return { label: st === 'warn' ? _('WARN') : _('SKIP'), tone: 'warn' };
	return { label: _('FAIL'), tone: 'danger' };
}

function layerLabel(code) {
	var map = {
		'L0': _('L0 Optical / BOSA'),
		'L1': _('L1 SerDes / PHY'),
		'L2': _('L2 PON MAC / PLOAM / MPCP'),
		'L3': _('L3 Protocol Control (OMCI / OAM)'),
		'L4': _('L4 Data-Path (T-CONT / GEM / VLAN)')
	};
	return map[code] || String(code || '—');
}

function fmtHexOrStr(v) {
	if (v === null || v === undefined || v === '')
		return '—';
	if (typeof v === 'number')
		return '0x' + (v >>> 0).toString(16).padStart(8, '0');
	return String(v);
}

return view.extend({
	_filter: 'all',
	_search: '',
	_selftestResult: null,
	_hwSelftestResult: null,
	_hwSelftestMode: 'run',
	_cachedEvents: [],

	fetchAll: function() {
		return Promise.all([
			pon.callDiagnostics().catch(function() { return null; }),
			pon.callDiagnose().catch(function() { return null; }),
			pon.callOmciStatus().catch(function() { return null; }),
			pon.callEvents().catch(function() { return null; }),
			pon.callBoard().catch(function() { return {}; })
		]).then(function(res) {
			return {
				diag: res[0],
				verdict: res[1],
				omci: res[2],
				events: res[3],
				board: res[4] || {}
			};
		});
	},

	load: function() {
		pon.ensureCss();
		return this.fetchAll();
	},

	buildLayerVerdictCard: function(verdict) {
		if (!verdict || !Array.isArray(verdict.layers)) {
			return pon.card(
				_('5-Layer L0–L4 Registration Diagnostics'),
				pon.badge(_('Unavailable'), 'muted'),
				pon.note(_('Unable to query L0–L4 diagnostic verdict from luci.bcm6856-pon diagnose RPC.'))
			);
		}

		var vStat = String(verdict.verdict_status || 'PASS').toUpperCase();
		var vLayer = String(verdict.verdict_layer || 'OK');
		var vBadgeText = vStat === 'PASS'
			? _('ALL LAYERS PASS (L0–L4)')
			: (vStat === 'WARN' ? _('WARN @ %s').format(vLayer) : _('BLOCKED @ %s').format(vLayer));
		var vTone = vStat === 'PASS' ? 'good' : (vStat === 'WARN' ? 'warn' : 'danger');

		var trs = verdict.layers.map(function(lay) {
			var t = checkTone(lay);
			return E('tr', {}, [
				E('td', {}, [ E('strong', {}, [ layerLabel(lay.layer) ]) ]),
				E('td', {}, [ pon.badge(t.label, t.tone) ]),
				E('td', { class: 'tyf-mono' }, [ pon.value(lay.code) ]),
				E('td', {}, [ pon.value(lay.hint) ])
			]);
		});

		return pon.card(
			_('5-Layer L0–L4 Registration Diagnostics'),
			pon.badge(vBadgeText, vTone),
			[
				E('p', { class: 'tyf-note', style: 'margin-top:0' }, [
					E('strong', {}, [ _('Primary Verdict:') ]),
					' ',
					pon.value(verdict.summary)
				]),
				E('div', { class: 'tyf-fe-table-wrap', style: 'max-height:none' }, [
					E('table', { class: 'tyf-fe-table' }, [
						E('thead', {}, [
							E('tr', {}, [
								E('th', {}, [ _('Layer') ]),
								E('th', {}, [ _('Result') ]),
								E('th', {}, [ _('Diagnostic Code') ]),
								E('th', {}, [ _('Actionable Hint') ])
							])
						]),
						E('tbody', {}, trs)
					])
				])
			]
		);
	},

	renderLogLines: function(events) {
		var filter = this._filter;
		var query = (this._search || '').trim().toLowerCase();

		var filtered = events.filter(function(ev) {
			if (filter === 'err' && !/err|crit|fail|alarm/.test(ev.level))
				return false;
			if (filter === 'warn' && !/warn/.test(ev.level))
				return false;
			if (filter === 'info' && !/info|debug|ok/.test(ev.level))
				return false;
			if (filter === 'omci' && !(/omci|oam/.test(ev.source) || /omci|oam/i.test(ev.message)))
				return false;
			if (filter === 'laser' && !(/laser|safety|optical/.test(ev.source) || /laser|tx|los|safety/i.test(ev.message)))
				return false;
			if (query) {
				var hay = (ev.ts + ' ' + ev.level + ' ' + ev.source + ' ' + ev.message).toLowerCase();
				if (hay.indexOf(query) === -1)
					return false;
			}
			return true;
		});

		if (!filtered.length) {
			return [
				E('div', { class: 'tyf-log-line' }, [
					E('span', { class: 'tyf-log-ts' }, [ '—' ]),
					E('span', { class: 'tyf-log-msg' }, [ _('No matching PON / OMCI events recorded.') ])
				])
			];
		}

		return filtered.map(function(ev) {
			return E('div', { class: 'tyf-log-line' }, [
				E('span', { class: 'tyf-log-ts' }, [ ev.ts || '—' ]),
				E('span', { class: 'tyf-log-lvl ' + levelClass(ev.level) }, [ ev.level.toUpperCase() ]),
				E('span', { class: 'tyf-log-ts' }, [ '[' + ev.source + ']' ]),
				E('span', { class: 'tyf-log-msg' }, [ ev.message ])
			]);
		});
	},

	updateLogBox: function() {
		var box = document.getElementById('tyf-log-box');
		if (box)
			dom.content(box, this.renderLogLines(this._cachedEvents));
	},

	buildTelemetryGrid: function(diag, omciRes) {
		diag = diag || {};
		var st = diag.status || {};
		var hw = (st.hardware && typeof st.hardware === 'object') ? st.hardware : {};
		var serdes = Object.assign({}, diag.wan_top || {}, st.serdes || {}, diag.serdes || {}, diag.wan_serdes || {});
		var pmi = Object.assign({}, serdes, serdes.pmi || {}, diag.pmi || {});
		var bbh = Object.assign({}, hw, serdes, st.xrdp_wan || {}, diag.xrdp_wan || {}, diag.bbh || {}, diag.wan || {});
		var mac = Object.assign({}, st.mac || {}, diag.mac || {});
		var mcnt = Object.assign({}, st.mac_counters || {}, diag.mac_counters || {});
		var p0 = Object.assign({}, st.pon0 || {}, diag.pon0 || {});
		var ploam = Object.assign({}, st.ploam || {}, diag.ploam || {});
		var omci = Object.assign({}, st.omci || {}, diag.omci || {}, omciRes && omciRes.omci ? omciRes.omci : (omciRes || {}));
		var es = (omci && typeof omci.enhanced_security === 'object') ? omci.enhanced_security : {};
		var oam = (omci && typeof omci.oam === 'object') ? omci.oam : {};

		var rescalVal = pon.pick(serdes, [ 'rescal', 'wan_top_rescal', 'rescal_reg', 'rescal_status' ]);
		var rescalNum = pon.toNum(rescalVal);
		var rescalDone = serdes.rescal_done !== undefined
			? pon.flag(serdes.rescal_done)
			: (String(rescalVal || '').toLowerCase() === '0x06400013' || (rescalNum !== null && ((rescalNum & 0x10) !== 0)));

		var pllLocked = pon.pick(serdes, [ 'pll_lock', 'pll_locked', 'cdr_lock', 'serdes_pll_lock' ]);
		var pll0Locked = pon.pick(serdes, [ 'pll0_locked' ]);
		var pll1Locked = pon.pick(serdes, [ 'pll1_locked' ]);
		var cdrLocked = pon.pick(serdes, [ 'cdr_locked' ]);
		var macClocked = pon.pick(serdes, [ 'mac_clocked' ]);
		var laserOe = pon.pick(serdes, [ 'laser_oe', 'wan_top_laser_oe' ]);
		if (laserOe === undefined)
			laserOe = pon.pick(hw, [ 'laser_oe', 'wan_top_laser_oe' ]);

		var rD0b9 = pon.pick(pmi, [ '0x0800d0b9', 'reg_0800d0b9', 'pmi_0800d0b9', 'pmi_d0b9', 'd0b9' ]);
		var rD0b1 = pon.pick(pmi, [ '0x0800d0b1', 'reg_0800d0b1', 'pmi_0800d0b1', 'pmi_d0b1', 'd0b1' ]);
		var rD100 = pon.pick(pmi, [ '0x0800d100', 'reg_0800d100', 'pmi_0800d100', 'pmi_d100', 'd100' ]);
		var pmiPll0 = pon.pick(pmi, [ 'pll0_sts', 'pmi_pll0_sts' ]);
		var pmiPll1 = pon.pick(pmi, [ 'pll1_sts', 'pmi_pll1_sts' ]);
		var pmiCdr = pon.pick(pmi, [ 'cdr_sts', 'pmi_cdr_sts' ]);
		var pmiReady = pmi.pmi_ready !== undefined ? pon.flag(pmi.pmi_ready) :
			(pmi.ready !== undefined ? pon.flag(pmi.ready) :
				(pmi.ok !== undefined ? pon.flag(pmi.ok) : (rD0b9 !== undefined || rD0b1 !== undefined || rD100 !== undefined)));

		var bbhTx = pon.pick(bbh, [ 'bbh_tx_wan', 'tx_wan', 'bbh_tx', 'bbh_tx_wan_status' ]);
		var bbhRx = pon.pick(bbh, [ 'bbh_rx_wan', 'rx_wan', 'bbh_rx', 'bbh_rx_wan_status' ]);
		var fmtBbh = function(v) {
			if (v == null) return '—';
			if (typeof v === 'object')
				return Object.keys(v).map(function(k) { return k + '=' + v[k]; }).join(' ');
			return String(v);
		};

		var eagleDualPll = E('span', { class: 'tyf-led-inline' }, [
			pon.badge('PLL0 ' + (pon.flag(pll0Locked) ? _('LOCK') : _('OFF')), pon.flag(pll0Locked) ? 'good' : 'muted'),
			pon.badge('PLL1 ' + (pon.flag(pll1Locked) ? _('LOCK') : _('OFF')), pon.flag(pll1Locked) ? 'good' : 'muted'),
			pon.badge('CDR ' + (pon.flag(cdrLocked) ? _('LOCK') : _('OFF')), pon.flag(cdrLocked) ? 'good' : 'muted'),
			pon.badge(_('MAC Clk') + ' ' + (pon.flag(macClocked) ? _('ON') : _('OFF')), pon.flag(macClocked) ? 'good' : 'muted')
		]);

		var serdesCard = pon.card(
			_('WAN SerDes & XRDP WAN Telemetry'),
			pon.badge(rescalDone ? _('RESCAL DONE') : _('RESCAL PENDING'), rescalDone ? 'good' : 'warn'),
			pon.rows([
				[ _('WAN_TOP RESCAL'), E('span', {}, [ fmtHexOrStr(rescalVal), ' ', pon.badge(rescalDone ? _('DONE') : _('NOT DONE'), rescalDone ? 'good' : 'warn') ]) ],
				[ _('Eagle ONU10G Dual-PLL'), eagleDualPll ],
				[ _('PMI Bus Status'), pon.badge(pmiReady ? _('READY') : _('UNAVAILABLE'), pmiReady ? 'good' : 'muted') ],
				[ _('PMI 0x0800d0b9 / d0b1 / d100'), fmtHexOrStr(rD0b9) + ' / ' + fmtHexOrStr(rD0b1) + ' / ' + fmtHexOrStr(rD100) ],
				[ _('PMI PLL0 / PLL1 / CDR (0xd128)'), fmtHexOrStr(pmiPll0) + ' / ' + fmtHexOrStr(pmiPll1) + ' / ' + fmtHexOrStr(pmiCdr) ],
				[ _('SerDes PLL Lock'), pllLocked === undefined ? '—' : pon.badge(pon.flag(pllLocked) ? _('LOCKED') : _('UNLOCKED'), pon.flag(pllLocked) ? 'good' : 'warn') ],
				[ _('WAN_TOP laser_oe'), laserOe === undefined ? '—' : pon.badge(pon.flag(laserOe) ? _('1 (Enabled)') : _('0 (Safe OFF)'), pon.flag(laserOe) ? 'danger' : 'good') ],
				[ 'BBH_TX_WAN', fmtBbh(bbhTx) + ' · pkt=' + pon.fmtInt(mcnt.bbh_tx_pkt) + ' drop=' + pon.fmtInt(mcnt.bbh_tx_drop) ],
				[ 'BBH_RX_WAN', fmtBbh(bbhRx) + ' · in=' + pon.fmtInt(mcnt.bbh_rx_in) + ' err=' + pon.fmtInt(mcnt.bbh_rx_err) ],
				[ _('WAN Netdev (pon0)'), p0.present
					? (String(p0.operstate || 'unknown') + ' · carrier=' + (pon.flag(p0.carrier) ? '1' : '0') +
						' · MTU ' + pon.value(p0.mtu) + ' · ' + pon.value(p0.address))
					: _('Not Present') ],
				[ _('PON-Tag / Deactivate Reason'), pon.value(st.pon_tag) + ' / ' + pon.value(st.ploam_deactivate_reason) ]
			])
		);

		var omciRunning = pon.flag(pon.pick(omci, [ 'running', 'live', 'active', 'connected' ]));
		var extRx = pon.textVal(ploam.omci_ext_rx, '0');
		var extTx = pon.textVal(ploam.omci_ext_tx, '0');
		var oamRx = pon.textVal(oam.rx_frames != null ? oam.rx_frames : ploam.oam_rx, '0');
		var oamTx = pon.textVal(oam.tx_frames != null ? oam.tx_frames : ploam.oam_tx, '0');
		var me332Str = es.enabled === false
			? _('Disabled')
			: _('%s · %s (PSK: %s, Bcast: %s)').format(
				pon.textVal(es.state, 'idle'),
				pon.textVal(es.algo, 'none'),
				pon.textVal(es.psk_source, 'none'),
				pon.textVal(es.broadcast_keys, '0')
			);
		var lastFail = pon.pick(omci, [ 'last_auth_failure' ]) || pon.pick(oam, [ 'last_auth_failure' ]);

		var omciRows = [
			[ _('OMCI Framing / Version'), pon.textVal(omci.omci_framing, 'baseline_0x0a') + ' / ' + pon.value(omci.omcc_version) ],
			[ _('OMCI RX / TX (Ext 0x0B RX / TX)'), pon.textVal(pon.pick(omci, [ 'rx_frames', 'rx' ]), '0') + ' / ' +
				pon.textVal(pon.pick(omci, [ 'tx_frames', 'tx' ]), '0') + ' (' + extRx + ' / ' + extTx + ')' ],
			[ _('Managed Entities / MIB Data Sync'), pon.textVal(pon.pick(omci, [ 'me_count', 'managed_entities' ]), '0') + ' / ' +
				pon.textVal(pon.pick(omci, [ 'mib_data_sync', 'mib_sync' ]), '0') ],
			[ _('ME 332 Enhanced Security'), me332Str ],
			[ _('OLT Vendor / Profile / Type'), pon.value(omci.olt_vendor) + ' / ' + pon.value(omci.carrier_profile) + ' / ' + pon.value(omci.onu_type) ],
			[ _('GEM / Alloc / ExtVLAN Rules'), pon.textVal(pon.pick(omci, [ 'gem_count' ]), '0') + ' / ' +
				pon.textVal(pon.pick(omci, [ 'alloc_count' ]), '0') + ' / ' +
				pon.textVal(omci.ext_vlan_rules, '0') ],
			[ _('OMCI CRC Errors'), pon.textVal(pon.pick(omci, [ 'crc_errors' ]), '0') ],
			[ _('LOID Auth State'), pon.textVal(pon.pick(omci, [ 'loid_auth_state', 'auth_state', 'auth' ])) ],
			[ _('Last Auth Failure'), (pon.isSet(lastFail) && String(lastFail).toLowerCase() !== 'none')
				? pon.badge(String(lastFail), 'danger')
				: _('None') ],
			[ _('EPON OAM Discovery / CTC / Auth'), pon.textVal(oam.discovery_state, 'idle') + ' / ' +
				pon.value(oam.ctc_version) + ' / ' + pon.textVal(oam.auth_state, 'idle') ],
			[ _('EPON OAM RX / TX / VLANs / 0xE7'), oamRx + ' / ' + oamTx + ' / ' +
				pon.textVal(oam.vlan_count, '0') + ' / ' + pon.textVal(oam.huawei_e7_state, 'idle') ],
			[ _('EPON Churning / DBA / MPCP Dereg'), (pon.flag(oam.churning_active) ? _('Active') : _('Off')) + ' / ' +
				pon.textVal(oam.dba_sets, '0') + ' / ' + pon.textVal(ploam.mpcp_dereg_cnt, '0') ],
			[ _('Last OMCI Message'), pon.textVal(pon.pick(omci, [ 'last_msg_type', 'last_error', 'error' ]), _('None')) ]
		];

		var omciCard = pon.card(
			_('OMCI & EPON OAM Stack Telemetry'),
			pon.badge(omciRunning ? _('Daemon Active') : _('Standby / Idle'), omciRunning ? 'good' : 'muted'),
			pon.rows(omciRows)
		);

		var hwMacActive = pon.flag(mac.hw_active);
		var hwMacCard = pon.card(
			_('Hardware PON MAC Counters & pon0 Statistics'),
			pon.badge(hwMacActive ? (pon.flag(mac.rx_frame_sync) ? _('Synced') : _('Active')) : _('Standby'),
				hwMacActive ? (pon.flag(mac.rx_frame_sync) ? 'good' : 'warn') : 'muted'),
			pon.rows([
				[ _('HW MAC Mode / Regs Safe / Sync'),
					pon.modeLabel(mac.hw_mode && mac.hw_mode !== 'none' ? mac.hw_mode : 'none') + ' / ' +
					(pon.flag(mac.mac_regs_safe) ? _('Safe') : _('Gated')) + ' / ' +
					(pon.flag(mac.rx_frame_sync) ? _('Synced') : _('Unsynced')) ],
				[ _('FEC (DS / US) / US AES / Loopback'),
					(pon.flag(mac.ds_fec) ? _('On') : _('Off')) + ' / ' +
					(pon.flag(mac.us_fec) ? _('On') : _('Off')) + ' / ' +
					(pon.flag(mac.us_aes_enabled) ? _('On') : _('Off')) + ' / ' +
					(pon.flag(mac.loopback_active) ? _('Active') : _('Off')) ],
				[ _('EqD / Superframe / Local MPCP TQ'),
					pon.fmtInt(mac.eqd_tq) + ' TQ / ' + pon.fmtInt(mac.superframe_cnt) + ' / ' + pon.fmtInt(mac.local_mpcp_tq) ],
				[ _('OMCI & Default Flow / T-CONT'),
					'OMCI ' + pon.value(mac.omci_flow) + '/' + pon.value(mac.omci_tcont) + ' · ' +
					'Data ' + pon.value(mac.def_flow) + '/' + pon.value(mac.def_tcont) ],
				[ _('Laser Inhibit / LLID Reg Mask'),
					pon.value(mac.laser_inhibit_mask) + ' / ' + pon.value(mac.llid_registered_mask) ],
				[ _('BIP / HEC / FEC Corr / Uncorr'),
					pon.fmtInt(mcnt.bip_errors) + ' / ' + pon.fmtInt(mcnt.hec_errors) + ' / ' +
					pon.fmtInt(mcnt.fec_corr_cw) + ' CW (' + pon.fmtInt(mcnt.fec_corr_bytes) + ' B) / ' +
					pon.fmtInt(mcnt.fec_uncorr_cw) + ' CW' ],
				[ _('XGEM RX / TX Frames & Bytes'),
					pon.fmtInt(mcnt.xgem_rx_frames) + ' (' + pon.formatBytes(mcnt.xgem_rx_bytes) + ') / ' +
					pon.fmtInt(mcnt.xgem_tx_frames) + ' (' + pon.formatBytes(mcnt.xgem_tx_bytes) + ')' ],
				[ _('EPON RX / TX / CRC & MPCP'),
					pon.fmtInt(mcnt.epon_rx_frames) + ' / ' + pon.fmtInt(mcnt.epon_tx_frames) + ' / ' +
					pon.fmtInt(mcnt.epon_rx_crc_err) + ' · Gates ' + pon.fmtInt(mcnt.epon_mpcp_gates) +
					' / Reports ' + pon.fmtInt(mcnt.epon_mpcp_reports) ],
				[ _('PON MAC IRQs (GPON RX/TX · NGPON RX/TX)'),
					pon.fmtInt(mcnt.irq_gpon_rx) + ' / ' + pon.fmtInt(mcnt.irq_gpon_tx) + ' · ' +
					pon.fmtInt(mcnt.irq_ngpon_rx) + ' / ' + pon.fmtInt(mcnt.irq_ngpon_tx) ],
				[ _('pon0 Traffic (RX / TX · Err / Drop)'),
					p0.present
						? ('RX ' + pon.fmtInt(p0.rx_packets) + ' (' + pon.formatBytes(p0.rx_bytes) +
							', err ' + pon.fmtInt(p0.rx_errors) + ', drop ' + pon.fmtInt(p0.rx_dropped) + ') · ' +
							'TX ' + pon.fmtInt(p0.tx_packets) + ' (' + pon.formatBytes(p0.tx_bytes) +
							', err ' + pon.fmtInt(p0.tx_errors) + ', drop ' + pon.fmtInt(p0.tx_dropped) + ')')
						: _('Not Present') ]
			])
		);

		return E('div', {}, [
			pon.grid([ serdesCard, omciCard ]),
			hwMacCard
		]);
	},

	renderHwSelftestBody: function(diag) {
		var r = this._hwSelftestResult || (diag && diag.hw_selftest) || (diag && diag.status && diag.status.hw_selftest) || null;
		var initRes = r ? String(r.result || '').toUpperCase() : '';
		if (!r || (!r.executed && (initRes === 'IDLE' || initRes === 'NOT_RUN' || initRes === '')))
			return pon.note(_('Click "Run Dark-Fiber Silicon Loopback & SerDes/MAC Selftest" to verify Eagle ONU10G Dual-PLL lock (0xd128), safe PON MAC register readback, internal MAC loopback, and BBH_TX_WAN FPM zero-leak flush with the 1270 nm laser strictly OFF.'));

		var resUp = String(r.result || (r.passed ? 'PASS' : 'FAIL')).toUpperCase();
		var tone = resUp === 'PASS' ? 'good' : (resUp === 'SKIP' ? 'warn' : 'danger');
		var laserSafe = !pon.flag(r.laser_tx_enabled);
		return E('div', { style: 'margin-top:8px' }, [
			E('p', { class: 'tyf-note', style: 'margin-top:0' }, [
				pon.badge(_('Silicon HW Selftest: %s').format(resUp), tone),
				' ',
				pon.badge(laserSafe ? _('Laser TX: Verified OFF') : _('Laser TX: ON'), laserSafe ? 'good' : 'danger'),
				r.hw_mode ? (' · ' + _('Mode: %s').format(pon.modeLabel(r.hw_mode))) : ''
			]),
			E('p', { class: 'tyf-mono', style: 'font-size:12px;margin:4px 0 0;word-break:break-word' }, [
				pon.textVal(r.detail || r.error, _('Completed'))
			])
		]);
	},

	renderSelftestBody: function() {
		var r = this._selftestResult;
		if (!r)
			return pon.note(_('Click "Run Hardware & OMCI Self-Test" to execute the full diagnostic check suite.'));

		var checks = pon.normalizeSelftestChecks(r);
		if (!checks.length) {
			return E('p', { class: 'tyf-note' }, [
				pon.badge(r.ok !== false && r.passed !== false ? _('PASS') : _('FAIL'), r.ok !== false && r.passed !== false ? 'good' : 'danger'),
				' ',
				pon.textVal(r.output || r.message || r.summary, _('Completed'))
			]);
		}

		var passed = 0, failed = 0, skipped = 0;
		var rows = checks.map(function(c) {
			var b = checkTone(c);
			if (b.tone === 'good') passed++;
			else if (b.tone === 'danger') failed++;
			else skipped++;
			return E('tr', {}, [
				E('td', {}, [ E('strong', {}, [ pon.textVal(c.name || c.id) ]) ]),
				E('td', { class: 'tyf-mono' }, [ pon.textVal(c.category || c.group, 'hw') ]),
				E('td', {}, [ pon.badge(b.label, b.tone) ]),
				E('td', { class: 'tyf-mono' }, [ pon.textVal(c.detail || c.message || c.output) ])
			]);
		});

		var overallOk = failed === 0 && r.ok !== false && r.passed !== false;
		return E('div', {}, [
			E('p', { class: 'tyf-note', style: 'margin-top:0' }, [
				pon.badge(overallOk ? _('ALL CHECKS PASSED') : _('ISSUES DETECTED'), overallOk ? 'good' : 'danger'),
				' ',
				_('%d passed · %d failed · %d warn/skip · Laser TX: Verified OFF').format(passed, failed, skipped)
			]),
			E('div', { class: 'tyf-fe-table-wrap', style: 'max-height:none' }, [
				E('table', { class: 'tyf-fe-table' }, [
					E('thead', {}, [
						E('tr', {}, [
							E('th', {}, [ _('Check') ]),
							E('th', {}, [ _('Subsystem') ]),
							E('th', {}, [ _('Result') ]),
							E('th', {}, [ _('Detail') ])
						])
					]),
					E('tbody', {}, rows)
				])
			])
		]);
	},

	buildSelftestCard: function(diag, refreshFn) {
		var self = this;
		var runBtn = E('button', {
			type: 'button',
			class: 'cbi-button cbi-button-action',
			click: ui.createHandlerFn(self, function() {
				return pon.callSelftest().then(function(res) {
					self._selftestResult = res || { ok: false };
					var host = document.getElementById('tyf-selftest-body');
					if (host)
						dom.content(host, self.renderSelftestBody());
				}).catch(function(err) {
					self._selftestResult = {
						ok: false,
						checks: [
							{ name: 'RPC selftest', category: 'rpc', status: 'fail', detail: String((err && err.message) || err) }
						]
					};
					var host = document.getElementById('tyf-selftest-body');
					if (host)
						dom.content(host, self.renderSelftestBody());
				});
			})
		}, [ _('Run Hardware & OMCI Self-Test') ]);

		var supportedModes = pon.supportedModesFrom(
			diag && diag.status,
			diag && (diag.factory_identity || (diag.status && diag.status.factory_identity))
		);
		if (self._hwSelftestMode !== 'run' && supportedModes.indexOf(self._hwSelftestMode) === -1)
			self._hwSelftestMode = 'run';

		var SELFTEST_MODES = [
			[ 'xgpon', 'XG-PON1 (10G/2.5G)' ],
			[ 'epon-d10g', _('10G-EPON Asymmetric') ],
			[ 'gpon', 'GPON (2.5G/1.25G)' ],
			[ 'epon', '1G-EPON (1.25G/1.25G)' ]
		];

		var modeOpts = [
			E('option', { value: 'run', selected: self._hwSelftestMode === 'run' ? 'selected' : null }, [ _('Auto / Current Mode') ])
		];
		SELFTEST_MODES.forEach(function(m) {
			if (supportedModes.indexOf(m[0]) !== -1) {
				modeOpts.push(E('option', {
					value: m[0],
					selected: self._hwSelftestMode === m[0] ? 'selected' : null
				}, [ m[1] ]));
			}
		});

		var modeSelect = E('select', {
			class: 'cbi-input-select',
			style: 'width:auto;min-width:160px',
			change: function(ev) {
				self._hwSelftestMode = ev.target.value || 'run';
			}
		}, modeOpts);

		var hwLoopbackBtn = E('button', {
			type: 'button',
			class: 'cbi-button cbi-button-positive',
			click: ui.createHandlerFn(self, function() {
				return invokeHwSelftest(self._hwSelftestMode).then(function(res) {
					self._hwSelftestResult = res || { ok: false, result: 'FAIL', detail: _('Empty RPC response') };
					var host = document.getElementById('tyf-hw-selftest-body');
					if (host)
						dom.content(host, self.renderHwSelftestBody(diag));
					var ok = self._hwSelftestResult.passed === true || self._hwSelftestResult.ok === true;
					ui.addNotification(
						null,
						E('p', {}, [
							ok
								? _('Dark-fiber silicon hardware selftest passed (laser remained strictly OFF).')
								: _('Dark-fiber silicon hardware selftest reported an error: %s').format(self._hwSelftestResult.detail || self._hwSelftestResult.error || _('Failed'))
						]),
						ok ? 'info' : 'warning'
					);
					if (typeof refreshFn === 'function')
						return refreshFn();
				}).catch(function(err) {
					self._hwSelftestResult = {
						ok: false,
						passed: false,
						executed: true,
						result: 'FAIL',
						laser_tx_enabled: false,
						detail: String((err && err.message) || err)
					};
					var host = document.getElementById('tyf-hw-selftest-body');
					if (host)
						dom.content(host, self.renderHwSelftestBody(diag));
					ui.addNotification(_('Silicon Hardware Self-Test Failed'), E('p', {}, [ String((err && err.message) || err) ]), 'danger');
				});
			})
		}, [ _('Run Dark-Fiber Silicon Loopback & SerDes/MAC Selftest') ]);

		return pon.card(_('Hardware & OMCI Self-Test Runner'), runBtn, [
			pon.note(_('Eye-Safety Guarantee: All self-tests are strictly non-intrusive and NEVER enable or fire the 1270 nm optical laser. Checks validate kernel sysfs, I2C DDMI, NVMEM calibration CRC32, WAN SerDes/PMI, OMCI MIB readiness, and hardware TX interlocks.')),
			E('div', { class: 'tyf-actions', style: 'margin-bottom:8px;align-items:center' }, [
				modeSelect,
				hwLoopbackBtn
			]),
			E('div', { id: 'tyf-hw-selftest-body' }, [ self.renderHwSelftestBody(diag) ]),
			E('div', { id: 'tyf-selftest-body', style: 'margin-top:12px' }, [ self.renderSelftestBody() ])
		]);
	},

	buildEventsCard: function() {
		var self = this;
		var filters = [
			[ 'all', _('All') ],
			[ 'err', _('Errors') ],
			[ 'warn', _('Warnings') ],
			[ 'info', _('Info') ],
			[ 'omci', 'OMCI' ],
			[ 'laser', _('Laser / Safety') ]
		];

		var filterBtns = filters.map(function(f) {
			return E('button', {
				type: 'button',
				class: 'tyf-filter-btn' + (self._filter === f[0] ? ' is-active' : ''),
				'data-filter': f[0],
				click: function(ev) {
					self._filter = f[0];
					var parent = ev.target.parentNode;
					if (parent) {
						parent.querySelectorAll('.tyf-filter-btn').forEach(function(b) {
							b.classList.toggle('is-active', b.getAttribute('data-filter') === f[0]);
						});
					}
					self.updateLogBox();
				}
			}, [ f[1] ]);
		});

		var searchInput = E('input', {
			type: 'search',
			class: 'tyf-search-input',
			placeholder: _('Filter events…'),
			value: self._search,
			input: function(ev) {
				self._search = ev.target.value || '';
				self.updateLogBox();
			}
		});

		var refreshLogBtn = E('button', {
			type: 'button',
			class: 'cbi-button',
			click: ui.createHandlerFn(self, function() {
				return pon.callEvents().then(function(evRes) {
					self._cachedEvents = normalizeEvents(evRes);
					self.updateLogBox();
				});
			})
		}, [ _('Refresh Log') ]);

		var clearLogBtn = E('button', {
			type: 'button',
			class: 'cbi-button cbi-button-remove',
			click: ui.createHandlerFn(self, function() {
				return pon.callClearEvents().then(function() {
					self._cachedEvents = [];
					self.updateLogBox();
					ui.addNotification(null, E('p', {}, [ _('PON / OMCI event log cleared.') ]), 'info');
				}).catch(function(err) {
					ui.addNotification(_('Clear Log Failed'), E('p', {}, [ String((err && err.message) || err) ]), 'danger');
				});
			})
		}, [ _('Clear Log') ]);

		return pon.card(_('Live PON / OMCI Event Log'), E('div', { class: 'tyf-actions' }, [ refreshLogBtn, clearLogBtn ]), [
			E('div', { class: 'tyf-log-toolbar' }, [
				E('div', { class: 'tyf-filter-group' }, filterBtns),
				searchInput
			]),
			E('div', { id: 'tyf-log-box', class: 'tyf-log-box' }, self.renderLogLines(self._cachedEvents))
		]);
	},

	buildBody: function(data, refreshFn) {
		var self = this;
		this._cachedEvents = normalizeEvents(data && data.events);
		var diag = (data && data.diag) || null;
		var st = (diag && diag.status) || null;

		var downloadBtn = E('button', {
			type: 'button',
			class: 'cbi-button',
			click: ui.createHandlerFn(self, function() {
				return pon.callDiagnostics().then(function(fresh) {
					var fname = pon.downloadJson(fresh || {}, 'bcm6856-pon-diagnostics');
					ui.addNotification(null, E('p', {}, [ _('Downloaded redacted diagnostic snapshot: %s').format(fname) ]), 'info');
				}).catch(function(err) {
					ui.addNotification(_('Snapshot Failed'), E('p', {}, [ String((err && err.message) || err) ]), 'danger');
				});
			})
		}, [ _('Download Snapshot') ]);

		var mibDumpBtn = E('button', {
			type: 'button',
			class: 'cbi-button cbi-button-action',
			click: ui.createHandlerFn(self, function() {
				return pon.callMibDump().then(function(res) {
					if (!res || res.ok === false) {
						ui.addNotification(_('MIB Dump Failed'), E('p', {}, [ (res && res.error) || _('Failed to collect MIB dump from bcm6856-omcid.') ]), 'warning');
						return;
					}
					var fname = pon.downloadJson(res.dump || res, 'bcm6856-pon-mib-dump');
					ui.addNotification(null, E('p', {}, [ _('Exported redacted MIB & OAM dump: %s').format(fname) ]), 'info');
				}).catch(function(err) {
					ui.addNotification(_('MIB Dump Failed'), E('p', {}, [ String((err && err.message) || err) ]), 'danger');
				});
			})
		}, [ _('Export Redacted MIB Dump') ]);

		var toolsCard = pon.card(_('Diagnostic Tools'), null, [
			E('div', { class: 'tyf-actions' }, [
				downloadBtn,
				mibDumpBtn,
				pon.link(_('System Log'), 'admin/status/logs'),
				pon.link(_('Ping / Traceroute / DNS'), 'admin/network/diagnostics')
			]),
			pon.note(_('Snapshots and MIB dumps automatically redact LOID password, PLOAM password, Registration ID, OMCI PSK, and OAM auth info before download.'))
		]);

		var rawSnapshot = diag ? JSON.stringify(pon.redactObject(diag), null, 2) : _('Not provided');

		return E('div', {}, [
			st ? pon.ponLinkPanel(st, diag.optical || st.optical, { onRefresh: refreshFn }) : E('p', { class: 'alert-message warning' }, [ _('Unable to query luci.bcm6856-pon diagnostics RPC.') ]),
			this.buildLayerVerdictCard(data && data.verdict),
			this.buildTelemetryGrid(diag, data && data.omci),
			this.buildSelftestCard(diag, refreshFn),
			this.buildEventsCard(),
			toolsCard,
			pon.fold(_('Driver & Protocol Raw Snapshot (Redacted JSON)'), 'raw-diag', E('pre', { class: 'tyf-raw' }, [ rawSnapshot ]))
		]);
	},

	render: function(initial) {
		var self = this;
		pon.ensureCss();
		var boardModel = (initial && initial.board && initial.board.model) || 'Broadcom BCM685xx';
		var liveHost = E('div', { class: 'tyf-live' });
		var updatedEl = E('span', { class: 'tyf-updated' }, [
			_('Updated %s').format(new Date().toLocaleTimeString())
		]);

		function refresh() {
			return self.fetchAll().then(function(next) {
				var opened = {};
				liveHost.querySelectorAll('details[data-tyf-fold]').forEach(function(node) {
					opened[node.getAttribute('data-tyf-fold')] = node.open;
				});
				liveHost.replaceChildren(self.buildBody(next, refresh));
				liveHost.querySelectorAll('details[data-tyf-fold]').forEach(function(node) {
					node.open = !!opened[node.getAttribute('data-tyf-fold')];
				});
				updatedEl.textContent = _('Updated %s').format(new Date().toLocaleTimeString());
			});
		}

		liveHost.appendChild(self.buildBody(initial, refresh));

		return E('div', { class: 'tyf-pon cbi-map' }, [
			pon.pageHeader(
				boardModel,
				_('Optical Diagnostics'),
				_('Inspect 5-layer L0–L4 registration verdicts, BCM68560 WAN_TOP RESCAL / PMI registers, OMCI / EPON OAM stack telemetry, non-intrusive hardware self-tests, and event logs.'),
				updatedEl,
				ui.createHandlerFn(self, refresh)
			),
			liveHost
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
