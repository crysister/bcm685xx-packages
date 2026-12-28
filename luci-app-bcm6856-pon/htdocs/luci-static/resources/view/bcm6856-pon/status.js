// SPDX-License-Identifier: GPL-2.0-or-later
'use strict';
'require view';
'require dom';
'require poll';
'require uci';
'require ui';
'require bcm6856-pon.common as pon';

var STATUS_CACHE_KEY = 'bcm6856_pon_status_v1';

function firewallFlags() {
	var sec = uci.sections('firewall', 'defaults')[0];
	return {
		sw: !!sec && sec.flow_offloading === '1',
		hw: !!sec && sec.flow_offloading_hw === '1'
	};
}

function formatLedSummary(leds, stInfo) {
	var ponLed = leds && leds.green_pon;
	var losLed = leds && leds.red_los;
	var ponText = _('PON Off');
	var ponTone = 'muted';
	var losText = _('LOS Off');
	var losTone = 'muted';

	if (ponLed && typeof ponLed === 'object' && ponLed.available) {
		if (ponLed.trigger === 'timer') {
			ponText = _('PON Blinking');
			ponTone = 'warn';
		} else if (Number(ponLed.brightness) > 0) {
			ponText = _('PON Green');
			ponTone = 'good';
		}
	} else if (stInfo.tone === 'good') {
		ponText = _('PON Green');
		ponTone = 'good';
	} else if (stInfo.tone === 'warn') {
		ponText = _('PON Blinking');
		ponTone = 'warn';
	}

	if (losLed && typeof losLed === 'object' && losLed.available) {
		if (losLed.trigger === 'timer') {
			losText = _('LOS Blinking');
			losTone = 'danger';
		} else if (Number(losLed.brightness) > 0) {
			losText = _('LOS Red');
			losTone = 'danger';
		}
	} else if (stInfo.los === true || stInfo.tone === 'danger') {
		losText = _('LOS Red');
		losTone = 'danger';
	}

	return E('span', { class: 'tyf-led-inline' }, [
		pon.badge(ponText, ponTone),
		pon.badge(losText, losTone)
	]);
}

function formatSerdesSummary(serdes) {
	serdes = serdes || {};
	var parts = [];
	var pll0 = pon.pick(serdes, [ 'pll0_locked' ]);
	var pll1 = pon.pick(serdes, [ 'pll1_locked' ]);
	var cdr = pon.pick(serdes, [ 'cdr_locked' ]);
	var macClk = pon.pick(serdes, [ 'mac_clocked' ]);
	if (pll0 !== undefined || pll1 !== undefined || cdr !== undefined || macClk !== undefined) {
		var pllParts = [];
		if (pll0 !== undefined)
			pllParts.push('PLL0:' + (pon.flag(pll0) ? _('LOCK') : _('OFF')));
		if (pll1 !== undefined)
			pllParts.push('PLL1:' + (pon.flag(pll1) ? _('LOCK') : _('OFF')));
		if (cdr !== undefined)
			pllParts.push('CDR:' + (pon.flag(cdr) ? _('LOCK') : _('OFF')));
		if (macClk !== undefined)
			pllParts.push(_('MAC Clk:') + (pon.flag(macClk) ? _('ON') : _('OFF')));
		parts.push(pllParts.join(' · '));
	} else {
		var pll = pon.pick(serdes, [ 'pll_lock', 'serdes_pll_lock', 'pll_locked', 'cdr_lock' ]);
		if (pll !== undefined)
			parts.push(pon.flag(pll) ? _('PLL Locked') : _('PLL Unlocked'));
	}

	var rescal = pon.pick(serdes, [ 'rescal', 'wan_top_rescal', 'rescal_reg', 'rescal_status' ]);
	if (rescal !== undefined) {
		var rStr = typeof rescal === 'number' ? ('0x' + (rescal >>> 0).toString(16).padStart(8, '0')) : String(rescal);
		parts.push('RESCAL ' + rStr);
	}

	var pmiObj = serdes.pmi;
	if (pmiObj && typeof pmiObj === 'object') {
		var pmiIds = [ pmiObj.d0b9, pmiObj.d0b1, pmiObj.d100 ].filter(pon.isSet).join('/');
		parts.push((pon.flag(pmiObj.ready) ? _('PMI Ready') : _('PMI Fault')) + (pmiIds ? (' (' + pmiIds + ')') : ''));
	} else {
		var pmiFlat = pon.pick(serdes, [ 'pmi_status', 'pmi_ok', 'pmi_id_d0b9', 'pmi_d0b9' ]);
		if (pmiFlat !== undefined)
			parts.push('PMI ' + String(pmiFlat));
	}
	return parts.length ? parts.join(' · ') : _('Not provided');
}

function buildHwMacCard(st) {
	var sd = (st && typeof st.serdes === 'object' && st.serdes) || {};
	var mac = (st && typeof st.mac === 'object' && st.mac) || {};
	var cnt = (st && typeof st.mac_counters === 'object' && st.mac_counters) || {};
	var p0 = (st && typeof st.pon0 === 'object' && st.pon0) || {};
	var hs = (st && typeof st.hw_selftest === 'object' && st.hw_selftest) || {};

	var hwActive = pon.flag(mac.hw_active);
	var hwSync = pon.flag(mac.rx_frame_sync);
	var macBadge = hwActive
		? pon.badge(hwSync ? _('HW MAC Synced') : _('HW MAC Active'), hwSync ? 'good' : 'warn')
		: pon.badge(_('HW MAC Standby'), 'muted');

	var dualPllRow = E('span', { class: 'tyf-led-inline' }, [
		pon.badge('PLL0 ' + (pon.flag(sd.pll0_locked) ? _('Locked') : _('Unlocked')), pon.flag(sd.pll0_locked) ? 'good' : 'muted'),
		pon.badge('PLL1 ' + (pon.flag(sd.pll1_locked) ? _('Locked') : _('Unlocked')), pon.flag(sd.pll1_locked) ? 'good' : 'muted'),
		pon.badge('CDR ' + (pon.flag(sd.cdr_locked) ? _('Locked') : _('Unlocked')), pon.flag(sd.cdr_locked) ? 'good' : 'muted'),
		pon.badge(_('MAC Clocked') + ': ' + (pon.flag(sd.mac_clocked) ? _('Locked') : _('Unlocked')), pon.flag(sd.mac_clocked) ? 'good' : 'muted')
	]);

	var pon0Badge = !p0.present
		? pon.badge(_('Not Present'), 'muted')
		: pon.badge(
			(p0.operstate || 'unknown') + ' · ' + (pon.flag(p0.carrier) ? _('Carrier Up') : _('No Carrier')),
			pon.flag(p0.carrier) ? 'good' : 'warn'
		);

	var pon0Detail = p0.present
		? E('span', {}, [
			pon0Badge,
			' ',
			E('span', { class: 'tyf-mono' }, [
				'MTU ' + pon.value(p0.mtu) + ' · ' + pon.value(p0.address) + ' · RX ' +
				pon.fmtInt(p0.rx_packets) + ' (' + pon.formatBytes(p0.rx_bytes) + ') / TX ' +
				pon.fmtInt(p0.tx_packets) + ' (' + pon.formatBytes(p0.tx_bytes) + ')'
			])
		])
		: pon0Badge;

	var hsRes = String(hs.result || '').toUpperCase();
	var hsBadge = hsRes === 'PASS'
		? pon.badge(_('PASS'), 'good')
		: (hsRes === 'FAIL' ? pon.badge(_('FAIL'), 'danger') : pon.badge(_('Not Run'), 'muted'));

	return pon.card(_('Hardware PON MAC & pon0 Telemetry'), macBadge, [
		pon.rows([
			[ _('Eagle ONU10G Dual-PLL'), dualPllRow ],
			[ _('HW MAC Mode / Frame Sync'),
				pon.modeLabel(mac.hw_mode && mac.hw_mode !== 'none' ? mac.hw_mode : 'none') + ' · ' +
				(hwSync ? _('Frame Synced') : _('Unsynced')) +
				(pon.flag(mac.mac_regs_safe) ? '' : (' · ' + _('Regs Gated'))) ],
			[ _('FEC (DS / US) & US AES'),
				(pon.flag(mac.ds_fec) ? _('DS On') : _('DS Off')) + ' / ' +
				(pon.flag(mac.us_fec) ? _('US On') : _('US Off')) + ' · AES: ' +
				(pon.flag(mac.us_aes_enabled) ? _('Enabled') : _('Off')) ],
			[ _('Timing (EqD / Superframe / MPCP TQ)'),
				pon.fmtInt(mac.eqd_tq) + ' TQ / ' + pon.fmtInt(mac.superframe_cnt) + ' / ' + pon.fmtInt(mac.local_mpcp_tq) ],
			[ _('PHY Errors (BIP / HEC / FEC Corr / Uncorr)'),
				pon.fmtInt(cnt.bip_errors) + ' / ' + pon.fmtInt(cnt.hec_errors) + ' / ' +
				pon.fmtInt(cnt.fec_corr_cw) + ' (' + pon.fmtInt(cnt.fec_corr_bytes) + ' B) / ' +
				pon.fmtInt(cnt.fec_uncorr_cw) ],
			[ _('XGEM RX / TX Frames'),
				pon.fmtInt(cnt.xgem_rx_frames) + ' (' + pon.formatBytes(cnt.xgem_rx_bytes) + ') / ' +
				pon.fmtInt(cnt.xgem_tx_frames) + ' (' + pon.formatBytes(cnt.xgem_tx_bytes) + ')' ],
			[ _('EPON RX / TX / CRC & MPCP Gates / Reports'),
				pon.fmtInt(cnt.epon_rx_frames) + ' / ' + pon.fmtInt(cnt.epon_tx_frames) + ' / ' +
				pon.fmtInt(cnt.epon_rx_crc_err) + ' · ' +
				pon.fmtInt(cnt.epon_mpcp_gates) + ' / ' + pon.fmtInt(cnt.epon_mpcp_reports) ],
			[ _('XRDP BBH_RX_WAN / BBH_TX_WAN'),
				'RX ' + pon.fmtInt(cnt.bbh_rx_in) + ' (err ' + pon.fmtInt(cnt.bbh_rx_err) + ') · ' +
				'TX ' + pon.fmtInt(cnt.bbh_tx_pkt) + ' (drop ' + pon.fmtInt(cnt.bbh_tx_drop) + ')' ],
			[ _('WAN Interface (pon0)'), pon0Detail ],
			[ _('Last Dark-Fiber HW Selftest'), E('span', {}, [
				hsBadge,
				hs.detail ? (' ' + hs.detail) : ''
			]) ]
		])
	]);
}

function formatLoidAuth(omci) {
	var raw = (omci && (omci.loid_auth_state || omci.auth_state)) || '';
	var k = String(raw).toLowerCase();
	var codeSuffix = (omci && omci.loid_auth_code != null && omci.loid_auth_code !== '')
		? (' [code=' + omci.loid_auth_code + ']')
		: '';
	if (!k || k === 'idle' || k === 'none')
		return _('No LOID auth result received');
	if (k === 'authenticated' || k === 'pass' || k === 'success' || k === '1')
		return _('Authenticated') + codeSuffix;
	if (/fail|reject|conflict|invalid|error/.test(k))
		return _('Authentication Failed (%s)').format(raw + codeSuffix);
	return String(raw) + codeSuffix;
}

function formatOmciFraming(omci) {
	var f = String((omci && omci.omci_framing) || '').toLowerCase();
	if (/ext|0x0b|0b/.test(f))
		return _('Extended (0x0B)');
	if (/base|0x0a|0a/.test(f))
		return _('Baseline (0x0A)');
	if (omci && pon.flag(omci.extended_supported))
		return _('Extended (0x0B) Ready');
	return _('Baseline (0x0A)');
}

function formatEnhancedSecurity(omci) {
	var es = (omci && typeof omci.enhanced_security === 'object') ? omci.enhanced_security : null;
	if (!es)
		return _('Not provided');
	if (es.enabled === false)
		return pon.badge(_('Disabled'), 'muted');
	var state = String(es.state || 'idle');
	var algo = String(es.algo || 'none');
	var tone = /auth|pass|ok|complete/.test(state.toLowerCase()) ? 'good' :
		(/fail|reject|err/.test(state.toLowerCase()) ? 'danger' : 'muted');
	var label = (algo && algo !== 'none' ? (algo + ' · ') : '') + state;
	return pon.badge(label, tone);
}

function formatOamSummary(oam) {
	if (!oam || typeof oam !== 'object')
		return _('Standby / Idle');
	var parts = [];
	if (pon.isSet(oam.discovery_state))
		parts.push(_('Disc: %s').format(oam.discovery_state));
	if (pon.isSet(oam.ctc_version))
		parts.push('CTC ' + oam.ctc_version);
	if (pon.isSet(oam.auth_state))
		parts.push(_('Auth: %s').format(oam.auth_state));
	if (oam.vlan_count != null)
		parts.push(_('VLANs: %d').format(Number(oam.vlan_count) || 0));
	if (pon.isSet(oam.huawei_e7_state) && oam.huawei_e7_state !== 'idle')
		parts.push('0xE7: ' + oam.huawei_e7_state);
	return parts.length ? parts.join(' · ') : _('Standby / Idle');
}

function buildDatapathFold(st, omci) {
	var dp = (st && typeof st.datapath === 'object' && st.datapath) || (omci && typeof omci.datapath === 'object' && omci.datapath) || {};
	var oam = (omci && typeof omci.oam === 'object') ? omci.oam : {};
	var tconts = Array.isArray(dp.tconts) ? dp.tconts : [];
	var gems = Array.isArray(dp.gems) ? dp.gems : [];
	var vlans = Array.isArray(dp.vlans) ? dp.vlans : [];
	var oamVlans = Array.isArray(dp.oam_vlans) ? dp.oam_vlans : (Array.isArray(oam.vlans) ? oam.vlans : []);
	var mcastVlans = Array.isArray(dp.mcast_vlans) ? dp.mcast_vlans : (Array.isArray(omci.mcast_vlans) ? omci.mcast_vlans : []);
	var cfg = (st && st.config) || {};
	var svcReady = pon.flag(st.service_ready) || pon.flag(omci.service_ready);

	var nodes = [
		pon.rows([
			[ _('Service Ready'), pon.badge(svcReady ? _('Ready') : _('Waiting'), svcReady ? 'good' : 'muted') ],
			[ _('T-CONT / GEM Ports'), pon.value(omci.alloc_count != null ? omci.alloc_count : tconts.length) + ' / ' +
				pon.value(omci.gem_count != null ? omci.gem_count : gems.length) ],
			[ _('ExtVLAN / OAM VLAN Rules'), pon.value(omci.ext_vlan_rules != null ? omci.ext_vlan_rules : vlans.length) + ' / ' +
				pon.value(oam.vlan_count != null ? oam.vlan_count : oamVlans.length) ],
			[ _('Multicast VLANs'), mcastVlans.length
				? mcastVlans.map(function(v) { return pon.fmtVlanId(typeof v === 'object' ? (v.vid != null ? v.vid : v.vlan) : v); }).join(', ')
				: _('None') ],
			[ _('Deferred Alloc-IDs'), pon.value(st.deferred_alloc_count != null ? st.deferred_alloc_count : 0) ],
			[ _('Fraglist GRO Protection'), pon.badge(pon.flag(cfg.disable_fraglist_gro) ? _('Enabled (rx-gro-list off)') : _('Disabled'), pon.flag(cfg.disable_fraglist_gro) ? 'good' : 'warn') ]
		])
	];

	if (tconts.length) {
		nodes.push(E('div', { class: 'tyf-fe-table-wrap', style: 'margin-top:12px' }, [
			E('table', { class: 'tyf-fe-table' }, [
				E('thead', {}, [
					E('tr', {}, [
						E('th', {}, [ _('T-CONT Entity') ]),
						E('th', {}, [ 'Alloc-ID' ]),
						E('th', {}, [ _('Policy / State') ])
					])
				]),
				E('tbody', {}, tconts.map(function(t) {
					return E('tr', {}, [
						E('td', { class: 'tyf-mono' }, [ pon.value(pon.pick(t, [ 'entity_id', 'me_id', 'id', 'idx' ])) ]),
						E('td', { class: 'tyf-mono' }, [ pon.fmtAllocId(pon.pick(t, [ 'alloc_id', 'alloc', 'llid' ])) ]),
						E('td', {}, [ pon.textVal(pon.pick(t, [ 'policy', 'state', 'status' ]), _('Active')) ])
					]);
				}))
			])
		]));
	}

	if (gems.length) {
		nodes.push(E('div', { class: 'tyf-fe-table-wrap', style: 'margin-top:12px' }, [
			E('table', { class: 'tyf-fe-table' }, [
				E('thead', {}, [
					E('tr', {}, [
						E('th', {}, [ _('GEM Port ID') ]),
						E('th', {}, [ _('T-CONT / Alloc-ID') ]),
						E('th', {}, [ _('Direction') ]),
						E('th', {}, [ _('Encryption') ])
					])
				]),
				E('tbody', {}, gems.map(function(g) {
					return E('tr', {}, [
						E('td', { class: 'tyf-mono' }, [ pon.value(pon.pick(g, [ 'port_id', 'gem_id', 'id' ])) ]),
						E('td', { class: 'tyf-mono' }, [ pon.fmtAllocId(pon.pick(g, [ 'alloc_id', 'tcont_id', 'tcont' ])) ]),
						E('td', {}, [ pon.textVal(pon.pick(g, [ 'direction', 'dir' ]), _('Bidirectional')) ]),
						E('td', {}, [ pon.flag(g.enc != null ? g.enc : g.encrypted) ? _('Encrypted') : _('Cleartext') ])
					]);
				}))
			])
		]));
	}

	var allVlans = [];
	vlans.forEach(function(v) {
		allVlans.push({
			src: 'OMCI',
			port: pon.pick(v, [ 'entity_id', 'me_id', 'port', 'uni' ]),
			inVid: pon.pick(v, [ 'filter_outer_vid', 'filter_inner_vid', 'in_vid', 'outer_vid', 'vid', 'vlan' ]),
			outVid: pon.pick(v, [ 'treat_outer_vid', 'treat_inner_vid', 'out_vid', 'target_vid', 'new_vid' ]),
			mode: pon.pick(v, [ 'mode', 'action', 'tag_mode', 'rule' ])
		});
	});
	oamVlans.forEach(function(v) {
		allVlans.push({
			src: 'EPON OAM',
			port: pon.pick(v, [ 'port', 'uni', 'port_id' ]),
			inVid: pon.pick(v, [ 'cvlan', 'in_vid', 'vid', 'default_vid', 'vlan' ]),
			outVid: pon.pick(v, [ 'svlan', 'out_vid', 'target_vid', 'trans_vid' ]),
			mode: pon.pick(v, [ 'mode', 'tag_mode', 'action' ])
		});
	});

	if (allVlans.length) {
		nodes.push(E('div', { class: 'tyf-fe-table-wrap', style: 'margin-top:12px' }, [
			E('table', { class: 'tyf-fe-table' }, [
				E('thead', {}, [
					E('tr', {}, [
						E('th', {}, [ _('Data Source') ]),
						E('th', {}, [ _('Port / Entity') ]),
						E('th', {}, [ _('Filter / Input VLAN') ]),
						E('th', {}, [ _('Target / Output VLAN') ]),
						E('th', {}, [ _('Mode / Action') ])
					])
				]),
				E('tbody', {}, allVlans.map(function(r) {
					return E('tr', {}, [
						E('td', {}, [ E('span', { class: 'tyf-off-tag is-accent' }, [ r.src ]) ]),
						E('td', { class: 'tyf-mono' }, [ pon.value(r.port) ]),
						E('td', { class: 'tyf-mono' }, [ pon.fmtVlanId(r.inVid) ]),
						E('td', { class: 'tyf-mono' }, [ pon.fmtVlanId(r.outVid) ]),
						E('td', {}, [ pon.value(r.mode) ])
					]);
				}))
			])
		]));
	} else if (!tconts.length && !gems.length) {
		nodes.push(pon.note(_('No active T-CONT, GEM port, or VLAN rules provisioned by OLT yet.')));
	}

	return nodes;
}

function alarmBadge(label, active, isWarn) {
	if (active)
		return pon.badge(label, isWarn ? 'warn' : 'danger');
	return pon.badge(label + ': ' + _('Status OK'), 'good');
}

return view.extend({
	_pollFn: null,
	_stopCleanup: null,
	_lastSelftest: null,
	_pending: null,
	_staticBoard: null,
	_fwFlags: null,
	_latestData: null,

	/* Steady-state 5s poll uses 4 RPCs (status embeds optical/omci; rnr embeds flows_parsed) */
	fetchSnapshot: function() {
		var self = this;
		return Promise.all([
			pon.callStatus().catch(function() { return null; }),
			pon.callInterfaces().catch(function() { return null; }),
			pon.callNetworkDevices().catch(function() { return null; }),
			pon.callRnrStatus().catch(function() { return null; })
		]).then(function(res) {
			var st = res[0];
			var snap = {
				pon: st,
				optical: (st && st.optical) || null,
				omci: (st && st.omci) || null,
				board: self._staticBoard || {},
				fw: self._fwFlags || firewallFlags(),
				interfaces: res[1],
				netDevs: res[2],
				rnr: res[3],
				rnrFlows: null
			};
			if (st)
				pon.cacheSet(STATUS_CACHE_KEY, snap);
			return snap;
		});
	},

	loadStaticOnce: function() {
		var self = this;
		return Promise.all([
			uci.load('firewall').then(function() {
				self._fwFlags = firewallFlags();
				return self._fwFlags;
			}).catch(function() {
				self._fwFlags = self._fwFlags || { sw: false, hw: false };
				return self._fwFlags;
			}),
			self._staticBoard
				? Promise.resolve(self._staticBoard)
				: pon.callBoard().then(function(b) {
					self._staticBoard = b || {};
					return self._staticBoard;
				}).catch(function() {
					self._staticBoard = self._staticBoard || {};
					return self._staticBoard;
				})
		]);
	},

	load: function() {
		var self = this;
		pon.ensureCss();
		var cached = pon.cacheGet(STATUS_CACHE_KEY, 300000);
		if (cached && cached.pon) {
			if (cached.board && cached.board.model)
				self._staticBoard = cached.board;
			if (cached.fw)
				self._fwFlags = cached.fw;
			return Promise.resolve({ data: cached, fromCache: true });
		}
		return self.loadStaticOnce().then(function() {
			return self.fetchSnapshot().then(function(snap) {
				return { data: snap, fromCache: false };
			});
		});
	},

	runSelftest: function(refreshFn) {
		var self = this;
		return pon.callSelftest().then(function(res) {
			self._lastSelftest = res || { ok: false };
			var checks = pon.normalizeSelftestChecks(res);
			var passed = checks.filter(function(c) { return c.status === 'pass' || c.passed === true; }).length;
			var failed = checks.filter(function(c) { return c.status === 'fail' || c.passed === false; }).length;
			var msg = checks.length
				? _('Self-test finished: %d passed, %d failed (laser remained strictly OFF).').format(passed, failed)
				: (res && res.ok !== false ? _('Hardware self-test passed (laser remained strictly OFF).') : _('Hardware self-test reported failures. Check Diagnostics.'));
			ui.addNotification(null, E('p', {}, [ msg ]), failed > 0 || (res && res.ok === false) ? 'warning' : 'info');
			if (typeof refreshFn === 'function')
				return refreshFn();
		}).catch(function(err) {
			ui.addNotification(_('Self-Test Failed'), E('p', {}, [ String((err && err.message) || err) ]), 'danger');
		});
	},

	buildSafetyNodes: function(st, opt, stInfo, lsr, refreshFn) {
		var self = this;
		var alarms = opt.alarms || [];
		var warnings = opt.warnings || [];
		var hasTempA = pon.hasFlag(alarms, 'temp_high') || pon.hasFlag(alarms, 'temp_low');
		var hasTempW = pon.hasFlag(warnings, 'temp_high') || pon.hasFlag(warnings, 'temp_low');
		var hasVccA = pon.hasFlag(alarms, 'vcc_high') || pon.hasFlag(alarms, 'vcc_low');
		var hasVccW = pon.hasFlag(warnings, 'vcc_high') || pon.hasFlag(warnings, 'vcc_low');
		var hasBiasA = pon.hasFlag(alarms, 'bias_high') || pon.hasFlag(alarms, 'bias_low');
		var hasBiasW = pon.hasFlag(warnings, 'bias_high') || pon.hasFlag(warnings, 'bias_low');
		var hasTxPA = pon.hasFlag(alarms, 'tx_power_high') || pon.hasFlag(alarms, 'tx_power_low');
		var hasTxPW = pon.hasFlag(warnings, 'tx_power_high') || pon.hasFlag(warnings, 'tx_power_low');
		var hasRxPA = pon.hasFlag(alarms, 'rx_power_high') || pon.hasFlag(alarms, 'rx_power_low');
		var hasRxPW = pon.hasFlag(warnings, 'rx_power_high') || pon.hasFlag(warnings, 'rx_power_low');

		var gpioStr = lsr.gpio12 === undefined
			? (lsr.emitting ? _('HIGH (1 · Enabled)') : _('LOW (0 · Safe OFF)'))
			: (pon.flag(lsr.gpio12) ? _('HIGH (1 · Enabled)') : _('LOW (0 · Safe OFF)'));
		var softDisStr = lsr.softTxDisable === undefined
			? '—'
			: (pon.flag(lsr.softTxDisable) ? _('LOCKED (A2h 0x6E[6]=1)') : _('CLEARED (A2h 0x6E[6]=0)'));
		var oeStr = lsr.laserOe === undefined
			? (lsr.emitting ? _('1 (Enabled)') : _('0 (Blocked)'))
			: (pon.flag(lsr.laserOe) ? _('1 (Enabled)') : _('0 (Blocked)'));

		var laserActionBtn = (lsr.emitting || lsr.armed)
			? E('button', {
				type: 'button',
				class: 'cbi-button cbi-button-negative',
				click: ui.createHandlerFn(self, function() { return pon.disableLaserSafe(refreshFn); })
			}, [ _('Shut Off Laser TX (Safe)') ])
			: E('button', {
				type: 'button',
				class: 'cbi-button cbi-button-action',
				click: function() { pon.openLaserConfirmModal(refreshFn); }
			}, [ _('Enable Laser TX…') ]);

		var selftestBtn = E('button', {
			type: 'button',
			class: 'cbi-button',
			click: ui.createHandlerFn(self, function() { return self.runSelftest(refreshFn); })
		}, [ _('Run Hardware Self-Test') ]);

		var selftestInline = null;
		if (self._lastSelftest) {
			var checks = pon.normalizeSelftestChecks(self._lastSelftest);
			var passed = checks.filter(function(c) { return c.status === 'pass' || c.passed === true; }).length;
			var failed = checks.filter(function(c) { return c.status === 'fail' || c.passed === false; }).length;
			var allOk = failed === 0 && self._lastSelftest.ok !== false && self._lastSelftest.passed !== false;
			selftestInline = E('p', { class: 'tyf-note' }, [
				pon.badge(allOk ? _('Self-Test Passed') : _('Self-Test Failed'), allOk ? 'good' : 'danger'),
				' ',
				checks.length
					? _('%d / %d checks passed (laser verified OFF).').format(passed, checks.length)
					: (allOk ? _('All checks passed.') : _('See Diagnostics for details.')),
				' ',
				E('a', { href: L.url('admin/onu/diagnostics') }, [ _('Open Diagnostics →') ])
			]);
		}

		return [
			pon.rows([
				[ _('GPIO 12 (TX_EN)'), gpioStr ],
				[ _('GN28L97B Soft TX Disable'), softDisStr ],
				[ _('WAN_TOP laser_oe'), oeStr ],
				[ _('Rogue ONU Alarm'), pon.badge(pon.flag(st.rogue_alarm) ? _('Active') : _('Alarm Clear'), pon.flag(st.rogue_alarm) ? 'danger' : 'good') ],
				[ _('TX Block Reason'), pon.fmtBlockReason(lsr.blockReason) ],
				[ _('SFF-8472 Alarm / Warning Flags'), pon.value(opt.alarm_flags) + ' / ' + pon.value(opt.warning_flags) ]
			]),
			E('div', { class: 'tyf-alarm-row' }, [
				alarmBadge(_('RX LOS'), stInfo.los === true || pon.hasFlag(alarms, 'rx_los'), false),
				alarmBadge(_('TX Fault'), stInfo.txFault || pon.hasFlag(alarms, 'tx_fault'), false),
				alarmBadge(_('Temp'), hasTempA || hasTempW, !hasTempA),
				alarmBadge(_('Vcc'), hasVccA || hasVccW, !hasVccA),
				alarmBadge(_('Bias'), hasBiasA || hasBiasW, !hasBiasA),
				alarmBadge(_('Optical TX Power'), hasTxPA || hasTxPW, !hasTxPA),
				alarmBadge(_('RX Power'), hasRxPA || hasRxPW, !hasRxPA)
			]),
			E('div', { class: 'tyf-actions' }, [ laserActionBtn, selftestBtn ]),
			selftestInline,
			pon.note(_('Class 1/1M 1270 nm eye-safety & anti-rogue-ONU protection keeps TX locked OFF until explicitly confirmed and downstream OLT signal is present.'))
		];
	},

	buildSections: function(data, refreshFn) {
		var st = (data && data.pon) || {};
		var opt = Object.assign({}, st.optical || {}, (data && data.optical) || {});
		var omci = Object.assign({}, st.omci || {}, (data && data.omci) || {});
		var oam = (omci && typeof omci.oam === 'object') ? omci.oam : {};
		var fac = st.factory_identity || {};
		var rnr = (data && data.rnr) || {};
		var fp = rnr.fastpath || {};
		var natc = rnr.natc || {};
		var fw = (data && data.fw) || this._fwFlags || firewallFlags();

		var stInfo = pon.ponState(st, opt);
		var lsr = pon.getLaserState(st, opt);

		var calValid = fac.bosa_cal_valid;
		var calStatus = calValid === true ? _('Configured') :
			(calValid === false ? _('Not Ready') : (opt.present ? _('Configured') : _('Not provided')));
		var calHint = opt.present
			? _('ubi_factory primary · DDMI available')
			: _('ubi_factory NVMEM calibration status');

		var rnrLoaded = !!rnr.driver_loaded;
		var rnrActive = rnrLoaded && !!rnr.enabled && (!!fp.enabled || !!natc.tables_ready);
		var rnrVal = !rnrLoaded ? _('Unavailable') : (rnrActive ? _('NATC Fastpath') : _('Disabled'));
		var rnrHint = rnrLoaded
			? _('8-Core GEN4 · %s hits / %s flows').format(pon.fmtCompactNum(fp.hits || 0), pon.value(natc.active_flows || 0))
			: _('bcm6856-rnr-offload not loaded');

		var rxTxStr = pon.fmtDbm(opt.rx_power_dbm) + ' / ' + pon.fmtDbm(opt.tx_power_dbm);

		var hasActiveMode = pon.isSet(st.active_mode) && String(st.active_mode).toLowerCase() !== 'none';
		var protoTileVal = hasActiveMode ? pon.modeLabel(st.active_mode) : pon.modeLabel(st.mode);
		var protoTileHint = hasActiveMode
			? _('Configured: %s').format(pon.modeLabel(st.configured_mode || st.mode))
			: _('From active driver mode');

		var tiles = pon.grid([
			pon.tile(_('Active Protocol'), protoTileVal, protoTileHint),
			pon.tile(_('Optical Temperature'), pon.fmtTemp(opt.temperature_c), _('From A2h 0x60/0x61')),
			pon.tile(_('Rx / Tx Power'), rxTxStr, 'A2h 0x66~0x69'),
			pon.tile(_('Optical TX'), lsr.emitting ? _('Allowed') : _('Shut Off'), 'GPIO 12 · A2h 0x6E · laser_oe'),
			pon.tile(_('Optical Calibration'), calStatus, calHint),
			pon.tile(_('Runner Hardware Offload'), rnrVal, rnrHint)
		]);

		var omciLive = !!omci.running;
		var svcReady = pon.flag(st.service_ready) || pon.flag(omci.service_ready);
		var regBadge = stInfo.o7Stop
			? pon.badge(_('O7 Emergency Stop'), 'danger')
			: (svcReady ? pon.badge(_('Service Ready'), 'good') : pon.badge(_('Awaiting Provisioning'), 'muted'));

		var lastFail = pon.pick(omci, [ 'last_auth_failure' ]) || pon.pick(oam, [ 'last_auth_failure' ]);
		var regRows = [
			[ _('Activation State'), pon.value(st.onu_state || stInfo.code) ],
			[ 'ONU-ID', pon.value(st.onu_id) ],
			[ _('OMCI Status'), pon.badge(omciLive ? _('Valid') : _('Unavailable'), omciLive ? 'good' : 'muted') ],
			[ _('OMCI Framing'), formatOmciFraming(omci) ],
			[ _('ME 332 Enhanced Security'), formatEnhancedSecurity(omci) ],
			[ _('OLT Vendor'), pon.value(omci.olt_vendor) ],
			[ _('OLT LOID Auth'), formatLoidAuth(omci) ]
		];
		if (pon.isSet(lastFail) && String(lastFail).toLowerCase() !== 'none') {
			regRows.push([ _('Last Auth Failure'), pon.badge(String(lastFail), 'danger') ]);
		}
		regRows.push(
			[ _('OMCI RX / TX'), pon.value(omci.rx_frames != null ? omci.rx_frames : 0) + ' / ' + pon.value(omci.tx_frames != null ? omci.tx_frames : 0) ],
			[ _('Managed Entities / GEM / T-CONT'), pon.value(omci.me_count != null ? omci.me_count : 0) + ' / ' +
				pon.value(omci.gem_count != null ? omci.gem_count : 0) + ' / ' +
				pon.value(omci.alloc_count != null ? omci.alloc_count : 0) ],
			[ _('EPON CTC OAM'), formatOamSummary(oam) ],
			[ _('WAN SerDes RESCAL / PMI'), formatSerdesSummary(st.serdes) ],
			[ _('Front-Panel LEDs'), formatLedSummary(st.leds, stInfo) ]
		);

		var regCard = pon.card(_('Registration & Authentication'), regBadge, [
			pon.rows(regRows),
			pon.note(_('O5 means the optical link is activated; service usability still depends on OLT provisioning and WAN configuration.'))
		]);

		var hwMacCard = buildHwMacCard(st);

		var netCard = pon.card(_('Service Networks'), null, [
			pon.networksGrid(data && data.interfaces),
			pon.link(_('Manage Interfaces'), 'admin/network/network')
		]);

		return {
			st: st,
			opt: opt,
			omci: omci,
			rnr: rnr,
			fw: fw,
			stInfo: stInfo,
			lsr: lsr,
			linkPanel: data && data.pon
				? pon.ponLinkPanel(st, opt, { onRefresh: refreshFn })
				: E('p', { class: 'alert-message warning' }, [ _('Failed to read PON status.') ]),
			tiles: tiles,
			regCard: regCard,
			hwMacCard: hwMacCard,
			netCard: netCard
		};
	},

	stopPolling: function() {
		if (this._pollFn) {
			try { poll.remove(this._pollFn); } catch (e) {}
			this._pollFn = null;
		}
		if (this._stopCleanup) {
			window.removeEventListener('pagehide', this._stopCleanup);
			window.removeEventListener('beforeunload', this._stopCleanup);
			this._stopCleanup = null;
		}
	},

	render: function(initialLoaded) {
		var self = this;
		pon.ensureCss();
		self.stopPolling();

		var fromCache = !!(initialLoaded && initialLoaded.fromCache);
		var initial = (initialLoaded && initialLoaded.data !== undefined) ? initialLoaded.data : initialLoaded;
		self._latestData = initial;

		var last = (initial && initial.pon && !fromCache) ? new Date() : null;
		var board = (initial && initial.board) || self._staticBoard || {};
		var boardModel = board.model || 'Broadcom BCM685xx';
		var updatedEl = E('span', { class: 'tyf-updated' });
		var warningEl = E('p', { class: 'alert-message warning', role: 'status', hidden: !!(initial && initial.pon) },
			[ _('Failed to read status; no live data yet.') ]);
		var refreshBtn = null;

		/* Persistent card slots — updated in-place without destroying page DOM */
		var slotLink = E('div', { class: 'tyf-slot' });
		var slotTiles = E('div', { class: 'tyf-slot' });
		var slotReg = E('div', { class: 'tyf-slot' });
		var slotHwMac = E('div', { class: 'tyf-slot' });

		var datapathBody = E('div', {});
		var foldDatapath = E('details', { class: 'tyf-fold', 'data-tyf-fold': 'datapath' }, [
			E('summary', {}, [ _('OMCI / OAM Data-Path (T-CONT / GEM / VLAN)') ]),
			datapathBody
		]);

		var slotNets = E('div', { class: 'tyf-slot' });

		var portsBody = E('div', {});
		var foldPorts = E('details', { class: 'tyf-fold', 'data-tyf-fold': 'ports' }, [
			E('summary', {}, [ _('Physical Ports & Cumulative Traffic') ]),
			portsBody
		]);

		var safetyBody = E('div', {});
		var foldSafety = E('details', { class: 'tyf-fold', 'data-tyf-fold': 'safety' }, [
			E('summary', {}, [ _('10G Laser Eye-Safety Interlock & SFF-8472 Alarms') ]),
			safetyBody
		]);

		var footerEl = pon.note(boardModel + ' · ' + ((board.release && board.release.description) || _('Firmware info not provided')));

		var offloadCtrl = pon.createRunnerOffloadCard(
			initial && initial.rnr,
			initial && initial.rnrFlows,
			initial && initial.pon,
			initial && initial.netDevs,
			(initial && initial.fw) || self._fwFlags || firewallFlags()
		);
		var slotOffload = E('div', { class: 'tyf-slot' }, [ offloadCtrl.el ]);

		var liveEl = E('div', { class: 'tyf-live' }, [
			slotLink,
			slotTiles,
			slotReg,
			slotHwMac,
			foldDatapath,
			slotOffload,
			slotNets,
			foldPorts,
			foldSafety,
			footerEl
		]);

		function showTime() {
			updatedEl.textContent = last
				? _('Updated %s · 5s refresh').format(last.toLocaleTimeString())
				: (fromCache ? _('Cached · refreshing…') : _('Awaiting initial read'));
		}

		function updateFoldIfOpen(foldEl, bodyEl, renderFn, force) {
			if (force || foldEl.open)
				dom.content(bodyEl, renderFn());
		}

		function updateSlots(next, forceAllFolds) {
			self._latestData = next;
			var sec = self.buildSections(next, refresh);
			dom.content(slotLink, sec.linkPanel);
			dom.content(slotTiles, sec.tiles);
			dom.content(slotReg, sec.regCard);
			dom.content(slotHwMac, sec.hwMacCard);
			updateFoldIfOpen(foldDatapath, datapathBody, function() {
				return buildDatapathFold(sec.st, sec.omci);
			}, forceAllFolds);
			offloadCtrl.update(sec.rnr, next && next.rnrFlows, sec.st, next && next.netDevs, sec.fw);
			dom.content(slotNets, sec.netCard);
			updateFoldIfOpen(foldPorts, portsBody, function() {
				return pon.portsGrid(next && next.netDevs, sec.rnr);
			}, forceAllFolds);
			updateFoldIfOpen(foldSafety, safetyBody, function() {
				return self.buildSafetyNodes(sec.st, sec.opt, sec.stInfo, sec.lsr, refresh);
			}, forceAllFolds);
			var b = (next && next.board) || self._staticBoard || {};
			if (b.model || (b.release && b.release.description)) {
				footerEl.textContent = (b.model || 'Broadcom BCM685xx') + ' · ' +
					((b.release && b.release.description) || _('Firmware info not provided'));
			}
		}

		foldDatapath.addEventListener('toggle', function() {
			if (foldDatapath.open && self._latestData) {
				var st = self._latestData.pon || {};
				var omci = Object.assign({}, st.omci || {}, self._latestData.omci || {});
				dom.content(datapathBody, buildDatapathFold(st, omci));
			}
		});
		foldPorts.addEventListener('toggle', function() {
			if (foldPorts.open && self._latestData)
				dom.content(portsBody, pon.portsGrid(self._latestData.netDevs, self._latestData.rnr));
		});
		foldSafety.addEventListener('toggle', function() {
			if (foldSafety.open && self._latestData) {
				var st = self._latestData.pon || {};
				var opt = Object.assign({}, st.optical || {}, self._latestData.optical || {});
				var stInfo = pon.ponState(st, opt);
				var lsr = pon.getLaserState(st, opt);
				dom.content(safetyBody, self.buildSafetyNodes(st, opt, stInfo, lsr, refresh));
			}
		});

		function refresh() {
			if (!document.body.contains(root)) {
				self.stopPolling();
				return Promise.resolve();
			}
			if (self._pending)
				return self._pending;
			if (refreshBtn)
				refreshBtn.disabled = true;
			self._pending = self.fetchSnapshot().then(function(next) {
				if (!document.body.contains(root)) {
					self.stopPolling();
					return;
				}
				updateSlots(next, false);
				warningEl.hidden = !!(next && next.pon);
				if (next && next.pon) {
					fromCache = false;
					last = new Date();
				}
			}).catch(function() {
				warningEl.hidden = false;
				warningEl.textContent = last
					? _('Refresh failed; the state below is from the last successful read, not live.')
					: _('Failed to read status; no live data yet.');
			}).finally(function() {
				self._pending = null;
				if (refreshBtn)
					refreshBtn.disabled = false;
				showTime();
			});
			return self._pending;
		}

		updateSlots(initial, false);
		showTime();

		var header = pon.pageHeader(
			boardModel,
			_('Status'),
			_('Optical link, hardware offload, and service networks at a glance. Interface up does not imply Internet reachability.'),
			updatedEl,
			refresh
		);
		refreshBtn = header.querySelector('.tyf-refresh-controls .cbi-button');

		var root = E('div', { class: 'tyf-pon cbi-map' }, [
			header,
			warningEl,
			liveEl
		]);

		if (fromCache) {
			self.loadStaticOnce().then(function() {
				if (document.body.contains(root))
					return refresh();
			});
		}

		self._pollFn = function() {
			if (typeof document !== 'undefined') {
				if (document.hidden)
					return Promise.resolve();
				if (document.body && !document.body.contains(root)) {
					self.stopPolling();
					return Promise.resolve();
				}
			}
			return refresh();
		};
		self._stopCleanup = function() { self.stopPolling(); };
		window.addEventListener('pagehide', self._stopCleanup);
		window.addEventListener('beforeunload', self._stopCleanup);
		poll.add(self._pollFn, 5);

		return root;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
