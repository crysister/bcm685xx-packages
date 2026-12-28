// SPDX-License-Identifier: GPL-2.0-or-later
// Broadcom BCM68560_B1 Forwarding Offload & Phase A Host-Path Acceleration Tab
// (32 MiB FPM DDR TX, 64-slot Host TX Ring, UBUS_SLV GIC_SPI 128 IRQ NAPI, NATC Flow Table).

'use strict';
'require view';
'require dom';
'require poll';
'require bcm6856-rnr.ui as rui';

var POLL_SECONDS = 3;
var CACHE_KEY = 'bcm6856_accel_offload_v2';
var FLOWS_PER_PAGE = 50;

var FEATURE_I18N = {
	natc_l3:       { name: _('NATC L3 IPv4'),      desc: _('Routed/NAT IPv4 5-tuple hardware cache & DDR Table 0 (16B)') },
	natc_l2b:      { name: _('NATC L2 Bridge'),    desc: _('Hardware L2 bridging via NATC + XRDP TCAM lookup') },
	ipv6_offload:  { name: _('IPv6 Offload (Tbl 1)'), desc: _('32-byte key native IPv6 forwarding offload in NATC Table 1') },
	vlan_rewrite:  { name: _('Hardware VLAN'),     desc: _('Zero-copy 802.1Q VLAN push/pop via BBH_TX SOP shift') },
	pppoe_offload: { name: _('PPPoE Encap'),       desc: _('Zero-copy PPPoE 8B session encap/decap for FTTH WAN acceleration') },
	hw_counters:   { name: _('HW Flow Counters'),  desc: _('CACHE_FLUSH readback of 28b pkt / 36b byte counters') },
	fakeip_guard:  { name: _('Fake-IP & DNS Lock'), desc: _('Blocks 198.18.0.0/15, fc00::/18 & port 53 from polluting NATC flow tables') }
};

return view.extend({
	load: function () {
		rui.loadCss();
		return Promise.resolve(null);
	},

	render: function () {
		rui.loadCss();

		var alertSlot = E('div');
		var msgSlot = E('div');
		var hostKpiSlot = E('div');
		var selftestSlot = E('div');
		var flowCountSlot = E('span');
		var flowTableSlot = E('div');
		var flowPagerSlot = E('div');

		var lastRes = null;
		var lastFlows = [];
		var flowProto = 'all';
		var flowQuery = '';
		var flowPage = 0;
		var searchTimer = null;
		var busy = false;
		var natcTestBusy = false;
		var natcTestOutcome = null;
		var refreshInFlight = null;
		var pollFn = null;

		function flashMsg(text, tone) {
			dom.content(msgSlot, text ? rui.notice(text, tone || '') : '');
		}

		function setGlobalEnabled(en) {
			if (busy) return;
			busy = true;
			syncInteractiveDisabled();
			flashMsg(en ? _('Enabling NATC hardware fastpath…') : _('Disabling NATC flow engine…'), '');
			rui.callSafe(function () { return rui.callSetEnabled(!!en); }).then(function (r) {
				busy = false;
				if (!r || r.__rpcError || r.ok === false) {
					flashMsg(_('Failed to switch offload state') + ((r && (r.error || r.__rpcError)) ? (': ' + (r.error || r.__rpcError)) : ''), 'err');
				} else {
					flashMsg(en ? _('NATC hardware fastpath enabled') : _('Switched to host-bridge mode'), 'ok');
				}
				return refresh();
			});
		}

		function toggleFeature(id, nextOn) {
			if (busy) return;
			busy = true;
			syncInteractiveDisabled();
			rui.callSafe(function () { return rui.callSetFeature(id, !!nextOn); }).then(function (r) {
				busy = false;
				if (!r || r.__rpcError || r.ok === false) {
					flashMsg(_('Failed to update feature') + ': ' + id, 'err');
				} else {
					flashMsg(_('Updated feature %s').format(id), 'ok');
				}
				return refresh();
			});
		}

		function togglePolicy(flag, nextOn) {
			if (busy) return;
			busy = true;
			syncInteractiveDisabled();
			rui.callSafe(function () { return rui.callSetFpPolicy(flag, !!nextOn); }).then(function (r) {
				busy = false;
				if (!r || r.__rpcError || r.ok === false) {
					flashMsg(_('Failed to update Runner policy') + ': ' + flag, 'err');
				} else {
					flashMsg(_('Updated Core 0 policy %s -> %s').format(flag, nextOn ? _('ON') : _('OFF')), 'ok');
				}
				return refresh();
			});
		}

		function doFlush() {
			if (busy) return;
			rui.confirmModal(_('Flush NATC Flow Table'),
				_('Clear all active hardware-offloaded entries from NATC DDR table 0? Active connections will smoothly re-learn via TC_SETUP_FT.'),
				{ confirmLabel: _('Flush'), danger: true }
			).then(function (ok) {
				if (!ok || busy) return;
				busy = true;
				syncInteractiveDisabled();
				rui.callSafe(rui.callFlush).then(function (r) {
					busy = false;
					flashMsg((r && r.ok) ? _('NATC table 0 flushed') : _('Flush failed'), (r && r.ok) ? 'ok' : 'err');
					return refresh();
				});
			});
		}

		function runSelftest() {
			if (natcTestBusy) return;
			natcTestBusy = true;
			if (lastRes) renderSelftest(lastRes);
			rui.callSafe(rui.callSelftest).then(function (r) {
				natcTestBusy = false;
				if (r && r.passed)
					natcTestOutcome = { label: _('PASS'), tone: 'ok', detail: r.output || 'PASS' };
				else if (r && r.skipped)
					natcTestOutcome = { label: _('SKIP'), tone: 'warn', detail: r.output || 'SKIP' };
				else
					natcTestOutcome = { label: _('FAIL'), tone: 'err', detail: (r && (r.output || r.__rpcError)) || 'FAIL' };
				if (lastRes) renderSelftest(lastRes);
			});
		}

		/* Persistent Header (keeps HW Offload switch & Flush button intact across 3s polls) */
		var hdrPillMode = rui.pill(_('Disabled'), 'warn');
		var hdrPillTx = rui.pill(_('SBPM TX'), '');
		var hdrPillIrq = rui.pill(_('hrtimer Poll'), 'warn');
		var globalSwitch = rui.toggleSwitch(false, setGlobalEnabled, { disabled: true, label: _('HW Offload') });
		var flushBtn = rui.button(_('Flush Flows'), { small: true, icon: 'trash', kind: 'danger', disabled: true, onClick: doFlush });
		var headerEl = rui.header(_('Forwarding & Host Offload'), {
			icon: 'zap',
			subtitle: _('BCM68560_B1 NATC hardware flow offload & Phase A zero-PSRAM host datapath (32 MiB FPM DDR TX + GIC_SPI 128 IRQ)'),
			badges: [hdrPillMode, hdrPillTx, hdrPillIrq],
			actions: [
				E('div', { 'class': 'rnr-row', style: 'gap:8px;padding:0 6px' }, [
					E('span', { style: 'font-size:12px;color:var(--rnr-text-2)' }, [_('HW Offload')]),
					globalSwitch
				]),
				flushBtn,
				rui.button(_('Refresh'), { small: true, icon: 'refresh', onClick: refresh })
			]
		});

		/* Persistent Proxy Policy Card (switches stay intact across 3s polls) */
		var pxRatioPill = rui.pill(_('Fake-IP 198.18.0.0/15'), 'accent');
		var swFakeip = rui.toggleSwitch(false, function (v) { togglePolicy('fakeip_bypass', v); }, { disabled: true, label: _('Fake-IP & DNS HW Bypass') });
		var swQuic = rui.toggleSwitch(false, function (v) { togglePolicy('drop_quic', v); }, { disabled: true, label: _('Fake-IP QUIC HW Dropper') });
		var swV6 = rui.toggleSwitch(false, function (v) { togglePolicy('ipv6_fastpath', v); }, { disabled: true, label: _('IPv6 Dual-Stack Fastpath') });
		var pillFakeipPkts = rui.pill(_('Bypassed 0 pkts'), '');
		var pillGuardedFlows = rui.pill(_('Guarded 0 flows'), '', { dot: false });
		var pillQuic = rui.pill(_('Off (QUIC Allowed)'), '');
		var pillV6 = rui.pill(_('v6 Hits 0 · Miss 0'), '');
		var pillAes = rui.pill(_('SW Crypto'), 'warn');
		var pillTproxy = rui.pill(_('nft TPROXY Missing'), 'warn');
		var pillCc = rui.pill('TCP CUBIC', '');
		var pillAff = rui.pill(_('RX IRQ Affinity: CPU 0-1'), '');
		var pillVlanPpp = rui.pill(_('VLAN 0 · PPPoE 0'), 'ok');
		var pillPolHex = rui.pill(_('Policy 0x5'), '', { dot: false });

		var proxyCard = rui.card(_('mihomo Transparent Proxy & Dual-Stack Fastpath'), [
			E('div', { 'class': 'rnr-grid rnr-grid-3' }, [
				E('div', { 'class': 'rnr-feat-card' }, [
					E('div', { 'class': 'rnr-between' }, [
						E('span', { style: 'font-size:13px;font-weight:600;color:var(--rnr-text)' }, [_('Fake-IP & DNS HW Bypass')]),
						swFakeip
					]),
					E('span', { style: 'font-size:12px;color:var(--rnr-text-3);line-height:1.4' }, [
						_('Core 0 skips NATC for 198.18.0.0/15, fc00::/18 & port 53 so mihomo Fake-IP traffic escalates cleanly to TPROXY without cache pollution')
					]),
					E('div', { 'class': 'rnr-row' }, [pillFakeipPkts, pillGuardedFlows])
				]),
				E('div', { 'class': 'rnr-feat-card' }, [
					E('div', { 'class': 'rnr-between' }, [
						E('span', { style: 'font-size:13px;font-weight:600;color:var(--rnr-text)' }, [_('Fake-IP QUIC HW Dropper')]),
						swQuic
					]),
					E('span', { style: 'font-size:12px;color:var(--rnr-text-3);line-height:1.4' }, [
						_('Wire-speed drops UDP/443 destined to 198.18.0.0/15 & fc00::/18 on Core 0 (0% CPU) to force TCP/443 HTTP/2 + GRO + XTLS-Vision')
					]),
					E('div', { 'class': 'rnr-row' }, [pillQuic])
				]),
				E('div', { 'class': 'rnr-feat-card' }, [
					E('div', { 'class': 'rnr-between' }, [
						E('span', { style: 'font-size:13px;font-weight:600;color:var(--rnr-text)' }, [_('IPv6 Dual-Stack Fastpath')]),
						swV6
					]),
					E('span', { style: 'font-size:12px;color:var(--rnr-text-3);line-height:1.4' }, [
						_('Native IPv6 TCP/UDP L3 routing offloaded via NATC Table 1 (32-byte key, 8,192 flows, zero checksum recompute)')
					]),
					E('div', { 'class': 'rnr-row' }, [pillV6])
				])
			]),
			E('div', { 'class': 'rnr-row', style: 'gap:8px;flex-wrap:wrap;padding-top:4px' }, [
				pillAes, pillTproxy, pillCc, pillAff, pillVlanPpp, pillPolHex
			])
		], {
			compact: true,
			icon: 'shield',
			badge: pxRatioPill,
			subtitle: _('Phase B heterogenous split: direct IPv4/IPv6 at 2.5G wire-speed in Runner NATC, Fake-IP proxy traffic to Brahma-B53 ARMv8 AES-CE')
		});

		/* Persistent Hardware Feature Switches (built once per feature list, updated in-place) */
		var featMaskPill = rui.pill(_('Mask 0x0'), 'accent', { dot: false });
		var featGrid = E('div', { 'class': 'rnr-feat-grid' });
		var featMap = {};
		var featSig = '';
		var featCard = rui.card(_('Hardware Offload Capabilities'), [featGrid], {
			compact: true,
			icon: 'sliders',
			badge: featMaskPill,
			subtitle: _('Toggle transparent Linux TC_SETUP_FT flow offload features backed by NATC DDR table 0')
		});

		function syncInteractiveDisabled() {
			var driverLoaded = !!(lastRes && lastRes.driver_loaded);
			var dis = !driverLoaded || busy;
			rui.updateToggleSwitch(globalSwitch, globalSwitch._checked, dis);
			flushBtn.disabled = dis;
			rui.updateToggleSwitch(swFakeip, swFakeip._checked, dis);
			rui.updateToggleSwitch(swQuic, swQuic._checked, dis);
			rui.updateToggleSwitch(swV6, swV6._checked, dis);
			Object.keys(featMap).forEach(function (id) {
				var it = featMap[id];
				rui.updateToggleSwitch(it.sw, it.sw._checked, dis);
			});
		}

		function updateHeader(res) {
			var en = !!(res && res.enabled);
			var fp = (res && res.fastpath) || {};
			var hp = (res && res.host_path) || {};
			var driverLoaded = !!(res && res.driver_loaded);
			rui.updatePill(hdrPillMode, fp.enabled ? _('NATC Fastpath') : (en ? _('Host Bridge') : _('Disabled')), fp.enabled ? 'ok' : 'warn');
			rui.updatePill(hdrPillTx, hp.fpm_tx_ready ? _('FPM 32 MiB DDR TX') : _('SBPM TX'), hp.fpm_tx_ready ? 'accent' : '');
			rui.updatePill(hdrPillIrq, hp.use_rx_irq ? _('IRQ %d NAPI').format(hp.rx_irq || 18) : _('hrtimer Poll'), hp.use_rx_irq ? 'ok' : 'warn');
			rui.updateToggleSwitch(globalSwitch, en, !driverLoaded || busy);
			flushBtn.disabled = !driverLoaded || busy;
		}

		function renderHostKpis(res) {
			var hp = (res && res.host_path) || {};
			var fp = (res && res.fastpath) || {};
			var natc = (res && res.natc) || {};
			var ctrs = (res && res.natc_ctrs_tbl0) || {};
			var ft = (res && res.ft) || {};

			var fpmAvail = hp.fpm_tokens_avail || 0;
			var fpmCap = 64576;
			var fpmUsed = Math.max(0, fpmCap - fpmAvail);
			var hits = Number(fp.hits || 0);
			var miss = Number(fp.miss || 0);
			var hitRate = (hits + miss) > 0 ? ((hits * 100) / (hits + miss)).toFixed(1) + '%' : '—';

			dom.content(hostKpiSlot, rui.kpiGrid([
				rui.kpiCard({
					label: _('FPM 32 MiB DDR TX'),
					value: rui.fmtNum(hp.fpm_pkts || 0),
					unit: _('pkts'),
					badge: rui.pill(hp.fpm_tx_ready ? _('Auto-Free ON') : _('Inactive'), hp.fpm_tx_ready ? 'ok' : 'warn'),
					bar: rui.capacityBar(fpmUsed, fpmCap, {
						tone: hp.fpm_errors > 0 ? 'err' : 'ok',
						label: _('Pool %s · Fail %s').format(hp.fpm_phys || '—', rui.fmtNum(hp.fpm_fail || 0)),
						rightText: _('%s free').format(rui.fmtNum(fpmAvail))
					}),
					sub: _('SBPM Fallback: %s · Err: %s').format(rui.fmtNum(hp.sbpm_pkts || 0), rui.fmtNum(hp.fpm_errors || 0))
				}),
				rui.kpiCard({
					label: _('64-Slot Host TX Ring'),
					value: hp.tx_ring_active ? '64' : '1',
					unit: _('slots'),
					badge: rui.pill(hp.tx_ring_active ? _('Decoupled') : _('Legacy'), hp.tx_ring_active ? 'accent' : ''),
					sub: _('Prod %s · Cons %s').format(String(hp.tx_prod || 0), String(hp.tx_cons || '0x0c00')),
					delta: 'BBH ' + rui.fmtBytes(hp.bbh_ddrbyte || 0)
				}),
				rui.kpiCard({
					label: _('UBUS_SLV Host RX IRQ'),
					value: rui.fmtNum((hp.rx_irq_count || 0) + (hp.rx_irq1_count || 0)),
					unit: _('IRQs'),
					badge: rui.pill(hp.use_rx_irq
						? ((hp.rx_irq1 > 0 && hp.rx_irq1_count > 0)
							? ('RSS 2Q · SPI 128+129')
							: ('GIC_SPI 128 · IRQ ' + (hp.rx_irq || 18)))
						: _('hrtimer'), hp.use_rx_irq ? 'ok' : 'warn'),
					sub: (hp.rx_irq1 > 0 && (hp.rx_irq1_count > 0 || hp.rx_c7_pkts > 0))
						? _('Q0 %s · Q1 %s · IER %s').format(rui.fmtNum(hp.rx_irq_count || 0), rui.fmtNum(hp.rx_irq1_count || 0), hp.ubus_slv_ier || '0x0')
						: ('IER ' + (hp.ubus_slv_ier || '0x0') + ' · SBPM ' + (hp.sbpm_gl_bac || '0x0')),
					delta: _('Zero Idle Poll')
				}),
				rui.kpiCard({
					label: _('Active NATC Flows (v4 + v6)'),
					value: rui.fmtNum(natc.active_flows || 0),
					unit: '/ 16,384',
					badge: rui.pill(_('v4 %s · v6 %s').format(rui.fmtNum(natc.active_v4 || 0), rui.fmtNum(natc.active_v6 || 0)), (ft.bindings || 0) > 0 ? 'ok' : ''),
					sub: _('Hit Rate %s · Tbl0 %s / Tbl1 %s').format(hitRate, rui.fmtNum(ctrs.cache_hit || 0), rui.fmtNum((res && res.natc_ctrs_tbl1 && res.natc_ctrs_tbl1.cache_hit) || 0)),
					delta: '+' + rui.fmtNum(natc.added || 0) + ' / -' + rui.fmtNum(natc.deleted || 0)
				})
			], 4));
		}

		function updateProxy(res) {
			var fp = (res && res.fastpath) || {};
			var px = (res && res.proxy) || {};
			var dis = !(res && res.driver_loaded) || busy;

			rui.updatePill(pxRatioPill, px.direct_ratio_pct != null ? _('Direct HW Offload %s%%').format(px.direct_ratio_pct.toFixed(1)) : _('Fake-IP 198.18.0.0/15'), 'accent');
			rui.updateToggleSwitch(swFakeip, !!px.fakeip_bypass, dis);
			rui.updateToggleSwitch(swQuic, !!px.drop_quic, dis);
			rui.updateToggleSwitch(swV6, !!px.ipv6_fastpath, dis);
			rui.updatePill(pillFakeipPkts, _('Bypassed %s pkts').format(rui.fmtNum(px.fakeip_pkts || 0)), px.fakeip_bypass ? 'ok' : '');
			rui.updatePill(pillGuardedFlows, _('Guarded %s flows').format(rui.fmtNum(px.bypassed_flows || 0)), '');
			rui.updatePill(pillQuic, px.drop_quic ? _('Active · %s dropped').format(rui.fmtNum(px.quic_dropped || 0)) : _('Off (QUIC Allowed)'), px.drop_quic ? 'accent' : '');
			rui.updatePill(pillV6, _('v6 Hits %s · Miss %s').format(rui.fmtNum(fp.v6_hits || 0), rui.fmtNum(fp.v6_miss || 0)), px.ipv6_fastpath ? 'ok' : '');
			rui.updatePill(pillAes, px.arm_aes_ce ? _('Brahma-B53 ARMv8 AES-CE · 6.5 Gbps') : _('SW Crypto'), px.arm_aes_ce ? 'ok' : 'warn');
			rui.updatePill(pillTproxy, px.tproxy_kmod ? _('nft TPROXY Ready') : _('nft TPROXY Missing'), px.tproxy_kmod ? 'ok' : 'warn');
			rui.updatePill(pillCc, 'TCP ' + String(px.tcp_cc || 'cubic').toUpperCase(), px.tcp_cc === 'bbr' ? 'ok' : '');
			rui.updatePill(pillAff, _('RX IRQ Affinity: CPU %s').format(px.rx_irq_affinity || '0-1'), px.rx_irq_affinity === '0' ? 'accent' : '');
			rui.updatePill(pillVlanPpp, _('VLAN %s · PPPoE %s').format(rui.fmtNum(fp.vlan || 0), rui.fmtNum(fp.pppoe || 0)), 'ok');
			rui.updatePill(pillPolHex, _('Policy %s').format(fp.policy_hex || '0x5'), '');
		}

		function updateFeatures(res) {
			var feats = (res && res.features) || [];
			var dis = !(res && res.driver_loaded) || busy;
			rui.updatePill(featMaskPill, _('Mask %s').format((res && res.feature_mask) || '0x0'), 'accent');

			var sig = feats.map(function (f) { return f.id; }).join(',');
			if (sig !== featSig) {
				featSig = sig;
				featMap = {};
				var nodes = feats.map(function (f) {
					var meta = FEATURE_I18N[f.id] || { name: f.name || f.id, desc: f.desc || '' };
					var sw = rui.toggleSwitch(!!f.enabled, function (v) { toggleFeature(f.id, v); }, { disabled: dis, label: meta.name });
					var stPill = rui.pill(f.enabled ? _('Enabled') : _('Disabled'), f.enabled ? 'ok' : '', { dot: true });
					featMap[f.id] = { sw: sw, pill: stPill };
					return E('div', { 'class': 'rnr-feat-card' }, [
						E('div', { 'class': 'rnr-between' }, [
							E('span', { style: 'font-size:13px;font-weight:600;color:var(--rnr-text)' }, [meta.name]),
							sw
						]),
						E('span', { style: 'font-size:12px;color:var(--rnr-text-3);line-height:1.4' }, [meta.desc]),
						E('div', { 'class': 'rnr-row' }, [stPill, rui.pill(_('Bit %s').format(f.bit), '', { dot: false })])
					]);
				});
				dom.content(featGrid, nodes);
			} else {
				feats.forEach(function (f) {
					var it = featMap[f.id];
					if (!it) return;
					rui.updateToggleSwitch(it.sw, !!f.enabled, dis);
					rui.updatePill(it.pill, f.enabled ? _('Enabled') : _('Disabled'), f.enabled ? 'ok' : '');
				});
			}
		}

		function renderSelftest(res) {
			var driverLoaded = !!(res && res.driver_loaded);
			var badge = natcTestBusy ? rui.pill(_('Running'), 'warn')
				: (natcTestOutcome ? rui.pill(natcTestOutcome.label, natcTestOutcome.tone) : rui.pill(_('Not Run'), ''));
			var detail = natcTestBusy ? _('Executing NATC hardware table add / lookup / delete verification…')
				: (natcTestOutcome ? natcTestOutcome.detail : _('Click Run NATC HW Self-Test to verify NATC DDR table lookup and CACHE_FLUSH counter readback.'));

			dom.content(selftestSlot, E('div', {
				'class': 'rnr-between',
				style: 'flex-wrap:wrap;gap:10px;padding:12px 14px;border-radius:12px;background:var(--rnr-elevated);border:1px solid var(--rnr-line)'
			}, [
				E('div', { style: 'min-width:0;flex:1 1 260px;display:flex;flex-direction:column;gap:4px' }, [
					E('div', { 'class': 'rnr-row' }, [
						E('span', { style: 'font-size:13px;font-weight:600;color:var(--rnr-text)' }, [_('NATC Hardware Flow Self-Test')]),
						badge
					]),
					E('span', { 'class': 'rnr-mono', style: 'font-size:11.5px;color:var(--rnr-text-2);overflow-wrap:anywhere' }, [detail])
				]),
				rui.button(natcTestBusy ? _('Running…') : _('Run NATC HW Self-Test'), {
					small: true, icon: 'activity', disabled: !driverLoaded || natcTestBusy, onClick: runSelftest
				})
			]));
		}

		var protoDefs = [
			{ id: 'all', label: _('All') },
			{ id: 'tcp', label: 'TCP' },
			{ id: 'udp', label: 'UDP' },
			{ id: 'gre', label: 'GRE' }
		];
		var protoBtns = {};
		var protoTabs = E('div', { 'class': 'rnr-tabs', role: 'tablist' }, protoDefs.map(function (t) {
			var b = E('button', {
				type: 'button', role: 'tab',
				'aria-selected': t.id === flowProto ? 'true' : 'false',
				'class': t.id === flowProto ? 'rnr-tab is-active' : 'rnr-tab',
				click: function () {
					flowProto = t.id;
					flowPage = 0;
					Object.keys(protoBtns).forEach(function (k) {
						var act = k === flowProto;
						protoBtns[k].setAttribute('aria-selected', act ? 'true' : 'false');
						if (protoBtns[k].classList) protoBtns[k].classList.toggle('is-active', act);
					});
					renderFlowTable();
				}
			}, [t.label]);
			protoBtns[t.id] = b;
			return b;
		}));

		var searchInput = E('input', {
			type: 'search',
			placeholder: _('Filter IP / port / iface…'),
			style: 'width:220px;max-width:100%',
			input: function (ev) {
				var val = ev.target.value || '';
				if (searchTimer) clearTimeout(searchTimer);
				searchTimer = setTimeout(function () {
					searchTimer = null;
					flowQuery = val;
					flowPage = 0;
					renderFlowTable();
				}, 150);
			}
		});

		function renderFlowTable() {
			var q = String(flowQuery || '').trim().toLowerCase();
			var filtered = lastFlows.filter(function (f) {
				var ps = rui.fmtProto(f.proto).toLowerCase();
				if (flowProto !== 'all' && ps !== flowProto) return false;
				if (q) {
					var hay = (ps + ' ' + String(f.tuple || '') + ' ' + rui.fmtNatRewrite(f) + ' ' +
						String(f.egress_iface || '') + ' port ' + String(f.port != null ? f.port : '')).toLowerCase();
					if (hay.indexOf(q) === -1) return false;
				}
				return true;
			});
			var totalPages = Math.max(1, Math.ceil(filtered.length / FLOWS_PER_PAGE));
			if (flowPage >= totalPages) flowPage = totalPages - 1;
			var start = flowPage * FLOWS_PER_PAGE;
			var slice = filtered.slice(start, start + FLOWS_PER_PAGE);

			dom.content(flowCountSlot, rui.pill(_('%d / %d Flows').format(filtered.length, lastFlows.length), filtered.length > 0 ? 'accent' : ''));
			var rows = slice.map(function (f) {
				var eg = f.egress_iface ? (f.egress_iface + ' (p' + f.port + ')') : _('Port %s').format(f.port != null ? f.port : '—');
				return [
					rui.pill(rui.fmtProto(f.proto), 'accent', { dot: false }),
					E('span', { 'class': 'rnr-mono', style: 'font-size:12px' }, [String(f.tuple || '—')]),
					E('span', { 'class': 'rnr-mono', style: 'font-size:12px;color:var(--rnr-text-2)' }, [rui.fmtNatRewrite(f)]),
					eg,
					String(f.idx != null ? f.idx : '—'),
					rui.fmtNum(f.pkts) + ' / ' + (f.bytes != null ? rui.fmtBytes(f.bytes) : '—')
				];
			});
			dom.content(flowTableSlot, rui.table([
				{ label: _('Proto') },
				{ label: _('5-Tuple') },
				{ label: _('NAT / Rewrite') },
				{ label: _('Egress Port') },
				{ label: _('DDR Idx'), mono: true },
				{ label: _('HW Packets / Bytes'), numeric: true }
			], rows, {
				emptyText: lastFlows.length
					? _('No active NATC hardware flows match the current filter.')
					: _('No active hardware-offloaded flows in NATC table 0. Flows appear automatically via nftables TC_SETUP_FT.')
			}));

			if (filtered.length > FLOWS_PER_PAGE) {
				dom.content(flowPagerSlot, E('div', { 'class': 'rnr-pager' }, [
					E('span', { 'class': 'rnr-num' }, [
						_('Showing %d–%d of %d').format(start + 1, Math.min(filtered.length, start + FLOWS_PER_PAGE), filtered.length)
					]),
					E('div', { 'class': 'rnr-row', style: 'gap:6px' }, [
						rui.button(_('Prev'), { small: true, disabled: flowPage <= 0, onClick: function () { flowPage--; renderFlowTable(); } }),
						E('span', { 'class': 'rnr-mono rnr-num', style: 'padding:0 6px' }, [(flowPage + 1) + ' / ' + totalPages]),
						rui.button(_('Next'), { small: true, disabled: flowPage >= totalPages - 1, onClick: function () { flowPage++; renderFlowTable(); } })
					])
				]));
			} else {
				dom.content(flowPagerSlot, '');
			}
		}

		var flowsCard = rui.card(_('Active NATC Hardware Flows'), [
			E('div', { 'class': 'rnr-between', style: 'flex-wrap:wrap;gap:10px' }, [
				E('div', { 'class': 'rnr-row', style: 'gap:8px;flex-wrap:wrap' }, [protoTabs, searchInput]),
				flowCountSlot
			]),
			flowTableSlot,
			flowPagerSlot,
			selftestSlot
		], {
			compact: true,
			icon: 'network',
			subtitle: _('Live NATC DDR table 0 flow entries with 28-bit packet / 36-bit byte hardware counters')
		});

		function apply(res) {
			if (!res || res.__rpcError) {
				updateHeader({});
				dom.content(alertSlot, rui.notice(_('Unable to query luci.bcm6856-rnr RPC backend'), 'err'));
				return;
			}
			lastRes = res;
			lastFlows = Array.isArray(res.flows_parsed) ? res.flows_parsed : [];
			dom.content(alertSlot, res.driver_loaded ? '' : rui.notice(_('bcm6856_natc kernel module is not loaded.'), 'warn'));
			updateHeader(res);
			renderHostKpis(res);
			updateProxy(res);
			updateFeatures(res);
			renderSelftest(res);
			renderFlowTable();
		}

		function refresh() {
			if (refreshInFlight) return refreshInFlight;
			refreshInFlight = rui.callSafe(function () { return rui.callStatus('offload'); }).then(function (res) {
				if (res && !res.__rpcError) rui.cacheSetThrottled(CACHE_KEY, res, 15000);
				apply(res);
			}).finally(function () { refreshInFlight = null; });
			return refreshInFlight;
		}

		var pageRoot = E('div', { 'class': 'bcm-rnr-page' }, [
			headerEl, alertSlot, msgSlot, hostKpiSlot, proxyCard, featCard, flowsCard
		]);

		updateHeader({});
		var cached = rui.cacheGet(CACHE_KEY, 300000);
		if (cached) { try { apply(cached); } catch (e) {} }
		refresh();

		function stopPoll() {
			if (searchTimer) { clearTimeout(searchTimer); searchTimer = null; }
			if (pollFn) { try { poll.remove(pollFn); } catch (e) {} pollFn = null; }
			if (typeof window !== 'undefined' && window.removeEventListener)
				window.removeEventListener('pagehide', stopPoll);
		}
		pollFn = function () {
			if (typeof document !== 'undefined') {
				if (document.hidden) return Promise.resolve();
				if (document.body && !document.body.contains(pageRoot)) { stopPoll(); return Promise.resolve(); }
			}
			return refresh();
		};
		poll.add(pollFn, POLL_SECONDS);
		window.addEventListener('pagehide', stopPoll, { once: true });
		return pageRoot;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
