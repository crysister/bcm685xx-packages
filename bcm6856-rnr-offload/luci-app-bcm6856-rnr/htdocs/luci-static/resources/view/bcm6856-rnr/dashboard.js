// SPDX-License-Identifier: GPL-2.0-or-later
// Broadcom BCM68560_B1 XRDP 8-Core Runner GEN4 v41 Coprocessor Console:
// Pure 8-core coprocessor topology, 128-thread allocation, BPCM cluster profiles,
// on-demand Core 7 silicon bench, 2xQuad core cards, and hardware telemetry.

'use strict';
'require view';
'require dom';
'require poll';
'require bcm6856-rnr.ui as rui';

var POLL_SECONDS = 3;
var CACHE_KEY = 'bcm6856_rnr_status_v13';

var SCH_NAME_MAP = {
	0: '2SP+14RR',
	1: '4SP+12RR',
	2: '8SP+8RR',
	3: '16RR',
	4: '16SP'
};

var CORE0_ROLES = [
	{ id: 'natc_fastpath', label: _('NATC Hardware Fastpath') },
	{ id: 'host_bridge',   label: _('Host Bridge Mode') },
	{ id: 'telemetry',     label: _('Telemetry Only Mode') }
];

var CORE_BOUND_ROLE = {
	1: 'tx_qos_engine',
	2: 'l7_dpi',
	3: 'rx_dma_engine',
	4: 'hash_l2_fdb',
	5: 'dos_shield',
	6: 'm2u_tunnel',
	7: 'rx_dma_rss'
};

var ROLE_LABEL_MAP = {
	natc_fastpath:  _('Dual-Stack NATC Fastpath'),
	host_bridge:    _('Host Bridge Mode'),
	telemetry:      _('Telemetry Only Mode'),
	idle:           _('BPCM Power-Gate Sleep'),
	tx_qos_engine:  _('Burst Pacer & 8Q TX QoS'),
	l7_dpi:         _('L7 DPI & Domain Audit'),
	geoip_dpi:      _('L7 DPI & Domain Audit'),
	rx_dma_engine:  _('128-Slot RX Q0 (CPU0)'),
	rx_dma_rss:     _('128-Slot RSS Q1 (CPU1)'),
	hash_l2_fdb:    _('HASH HW L2 FDB Engine'),
	dos_shield:     _('14-Check DoS HW Shield'),
	m2u_tunnel:     _('IPTV M2U & VXLAN/GRE'),
	silicon_bench:  _('On-Demand Silicon Verify')
};

function roleLabel(roleId, fallback) {
	if (roleId && ROLE_LABEL_MAP[roleId])
		return ROLE_LABEL_MAP[roleId];
	return fallback || roleId || _('Idle');
}

function coreRoleOptions(id) {
	if (id === 0) return CORE0_ROLES;
	var bound = CORE_BOUND_ROLE[id];
	var opts = [{ id: 'idle', label: ROLE_LABEL_MAP.idle }];
	if (bound) opts.push({ id: bound, label: ROLE_LABEL_MAP[bound] || bound });
	return opts;
}

function threadTaskDesc(rec, t) {
	if (!rec.powered)
		return _('T%d · BPCM power-gated OFF (zero leakage)').format(t);
	var bound = !!((rec.tmask || 0) & (1 << t));
	if (!bound)
		return _('T%d · Standby 96B CNTXT hardware context (zero-cycle switch ready)').format(t);
	if (rec.id === 0) {
		if (t === 0) return _('T0 · DSPTCHR Ingress RX + Dual-Stack NATC Fastpath + Inter-Core Fan-Out');
		if (t === 1) return _('T1 · 64-Slot FPM DDR Host TX Ring Drainer (fallback)');
	}
	return _('T%d · Active %s packet-plane context').format(t, roleLabel(rec.role_id, rec.role));
}

function normalizeCores(res) {
	var rawCores = (res && res.runner && Array.isArray(res.runner.cores)) ? res.runner.cores : [];
	var fp = (res && res.fastpath) || {};
	var mode = (res && res.mode) || 'natc_fastpath';
	var map = {};
	rawCores.forEach(function (c) {
		if (c && c.id != null) map[c.id] = c;
	});

	var list = [];
	for (var id = 0; id < 8; id++) {
		var src = map[id] || {};
		var online = src.online != null ? !!src.online : !!src.en;
		var clockOn = src.clock_on != null ? !!src.clock_on : online;
		var isProt = src.protected != null ? !!src.protected : (id === 0);
		var defaultRoleId = id === 0
			? (fp.enabled ? 'natc_fastpath' : (mode === 'telemetry' ? 'telemetry' : 'host_bridge'))
			: (online ? (CORE_BOUND_ROLE[id] || 'idle') : 'idle');
		var roleId = (ROLE_LABEL_MAP[src.role] ? src.role : defaultRoleId);
		var stalls = src.stalls != null
			? (rui.toNum(src.stalls) || 0)
			: ((rui.toNum(src.ld_stall) || 0) + (rui.toNum(src.acc_stall) || 0) +
				(rui.toNum(src.ldio_stall) || 0) + (rui.toNum(src.st_stall) || 0));
		var utilPct = null;
		if (online && clockOn)
			utilPct = rui.isNum(src.util_pct) ? Math.max(0, Math.min(100, src.util_pct)) : 0.0;
		var pkts = src.pkts != null ? rui.toNum(src.pkts)
			: (src.heartbeat != null ? rui.toNum(src.heartbeat)
			: (id === 0 && online ? (rui.toNum(fp.hits) || 0) + (rui.toNum(fp.v6_hits) || 0) +
				(rui.toNum(fp.miss) || 0) + (rui.toNum(fp.nonip) || 0) : 0));
		var ops = src.ops != null ? rui.toNum(src.ops) : (id === 0 ? (rui.toNum(fp.hits) || 0) + (rui.toNum(fp.v6_hits) || 0) : 0);
		var faults = src.faults != null ? (rui.toNum(src.faults) || 0) : (rui.toNum(src.overrun) || 0);
		var appName = src.app || (id === 0 ? (fp.fw_source || 'rnr_natc_fastpath') : roleId);
		var appState = src.app_state || (online ? (roleId === 'idle' ? 'idle' : 'active') : 'halted');
		var schVal = src.sch != null ? rui.toNum(src.sch) : (online ? 4 : 0);
		var tmaskVal = src.tmask != null ? (rui.toNum(src.tmask) || 0) : (online ? (id === 0 ? 3 : 1) : 0);
		var thrBound = src.threads_bound != null ? (rui.toNum(src.threads_bound) || 0) : rui.popcount16(tmaskVal);
		var poweredVal = src.powered != null ? !!src.powered : online;

		list.push({
			id: id,
			quad: src.quad != null ? src.quad : (id < 4 ? 0 : 1),
			present: src.present != null ? !!src.present : !!map[id],
			powered: poweredVal,
			en: !!src.en,
			online: online,
			clock_on: clockOn,
			protected: isProt,
			role_id: roleId,
			role: src.role || roleLabel(roleId),
			app: appName,
			app_state: appState,
			magic: src.magic || '0x00000000',
			util_pct: utilPct,
			hw_profiler: !!src.hw_profiler,
			ld_stall: rui.toNum(src.ld_stall) || 0,
			acc_stall: rui.toNum(src.acc_stall) || 0,
			ldio_stall: rui.toNum(src.ldio_stall) || 0,
			st_stall: rui.toNum(src.st_stall) || 0,
			jmp_miss: rui.toNum(src.jmp_miss) || 0,
			pkts: pkts,
			heartbeat: pkts,
			ops: ops,
			faults: faults,
			stalls: stalls,
			stats: Array.isArray(src.stats) ? src.stats : [],
			pc: src.pc || (id === 0 ? fp.core0_pc : '0x0000'),
			ret: src.ret || '0x0000',
			thr: src.thr != null ? src.thr : 0,
			tmask: tmaskVal,
			threads_bound: thrBound,
			idle_nt: src.idle_nt != null ? src.idle_nt : 1,
			usec_val: src.usec_val,
			sch: schVal,
			sch_name: src.sch_name || (poweredVal ? (SCH_NAME_MAP[schVal] || '16SP') : 'BPCM_OFF'),
			detail: src.detail || ''
		});
	}
	return list;
}

function normalizeCluster(res, cores) {
	var cl = (res && res.cluster) || {};
	var fp = (res && res.fastpath) || {};
	var online = cores.filter(function (c) { return c.online; }).length;
	var utilVals = cores.filter(function (c) { return c.util_pct != null; }).map(function (c) { return c.util_pct; });
	var avgUtil = rui.isNum(cl.avg_util_pct)
		? cl.avg_util_pct
		: (utilVals.length ? (utilVals.reduce(function (a, b) { return a + b; }, 0) / utilVals.length) : 0);

	var thrBound = 0, thrReady = 0, thrGated = 0;
	var q0On = 0, q1On = 0, q0B = 0, q1B = 0;
	cores.forEach(function (c) {
		var tb = c.threads_bound || 0;
		if (c.online) { if (c.quad === 0) q0On++; else q1On++; }
		if (c.quad === 0) q0B += tb; else q1B += tb;
		if (!c.powered) thrGated += 16;
		else { thrBound += tb; thrReady += (16 - tb); }
	});

	var psramKb = rui.isNum(cl.sram_psram_kb) ? cl.sram_psram_kb : 256;
	var imemKb = rui.isNum(cl.sram_imem_kb) ? cl.sram_imem_kb : 256;
	var dmemCtxKb = (rui.isNum(cl.sram_dmem_kb) || rui.isNum(cl.sram_ctx_kb))
		? ((cl.sram_dmem_kb || 0) + (cl.sram_ctx_kb || 0)) : 148;
	var totalKb = rui.isNum(cl.sram_total_kb) ? cl.sram_total_kb : (psramKb + imemKb + dmemCtxKb);

	return {
		soc: cl.soc || 'BCM68560_B1',
		arch: cl.arch || 'Runner GEN4 v41',
		quads_total: rui.isNum(cl.quads_total) ? cl.quads_total : 2,
		cores_total: rui.isNum(cl.cores_total) ? cl.cores_total : 8,
		cores_online: rui.isNum(cl.cores_online) ? cl.cores_online : online,
		threads_per_core: rui.isNum(cl.threads_per_core) ? cl.threads_per_core : 16,
		threads_total: rui.isNum(cl.threads_total) ? cl.threads_total : 128,
		threads_bound: rui.isNum(cl.threads_bound) ? cl.threads_bound : thrBound,
		threads_ready: rui.isNum(cl.threads_ready) ? cl.threads_ready : thrReady,
		threads_gated: rui.isNum(cl.threads_gated) ? cl.threads_gated : thrGated,
		quads: Array.isArray(cl.quads) && cl.quads.length === 2 ? cl.quads : [
			{ id: 0, base: '0x82d08400', cores_online: q0On, cores_total: 4, threads_bound: q0B, threads_total: 64, sram_kb: 202 },
			{ id: 1, base: '0x82d09400', cores_online: q1On, cores_total: 4, threads_bound: q1B, threads_total: 64, sram_kb: 202 }
		],
		clock_mhz: rui.isNum(cl.clock_mhz) ? cl.clock_mhz : 1400,
		fw_name: cl.fw_name || fp.fw_source || 'rnr_natc_fastpath.bin',
		fw_bytes: rui.isNum(cl.fw_bytes) ? cl.fw_bytes : 4976,
		fw_words: rui.isNum(cl.fw_words) ? cl.fw_words : 1244,
		sram_psram_kb: psramKb,
		sram_imem_kb: imemKb,
		sram_dmem_ctx_kb: dmemCtxKb,
		sram_total_kb: totalKb,
		ddr_fpm_mb: rui.isNum(cl.ddr_fpm_mb) ? cl.ddr_fpm_mb : 32,
		avg_util_pct: avgUtil,
		worker_ctrl_available: cl.worker_ctrl_available != null ? !!cl.worker_ctrl_available : true
	};
}

return view.extend({
	load: function () {
		rui.loadCss();
		return Promise.resolve(null);
	},

	render: function () {
		rui.loadCss();

		var cards = {};
		var lastKey = '';
		var lastRes = null;
		var lastCores = [];
		var lastProfSig = '';
		var prevCoreHb = {};
		var coreUtilHistory = {};
		var benchBusy = false;
		var profileBusy = false;
		var refreshInFlight = null;
		var pollFn = null;

		var alertSlot = E('div', { 'class': 'rnr-stack' });
		var msgSlot = E('div', {});
		var topoSlot = E('div', {});
		var profileBenchSlot = E('div', {});
		var appStatsSlot = E('div', {});

		function showGlobalMsg(text, tone) {
			dom.content(msgSlot, text ? rui.notice(text, tone) : '');
		}

		function setCardMsg(st, text, tone) {
			if (st.msgTimer) { clearTimeout(st.msgTimer); st.msgTimer = null; }
			if (!text) {
				st.msg.textContent = '';
				st.msg.removeAttribute('title');
				st.msg.style.display = 'none';
				return;
			}
			st.msg.style.display = 'block';
			st.msg.textContent = text;
			st.msg.setAttribute('title', text);
			st.msg.style.color = tone === 'ok' ? 'var(--rnr-ok)' : (tone === 'err' ? 'var(--rnr-err)' : 'var(--rnr-text-3)');
			if (tone === 'ok') {
				st.msgTimer = setTimeout(function () {
					st.msgTimer = null;
					st.msg.textContent = '';
					st.msg.removeAttribute('title');
					st.msg.style.display = 'none';
				}, 6000);
			}
		}

		function setBusy(st, busy) {
			st.busy = busy;
			var isCore0 = st.id === 0;
			st.select.disabled = busy;
			st.applyBtn.disabled = busy;
			st.resetBtn.disabled = busy || isCore0;
			st.testBtn.disabled = busy || isCore0;
			st.powerBtn.disabled = busy || isCore0;
		}

		/* 1. Persistent Header (built ONCE, pills updated in-place) */
		var hdrSub = E('p', { 'class': 'rnr-subtitle' }, [
			_('%s XRDP %s · 2 Quads × 4 Cores × 16 HW Threads (128 Contexts)').format('BCM68560_B1', 'Runner GEN4 v41')
		]);
		var hdrPillCores = rui.pill(_('2×Quad · 0 / 8 Cores'), 'warn');
		var hdrPillThr = rui.pill(_('Bound 0 / 128 Threads'), 'accent');
		var hdrPillClk = rui.pill('1400 MHz', 'ok');
		var hdrPillTemp = rui.pill('', 'ok');
		hdrPillTemp.style.display = 'none';

		var sleepBtn = rui.button(_('Sleep Idle Cores'), {
			icon: 'power',
			onClick: function () {
				rui.confirmModal(
					_('Sleep Idle Cores'),
					_('Halt all idle Runner worker cores (Cores 1–7) that are not actively serving a role? Core 0 fastpath stays protected.'),
					{ confirmLabel: _('Sleep Now'), danger: true }
				).then(function (ok) {
					if (!ok) return;
					sleepBtn.disabled = true;
					showGlobalMsg(_('Putting idle Runner cores to sleep…'), '');
					rui.callSafe(rui.callSleepIdleCores).then(function (r) {
						sleepBtn.disabled = false;
						if (r && r.ok) {
							var cnt = r.count != null ? r.count : (Array.isArray(r.halted) ? r.halted.length : 0);
							showGlobalMsg(cnt > 0
								? _('%d idle Runner core(s) halted cleanly').format(cnt)
								: _('No active idle worker core needed halting'), 'ok');
						} else {
							showGlobalMsg((r && (r.error || r.__rpcError)) || _('Failed to sleep idle cores'), 'err');
						}
						refresh();
					});
				});
			}
		});

		var headerEl = E('div', { 'class': 'rnr-header' }, [
			E('div', { 'class': 'rnr-header-main' }, [
				E('div', { 'class': 'rnr-header-icon' }, [rui.icon('cpu', 18)]),
				E('div', { 'class': 'rnr-stack', style: 'gap:0' }, [
					E('h2', { 'class': 'rnr-title vt-repeat' }, [_('Runner Coprocessor')]),
					hdrSub
				])
			]),
			E('div', { 'class': 'rnr-header-meta' }, [
				hdrPillCores, hdrPillThr, hdrPillClk, hdrPillTemp,
				sleepBtn,
				rui.button(_('Refresh'), { icon: 'refresh', onClick: refresh })
			])
		]);

		function updateHeader(res, cluster) {
			var th = (res && res.sys && res.sys.thermals) || {};
			hdrSub.textContent = _('%s XRDP %s · 2 Quads × 4 Cores × 16 HW Threads (128 Contexts)').format(cluster.soc, cluster.arch);
			rui.updatePill(hdrPillCores, _('2×Quad · %d / %d Cores').format(cluster.cores_online, cluster.cores_total),
				cluster.cores_online > 0 ? 'ok' : 'warn');
			rui.updatePill(hdrPillThr, _('Bound %d / %d Threads').format(cluster.threads_bound, cluster.threads_total), 'accent');
			rui.updatePill(hdrPillClk, String(cluster.clock_mhz) + ' MHz', 'ok');
			if (th.die_temp_c != null) {
				hdrPillTemp.style.display = '';
				rui.updatePill(hdrPillTemp, _('SoC Die') + ' ' + th.die_temp_c.toFixed(1) + ' °C', rui.tempTone(th.die_temp_c));
			} else {
				hdrPillTemp.style.display = 'none';
			}
		}

		/* 2. Persistent 4 KPI Cards (built ONCE, values/subs updated via .textContent) */
		function makeLiveKpi(label, iconName) {
			var valEl = E('span', { 'class': 'rnr-kpi-val' }, ['—']);
			var unitEl = E('span', { 'class': 'rnr-kpi-unit' }, ['']);
			var subEl = E('span', {}, ['—']);
			var el = E('div', { 'class': 'rnr-kpi' }, [
				E('div', { 'class': 'rnr-kpi-top' }, [
					E('span', { 'class': 'rnr-kpi-label' }, [label]),
					E('span', { 'class': 'rnr-card-icon' }, [rui.icon(iconName, 15)])
				]),
				E('div', { 'class': 'rnr-kpi-val-row' }, [valEl, unitEl]),
				E('div', { 'class': 'rnr-kpi-sub' }, [subEl])
			]);
			return { el: el, val: valEl, unit: unitEl, sub: subEl };
		}

		var kpiCores = makeLiveKpi(_('Dual-Quad Online Cores'), 'cpu');
		var kpiThr = makeLiveKpi(_('128 HW Thread Contexts'), 'layers');
		var kpiMem = makeLiveKpi(_('On-Chip + DDR3 HW Pools'), 'server');
		var kpiLoad = makeLiveKpi(_('HW Profiler Avg Load'), 'activity');
		var kpiEl = E('div', { 'class': 'rnr-grid rnr-grid-4' }, [
			kpiCores.el, kpiThr.el, kpiMem.el, kpiLoad.el
		]);

		function updateKpis(res, cluster, wdogOkCount, activeCount) {
			var fp = (res && res.fastpath) || {};
			var sbpm = (res && res.sbpm && res.sbpm.parsed) || {};
			var glBac = rui.toNum(sbpm.gl_bac);
			var hits = rui.toNum(fp.hits) || 0;
			var miss = rui.toNum(fp.miss) || 0;
			var hitRate = (hits + miss) > 0 ? ((hits / (hits + miss)) * 100).toFixed(1) + '%' : '—';
			var denom = activeCount > 0 ? activeCount : cluster.cores_total;
			var q0 = cluster.quads[0] || { cores_online: 0 };
			var q1 = cluster.quads[1] || { cores_online: 0 };

			kpiCores.val.textContent = String(cluster.cores_online);
			kpiCores.unit.textContent = '/ ' + cluster.cores_total;
			kpiCores.sub.textContent = _('Quad 0: %d/4 · Quad 1: %d/4 · %d MHz').format(q0.cores_online, q1.cores_online, cluster.clock_mhz);

			kpiThr.val.textContent = String(cluster.threads_bound);
			kpiThr.unit.textContent = '/ ' + cluster.threads_total;
			kpiThr.sub.textContent = _('%d 0-Cycle Standby · %d BPCM Off · 16T/Core').format(cluster.threads_ready, cluster.threads_gated);

			kpiMem.val.textContent = rui.fmtNum(cluster.sram_total_kb) + ' KiB';
			kpiMem.unit.textContent = '';
			kpiMem.sub.textContent = _('+32 MiB FPM DDR3 TX · SBPM Used %s').format(glBac !== null ? rui.fmtNum(glBac) : '—');

			kpiLoad.val.textContent = cluster.avg_util_pct.toFixed(1) + '%';
			kpiLoad.unit.textContent = '';
			kpiLoad.sub.textContent = _('%d/%d Packet Engines Ready · Hit Rate %s').format(wdogOkCount, denom, hitRate);
		}

		/* 3. Persistent Quad Header Pills + Grids */
		var q0PillOn = rui.pill(_('Online 0 / 4'), '');
		var q0PillThr = rui.pill(_('Bound 0 / 64T'), 'accent');
		var q0PillSram = rui.pill(_('Private SRAM 202 KiB'), '', { dot: false });
		var q1PillOn = rui.pill(_('Online 0 / 4'), '');
		var q1PillThr = rui.pill(_('Bound 0 / 64T'), 'accent');
		var q1PillSram = rui.pill(_('Private SRAM 202 KiB'), '', { dot: false });
		var quad0Grid = E('div', { 'class': 'rnr-grid rnr-grid-4' });
		var quad1Grid = E('div', { 'class': 'rnr-grid rnr-grid-4' });

		var quadsSlot = E('div', { 'class': 'rnr-stack', style: 'gap:16px' }, [
			E('section', { 'class': 'rnr-quad-box' }, [
				E('div', { 'class': 'rnr-quad-head' }, [
					E('div', { 'class': 'rnr-card-title-wrap' }, [
						E('span', { 'class': 'rnr-card-icon' }, [rui.icon('layers', 16)]),
						E('div', {}, [
							E('h3', { 'class': 'rnr-quad-title' }, [_('Runner Quad 0 · Cores 0–3 (64 HW Threads)')]),
							E('div', { 'class': 'rnr-quad-sub rnr-mono' }, [_('RNR_QUAD0 0x82d08400 · Primary Packet Pipeline (NATC / TX Burst Pacer / L7 DPI / 128-Slot RX Q0)')])
						])
					]),
					E('div', { 'class': 'rnr-row', style: 'gap:6px;flex-wrap:wrap' }, [q0PillOn, q0PillThr, q0PillSram])
				]),
				quad0Grid
			]),
			E('section', { 'class': 'rnr-quad-box' }, [
				E('div', { 'class': 'rnr-quad-head' }, [
					E('div', { 'class': 'rnr-card-title-wrap' }, [
						E('span', { 'class': 'rnr-card-icon' }, [rui.icon('layers', 16)]),
						E('div', {}, [
							E('h3', { 'class': 'rnr-quad-title' }, [_('Runner Quad 1 · Cores 4–7 (64 HW Threads)')]),
							E('div', { 'class': 'rnr-quad-sub rnr-mono' }, [_('RNR_QUAD1 0x82d09400 · L2 HASH FDB / 14-Check DoS Shield / IPTV M2U & VXLAN / 128-Slot RSS Q1')])
						])
					]),
					E('div', { 'class': 'rnr-row', style: 'gap:6px;flex-wrap:wrap' }, [q1PillOn, q1PillThr, q1PillSram])
				]),
				quad1Grid
			])
		]);

		function updateWatchdog(rec) {
			var id = rec.id;
			var pkts = rui.isNum(rec.pkts) ? rec.pkts : 0;
			if (!rec.online || !rec.clock_on) {
				prevCoreHb[id] = null;
				return { state: 'off', pps: 0 };
			}
			var prev = prevCoreHb[id];
			var delta = (prev != null && pkts >= prev) ? (pkts - prev) : 0;
			var pps = Math.round(delta / POLL_SECONDS);
			prevCoreHb[id] = pkts;
			if (id > 0 && rec.magic && rec.magic !== '0x42434d36' && rec.magic !== '0x00000000')
				return { state: 'fault', pps: pps };
			if (id !== 0 && id !== 1 && id !== 4 && id !== 5 && rec.faults > 0)
				return { state: 'fault', pps: pps };
			return { state: delta > 0 ? 'active' : 'ready', pps: pps };
		}

		/* Topology Card */
		function renderTopology(res, cluster, cores) {
			var natc = (res && res.natc) || {};
			var fp = (res && res.fastpath) || {};
			var ctrs0 = (res && res.natc_ctrs_tbl0) || {};
			var qm = (res && res.qm && res.qm.parsed) || {};
			var ifaces = (res && res.unimac && Array.isArray(res.unimac.interfaces)) ? res.unimac.interfaces : [];
			var upCount = ifaces.filter(function (i) { return !!(i && i.carrier); }).length;
			var totalPorts = ifaces.length || 4;
			var activeFlows = rui.toNum(natc.active_flows) || 0;
			var drops = (rui.toNum(fp.txfull) || 0) + (rui.toNum(qm.wred_drops) || 0) + (rui.toNum(qm.fpm_congest_drops) || 0);

			var flowNodes = [
				{
					title: 'UNIMAC / BBH_RX',
					value: upCount > 0 ? _('%d Ports Up').format(upCount) : _('%d Physical Ports').format(totalPorts),
					sub: 'YT8821C 2.5G + 3×1G EGPHY',
					tone: upCount > 0 ? 'ok' : '',
					active: upCount > 0
				},
				{
					title: 'DSPTCHR / REORDER / SBPM',
					value: _('32 VIQ · 1,024 Reorder'),
					sub: _('255.5 KiB PSRAM · 2,044×128B BNs'),
					tone: 'ok',
					active: !!(res && res.driver_loaded)
				},
				{
					title: _('2×Runner Quad · 128 Threads'),
					value: _('%d/8 Cores · %d/128 Bound').format(cluster.cores_online, cluster.threads_bound),
					sub: _('Quad 0 (C0–3 · 64T) + Quad 1 (C4–7 · 64T)'),
					tone: cluster.cores_online > 0 ? 'accent' : 'warn',
					active: cluster.cores_online > 0
				},
				{
					title: _('BBUS Shared Accelerators'),
					value: _('NATC %d · HASH 2K · CNPL 96').format(activeFlows),
					sub: _('Tbl0 v4 + Tbl1 v6 · TCAM · QM 160Q'),
					tone: natc.tables_ready ? 'ok' : 'warn',
					active: !!natc.tables_ready
				}
			];

			function buildQuadSummary(titleTxt, qCores) {
				var qOnline = qCores.filter(function (c) { return c.online; }).length;
				var qBound = qCores.reduce(function (a, c) { return a + (c.threads_bound || 0); }, 0);
				var qReady = qCores.reduce(function (a, c) { return a + (c.powered ? (16 - (c.threads_bound || 0)) : 0); }, 0);
				var qGated = 64 - qBound - qReady;
				var boundPct = Math.max(qBound > 0 ? 4 : 0, (qBound / 64) * 100);
				var readyPct = Math.max(0, Math.min(100 - boundPct, (qReady / 64) * 100));

				var chips = qCores.map(function (c) {
					var activeList = [];
					for (var t = 0; t < 16; t++) {
						if ((c.tmask || 0) & (1 << t)) activeList.push('T' + t);
					}
					var txt = !c.powered
						? ('C' + c.id + ' · ' + _('Off'))
						: (activeList.length ? ('C' + c.id + ' ' + activeList.join('·') + ' (' + (c.sch_name || '16SP') + ')') : ('C' + c.id + ' · ' + _('Standby')));
					return E('span', {
						'class': 'rnr-qsum-chip' + (!c.powered ? ' is-off' : ''),
						title: _('Core %d · %s · %d/16 HW Threads Bound').format(c.id, roleLabel(c.role_id, c.role), c.threads_bound || 0)
					}, [rui.dot(c.online ? 'ok' : ''), document.createTextNode(txt)]);
				});

				return E('div', { 'class': 'rnr-qsum-card' }, [
					E('div', { 'class': 'rnr-between', style: 'gap:8px;flex-wrap:wrap' }, [
						E('span', { 'class': 'rnr-mono', style: 'font-size:12px;font-weight:600;color:var(--rnr-text)' }, [titleTxt]),
						E('span', { 'class': 'rnr-mono', style: 'font-size:11px;color:var(--rnr-text-2)' }, [
							_('%d/4 Cores · %d/64T Bound · %d Standby · %d Off').format(qOnline, qBound, qReady, qGated)
						])
					]),
					E('div', { 'class': 'rnr-qsum-bar', 'aria-hidden': 'true' }, [
						boundPct > 0 ? E('div', { 'class': 'rnr-qsum-seg-bound', style: 'width:' + boundPct.toFixed(1) + '%' }) : '',
						readyPct > 0 ? E('div', { 'class': 'rnr-qsum-seg-ready', style: 'width:' + readyPct.toFixed(1) + '%' }) : ''
					]),
					E('div', { 'class': 'rnr-qsum-chips' }, chips)
				]);
			}

			var memSegs = [
				{ label: 'SBPM PSRAM (0x82600000)', value: cluster.sram_psram_kb, text: '255.5 KiB', tone: 'accent' },
				{ label: '8× IMEM (32K/Core)', value: cluster.sram_imem_kb, text: rui.fmtNum(cluster.sram_imem_kb) + ' KiB', tone: 'ok' },
				{ label: _('8× DMEM + CNTXT + PRED (18.5K/Core)'), value: cluster.sram_dmem_ctx_kb, text: rui.fmtNum(cluster.sram_dmem_ctx_kb) + ' KiB', tone: 'warn', opacity: 0.85 }
			];

			var memBox = E('div', {
				'class': 'rnr-stack',
				style: 'gap:8px;padding:10px 12px;border-radius:10px;background:var(--rnr-elevated)'
			}, [
				E('div', { 'class': 'rnr-between', style: 'flex-wrap:wrap;gap:8px' }, [
					E('span', { style: 'font-size:12px;font-weight:600;color:var(--rnr-text)' }, [
						_('3-Tier Silicon Memory Hierarchy (%s KiB On-Chip + %d MiB FPM DDR3)').format(rui.fmtNum(cluster.sram_total_kb), cluster.ddr_fpm_mb || 32)
					]),
					E('span', { 'class': 'rnr-mono', style: 'font-size:11.5px;color:var(--rnr-text-3)' }, [
						_('NATC Cache Hits %s · Fastpath Hits %s · Drops %s').format(rui.fmtNum(ctrs0.cache_hit), rui.fmtNum(fp.hits), rui.fmtNum(drops))
					])
				]),
				rui.stackedBar(memSegs, cluster.sram_total_kb, { legend: true })
			]);

			dom.content(topoSlot, rui.card(_('Broadcom XRDP 2×Quad · 128-Thread Topology & Memory Hierarchy'), [
				rui.topologyFlow(flowNodes),
				E('div', { 'class': 'rnr-qsum-grid' }, [
					buildQuadSummary('Quad 0 · 0x82d08400 (64T)', cores.slice(0, 4)),
					buildQuadSummary('Quad 1 · 0x82d09400 (64T)', cores.slice(4, 8))
				]),
				memBox
			], { compact: true, icon: 'layers' }));
		}

		/* Cluster Profiles & Core 7 Silicon Bench (memoized — zero DOM rebuild on steady polls) */
		function applyProfile(profId) {
			if (profileBusy) return;
			profileBusy = true;
			lastProfSig = '';
			showGlobalMsg(_('Switching cluster profile to %s…').format(profId), '');
			rui.callSafe(function () { return rui.callSetProfile(profId); }).then(function (r) {
				profileBusy = false;
				lastProfSig = '';
				if (r && r.ok)
					showGlobalMsg(_('Cluster profile switched to %s').format(profId), 'ok');
				else
					showGlobalMsg((r && (r.error || r.__rpcError)) || _('Profile switch failed'), 'err');
				refresh();
			});
		}

		function triggerBench() {
			if (benchBusy) return;
			benchBusy = true;
			lastProfSig = '';
			showGlobalMsg(_('Waking Core 7 via BPCM and running silicon ALU + NATC benchmark…'), '');
			if (lastRes) renderProfileBench(lastRes, lastCores);
			rui.callSafe(function () { return rui.callRunBench(7); }).then(function (r) {
				benchBusy = false;
				lastProfSig = '';
				if (r && r.ok)
					showGlobalMsg(_('Core 7 silicon benchmark passed (auto-returned to BPCM sleep)'), 'ok');
				else
					showGlobalMsg((r && (r.error || r.__rpcError)) || _('Core 7 silicon benchmark failed'), 'err');
				refresh();
			});
		}

		function renderProfileBench(res, cores) {
			var driverLoaded = !!(res && res.driver_loaded);
			var curProf = (res && res.profile) || 'balanced';
			var bench = (res && res.bench) || {};
			var c0 = cores && cores[0];
			var hwProfActive = !!(c0 && c0.hw_profiler);
			var sig = [driverLoaded, curProf, profileBusy, benchBusy, hwProfActive,
				bench.valid ? 1 : 0, bench.pass ? 1 : 0, bench.ts_ms || 0].join('|');
			if (sig === lastProfSig)
				return;
			lastProfSig = sig;

			var profDefs = [
				{ id: 'balanced',    title: _('2.5G Balanced'),     desc: _('Cores 0–4 active (NATC + Burst Pacer/QoS + L7 DPI + 128-Slot RX Q0 + HASH FDB), Cores 5–7 BPCM off') },
				{ id: 'performance', title: _('Full Performance'),  desc: _('All 8/8 cores active (+ 14-Check DoS Shield + IPTV M2U/VXLAN + Core 7 Dual-CPU RX RSS Q1 + QUIC HW drop)') },
				{ id: 'eco',         title: _('Fanless Eco'),       desc: _('Core 0 only, Cores 1–7 BPCM zero-leak off') }
			];

			var profBtns = E('div', { 'class': 'rnr-grid rnr-grid-3', style: 'gap:10px' }, profDefs.map(function (p) {
				var active = curProf === p.id;
				return E('div', {
					'class': 'rnr-feat-card',
					style: active ? 'border-color:var(--rnr-accent);background:var(--rnr-accent-soft)' : ''
				}, [
					E('div', { 'class': 'rnr-between', style: 'gap:8px' }, [
						E('span', { style: 'font-size:13px;font-weight:600;color:var(--rnr-text)' }, [p.title]),
						active
							? rui.pill(_('Active'), 'ok')
							: rui.button(_('Apply'), {
								small: true,
								disabled: !driverLoaded || profileBusy,
								onClick: function () { applyProfile(p.id); }
							})
					]),
					E('div', { style: 'font-size:11.5px;color:var(--rnr-text-3);line-height:1.4' }, [p.desc])
				]);
			}));

			var benchBody;
			if (bench.valid) {
				var mpps1 = (bench.natc_kpps_1c / 1000).toFixed(2);
				var mpps4 = ((bench.natc_kpps_1c * 4) / 1000).toFixed(2);
				benchBody = E('div', { 'class': 'rnr-grid rnr-grid-4', style: 'gap:10px' }, [
					rui.kpiCard({
						label: _('Core 7 ALU / Bitfield'),
						value: rui.fmtNum(bench.alu_mips),
						unit: 'MIPS',
						sub: _('%s ops · %s µs').format(rui.fmtNum(bench.alu_ops), rui.fmtNum(bench.alu_us))
					}),
					rui.kpiCard({
						label: _('NATC Dual-Stack Latency'),
						value: rui.fmtNum(bench.natc_ns),
						unit: _('ns/lkp'),
						sub: _('%s lookups · %s faults').format(rui.fmtNum(bench.natc_lookups), rui.fmtNum(bench.faults))
					}),
					rui.kpiCard({
						label: _('NATC Projected Rate'),
						value: mpps1,
						unit: 'Mpps',
						sub: _('4-Core Pool ~%s Mpps').format(mpps4)
					}),
					rui.kpiCard({
						label: _('Silicon Proof'),
						value: bench.pass ? _('PASS') : _('FAIL'),
						badge: rui.pill(_('Auto BPCM Off'), 'accent', { dot: false }),
						sub: _('v4 %s · v6 %s · %s').format(rui.fmtNum(bench.natc_v4_hits), rui.fmtNum(bench.natc_v6_hits), bench.alu_csum || '—')
					})
				]);
			} else {
				benchBody = E('div', { style: 'font-size:12px;color:var(--rnr-text-3);padding:4px 2px' }, [
					_('Click Run Core 7 Silicon Bench to wake Core 7 on demand, measure real ALU MIPS and dual-stack NATC lookup latency, then automatically return Core 7 to BPCM power-gated sleep.')
				]);
			}

			var benchBar = E('div', {
				'class': 'rnr-stack',
				style: 'gap:10px;padding:10px 12px;border-radius:8px;background:var(--rnr-elevated)'
			}, [
				E('div', { 'class': 'rnr-between', style: 'flex-wrap:wrap;gap:8px' }, [
					E('div', { 'class': 'rnr-row', style: 'gap:8px;flex-wrap:wrap' }, [
						E('span', { style: 'font-size:12.5px;font-weight:600;color:var(--rnr-text)' }, [_('Core 7 On-Demand Silicon Benchmark')]),
						rui.pill(hwProfActive ? _('HW Cycle Profiler Active') : _('HW Profiler Standby'), hwProfActive ? 'ok' : '')
					]),
					rui.button(benchBusy ? _('Running…') : _('Run Core 7 Silicon Bench'), {
						small: true, icon: 'activity', disabled: !driverLoaded || benchBusy, onClick: triggerBench
					})
				]),
				benchBody
			]);

			dom.content(profileBenchSlot, rui.card(_('Cluster Profiles & Core 7 Silicon Verification'), [
				profBtns, benchBar
			], {
				compact: true,
				icon: 'cpu',
				subtitle: _('Switch 8-core BPCM power profiles or wake Core 7 on demand for ALU & dual-stack NATC verification (auto BPCM-OFF)')
			}));
		}

		/* 4. Persistent Runner Core Cards (built ONCE, 100% in-place updates on 3s poll!) */
		function buildCoreCard(rec) {
			var st = { id: rec.id, selectDirty: false, busy: false, lastRec: null, lastThrSig: '' };

			st.rolePill = rui.pill('', '');
			st.statePill = rui.pill('', '');
			st.schPill = rui.pill('', '', { dot: false, title: _('Hardware Scheduler Policy (RNR_SCH_CFG)') });
			st.pcPill = rui.pill('', '', { dot: false, title: _('Current HW Thread & Program Counter (RNR_PC_STS)') });
			st.thrChips = E('div', { 'class': 'rnr-thr-chips' });
			st.thrMeta = E('span', { 'class': 'rnr-mono', style: 'font-size:10.5px;color:var(--rnr-text-3);white-space:nowrap;flex-shrink:0' }, ['0 / 16T']);
			st.thrBarFill = E('div', { 'class': 'rnr-thr-bar-fill', style: 'transform:scaleX(0)' });
			st.thrWrap = E('div', { 'class': 'rnr-thr-strip' }, [
				E('div', { 'class': 'rnr-thr-top' }, [st.thrChips, st.thrMeta]),
				E('div', { 'class': 'rnr-thr-bar', 'aria-hidden': 'true' }, [st.thrBarFill])
			]);
			st.utilVal = E('span', { 'class': 'rnr-num', style: 'font-size:19px;font-weight:600;color:var(--rnr-text)' }, ['—']);
			st.wdogDot = rui.dot('');
			st.wdogTxt = document.createTextNode(_('Stopped'));
			st.wdogStatus = E('span', {
				'class': 'rnr-row',
				style: 'gap:5px;flex-wrap:nowrap;font-size:11px;font-weight:500;white-space:nowrap;cursor:help;color:var(--rnr-text-3)'
			}, [st.wdogDot, st.wdogTxt]);

			st.spark = rui.createSparkline({ height: 36, min: 0, max: 100, color: 'var(--rnr-accent)' });

			var sramTip = _('Private Split SRAM: 32 KiB IMEM + 16 KiB DMEM + 1.5 KiB CNTXT (16×96B) + 1 KiB PRED = 50.5 KiB');
			st.kvPkts = E('span', { 'class': 'rnr-kv-val rnr-num' }, ['—']);
			st.kvFaultKey = E('span', { 'class': 'rnr-kv-key' }, [_('Stalls / Faults')]);
			st.kvFaultVal = E('span', { 'class': 'rnr-kv-val rnr-num', style: 'cursor:help' }, ['0 / 0']);
			st.kvAppVal = E('span', { 'class': 'rnr-kv-val rnr-mono', title: sramTip, style: 'cursor:help' }, ['—']);
			var kvEl = E('div', { 'class': 'rnr-kv' }, [
				E('div', { 'class': 'rnr-kv-row' }, [E('span', { 'class': 'rnr-kv-key' }, [_('Packets')]), st.kvPkts]),
				E('div', { 'class': 'rnr-kv-row' }, [st.kvFaultKey, st.kvFaultVal]),
				E('div', { 'class': 'rnr-kv-row' }, [E('span', { 'class': 'rnr-kv-key' }, [_('Microcode')]), st.kvAppVal])
			]);
			st.msg = E('div', { 'class': 'rnr-core-msg', style: 'display:none' });

			var roleOpts = coreRoleOptions(rec.id);
			st.select = E('select', { style: 'flex:1 1 auto;min-width:0' }, roleOpts.map(function (o) {
				return E('option', { value: o.id }, [o.label]);
			}));
			st.select.addEventListener('change', function () {
				var dirty = st.lastRec ? (st.select.value !== st.lastRec.role_id) : true;
				st.selectDirty = dirty;
				if (st.applyBtn && st.applyBtn.classList)
					st.applyBtn.classList.toggle('rnr-btn-primary', dirty);
			});

			st.applyBtn = rui.button(_('Apply'), {
				small: true,
				onClick: function () {
					if (st.busy) return;
					var role = st.select.value;
					setBusy(st, true);
					setCardMsg(st, _('Applying role…'), '');
					rui.callSafe(function () { return rui.callSetCoreRole(st.id, role); }).then(function (r) {
						setBusy(st, false);
						if (r && r.ok) {
							st.selectDirty = false;
							if (st.applyBtn && st.applyBtn.classList)
								st.applyBtn.classList.remove('rnr-btn-primary');
							setCardMsg(st, _('Core %d role set to %s').format(st.id, roleLabel(role)), 'ok');
							refresh();
						} else {
							setCardMsg(st, (r && (r.error || r.__rpcError)) || _('Role update failed'), 'err');
						}
					});
				}
			});

			st.resetBtn = rui.button(_('Reset'), {
				small: true, icon: 'refresh', disabled: rec.id === 0,
				title: rec.id === 0 ? _('Core 0 fastpath is protected') : _('Reset Runner core'),
				onClick: function () {
					if (st.busy || st.id === 0) return;
					rui.confirmModal(
						_('Reset Core %d').format(st.id),
						_('Reset Runner Core %d now? Its current worker microcode will re-initialize.').format(st.id),
						{ confirmLabel: _('Reset'), danger: true }
					).then(function (ok) {
						if (!ok) return;
						setBusy(st, true);
						setCardMsg(st, _('Resetting core…'), '');
						rui.callSafe(function () { return rui.callCoreAction(st.id, 'reset'); }).then(function (r) {
							setBusy(st, false);
							if (r && r.ok) {
								prevCoreHb[st.id] = null;
								setCardMsg(st, _('Core reset completed'), 'ok');
								refresh();
							} else {
								setCardMsg(st, (r && (r.error || r.__rpcError)) || _('Reset failed'), 'err');
							}
						});
					});
				}
			});

			st.testBtn = rui.button(_('Self-Test'), {
				small: true, icon: 'activity', disabled: rec.id === 0,
				title: rec.id === 0 ? _('Use NATC Hardware Self-Test for Core 0') : _('Run worker core self-test'),
				onClick: function () {
					if (st.busy || st.id === 0) return;
					rui.confirmModal(
						_('Core %d Self-Test').format(st.id),
						_('Run pure-source ALU & heartbeat verification on Runner Core %d?').format(st.id),
						{ confirmLabel: _('Run Test'), danger: false }
					).then(function (ok) {
						if (!ok) return;
						setBusy(st, true);
						setCardMsg(st, _('Running core self-test…'), '');
						rui.callSafe(function () { return rui.callCoreAction(st.id, 'selftest'); }).then(function (r) {
							setBusy(st, false);
							if (r && r.ok && r.passed !== false) {
								var parts = [];
								if (r.exec_us != null) parts.push(r.exec_us + ' µs');
								if (r.csum != null) parts.push(_('Checksum') + ' ' + rui.fmtCompactHex(r.csum));
								if (r.hb_delta != null) parts.push('HB +' + r.hb_delta);
								setCardMsg(st, parts.length
									? _('Self-test passed (%s)').format(parts.join(' · '))
									: (r.output || _('Self-test passed')), 'ok');
							} else {
								setCardMsg(st, (r && (r.error || r.output || r.__rpcError)) || _('Self-test failed'), 'err');
							}
							refresh();
						});
					});
				}
			});

			st.powerBtnTxt = document.createTextNode(rec.id === 0 ? _('Protected') : _('Power On'));
			st.powerBtn = E('button', {
				type: 'button',
				'class': 'rnr-btn rnr-btn-sm',
				disabled: rec.id === 0 ? 'disabled' : null,
				click: function () {
					if (st.busy || st.id === 0 || !st.lastRec) return;
					var haltNow = !!st.lastRec.online;
					var action = haltNow ? 'halt' : 'start';
					rui.confirmModal(
						haltNow ? _('Sleep Core %d').format(st.id) : _('Start Core %d').format(st.id),
						haltNow
							? _('Halt Runner Core %d and put it into sleep state?').format(st.id)
							: _('Wake and start Runner Core %d with its assigned microcode?').format(st.id),
						{ confirmLabel: haltNow ? _('Sleep') : _('Power On'), danger: haltNow }
					).then(function (ok) {
						if (!ok) return;
						setBusy(st, true);
						setCardMsg(st, haltNow ? _('Halting core…') : _('Starting core…'), '');
						rui.callSafe(function () { return rui.callCoreAction(st.id, action); }).then(function (r) {
							setBusy(st, false);
							if (r && r.ok) {
								setCardMsg(st, haltNow ? _('Core halted') : _('Core started'), 'ok');
								refresh();
							} else {
								setCardMsg(st, (r && (r.error || r.__rpcError)) || _('Action failed'), 'err');
							}
						});
					});
				}
			}, [rui.icon('power', 13), st.powerBtnTxt]);

			st.root = E('section', { 'class': 'rnr-card rnr-card-compact rnr-core-card' }, [
				E('div', { 'class': 'rnr-card-head rnr-core-head' }, [
					E('div', { 'class': 'rnr-card-title-wrap' }, [
						E('span', { 'class': 'rnr-card-icon' }, [rui.icon('cpu', 15)]),
						E('h3', { 'class': 'rnr-card-title rnr-num' }, [_('Core %d').format(rec.id)])
					]),
					E('span', {}, [st.rolePill])
				]),
				E('div', { 'class': 'rnr-row', style: 'gap:5px;flex-wrap:nowrap;overflow:hidden' }, [
					st.statePill, st.schPill, st.pcPill
				]),
				st.thrWrap,
				E('div', { 'class': 'rnr-stack', style: 'gap:3px' }, [
					E('div', { 'class': 'rnr-between', style: 'gap:6px' }, [
						E('span', { style: 'font-size:11px;color:var(--rnr-text-3);text-transform:uppercase;letter-spacing:0.04em;white-space:nowrap' }, [_('Core Load')]),
						st.wdogStatus
					]),
					st.utilVal,
					st.spark.el
				]),
				kvEl,
				E('div', { 'class': 'rnr-stack rnr-core-ctl', style: 'gap:8px' }, [
					E('div', { 'class': 'rnr-row', style: 'flex-wrap:nowrap' }, [st.select, st.applyBtn]),
					E('div', { 'class': 'rnr-row', style: 'gap:6px;flex-wrap:nowrap' }, [st.resetBtn, st.testBtn, st.powerBtn])
				]),
				st.msg
			]);

			cards[rec.id] = st;
			return st.root;
		}

		function updateCoreCard(st, rec, meta) {
			st.lastRec = rec;
			var isActiveRole = rec.online && rec.role_id !== 'idle';
			var roleTxt = roleLabel(rec.role_id, rec.role);
			rui.updatePill(st.rolePill, roleTxt, isActiveRole ? 'accent' : '', roleTxt);

			var isBpcmOff = rec.id > 0 && rec.powered === false;
			var schTxt = rec.powered ? (rec.sch_name || '16SP') : _('Zero Leakage');
			var pcTxt = rec.online ? ('PC ' + (rec.pc || '0x0000')) : (isBpcmOff ? _('Gated') : _('Halted'));
			rui.updatePill(st.statePill, rec.online ? _('Online') : (isBpcmOff ? _('BPCM Off') : _('Offline')),
				rec.online ? 'ok' : (isBpcmOff ? 'accent' : ''));
			rui.updatePill(st.schPill, schTxt, rec.online ? 'accent' : '');
			rui.updatePill(st.pcPill, pcTxt, '');

			/* Update thread strip only when thread signature changes (GPU scaleX bar) */
			var tb = rec.threads_bound || 0;
			var thrSig = (rec.powered ? 1 : 0) + '|' + (rec.online ? 1 : 0) + '|' + (rec.tmask || 0) + '|' + (rec.thr || 0) + '|' + tb + '|' + rec.role_id;
			if (thrSig !== st.lastThrSig) {
				st.lastThrSig = thrSig;
				var chipNodes = [];
				if (!rec.powered) {
					chipNodes.push(E('span', { 'class': 'rnr-thr-rest' }, [_('16 HW Threads Gated')]));
					st.thrMeta.textContent = '0 / 16T';
					st.thrBarFill.style.transform = 'scaleX(0)';
				} else {
					for (var t = 0; t < 16; t++) {
						if ((rec.tmask || 0) & (1 << t)) {
							var isRun = rec.online && (t === (rec.thr || 0) || (rec.id === 0 && t === 0));
							chipNodes.push(E('span', {
								'class': 'rnr-thr-tag ' + (isRun ? 'is-run' : 'is-bound'),
								title: threadTaskDesc(rec, t)
							}, ['T' + t]));
						}
					}
					var freeCnt = Math.max(0, 16 - tb);
					chipNodes.push(E('span', {
						'class': 'rnr-thr-rest',
						title: _('%d standby 96B CNTXT hardware slots ready for zero-cycle switch').format(freeCnt)
					}, [_('+%d standby').format(freeCnt)]));
					st.thrMeta.textContent = tb + ' / 16T';
					var frac = Math.max(tb > 0 ? 0.08 : 0, tb / 16);
					st.thrBarFill.style.transform = 'scaleX(' + frac.toFixed(4) + ')';
				}
				dom.content(st.thrChips, chipNodes);
			}

			var utilPct = meta ? meta.utilPct : rec.util_pct;
			var wdogState = meta ? meta.wdogState : 'off';
			var pps = meta ? (meta.pps || 0) : 0;

			if (!rec.online || !rec.clock_on || utilPct == null) {
				st.utilVal.textContent = '—';
				st.utilVal.style.color = 'var(--rnr-text-3)';
			} else {
				st.utilVal.textContent = utilPct.toFixed(1) + '%';
				st.utilVal.style.color = 'var(--rnr-text)';
			}

			st.wdogStatus.setAttribute('title', _('Packets handled: %s').format(rec.pkts != null ? rui.fmtNum(rec.pkts) : '—'));
			if (wdogState === 'active') {
				st.wdogStatus.style.color = 'var(--rnr-ok)';
				st.wdogDot.className = 'rnr-dot rnr-dot-ok';
				st.wdogTxt.textContent = pps > 0 ? _('Processing · +%s/s').format(rui.fmtNum(pps)) : _('Processing');
			} else if (wdogState === 'ready') {
				st.wdogStatus.style.color = 'var(--rnr-ok)';
				st.wdogDot.className = 'rnr-dot rnr-dot-ok';
				st.wdogTxt.textContent = _('Packet-Driven Ready');
			} else if (wdogState === 'fault') {
				st.wdogStatus.style.color = 'var(--rnr-err)';
				st.wdogDot.className = 'rnr-dot rnr-dot-err';
				st.wdogTxt.textContent = _('Engine Fault');
			} else {
				st.wdogStatus.style.color = 'var(--rnr-text-3)';
				st.wdogDot.className = 'rnr-dot';
				st.wdogTxt.textContent = _('Stopped');
			}

			var hist = coreUtilHistory[rec.id];
			if (!Array.isArray(hist)) { hist = []; coreUtilHistory[rec.id] = hist; }
			hist.push(utilPct != null ? utilPct : 0);
			if (hist.length > 18) hist.shift();
			var strokeColor = wdogState === 'fault'
				? 'var(--rnr-err)'
				: (isActiveRole ? 'var(--rnr-accent)' : 'var(--rnr-text-3)');
			st.spark.update(hist, strokeColor);

			var faultLabel = rec.id === 0 ? _('Stalls / Tail-Drops')
				: (rec.role_id === 'tx_qos_engine' ? _('Stalls / Red-Drops')
				: (rec.role_id === 'hash_l2_fdb' ? _('Stalls / Spoof Alerts')
				: (rec.role_id === 'dos_shield' ? _('Stalls / Mitigations')
				: _('Stalls / Faults'))));
			var stallTip = _('Pipeline Stalls (RNR_STALL_CNT1/2) · LD %s · ACC %s · IO %s · ST %s · JMP Miss %s').format(
				rui.fmtNum(rec.ld_stall || 0), rui.fmtNum(rec.acc_stall || 0),
				rui.fmtNum(rec.ldio_stall || 0), rui.fmtNum(rec.st_stall || 0),
				rui.fmtNum(rec.jmp_miss || 0));

			st.kvPkts.textContent = rui.fmtNum(rec.pkts);
			st.kvFaultKey.textContent = faultLabel;
			st.kvFaultVal.textContent = rui.fmtNum(rec.stalls) + ' / ' + rui.fmtNum(rec.faults);
			st.kvFaultVal.setAttribute('title', stallTip);
			st.kvAppVal.textContent = String(rec.app || '—');

			if (!st.selectDirty && rec.role_id)
				st.select.value = rec.role_id;

			var isCore0 = rec.id === 0;
			st.resetBtn.disabled = st.busy || isCore0;
			st.testBtn.disabled = st.busy || isCore0;
			st.powerBtn.disabled = st.busy || isCore0;
			st.powerBtnTxt.textContent = isCore0 ? _('Protected') : (rec.online ? _('Sleep') : _('Power On'));
			st.powerBtn.setAttribute('title', isCore0
				? _('Core 0 NATC fastpath cannot be halted')
				: (rec.online ? _('Halt worker core') : _('Start worker core')));
		}

		function ensureCards(cores, coreMeta, cluster) {
			var key = cores.map(function (c) { return String(c.id); }).join(',');
			if (key !== lastKey) {
				lastKey = key;
				cards = {};
				dom.content(quad0Grid, cores.slice(0, 4).map(buildCoreCard));
				dom.content(quad1Grid, cores.slice(4, 8).map(buildCoreCard));
			}
			cores.forEach(function (c) {
				if (cards[c.id]) updateCoreCard(cards[c.id], c, coreMeta[c.id]);
			});
			var q0 = (cluster && cluster.quads && cluster.quads[0]) || { cores_online: 0, threads_bound: 0 };
			var q1 = (cluster && cluster.quads && cluster.quads[1]) || { cores_online: 0, threads_bound: 0 };
			rui.updatePill(q0PillOn, _('Online %d / 4').format(q0.cores_online || 0), (q0.cores_online || 0) > 0 ? 'ok' : '');
			rui.updatePill(q0PillThr, _('Bound %d / 64T').format(q0.threads_bound || 0), 'accent');
			rui.updatePill(q1PillOn, _('Online %d / 4').format(q1.cores_online || 0), (q1.cores_online || 0) > 0 ? 'ok' : '');
			rui.updatePill(q1PillThr, _('Bound %d / 64T').format(q1.threads_bound || 0), 'accent');
		}

		/* 5. Hardware Telemetry Table */
		function renderAppStats(res, cores) {
			var fp = (res && res.fastpath) || {};
			var rows = cores.map(function (c) {
				var detail;
				if (c.id === 0) {
					detail = _('PC %s · v4 %s · v6 %s · TCAM %s · Freed %s').format(
						c.pc || '0x0000',
						rui.fmtNum(fp.hits || 0), rui.fmtNum(fp.v6_hits || 0),
						rui.fmtNum(fp.tcam_hits || 0), rui.fmtNum(fp.freed || 0));
				} else if (c.powered === false) {
					detail = _('BPCM power-gated OFF (zero leakage)');
				} else if (!c.online) {
					detail = _('Halted · PC %s · Ready for pure-source worker').format(c.pc || '0x0001');
				} else {
					detail = _('PC %s · LD %s · ACC %s · IO %s · ST %s · JMP %s').format(
						c.pc || '0x0000',
						rui.fmtNum(c.ld_stall || 0), rui.fmtNum(c.acc_stall || 0),
						rui.fmtNum(c.ldio_stall || 0), rui.fmtNum(c.st_stall || 0),
						rui.fmtNum(c.jmp_miss || 0));
				}
				return [
					'Q' + c.quad + ' · ' + _('Core %d').format(c.id),
					roleLabel(c.role_id, c.role),
					E('span', { 'class': 'rnr-mono', style: 'font-size:11.5px' }, [
						c.powered ? ('%d/16 · %s · T%d'.format(c.threads_bound || 0, c.sch_name || '16SP', c.thr || 0)) : _('0/16 · BPCM Off')
					]),
					rui.pill(c.online ? _('Active') : (c.powered === false ? _('BPCM Off') : _('Sleeping')), c.online ? 'ok' : ''),
					rui.fmtNum(c.pkts),
					rui.fmtNum(c.stalls) + ' / ' + rui.fmtNum(c.faults),
					E('span', { 'class': 'rnr-mono', style: 'font-size:11.5px;color:var(--rnr-text-2);overflow-wrap:anywhere' }, [detail])
				];
			});

			dom.content(appStatsSlot, rui.card(_('Runner 2×Quad · 128-Thread Hardware Telemetry'), [
				rui.table([
					{ label: _('Quad / Core'), mono: true },
					{ label: _('Role') },
					{ label: _('Threads / Sched'), mono: true },
					{ label: _('Status') },
					{ label: _('Packets'), numeric: true },
					{ label: _('Stalls / Faults'), numeric: true },
					{ label: _('Pipeline Counters') }
				], rows, { emptyText: _('No Runner core telemetry reported.') })
			], {
				compact: true,
				icon: 'activity',
				subtitle: _('Per-core CNTXT thread binding, hardware scheduler state & RNR_STALL_CNT pipeline counters (business dashboards live in their own tabs)')
			}));
		}

		/* 6. Persistent Lazy Collapsible Diagnostics Drawer (ZERO JSON.stringify when closed!) */
		var diagTableSlot = E('div', {});
		var diagPre = E('pre', { 'class': 'rnr-pre' }, ['']);
		var diagDlBtn = rui.button(_('Download JSON Snapshot'), {
			small: true, icon: 'download',
			onClick: function () {
				var ts = new Date().toISOString().replace(/[:.]/g, '-');
				rui.callSafe(function () { return rui.callStatus('all'); }).then(function (full) {
					var payload = (full && !full.__rpcError) ? full : (lastRes || {});
					rui.downloadJson({ captured_at: new Date().toISOString(), status: payload }, 'bcm6856-rnr-' + ts + '.json');
				});
			}
		});
		var diagFold = rui.fold(_('XRDP Registers & Diagnostic Telemetry'), 'bcm_rnr_diag', [
			E('div', { 'class': 'rnr-stack' }, [
				diagTableSlot,
				E('div', { 'class': 'rnr-between' }, [
					E('span', { style: 'font-size:12px;color:var(--rnr-text-3)' }, [_('Full RPC JSON Telemetry Snapshot')]),
					diagDlBtn
				]),
				diagPre
			])
		], { icon: 'terminal', defaultOpen: false });

		function renderDiagnostics(res, cores) {
			if (!diagFold.open || !res)
				return;
			var diagRows = (cores || []).map(function (c) {
				return [
					_('Core %d').format(c.id),
					roleLabel(c.role_id, c.role),
					rui.pill(c.online ? _('Online') : _('Offline'), c.online ? 'ok' : ''),
					c.util_pct != null ? (c.util_pct.toFixed(1) + '%') : '—',
					rui.fmtNum(c.pkts),
					String(c.pc || '—') + ' / ' + String(c.ret || '—'),
					rui.fmtNum(c.stalls) + ' / ' + rui.fmtNum(c.faults)
				];
			});
			dom.content(diagTableSlot, rui.table([
				{ label: _('Core'), mono: true },
				{ label: _('Role') },
				{ label: _('State') },
				{ label: _('Core Load'), numeric: true },
				{ label: _('Packets'), numeric: true },
				{ label: _('PC / Ret'), mono: true },
				{ label: _('Stalls / Faults'), numeric: true }
			], diagRows, { emptyText: _('No core records reported.') }));
			var prevScroll = diagPre.scrollTop || 0;
			diagPre.textContent = JSON.stringify(res, null, 2);
			if (prevScroll > 0) diagPre.scrollTop = prevScroll;
		}

		diagFold.addEventListener('toggle', function () {
			if (diagFold.open && lastRes)
				renderDiagnostics(lastRes, lastCores);
		});

		/* Master apply(res) */
		function apply(res) {
			if (!res || res.__rpcError) {
				var emptyCores = normalizeCores({});
				var emptyCluster = normalizeCluster({}, emptyCores);
				updateHeader({}, emptyCluster);
				dom.content(alertSlot, rui.notice(
					_('Unable to query luci.bcm6856-rnr RPC backend') + (res && res.__rpcError ? (': ' + res.__rpcError) : ''),
					'err'
				));
				return;
			}

			lastRes = res;
			if (!res.driver_loaded)
				dom.content(alertSlot, rui.notice(_('bcm6856_natc kernel module is not loaded. Hardware offload telemetry and controls are unavailable.'), 'warn'));
			else
				dom.content(alertSlot, '');

			var cores = normalizeCores(res);
			lastCores = cores;
			var cluster = normalizeCluster(res, cores);
			var coreMeta = {};
			var wdogOkCount = 0;
			var activeCount = 0;

			cores.forEach(function (c) {
				if (c.online && c.clock_on) activeCount++;
				var wd = updateWatchdog(c);
				if (wd.state === 'active' || wd.state === 'ready') wdogOkCount++;
				coreMeta[c.id] = { wdogState: wd.state, pps: wd.pps, utilPct: c.util_pct };
			});

			updateHeader(res, cluster);
			renderTopology(res, cluster, cores);
			updateKpis(res, cluster, wdogOkCount, activeCount);
			renderProfileBench(res, cores);
			ensureCards(cores, coreMeta, cluster);
			renderAppStats(res, cores);
			renderDiagnostics(res, cores);
		}

		function refresh() {
			if (refreshInFlight) return refreshInFlight;
			refreshInFlight = rui.callSafe(function () { return rui.callStatus('dashboard'); }).then(function (res) {
				if (res && !res.__rpcError) rui.cacheSetThrottled(CACHE_KEY, res, 15000);
				apply(res);
			}).finally(function () {
				refreshInFlight = null;
			});
			return refreshInFlight;
		}

		var pageRoot = E('div', { 'class': 'bcm-rnr-page' }, [
			headerEl,
			alertSlot,
			msgSlot,
			topoSlot,
			kpiEl,
			profileBenchSlot,
			quadsSlot,
			appStatsSlot,
			diagFold
		]);

		var initialCores = normalizeCores({});
		updateHeader({}, normalizeCluster({}, initialCores));
		var cached = rui.cacheGet(CACHE_KEY, 300000);
		if (cached) { try { apply(cached); } catch (e) {} }
		refresh();

		function onVisChange() {
			if (!document.hidden && pollFn) refresh();
		}

		function stopPoll() {
			if (pollFn) { try { poll.remove(pollFn); } catch (e) {} pollFn = null; }
			if (typeof document !== 'undefined' && document.removeEventListener)
				document.removeEventListener('visibilitychange', onVisChange);
			if (typeof window !== 'undefined' && window.removeEventListener) {
				window.removeEventListener('pagehide', stopPoll);
				window.removeEventListener('beforeunload', stopPoll);
			}
		}

		pollFn = function () {
			if (typeof document !== 'undefined') {
				if (document.hidden) return Promise.resolve();
				if (document.body && document.body.contains && !document.body.contains(pageRoot)) {
					stopPoll();
					return Promise.resolve();
				}
			}
			return refresh();
		};
		poll.add(pollFn, POLL_SECONDS);

		if (typeof document !== 'undefined' && document.addEventListener)
			document.addEventListener('visibilitychange', onVisChange);
		if (typeof window !== 'undefined' && window.addEventListener) {
			window.addEventListener('pagehide', stopPoll, { once: true });
			window.addEventListener('beforeunload', stopPoll, { once: true });
		}

		pageRoot._apply = apply;
		return pageRoot;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
