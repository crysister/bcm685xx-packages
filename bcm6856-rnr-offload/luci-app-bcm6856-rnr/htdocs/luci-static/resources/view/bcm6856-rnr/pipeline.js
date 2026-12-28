// SPDX-License-Identifier: GPL-2.0-or-later
// Broadcom BCM68560_B1 XRDP Hardware Pipeline, Physical Ports, Engines & Diagnostics Tab.

'use strict';
'require view';
'require dom';
'require poll';
'require bcm6856-rnr.ui as rui';

var POLL_SECONDS = 3;
var CACHE_KEY = 'bcm6856_accel_pipeline_v2';

var RATE_OPTS = [
	{ v: 0, label: _('Unlimited') },
	{ v: 50, label: '50 Mbps' },
	{ v: 100, label: '100 Mbps' },
	{ v: 200, label: '200 Mbps' },
	{ v: 500, label: '500 Mbps' },
	{ v: 1000, label: '1000 Mbps' },
	{ v: 2000, label: '2000 Mbps' }
];

return view.extend({
	load: function () {
		rui.loadCss();
		return Promise.resolve(null);
	},

	render: function () {
		rui.loadCss();

		var headerSlot = E('div');
		var alertSlot = E('div');
		var msgSlot = E('div');
		var portsSlot = E('div');
		var enginesSlot = E('div');
		var companionSlot = E('div');

		var lastRes = null;
		var qosBusy = false;
		var cnplTestBusy = false;
		var cnplTestOutcome = null;
		var hashTestBusy = false;
		var hashTestOutcome = null;
		var portRateDraft = {};
		var refreshInFlight = null;
		var pollFn = null;

		function flashMsg(text, tone) {
			dom.content(msgSlot, text ? rui.notice(text, tone || '') : '');
		}

		function applyPortRate(portId, ifname, cirMbps) {
			if (qosBusy) return;
			var cirKbps = Math.max(0, Math.round((Number(cirMbps) || 0) * 1000));
			qosBusy = true;
			syncQosDisabled();
			flashMsg(cirKbps > 0
				? _('Applying CNPL trTCM policer on %s (%d Mbps)…').format(ifname, Math.round(cirKbps / 1000))
				: _('Removing CNPL policer on %s (Unlimited)…').format(ifname), '');
			rui.callSafe(function () { return rui.callSetQosPolicer(portId, cirKbps, 0, 0); }).then(function (r) {
				qosBusy = false;
				if (!r || r.__rpcError || r.ok === false) {
					flashMsg(_('Failed to update CNPL policer') + ((r && (r.error || r.__rpcError)) ? (': ' + (r.error || r.__rpcError)) : ''), 'err');
				} else {
					delete portRateDraft[portId];
					flashMsg(cirKbps > 0
						? _('CNPL hardware policer active on %s (%d Mbps)').format(ifname, Math.round(cirKbps / 1000))
						: _('CNPL hardware policer cleared on %s (Unlimited)').format(ifname), 'ok');
				}
				return refresh();
			});
		}

		function runCnplSelftest() {
			if (cnplTestBusy) return;
			cnplTestBusy = true;
			updateCnplSelftest(lastRes);
			rui.callSafe(rui.callCnplSelftest).then(function (r) {
				cnplTestBusy = false;
				cnplTestOutcome = (r && r.passed)
					? { label: _('PASS'), tone: 'ok', detail: r.output || 'PASS' }
					: { label: _('FAIL'), tone: 'err', detail: (r && (r.output || r.__rpcError)) || 'FAIL' };
				updateCnplSelftest(lastRes);
			});
		}

		function runHashSelftest() {
			if (hashTestBusy) return;
			hashTestBusy = true;
			updateHashSelftest(lastRes);
			rui.callSafe(rui.callHashSelftest).then(function (r) {
				hashTestBusy = false;
				hashTestOutcome = (r && r.passed)
					? { label: _('PASS'), tone: 'ok', detail: r.output || 'PASS' }
					: { label: _('FAIL'), tone: 'err', detail: (r && (r.output || r.__rpcError)) || 'FAIL' };
				updateHashSelftest(lastRes);
			});
		}

		function renderHeader(res) {
			var hp = (res && res.host_path) || {};
			var ifaces = (res && res.unimac && res.unimac.interfaces) || [];
			var upCnt = ifaces.filter(function (it) { return it && it.carrier; }).length;
			dom.content(headerSlot, rui.header(_('Hardware Pipeline (XRDP)'), {
				icon: 'layers',
				subtitle: _('UNIMAC 2.5G/1G physical interfaces, SGMIIPLUS2 SerDes, BBUS accelerators (NATC / TCAM / CNPL / QM / FPM / SBPM) & raw telemetry'),
				badges: [
					rui.pill(_('%d Ports Up').format(upCnt), upCnt > 0 ? 'ok' : ''),
					rui.pill(hp.fpm_tx_ready ? _('FPM 32 MiB Active') : _('FPM Idle'), hp.fpm_tx_ready ? 'accent' : ''),
					rui.pill('SBPM ' + (hp.sbpm_gl_bac || '0x0'), '', { dot: false })
				],
				actions: [
					rui.button(_('Refresh'), { small: true, icon: 'refresh', onClick: refresh })
				]
			}));
		}

		function renderPorts(res) {
			var ft = (res && res.ft) || { interfaces: [] };
			var ftSet = {};
			(ft.interfaces || []).forEach(function (n) { ftSet[n] = true; });
			var ifaceMap = {};
			((res && res.unimac && res.unimac.interfaces) || []).forEach(function (it) {
				if (it && it.name) ifaceMap[it.name] = it;
			});
			var meta = {
				eth0: { desc: _('Port 5 · SGMIIPLUS2 -> YT8821C 2.5G'), led: 'GPIO 14/15' },
				eth1: { desc: _('Port 2 · Internal QEGPHY 1G'), led: _('HW LED bit 8 (GPIO 53)') },
				eth2: { desc: _('Port 1 · Internal QEGPHY 1G'), led: _('HW LED bit 6 (GPIO 51)') },
				eth3: { desc: _('Port 0 · Internal QEGPHY 1G'), led: _('HW LED bit 3 (GPIO 48)') },
				pon0: { desc: _('Port 6 · XRDP PON WAN MAC/SerDes'), led: 'GPIO 17 (PON)' }
			};

			var names = ['eth0', 'eth1', 'eth2', 'eth3'];
			if (ifaceMap.pon0) names.push('pon0');

			var tiles = names.map(function (name) {
				var it = ifaceMap[name] || {};
				var up = !!it.carrier;
				var bound = !!ftSet[name];
				var spd = it.speed_mbps ? (it.speed_mbps >= 1000 ? (it.speed_mbps / 1000) + 'G' : it.speed_mbps + 'M') : 'UP';
				var dupLabel = it.duplex === 'half' ? _('Half Duplex') : _('Full Duplex');
				return E('div', { 'class': 'rnr-port-tile' + (up ? ' is-up' : '') }, [
					E('div', { 'class': 'rnr-between' }, [
						E('span', { 'class': 'rnr-mono', style: 'font-weight:600;font-size:13.5px' }, [name]),
						rui.pill(up ? (spd + ' ' + dupLabel) : _('Link Down'), up ? 'ok' : '')
					]),
					E('span', { style: 'font-size:11.5px;color:var(--rnr-text-3)' }, [meta[name].desc]),
					E('div', { 'class': 'rnr-between', style: 'font-size:11px;color:var(--rnr-text-3)' }, [
						E('span', {}, [meta[name].led]),
						E('span', { style: bound ? 'color:var(--rnr-accent);font-weight:600' : '' }, [bound ? _('TC_SETUP_FT Bound') : _('Unbound')])
					]),
					E('div', { 'class': 'rnr-num rnr-mono', style: 'font-size:11.5px;color:var(--rnr-text-2)' }, [
						'RX ' + rui.fmtBytes(it.rx_bytes) + ' (' + rui.fmtNum(it.rx_packets) + ') · TX ' + rui.fmtBytes(it.tx_bytes) + ' (' + rui.fmtNum(it.tx_packets) + ')'
					])
				]);
			});

			dom.content(portsSlot, rui.card(_('UNIMAC & PON Physical Interfaces'), [
				E('div', { 'class': 'rnr-port-strip' }, tiles)
			], {
				compact: true,
				icon: 'network',
				subtitle: _('Live link speed, traffic counters, TC_SETUP_FT flowtable bindings, and hardware LED mapping')
			}));
		}

		function renderEngines(res) {
			var natc = (res && res.natc) || {};
			var ctrs = (res && res.natc_ctrs_tbl0) || {};
			var ctrs1 = (res && res.natc_ctrs_tbl1) || {};
			var tcam = (res && res.tcam && res.tcam.parsed) || {};
			var cnpl = (res && res.cnpl && res.cnpl.parsed) || {};
			var qos = (res && res.qos) || {};
			var hash = (res && res.hash) || {};
			var qm = (res && res.qm && res.qm.parsed) || {};
			var fpm = (res && res.fpm && res.fpm.parsed) || {};
			var sbpm = (res && res.sbpm && res.sbpm.parsed) || {};
			var hp = (res && res.host_path) || {};

			var fpmErr = (rui.toNum(fpm.ovrfl) || 0) + (rui.toNum(fpm.undrfl) || 0) +
				(rui.toNum(fpm.invalid_free) || 0) + (rui.toNum(fpm.invalid_multi) || 0);
			var qmDrops = (rui.toNum(qm.wred_drops) || 0) + (rui.toNum(qm.fpm_congest_drops) || 0);
			var sbpmBac = rui.toNum(sbpm.gl_bac) || 0;
			var tcamBanks = rui.popcount8(tcam.bank_en);

			var rows = [
				[
					'NATC Tbl0 IPv4 16B (0x82e50000)',
					rui.pill(natc.hw_en ? _('Online') : _('Idle'), natc.hw_en ? 'ok' : ''),
					_('%s hits').format(rui.fmtNum(ctrs.cache_hit || 0)),
					_('%s DDR').format(rui.fmtNum(ctrs.ddr_req || 0)),
					rui.fmtNum(natc.errors || 0),
					'v4_flows=' + (natc.active_v4 || 0) + ' · ctrl=' + (natc.ctrl || '0x0') + ' · sm=' + (natc.sm || '0x0')
				],
				[
					'NATC Tbl1 IPv6 32B (0x82e50000)',
					rui.pill(natc.tables_ready ? _('Online') : _('Idle'), natc.tables_ready ? 'ok' : ''),
					_('%s hits').format(rui.fmtNum(ctrs1.cache_hit || 0)),
					_('%s DDR').format(rui.fmtNum(ctrs1.ddr_req || 0)),
					_('%s guarded').format(rui.fmtNum(natc.bypassed_proxy || 0)),
					'v6_flows=' + (natc.active_v6 || 0) + ' · tbl_ctrl=' + (natc.tbl_ctrl || '0x0')
				],
				[
					'FPM 32 MiB DDR (0x82a00000)',
					rui.pill(fpm.pool1_en ? _('Pool 1 ON') : _('Disabled'), fpm.pool1_en ? 'ok' : 'warn'),
					_('%s TX').format(rui.fmtNum(hp.fpm_pkts || 0)),
					_('%s free').format(rui.fmtNum(fpm.pool1_tokens_avail || 0)),
					rui.fmtNum(fpmErr),
					'phys=' + (hp.fpm_phys || '—') + ' · low_wtmk=' + rui.fmtNum(fpm.low_wtmk || 0) + ' · xon_xoff=' + (fpm.xon_xoff || '0x0')
				],
				[
					'SBPM 255.5 KiB PSRAM (0x82d99000)',
					rui.pill(_('Online'), 'ok'),
					rui.fmtNum(sbpmBac) + ' / 2,044',
					'ug0=' + (sbpm.ug0_bac || '0x0'),
					'isr=' + (sbpm.isr || '0x0'),
					'gl_bat=' + (sbpm.gl_bat || 2047) + ' · gl_bah=' + (sbpm.gl_bah || 10) + ' · ug_st=' + (sbpm.ug_status || '0x0')
				],
				[
					'QM / DQM (0x82100000)',
					rui.pill(_('Online'), 'ok'),
					_('%s pkts').format(rui.fmtNum(qm.good_lvl1_pkts || 0)),
					rui.fmtBytes(qm.good_lvl1_bytes || 0),
					rui.fmtNum(qmDrops),
					'en=' + (qm.enable_ctrl || '0x0') + ' · fpm_base=' + (qm.fpm_base || '0x0')
				],
				[
					'TCAM (0x82e00000)',
					rui.pill(_('%d/8 Banks').format(tcamBanks), tcamBanks > 0 ? 'ok' : ''),
					rui.fmtNum(tcam.hit_256 || 0) + ' / ' + rui.fmtNum(tcam.srch_256 || 0),
					rui.fmtNum(tcam.hit_512 || 0) + ' / ' + rui.fmtNum(tcam.srch_512 || 0),
					'0',
					'bank_en=' + (tcam.bank_en || '0x0')
				],
				[
					'CNPL 96-Policer QoS (0x82e48000)',
					rui.pill(qos.ready ? _('trTCM Active') : _('Online'), qos.ready ? 'ok' : ''),
					_('%s G/Y').format(rui.fmtNum((qos.green || 0) + (qos.yellow || 0))),
					_('%s active').format(String(qos.active || 0)),
					_('%s red').format(rui.fmtNum(qos.red || 0)),
					'per_up=' + (qos.per_up_en ? 'ON' : 'OFF') + ' (' + (qos.period_us || 3998) + ' us) · err=' + (qos.pl_up_err || cnpl.pl_up_err || 0)
				],
				[
					'HASH 2,112-Entry FDB (0x82e20000)',
					rui.pill(hash.ready ? _('Online') : _('Standby'), hash.ready ? 'ok' : ''),
					_('%s verified').format(rui.fmtNum(hash.verify_hits || 0)),
					String(hash.cam_used || 0) + ' / ' + String(hash.total_cap || 2112),
					rui.fmtNum(hash.mult_hit_err || 0),
					'RAM=' + (hash.ram_cap || 2048) + ' + CAM=' + (hash.cam_cap || 64) + ' · pm_srchs=' + (hash.pm_srchs || 0)
				]
			];

			dom.content(enginesSlot, rui.card(_('XRDP Silicon Accelerator Engines'), [
				rui.table([
					{ label: _('HW Block'), mono: true },
					{ label: _('State') },
					{ label: _('Primary Counter'), numeric: true },
					{ label: _('Secondary Counter'), numeric: true },
					{ label: _('Errors / Drops'), numeric: true },
					{ label: _('Live Register Detail'), mono: true }
				], rows)
			], {
				compact: true,
				icon: 'layers',
				subtitle: _('Direct hardware counters from NATC (IPv4 Tbl0 + IPv6 Tbl1), FPM 32 MiB DDR pool, SBPM 255.5 KiB PSRAM, QM, TCAM, CNPL QoS, and HASH FDB')
			}));
		}

		/* Persistent CNPL QoS & HASH FDB Cards (port <select>/Apply controls stay intact across 3s polls!) */
		var cnplPerUpPill = rui.pill(_('PER_UP Off'), 'warn');
		var qosTableSlot = E('div', {});
		var qosRowsMap = {};
		var qosSig = '';
		var cnplTestPill = rui.pill(_('Not Run'), '');
		var cnplTestDetail = E('span', { 'class': 'rnr-mono', style: 'font-size:11px;color:var(--rnr-text-2);overflow-wrap:anywhere' }, [
			_('Verifies silicon token-bucket color transition (Green -> Yellow -> Red) and 3.998 ms hardware PER_UP automatic refill.')
		]);
		var cnplTestBtnTxt = document.createTextNode(_('Run CNPL Self-Test'));
		var cnplTestBtn = E('button', {
			type: 'button', 'class': 'rnr-btn rnr-btn-sm', disabled: 'disabled',
			click: runCnplSelftest
		}, [rui.icon('activity', 13), cnplTestBtnTxt]);

		var cnplCard = rui.card(_('CNPL 96-Policer Hardware QoS (trTCM)'), [
			qosTableSlot,
			E('div', {
				'class': 'rnr-between',
				style: 'flex-wrap:wrap;gap:10px;padding:10px 12px;border-radius:10px;background:var(--rnr-elevated);border:1px solid var(--rnr-line)'
			}, [
				E('div', { style: 'min-width:0;flex:1 1 220px;display:flex;flex-direction:column;gap:4px' }, [
					E('div', { 'class': 'rnr-row' }, [
						E('span', { style: 'font-size:12.5px;font-weight:600;color:var(--rnr-text)' }, [_('CNPL Hardware Policer Self-Test')]),
						cnplTestPill
					]),
					cnplTestDetail
				]),
				cnplTestBtn
			])
		], {
			compact: true,
			icon: 'sliders',
			badge: cnplPerUpPill,
			subtitle: _('RFC 2698 dual-bucket hardware token-bucket shaping (0x82e48000, 12 KiB SRAM, 0% overhead when unlimited)')
		});

		var hashStatePill = rui.pill(_('Standby'), '');
		var hashCapPill = rui.pill(_('2048 RAM + 64 CAM = 2112 Entries'), '');
		var hashCamVal = E('span', {}, ['0 / 64 · 0 verified / 0 miss']);
		var hashErrPill = rui.pill('0', 'ok');
		var hashTestPill = rui.pill(_('Not Run'), '');
		var hashTestDetail = E('span', { 'class': 'rnr-mono', style: 'font-size:11px;color:var(--rnr-text-2);overflow-wrap:anywhere' }, [
			_('Verifies 60-bit (12b VID + 48b MAC) on-chip CAM match, 6B context readback, RAM engine write, and clean delete.')
		]);
		var hashTestBtnTxt = document.createTextNode(_('Run HASH Self-Test'));
		var hashTestBtn = E('button', {
			type: 'button', 'class': 'rnr-btn rnr-btn-sm', disabled: 'disabled',
			click: runHashSelftest
		}, [rui.icon('activity', 13), hashTestBtnTxt]);

		var hashCard = rui.card(_('HASH 2,112-Entry On-Chip L2 FDB Engine'), [
			rui.kvList([
				[_('Hardware Capacity'), hashCapPill],
				[_('Key Format / Latency'), _('60-bit (12b VID + 48b MAC) · Zero DDR Access')],
				[_('Active CAM Slots / Audits'), hashCamVal],
				[_('HW Multi-Hit Errors'), hashErrPill]
			]),
			E('div', {
				'class': 'rnr-between',
				style: 'flex-wrap:wrap;gap:10px;padding:10px 12px;border-radius:10px;background:var(--rnr-elevated);border:1px solid var(--rnr-line)'
			}, [
				E('div', { style: 'min-width:0;flex:1 1 220px;display:flex;flex-direction:column;gap:4px' }, [
					E('div', { 'class': 'rnr-row' }, [
						E('span', { style: 'font-size:12.5px;font-weight:600;color:var(--rnr-text)' }, [_('HASH Silicon FDB Self-Test')]),
						hashTestPill
					]),
					hashTestDetail
				]),
				hashTestBtn
			])
		], {
			compact: true,
			icon: 'layers',
			badge: hashStatePill,
			subtitle: _('4-engine CRC16 hash RAM + 64-entry overflow CAM (0x82e20000), packet-driven L2 FDB learned directly by Runner Core 4')
		});

		var qosHashGrid = E('div', { 'class': 'rnr-grid rnr-grid-2' }, [cnplCard, hashCard]);

		function syncQosDisabled() {
			var ready = !!(lastRes && lastRes.qos && lastRes.qos.ready);
			Object.keys(qosRowsMap).forEach(function (pid) {
				var row = qosRowsMap[pid];
				row.sel.disabled = !ready || qosBusy;
				row.btn.disabled = !ready || qosBusy;
			});
		}

		function updateCnplSelftest(res) {
			var ready = !!(res && res.qos && res.qos.ready);
			if (cnplTestBusy) {
				rui.updatePill(cnplTestPill, _('Running'), 'warn');
				cnplTestDetail.textContent = _('Testing hardware trTCM Green -> Yellow -> Red & PER_UP refill…');
				cnplTestBtnTxt.textContent = _('Running…');
			} else if (cnplTestOutcome) {
				rui.updatePill(cnplTestPill, cnplTestOutcome.label, cnplTestOutcome.tone);
				cnplTestDetail.textContent = cnplTestOutcome.detail;
				cnplTestBtnTxt.textContent = _('Run CNPL Self-Test');
			} else {
				rui.updatePill(cnplTestPill, _('Not Run'), '');
				cnplTestBtnTxt.textContent = _('Run CNPL Self-Test');
			}
			cnplTestBtn.disabled = !ready || cnplTestBusy;
		}

		function updateHashSelftest(res) {
			var ready = !!(res && res.hash && res.hash.ready);
			if (hashTestBusy) {
				rui.updatePill(hashTestPill, _('Running'), 'warn');
				hashTestDetail.textContent = _('Testing 60-bit L2 FDB CAM write, silicon search, context readback & RAM verify…');
				hashTestBtnTxt.textContent = _('Running…');
			} else if (hashTestOutcome) {
				rui.updatePill(hashTestPill, hashTestOutcome.label, hashTestOutcome.tone);
				hashTestDetail.textContent = hashTestOutcome.detail;
				hashTestBtnTxt.textContent = _('Run HASH Self-Test');
			} else {
				rui.updatePill(hashTestPill, _('Not Run'), '');
				hashTestBtnTxt.textContent = _('Run HASH Self-Test');
			}
			hashTestBtn.disabled = !ready || hashTestBusy;
		}

		function updateQosHash(res) {
			var qos = (res && res.qos) || {};
			var hash = (res && res.hash) || {};
			rui.updatePill(cnplPerUpPill, qos.per_up_en ? _('PER_UP %d µs').format(qos.period_us || 3998) : _('PER_UP Off'), qos.per_up_en ? 'ok' : 'warn');

			var portOrder = [6, 5, 2, 1, 0];
			var portById = {};
			(Array.isArray(qos.ports) ? qos.ports : []).forEach(function (p) {
				if (p && p.port != null) portById[p.port] = p;
			});
			var ports = portOrder.map(function (id) { return portById[id]; }).filter(Boolean);
			var sig = ports.map(function (p) { return p.port + ':' + p.ifname; }).join(',');

			if (sig !== qosSig) {
				qosSig = sig;
				qosRowsMap = {};
				var qosRows = ports.map(function (p) {
					var curMbps = p.enabled ? Math.round((p.cir_kbps || 0) / 1000) : 0;
					var selVal = portRateDraft[p.port] != null ? portRateDraft[p.port] : curMbps;
					var hasCustom = RATE_OPTS.every(function (o) { return o.v !== selVal; });
					var ratePill = rui.pill(p.enabled ? (_('%d / %d Mbps').format(Math.round((p.cir_kbps || 0) / 1000), Math.round((p.pir_kbps || 0) / 1000))) : _('Unlimited'), p.enabled ? 'accent' : '');
					var gyrEl = E('span', { 'class': 'rnr-mono', style: 'font-size:11.5px' }, [
						'G:' + rui.fmtNum(p.green || 0) + ' / Y:' + rui.fmtNum(p.yellow || 0) + ' / R:' + rui.fmtNum(p.red || 0)
					]);
					var sel = E('select', {
						style: 'width:118px',
						disabled: !qos.ready || qosBusy ? 'disabled' : null,
						change: function (ev) { portRateDraft[p.port] = Number(ev.target.value) || 0; }
					}, (hasCustom ? [{ v: selVal, label: selVal + ' Mbps' }].concat(RATE_OPTS) : RATE_OPTS).map(function (o) {
						return E('option', { value: String(o.v), selected: o.v === selVal ? 'selected' : null }, [o.label]);
					}));
					var applyBtn = rui.button(_('Apply'), {
						small: true,
						disabled: !qos.ready || qosBusy,
						onClick: function () {
							var v = portRateDraft[p.port] != null ? portRateDraft[p.port] : Number(sel.value || 0);
							applyPortRate(p.port, p.ifname, v);
						}
					});
					qosRowsMap[p.port] = { ratePill: ratePill, gyrEl: gyrEl, sel: sel, btn: applyBtn };
					return [
						E('span', { 'class': 'rnr-mono', style: 'font-weight:600' }, [p.ifname]),
						ratePill,
						gyrEl,
						E('div', { 'class': 'rnr-row', style: 'gap:6px;flex-wrap:nowrap;justify-content:flex-end' }, [sel, applyBtn])
					];
				});
				dom.content(qosTableSlot, rui.table([
					{ label: _('Port') },
					{ label: _('CIR / PIR Rate') },
					{ label: _('G / Y / R Packets'), numeric: true },
					{ label: _('Rate Limit Control') }
				], qosRows, { emptyText: _('CNPL hardware policer engine not initialized.') }));
			} else {
				var activeEl = typeof document !== 'undefined' ? document.activeElement : null;
				ports.forEach(function (p) {
					var row = qosRowsMap[p.port];
					if (!row) return;
					rui.updatePill(row.ratePill,
						p.enabled ? (_('%d / %d Mbps').format(Math.round((p.cir_kbps || 0) / 1000), Math.round((p.pir_kbps || 0) / 1000))) : _('Unlimited'),
						p.enabled ? 'accent' : '');
					row.gyrEl.textContent = 'G:' + rui.fmtNum(p.green || 0) + ' / Y:' + rui.fmtNum(p.yellow || 0) + ' / R:' + rui.fmtNum(p.red || 0);
					row.sel.disabled = !qos.ready || qosBusy;
					row.btn.disabled = !qos.ready || qosBusy;
					if (portRateDraft[p.port] == null && activeEl !== row.sel) {
						var curMbps = p.enabled ? Math.round((p.cir_kbps || 0) / 1000) : 0;
						if (Number(row.sel.value) !== curMbps) {
							var exists = Array.prototype.some.call(row.sel.options, function (o) { return Number(o.value) === curMbps; });
							if (!exists)
								row.sel.insertBefore(E('option', { value: String(curMbps) }, [curMbps + ' Mbps']), row.sel.firstChild);
							row.sel.value = String(curMbps);
						}
					}
				});
			}

			rui.updatePill(hashStatePill, hash.ready ? _('Table 1 Active') : _('Standby'), hash.ready ? 'ok' : '');
			rui.updatePill(hashCapPill, _('%d RAM + %d CAM = %d Entries').format(hash.ram_cap || 2048, hash.cam_cap || 64, hash.total_cap || 2112), hash.ready ? 'ok' : '');
			hashCamVal.textContent = String(hash.cam_used || 0) + ' / ' + String(hash.cam_cap || 64) + ' · ' +
				_('%s verified / %s miss').format(rui.fmtNum(hash.verify_hits || 0), rui.fmtNum(hash.verify_miss || 0));
			rui.updatePill(hashErrPill, String(hash.mult_hit_err || 0), (hash.mult_hit_err || 0) === 0 ? 'ok' : 'err');
			updateCnplSelftest(res);
			updateHashSelftest(res);
		}

		function renderCompanion(res) {
			var opt = (res && res.optical) || {};
			var voice = (res && res.voice) || {};
			var laserOff = opt.tx_disabled !== false;
			var optTemp = rui.isSet(opt.temperature_c) ? (Number(opt.temperature_c).toFixed(1) + ' °C') : '—';
			var optVcc = rui.isSet(opt.vcc_v) ? (Number(opt.vcc_v).toFixed(2) + ' V') : '—';
			var optTx = rui.isSet(opt.tx_power_dbm) ? (Number(opt.tx_power_dbm).toFixed(2) + ' dBm') : _('OFF');
			var optRx = rui.isSet(opt.rx_power_dbm) ? (Number(opt.rx_power_dbm).toFixed(2) + ' dBm') : _('No RX');

			dom.content(companionSlot, E('div', { 'class': 'rnr-grid rnr-grid-2' }, [
				rui.card(_('GN28L97B BoB Optical DDM'), [
					rui.kvList([
						[_('Laser Safety'), rui.pill(laserOff ? _('Laser OFF (Safe)') : _('Laser ON'), laserOff ? 'ok' : 'warn')],
						[_('Temperature / Supply'), optTemp + ' · ' + optVcc],
						[_('TX / RX Optical Power'), optTx + ' / ' + optRx],
						[_('LOS / Telemetry Source'), 'LOS=' + (opt.los ? '1' : '0') + ' · ' + (opt.source || '—')]
					])
				], { compact: true, icon: 'activity' }),
				rui.card(_('Si32192-FM1 FXS Voice'), [
					rui.kvList([
						[_('Device Tree / Driver'), rui.pill(voice.driver_bound ? _('Bound') : (voice.dt_present ? _('DT Ready') : _('Not Detected')), voice.driver_bound || voice.dt_present ? 'ok' : '')],
						[_('Bus / Reset GPIO'), (voice.hsspi_cs || 'CS1') + ' · GPIO ' + String(voice.reset_gpio != null ? voice.reset_gpio : 24)],
						[_('PCM / ISI GPIOs'), Array.isArray(voice.pcm_isi_gpios) ? voice.pcm_isi_gpios.join(' / ') : '45 / 46 / 47 / 75'],
						[_('Architecture'), _('Pure-source ROM DSP (zero PRAM blobs)')]
					])
				], { compact: true, icon: 'server' })
			]));
		}

		var diagPre = E('pre', { 'class': 'rnr-pre' }, ['']);
		var diagDlBtn = rui.button(_('Download JSON Snapshot'), {
			small: true, icon: 'download',
			onClick: function () {
				var ts = new Date().toISOString().replace(/[:.]/g, '-');
				rui.callSafe(function () { return rui.callStatus('all'); }).then(function (full) {
					var payload = (full && !full.__rpcError) ? full : (lastRes || {});
					rui.downloadJson({ captured_at: new Date().toISOString(), status: payload }, 'bcm6856-xrdp-' + ts + '.json');
				});
			}
		});
		var diagFold = rui.fold(_('Full RPC JSON Telemetry Snapshot'), 'bcm_xrdp_pipe_diag', [
			E('div', { 'class': 'rnr-stack' }, [
				E('div', { 'class': 'rnr-between' }, [
					E('span', { style: 'font-size:12px;color:var(--rnr-text-3)' }, [_('Complete luci.bcm6856-rnr status payload (XRDP + NATC + Phase A sys)')]),
					diagDlBtn
				]),
				diagPre
			])
		], { icon: 'terminal', defaultOpen: false });
		diagFold.addEventListener('toggle', function () {
			if (diagFold.open && lastRes)
				diagPre.textContent = JSON.stringify(lastRes, null, 2);
		});

		function renderDiag(res) {
			if (!diagFold.open) return;
			var prevScroll = diagPre.scrollTop || 0;
			diagPre.textContent = JSON.stringify(res, null, 2);
			if (prevScroll > 0) diagPre.scrollTop = prevScroll;
		}

		function apply(res) {
			if (!res || res.__rpcError) {
				renderHeader({});
				dom.content(alertSlot, rui.notice(_('Unable to query luci.bcm6856-rnr RPC backend'), 'err'));
				return;
			}
			lastRes = res;
			dom.content(alertSlot, '');
			renderHeader(res);
			renderPorts(res);
			renderEngines(res);
			updateQosHash(res);
			renderCompanion(res);
			renderDiag(res);
		}

		function refresh() {
			if (refreshInFlight) return refreshInFlight;
			refreshInFlight = rui.callSafe(function () { return rui.callStatus('pipeline'); }).then(function (res) {
				if (res && !res.__rpcError) rui.cacheSetThrottled(CACHE_KEY, res, 15000);
				apply(res);
			}).finally(function () { refreshInFlight = null; });
			return refreshInFlight;
		}

		var pageRoot = E('div', { 'class': 'bcm-rnr-page' }, [
			headerSlot, alertSlot, msgSlot, portsSlot, enginesSlot, qosHashGrid, companionSlot, diagFold
		]);

		renderHeader({});
		var cached = rui.cacheGet(CACHE_KEY, 300000);
		if (cached) { try { apply(cached); } catch (e) {} }
		refresh();

		function stopPoll() {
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
