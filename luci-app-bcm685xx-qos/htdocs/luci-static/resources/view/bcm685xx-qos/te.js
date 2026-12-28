// SPDX-License-Identifier: GPL-2.0-or-later
'use strict';
'require view';
'require dom';
'require ui as luciUi';
'require bcm685xx-qos.common as q';
'require bcm685xx-qos.rnr_hook as rnrHook';

function fmtNum(n) {
	if (n == null || !isFinite(Number(n)))
		return '—';
	return Number(n).toLocaleString();
}

function formatTcamMatch(r) {
	var parts = [];
	if (r.port && r.port !== 'any') parts.push('port=' + r.port);
	if (r.vlan && r.vlan !== 'any') parts.push('vlan=' + r.vlan);
	if (r.et && r.et !== 'any') parts.push('et=' + r.et);
	if (r.proto && r.proto !== 'any') parts.push('proto=' + r.proto);
	if (r.dscp && r.dscp !== 'any') parts.push('dscp=' + r.dscp);
	if (r.src && r.src !== 'any') parts.push('src=' + r.src);
	if (r.dst && r.dst !== 'any') parts.push('dst=' + r.dst);
	if (r.sport && r.sport !== 'any') parts.push('sport=' + r.sport);
	if (r.dport && r.dport !== 'any') parts.push('dport=' + r.dport);
	if (r.smac && r.smac !== 'any') parts.push('smac=' + r.smac);
	if (r.dmac && r.dmac !== 'any') parts.push('dmac=' + r.dmac);
	return parts.length ? parts.join(' · ') : '—';
}

function formatTcamAction(r) {
	var act = String(r.action || 'none');
	var metaMap = {
		qos_classify:    { label: _('QoS Classify'),    tone: 'good' },
		hw_drop:         { label: _('HW Drop'),         tone: 'danger' },
		proxy_bypass:    { label: _('Proxy Bypass'),    tone: 'warn' },
		direct_fastpath: { label: _('Direct Fastpath'), tone: 'info' }
	};
	var meta = metaMap[act] || { label: act, tone: '' };
	var parts = [q.badge(meta.label, meta.tone)];
	var showQueue = (act === 'qos_classify') || (act === 'proxy_bypass' && Number(r.q_en) === 1);
	if (showQueue) {
		var rawQ = (r.q !== null && r.q !== undefined && r.q !== '') ? Number(r.q) : NaN;
		var qIdx = isFinite(rawQ) ? Math.max(0, Math.min(7, rawQ)) : (act === 'qos_classify' ? 6 : 2);
		parts.push(q.queueTag(qIdx));
	}
	if (act === 'qos_classify' && r.dscp_rmk != null && r.dscp_rmk !== '' && Number(r.dscp_rmk) >= 0) {
		var dVal = Number(r.dscp_rmk);
		var dName = (q.DSCP_NAME_BY_VAL && q.DSCP_NAME_BY_VAL[dVal]) || String(r.dscp_rmk);
		parts.push(E('span', { class: 'bcm-qos-drill-tag is-accent' }, [_('DSCP %s').format(dName)]));
	}
	return E('div', { style: 'display:inline-flex;align-items:center;gap:6px;flex-wrap:wrap' }, parts);
}

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,

	render: function() {
		var dynamicMount = E('div');
		var guideEl = q.guideCard(_('BCM6856 QoS Hardware Pipeline'), [
			_('1. Core 0 TCAM (managed slots #32–#63, qos_*) executes wire-speed hw_drop, proxy_bypass, and qos_classify (Q0..Q7 + HW IPv4 DSCP remarking) before NATC fastpath.'),
			_('2. Core 1 (tx_qos_engine) drives native 8-queue hardware Hybrid SP/WRR (Q7 highest → Q0 lowest) and 96 CNPL trTCM port policers across UNIMAC/PON ports 0–6 at 0% CPU. Presets & inline edits persist directly to UCI.'),
			_('3. QM 160-Queue structured counters monitor LVL1 throughput, WRED drops, FPM congestion drops, and DQM full events in real time.')
		]);
		var navCard = q.card(_('Related Hardware & QoS Views'), null, [
			E('div', { style: 'display:flex;flex-wrap:wrap;gap:8px' }, [
				E('a', { href: L.url(q.ROUTES.ports), class: 'btn cbi-button bcm-qos-btn-sm' }, [_('Port Shaping (CNPL / Linux tc) & Autorate')]),
				E('a', { href: L.url(q.ROUTES.dos), class: 'btn cbi-button bcm-qos-btn-sm' }, [_('DoS Shield (Core 5 + Netfilter)')]),
				E('a', { href: L.url(q.ROUTES.accel_offload), class: 'btn cbi-button bcm-qos-btn-sm' }, [_('NATC Offload & Tuning ↗')]),
				E('a', { href: L.url(q.ROUTES.accel_runner), class: 'btn cbi-button bcm-qos-btn-sm' }, [_('Runner Offload Control ↗')]),
				E('a', { href: L.url(q.ROUTES.accel_tcam), class: 'btn cbi-button bcm-qos-btn-sm' }, [_('Core 0 TCAM Rules ↗')])
			])
		]);
		var liveMount = E('div', {}, [guideEl, dynamicMount, navCard]);
		var rnrBadgeMount = E('span', { style: 'display:inline-flex;align-items:center' });
		var refreshRnrBadge = rnrHook.mountBadge(rnrBadgeMount, ['qos', 'natc', 'dpi'], _('Runner Core 1'));
		var canWrite = L.hasViewPermission();
		var lastRefresh = null;
		var qmFoldOpen = false;

		function renderLive(data) {
			var d = data || {};
			var rnr = d.rnr || {};
			var qm = rnr.qm || {};
			var cnpl = d.rnr_qos || {};
			var cores = d.rnr_cores || {};
			var tq = cores.tx_qos || {};
			var fe = d.fe_summary || {};
			var tcam = d.rnr_tcam || {};
			var preset = d.queue_preset || 'smart_default';

			var cnplActive = cnpl.active_count != null ? cnpl.active_count : (cnpl.active || 0);
			var cnplGreen = fe.cnpl_green != null ? fe.cnpl_green : (cnpl.green_total || tq.cnpl_green || 0);
			var cnplYellow = fe.cnpl_yellow != null ? fe.cnpl_yellow : (cnpl.yellow_total || tq.cnpl_yellow || 0);
			var cnplRed = fe.cnpl_red != null ? fe.cnpl_red : (cnpl.red_total || tq.cnpl_red || 0);
			var txQosActive = !!(fe.tx_qos_active || tq.active);
			var txQosPkts = fe.tx_qos_pkts != null ? fe.tx_qos_pkts : (tq.pkts || 0);
			var txQosDrops = fe.tx_qos_drops != null ? fe.tx_qos_drops : (tq.drops || 0);
			var txQosBytes = fe.tx_qos_bytes != null ? fe.tx_qos_bytes : (tq.tx_bytes || 0);

			var tcamRules = Array.isArray(tcam.rules) ? tcam.rules : [];
			var qosTcamRules = tcamRules.filter(function(r) {
				return r.slot >= 32 && r.slot <= 63 && String(r.name || '').indexOf('qos_') === 0;
			});
			var tcamActive = Number(tcam.active != null ? tcam.active : tcamRules.length);

			var qmHasData = (qm.good_lvl1_pkts != null || qm.good_lvl1_bytes != null || qm.wred_drops != null || qm.dqm_full != null);
			var qmWred = Number(qm.wred_drops || 0);
			var qmFpm = Number(qm.fpm_congest_drops || 0);
			var qmFull = Number(qm.dqm_full || 0);
			var qmNotEmpty = Number(qm.dqm_not_empty || 0);
			var qmAlert = qmWred > 0 || qmFpm > 0 || qmFull > 0;

			var spMask = fe.tx_sp_mask != null ? Number(fe.tx_sp_mask) : (tq.sp_mask != null ? Number(tq.sp_mask) : 0xc0);
			var hwQuanta = Array.isArray(fe.tx_quanta) && fe.tx_quanta.length === 8
				? fe.tx_quanta
				: (Array.isArray(tq.quanta) && tq.quanta.length === 8 ? tq.quanta : [1, 2, 6, 8, 12, 20, 32, 32]);
			var spCnt = 0;
			for (var sb = 0; sb < 8; sb++) {
				if (spMask & (1 << sb)) spCnt++;
			}
			var hwSchedTag = spCnt === 8
				? _('HW 8-SP')
				: (spCnt === 0 ? _('HW 8-WRR') : _('HW %d-SP + %d-WRR').format(spCnt, 8 - spCnt));

			/* 1. Top 4 Pipeline KPI Cards */
			var kpiTxQos = q.card(
				_('Core 1 8-Queue TX QoS'),
				q.badge(txQosActive ? _('Active') : _('Engine Standby'), txQosActive ? 'good' : ''),
				[
					E('div', { class: 'bcm-qos-kpi' }, [_('%s pkts').format(fmtNum(txQosPkts))]),
					E('p', { class: 'bcm-qos-note' }, [
						_('TX %s · Drops %s · %s · preset: %s').format(
							q.formatBytes(txQosBytes),
							fmtNum(txQosDrops),
							hwSchedTag,
							preset
						)
					])
				]
			);

			var kpiCnpl = q.card(
				_('CNPL 96-Policer trTCM'),
				q.badge(cnpl.ready ? _('%d / %d active').format(cnplActive, cnpl.total_policers || 96) : _('Engine Standby'),
					cnpl.ready ? 'good' : 'warn'),
				[
					E('div', { class: 'bcm-qos-kpi' }, [
						_('G %s · Y %s · R %s').format(
							fmtNum(cnplGreen),
							fmtNum(cnplYellow),
							fmtNum(cnplRed)
						)
					]),
					E('p', { class: 'bcm-qos-note' }, [
						_('Mode: %s%s · 0% CPU hardware policing across UNIMAC/PON ports.').format(
							cnpl.mode || 'trTCM',
							cnpl.period_us ? (' · ' + cnpl.period_us + ' µs') : ''
						)
					])
				]
			);

			var kpiQm = q.card(
				_('QM 160-Queue Health'),
				q.badge(qmHasData ? (qmAlert ? _('Backpressure') : _('Healthy')) : _('Unavailable'),
					qmHasData ? (qmAlert ? 'warn' : 'good') : ''),
				[
					E('div', { class: 'bcm-qos-kpi' }, [
						qmHasData ? _('%s LVL1 pkts').format(fmtNum(qm.good_lvl1_pkts || 0)) : '—'
					]),
					E('p', { class: 'bcm-qos-note' }, [
						qmHasData
							? _('LVL1 %s · WRED %s · FPM %s · DQM Full %s').format(
								q.formatBytes(qm.good_lvl1_bytes || 0),
								fmtNum(qmWred),
								fmtNum(qmFpm),
								fmtNum(qmFull)
							)
							: _('QM debugfs (/sys/kernel/debug/bcm6856_rnr/qm_status) unavailable.')
					])
				]
			);

			var kpiTcam = q.card(
				_('Core 0 TCAM QoS Offload'),
				q.badge(tcam.ready && tcam.enabled ? _('%d QoS / %d total').format(qosTcamRules.length, tcamActive) : (tcam.available ? _('Engine Standby') : _('Unavailable')),
					tcam.ready && tcam.enabled ? (qosTcamRules.length > 0 ? 'good' : 'info') : (tcam.available ? 'warn' : '')),
				[
					E('div', { class: 'bcm-qos-kpi' }, [_('%s FP hits').format(fmtNum(tcam.fp_hits || 0))]),
					E('p', { class: 'bcm-qos-note' }, [
						_('QoS %s · Drop %s · Bypass %s · Direct %s · Slots #32–#63').format(
							fmtNum(tcam.fp_qos || 0),
							fmtNum(tcam.fp_drop || 0),
							fmtNum(tcam.fp_bypass || 0),
							fmtNum(tcam.fp_direct || 0)
						)
					])
				]
			);

			/* 2. Core 1 Native 8-Queue (Q7..Q0) Live Breakdown */
			var core1List = (Array.isArray(fe.core1_queues) && fe.core1_queues.length === 8)
				? fe.core1_queues
				: q.QUEUE_META.map(function(def) {
					return {
						q: def.q,
						label: null,
						dscp: def.dscp,
						wrr: hwQuanta[def.q] != null ? hwQuanta[def.q] : def.wrr,
						sp: ((spMask & (1 << def.q)) !== 0),
						packets: tq['q' + def.q] || 0,
						drops: 0
					};
				});
			var totalC1Pkts = 0;
			core1List.forEach(function(item) { totalC1Pkts += Number(item.packets || 0); });
			var c1Rows = core1List.map(function(item) {
				var qIdx = item.q != null ? Number(item.q) : 2;
				var def = q.QUEUE_BY_COS[qIdx] || { label: 'Q' + qIdx, dscp: '—', wrr: 1, sp: false };
				var tone = 'q' + Math.max(0, Math.min(7, qIdx));
				var pkts = Number(item.packets || 0);
				var pct = totalC1Pkts > 0 ? Math.round((pkts / totalC1Pkts) * 100) : 0;
				var pktStr = pkts >= 10000 ? ((pkts / 1000).toFixed(1) + 'kp') : (pkts + 'p');
				var qLabel = item.label ? _(item.label) : def.label;
				var wrrVal = item.wrr != null ? item.wrr : def.wrr;
				var dscpVal = item.dscp || def.dscp;
				var metaStr = item.sp
					? _('SP · Burst %d · DSCP %s').format(wrrVal, dscpVal)
					: _('WRR %d · DSCP %s').format(wrrVal, dscpVal);
				return E('div', { class: 'bcm-qos-q-row' }, [
					E('span', { class: 'bcm-qos-q-tag ' + tone }, ['Q' + qIdx]),
					E('div', { class: 'bcm-qos-q-name', style: 'min-width:0;line-height:1.3', title: 'Q' + qIdx + ' · ' + qLabel + ' [' + metaStr + ']' }, [
						E('div', { style: 'font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap' }, [qLabel]),
						E('div', { style: 'font-size:11px;color:var(--bcm-qos-muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap' }, [metaStr])
					]),
					E('div', { class: 'bcm-qos-q-bar', title: pktStr + ' (' + pct + '%)' }, [
						E('span', { class: tone, style: 'width:' + pct + '%' })
					]),
					E('span', { class: 'bcm-qos-mono', style: 'text-align:right;color:var(--bcm-qos-muted)' }, [
						'%s (%d%%)'.format(pktStr, pct)
					])
				]);
			});

			var cardCore1 = q.card(
				_('Core 1 8-Queue Hardware Breakdown (Q7..Q0)'),
				q.badge(_('%s · NATC Flows: %s').format(hwSchedTag, fmtNum(rnr.active_flows || rnr.entries || 0)), 'info'),
				[
					E('div', { class: 'bcm-qos-q-list' }, c1Rows),
					E('p', { class: 'bcm-qos-note', style: 'margin:2px 0 0' }, [
						_('Total Core 1 TX: %s pkts (%s) · Drops: %s · NATC Hits: %s').format(
							fmtNum(txQosPkts),
							q.formatBytes(txQosBytes),
							fmtNum(txQosDrops),
							fmtNum(rnr.natc_hits || 0)
						)
					])
				]
			);

			/* 3. Structured QM 160-Queue Hardware KPIs */
			var qmMetrics = [
				{ lbl: _('LVL1 Good Packets'), val: qmHasData ? fmtNum(qm.good_lvl1_pkts || 0) : '—', sub: _('QM dequeued frames'), warn: false },
				{ lbl: _('LVL1 Good Bytes'), val: qmHasData ? q.formatBytes(qm.good_lvl1_bytes || 0) : '—', sub: _('QM forwarded volume'), warn: false },
				{ lbl: _('WRED Drops'), val: qmHasData ? fmtNum(qmWred) : '—', sub: _('Active queue drops'), warn: qmWred > 0 },
				{ lbl: _('FPM Congestion Drops'), val: qmHasData ? fmtNum(qmFpm) : '—', sub: _('Free-pool exhaustion'), warn: qmFpm > 0 },
				{ lbl: _('DQM Full Events'), val: qmHasData ? fmtNum(qmFull) : '—', sub: _('Descriptor queue full'), warn: qmFull > 0 },
				{ lbl: _('DQM Non-Empty Queues'), val: qmHasData ? fmtNum(qmNotEmpty) : '—', sub: _('Active QM queues'), warn: false }
			];
			var qmFold = null;
			if (rnr.fpm_raw || rnr.sbpm_raw || rnr.cnpl_raw || rnr.qm_raw) {
				qmFold = E('details', { class: 'bcm-qos-fold', open: qmFoldOpen ? 'open' : null }, [
					E('summary', {}, [_('Raw XRDP Register Snapshots (QM / FPM / SBPM / CNPL)')]),
					E('pre', {}, [
						[
							rnr.qm_raw ? ('[QM]\n' + rnr.qm_raw) : '',
							rnr.fpm_raw ? ('[FPM]\n' + rnr.fpm_raw) : '',
							rnr.sbpm_raw ? ('[SBPM]\n' + rnr.sbpm_raw) : '',
							rnr.cnpl_raw ? ('[CNPL]\n' + rnr.cnpl_raw) : ''
						].filter(Boolean).join('\n\n')
					])
				]);
				qmFold.addEventListener('toggle', function() { qmFoldOpen = !!qmFold.open; });
			}

			var cardQm = q.card(
				_('QM 160-Queue Structured Telemetry'),
				q.badge(qmHasData ? _('XRDP Live') : _('Unavailable'), qmHasData ? 'info' : ''),
				[
					E('div', { style: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,160px),1fr));gap:10px' }, qmMetrics.map(function(m) {
						return E('div', { class: 'bcm-qos-drill-kpi' }, [
							E('div', { class: 'bcm-qos-drill-kpi-lbl' }, [m.lbl]),
							E('div', { class: 'bcm-qos-drill-kpi-val', style: m.warn ? 'color:var(--bcm-qos-warn)' : null }, [m.val]),
							E('div', { class: 'bcm-qos-drill-kpi-sub' }, [m.sub])
						]);
					})),
					qmFold
				]
			);

			/* 4. Live CNPL 96-Policer trTCM Per-Port Table + UCI-Persisted Inline Editor + Self-Test */
			var selftestBtn = canWrite ? E('button', {
				type: 'button',
				class: 'btn cbi-button bcm-qos-btn-sm',
				click: function() {
					selftestBtn.disabled = true;
					q.callRunCnplSelftest().then(function(res) {
						selftestBtn.disabled = false;
						var msg = (res && res.ok)
							? _('CNPL hardware policer selftest passed.') + (res.raw ? (' ' + res.raw.slice(0, 180)) : '')
							: _('CNPL selftest failed: %s').format((res && (res.error || res.raw)) || _('Unknown error'));
						luciUi.addNotification(null, E('p', {}, [msg]), (res && res.ok) ? 'info' : 'warning');
						if (lastRefresh) lastRefresh();
					}).catch(function(err) {
						selftestBtn.disabled = false;
						luciUi.addNotification(null, E('p', {}, [err && err.message ? err.message : String(err)]), 'error');
					});
				}
			}, [_('Run CNPL Selftest')]) : null;

			var clearAllBtn = canWrite ? E('button', {
				type: 'button',
				class: 'btn cbi-button cbi-button-remove bcm-qos-btn-sm',
				click: function() {
					clearAllBtn.disabled = true;
					q.callSetCnplPolicer(0, 0, 0, 64, true).then(function(res) {
						clearAllBtn.disabled = false;
						luciUi.addNotification(null, E('p', {}, [
							(res && res.ok) ? _('Cleared all hardware CNPL port policers.') : _('Failed: %s').format((res && res.error) || '')
						]), (res && res.ok) ? 'info' : 'warning');
						if (lastRefresh) lastRefresh();
					}).catch(function(err) {
						clearAllBtn.disabled = false;
						luciUi.addNotification(null, E('p', {}, [err && err.message ? err.message : String(err)]), 'error');
					});
				}
			}, [_('Clear All Policers')]) : null;

			function openPolicerModal(p) {
				var cirInp = E('input', { type: 'number', min: '0', max: '10000000', value: String(p.cir_kbps || 0), class: 'cbi-input-text' });
				var pirInp = E('input', { type: 'number', min: '0', max: '10000000', value: String(p.pir_kbps || p.cir_kbps || 0), class: 'cbi-input-text' });
				var burstInp = E('input', { type: 'number', min: '1', max: '4096', value: String(p.burst_kb || 64), class: 'cbi-input-text' });

				luciUi.showModal(_('Configure CNPL Policer · Port %d (%s)').format(p.port, p.ifname), [
					E('p', { class: 'bcm-qos-note' }, [
						_('Set CIR = 0 to disable hardware policing on this UNIMAC port. PIR defaults to CIR when smaller. Changes apply immediately to CNPL hardware and persist to UCI.')
					]),
					E('div', { class: 'cbi-value' }, [
						E('label', { class: 'cbi-value-title' }, [_('CIR (kbps)')]),
						E('div', { class: 'cbi-value-field' }, [cirInp])
					]),
					E('div', { class: 'cbi-value' }, [
						E('label', { class: 'cbi-value-title' }, [_('PIR (kbps)')]),
						E('div', { class: 'cbi-value-field' }, [pirInp])
					]),
					E('div', { class: 'cbi-value' }, [
						E('label', { class: 'cbi-value-title' }, [_('Burst (KB)')]),
						E('div', { class: 'cbi-value-field' }, [burstInp])
					]),
					E('div', { class: 'right', style: 'margin-top:14px;display:flex;justify-content:flex-end;gap:8px' }, [
						E('button', { type: 'button', class: 'btn', click: luciUi.hideModal }, [_('Cancel')]),
						E('button', {
							type: 'button',
							class: 'btn cbi-button-apply',
							click: function() {
								var cir = parseInt(cirInp.value, 10) || 0;
								var pir = parseInt(pirInp.value, 10) || cir;
								var burst = parseInt(burstInp.value, 10) || 64;
								q.callSetCnplPolicer(p.port, cir, pir, burst, false).then(function(res) {
									luciUi.hideModal();
									luciUi.addNotification(null, E('p', {}, [
										(res && res.ok)
											? _('Updated CNPL policer on port %d (%s) and persisted to UCI.').format(p.port, p.ifname)
											: _('CNPL update failed: %s').format((res && res.error) || '')
									]), (res && res.ok) ? 'info' : 'warning');
									if (lastRefresh) lastRefresh();
								}).catch(function(err) {
									luciUi.hideModal();
									luciUi.addNotification(null, E('p', {}, [
										_('CNPL update failed: %s').format(err && err.message ? err.message : String(err))
									]), 'error');
								});
							}
						}, [_('Apply to Hardware')])
					])
				]);
			}

			var portRows = (cnpl.ports || []).map(function(p) {
				return E('tr', {}, [
					E('td', { class: 'bcm-qos-mono' }, [E('strong', {}, ['port' + p.port + ' (' + p.ifname + ')'])]),
					E('td', {}, [q.badge(p.enabled ? _('Active') : _('Unlimited'), p.enabled ? 'good' : '')]),
					E('td', { class: 'bcm-qos-mono' }, [p.enabled ? q.formatKbpsLimit(p.cir_kbps) : '—']),
					E('td', { class: 'bcm-qos-mono' }, [p.enabled ? q.formatKbpsLimit(p.pir_kbps) : '—']),
					E('td', { class: 'bcm-qos-mono' }, [p.enabled ? (p.burst_kb + ' KB') : '—']),
					E('td', { class: 'bcm-qos-mono' }, [fmtNum(p.green) + ' / ' + fmtNum(p.yellow) + ' / ' + fmtNum(p.red)]),
					E('td', {}, [canWrite ? E('button', {
						type: 'button',
						class: 'btn cbi-button bcm-qos-btn-sm',
						click: function() { openPolicerModal(p); }
					}, [_('Configure')]) : '—'])
				]);
			});
			if (!portRows.length) {
				portRows.push(E('tr', {}, [
					E('td', { colspan: 7, class: 'bcm-qos-note' }, [_('CNPL sysfs (/sys/kernel/bcm6856_rnr/qos_policer) is not present on this kernel.')])
				]));
			}

			var cardCnpl = q.card(
				_('CNPL 96-Policer trTCM Per-Port Table (UCI Persisted)'),
				E('div', { style: 'display:flex;gap:8px;flex-wrap:wrap' }, [selftestBtn, clearAllBtn]),
				[
					E('div', { class: 'bcm-qos-table-wrap' }, [
						E('table', { class: 'bcm-qos-table' }, [
							E('thead', {}, [E('tr', {}, [
								E('th', {}, [_('UNIMAC Port')]),
								E('th', {}, [_('State')]),
								E('th', {}, [_('CIR')]),
								E('th', {}, [_('PIR')]),
								E('th', {}, [_('Burst')]),
								E('th', {}, [_('Green / Yellow / Red')]),
								E('th', {}, [_('Action')])
							])]),
							E('tbody', {}, portRows)
						])
					])
				]
			);

			/* 5. Compact Core 0 TCAM Managed QoS Rules (#32–#63) Table */
			var tcamRows = qosTcamRules.map(function(r) {
				return E('tr', {}, [
					E('td', { class: 'bcm-qos-mono' }, [E('strong', {}, ['#' + r.slot])]),
					E('td', { class: 'bcm-qos-mono' }, [r.name || '—']),
					E('td', {}, [formatTcamAction(r)]),
					E('td', { class: 'bcm-qos-mono bcm-qos-wrap' }, [formatTcamMatch(r)]),
					E('td', {}, [q.badge(r.enabled ? _('Active') : _('Disabled'), r.enabled ? 'good' : '')]),
					E('td', { class: 'bcm-qos-mono' }, [E('strong', {}, [fmtNum(r.hits || 0)])])
				]);
			});
			if (!tcamRows.length) {
				tcamRows.push(E('tr', {}, [
					E('td', { colspan: 6, class: 'bcm-qos-note' }, [
						_('No managed Core 0 TCAM QoS rules active in slots #32–#63. Active host blocks/limits, single-port app blocks, console boosts, and IPv4 classify rules auto-offload here when QoS rules are applied.')
					])
				]));
			}

			var cardTcam = q.card(
				_('Core 0 TCAM Managed QoS Rules (#32–#63)'),
				E('div', { style: 'display:flex;align-items:center;gap:8px;flex-wrap:wrap' }, [
					q.badge(_('%d / 32 slots').format(qosTcamRules.length), qosTcamRules.length > 0 ? 'good' : ''),
					E('a', { href: L.url(q.ROUTES.accel_tcam), class: 'btn cbi-button bcm-qos-btn-sm' }, [_('Manage Core 0 TCAM ↗')])
				]),
				[
					E('div', { class: 'bcm-qos-table-wrap' }, [
						E('table', { class: 'bcm-qos-table' }, [
							E('thead', {}, [E('tr', {}, [
								E('th', {}, [_('Slot')]),
								E('th', {}, [_('Rule Name')]),
								E('th', {}, [_('Action / Queue')]),
								E('th', {}, [_('Match Fields')]),
								E('th', {}, [_('State')]),
								E('th', {}, [_('HW Hits')])
							])]),
							E('tbody', {}, tcamRows)
						])
					])
				]
			);

			dom.content(dynamicMount, [
				E('div', { class: 'bcm-qos-grid' }, [kpiTxQos, kpiCnpl, kpiQm, kpiTcam]),
				cardCore1,
				cardQm,
				cardCnpl,
				cardTcam
			]);
		}

		return q.setupLivePage(
			_('BCM6856 QoS Hardware Pipeline'),
			_('Live Broadcom BCM6856 Core 1 8-Queue Hybrid SP/WRR, 96-policer CNPL trTCM (UCI persisted), QM 160-Queue structured KPIs, and Core 0 TCAM managed QoS rules (#32–#63).'),
			liveMount,
			function(next) { renderLive(next); refreshRnrBadge(); },
			null,
			{
				hideApply: true,
				statusScope: 'te',
				extraControls: [
					function(refreshFn) { lastRefresh = refreshFn; return rnrBadgeMount; }
				]
			}
		);
	}
});
