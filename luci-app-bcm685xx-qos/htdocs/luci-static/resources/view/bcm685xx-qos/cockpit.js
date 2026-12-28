// SPDX-License-Identifier: GPL-2.0-or-later
'use strict';
'require dom';
'require ui as luciUi';
'require view';
'require bcm685xx-qos.common as qos';
'require bcm685xx-qos.rnr_hook as rnrHook';

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,

	render: function() {
		var kpiMount = E('div', { class: 'bcm-qos-grid' });
		var tcamMount = E('div');
		var qBadgeMount = E('span');
		var qRowsMount = E('div', { class: 'bcm-qos-q-list' });
		var qNoteEl = E('p', { class: 'bcm-qos-note', style: 'margin:4px 0 8px' });
		var pillMount = E('div');
		var npuBadgeMount = E('span', { style: 'display:inline-flex;align-items:center' });
		var refreshNpuBadge = rnrHook.mountBadge(npuBadgeMount, ['qos', 'dpi'], _('BCM6856 Runner SQM'));
		var canWrite = L.hasViewPermission();
		var lastRefresh = null;
		var strictDefaultOpt = E('option', { value: '-1', selected: 'selected' }, [_('Preset Default SP')]);
		var strictSel = E('select', { class: 'bcm-qos-sel', disabled: !canWrite ? 'disabled' : null, title: _('Strict Priority Top Bands') }, [
			strictDefaultOpt,
			E('option', { value: '0' }, [_('0 SP (All WRR)')]),
			E('option', { value: '1' }, [_('1 SP (Q7)')]),
			E('option', { value: '2' }, [_('2 SP (Q7-Q6)')]),
			E('option', { value: '3' }, [_('3 SP (Q7-Q5)')]),
			E('option', { value: '4' }, [_('4 SP (Q7-Q4)')]),
			E('option', { value: '5' }, [_('5 SP (Q7-Q3)')]),
			E('option', { value: '6' }, [_('6 SP (Q7-Q2)')]),
			E('option', { value: '7' }, [_('7 SP (Q7-Q1)')]),
			E('option', { value: '8' }, [_('8 SP (All Strict)')])
		]);

		var qPresets = [
			{ id: 'smart_default', label: _('Smart Default') },
			{ id: 'esports', label: _('Esports Ultra-Low') },
			{ id: 'media_priority', label: _('Media Priority') },
			{ id: 'fair_all', label: _('Fair All-Queue') }
		];
		var qPresetBtns = {};

		function applyQueuePreset(presetId, refreshFn) {
			var sb = strictSel ? parseInt(strictSel.value, 10) : -1;
			qos.callApplyQueuePreset(presetId, sb, []).then(function(res) {
				if (res && res.ok)
					luciUi.addNotification(null, E('p', {}, [_('8-Queue hardware & Linux tc scheduler preset "%s" applied with zero reboot.').format(presetId)]), 'info');
				else
					luciUi.addNotification(null, E('p', {}, [_('Failed to apply queue preset: %s').format(res ? res.error : '')]), 'warning');
				if (refreshFn) refreshFn();
			}).catch(function(err) {
				luciUi.addNotification(null, E('p', {}, [err.message || String(err)]), 'error');
			});
		}

		function applyScenario(presetId, label, refreshFn) {
			qos.callApplyPreset(presetId).then(function(res) {
				if (res && res.ok)
					luciUi.addNotification(null, E('p', {}, [_('Scenario "%s" applied to Core 2 DPI, nftables, Core 0 TCAM, and Core 1 8-Queue / CNPL trTCM scheduler.').format(label)]), 'info');
				else
					luciUi.addNotification(null, E('p', {}, [_('Failed to apply scenario: %s').format(res ? res.error : '')]), 'warning');
				if (refreshFn) refreshFn();
			}).catch(function(err) {
				luciUi.addNotification(null, E('p', {}, [err.message || String(err)]), 'error');
			});
		}

		/* Mount interactive queue preset controls ONCE outside 3s poll updates so strictSel dropdown never closes mid-selection. */
		var qControlsBar = E('div', { class: 'bcm-qos-toolbar', style: 'margin:4px 0 0;padding-top:10px;border-top:1px solid var(--bcm-qos-border)' }, [
			E('span', { class: 'bcm-qos-note', style: 'margin:0 4px 0 0;font-weight:600', title: _('Programs both Runner Core 1 8-Queue hardware SP/WRR quanta and Linux tc egress port schedulers') }, [_('8-Queue HW & tc Scheduler Preset:')]),
			strictSel
		].concat(qPresets.map(function(p) {
			var btn = E('button', {
				type: 'button',
				class: 'btn cbi-button bcm-qos-btn-sm bcm-qos-preset-chip',
				disabled: !canWrite ? 'disabled' : null,
				click: function() { applyQueuePreset(p.id, lastRefresh); }
			}, [p.label]);
			qPresetBtns[p.id] = btn;
			return btn;
		})).concat([
			E('a', { href: L.url(qos.ROUTES.conntrack), class: 'btn cbi-button bcm-qos-btn-sm', style: 'margin-left:auto' }, [_('Inspect Live Connections ↗')])
		]));

		var qCard = qos.card(
			_('BCM6856 Core 1 8-Queue Hardware Telemetry'),
			qBadgeMount,
			[qRowsMount, qNoteEl, qControlsBar]
		);

		/* Static One-Click Scenario Presets card mounted ONCE (tags/descs update in place if DPI state changes). */
		var scenarioDefs = [
			{
				id: 'gaming',
				title: _('Esports Gaming & Anti-Bloat'),
				tagDpi: _('3-SP · DPI + Anti-BT + Elephant + ACK'),
				tagHw: _('3-SP · Core 1 8-Queue + TCAM + ACK'),
				descDpi: _('Prioritizes mobile/PC/console games, voice, and pure ACKs into Q6 while demoting BT/P2P & large downloads to Q0/Q1.'),
				descHw: _('Prioritizes game/voice ports, dnsmasq app domains, and pure ACKs via Core 1 8-Queue + CNPL trTCM + Core 0 TCAM.')
			},
			{
				id: 'office',
				title: _('Remote Work & Meetings'),
				tagDpi: _('2-SP · Voice + Remote + Web Hash'),
				tagHw: _('2-SP · Core 1 8-Queue + Voice/Remote'),
				descDpi: _('Guarantees smooth video meetings, RDP/SSH, and balanced multi-tab browsing across Q4/Q3/Q2 while keeping bulk downloads in Q0.'),
				descHw: _('Guarantees smooth voice/remote ports and balanced multi-tab browsing across Core 1 8-Queue + CNPL trTCM + Core 0 TCAM.')
			},
			{
				id: 'small_only',
				title: _('Lightweight Small-Packet'),
				tagDpi: _('Zero DPI · Pure ACK + Small UDP'),
				tagHw: _('Zero DPI · Pure ACK + Small UDP'),
				descDpi: _('Minimal rule footprint: prioritizes small interactive packets and pure TCP ACKs without first-packet DPI delay.'),
				descHw: _('Minimal rule footprint: prioritizes small interactive packets and pure TCP ACKs without first-packet DPI delay.')
			},
			{
				id: 'clear',
				title: _('Reset to Clean Defaults'),
				tagDpi: _('Disable QoS Rules & DPI'),
				tagHw: _('Disable QoS Rules & DPI'),
				descDpi: _('Clears custom SQM rules, disables DPI delayed offload gate, and restores standard wire-speed hardware forwarding.'),
				descHw: _('Clears custom SQM rules, disables DPI delayed offload gate, and restores standard wire-speed hardware forwarding.')
			}
		];
		var scenarioRefs = [];
		var scenarioCard = qos.card(_('One-Click Smart SQM Scenarios'), qos.badge(_('Zero Reboot'), 'good'), [
			E('div', { class: 'bcm-qos-preset-grid' }, scenarioDefs.map(function(sc) {
				var tagEl = E('p', { class: 'bcm-qos-note bcm-qos-preset-tagline' }, [sc.tagHw]);
				var descEl = E('p', { class: 'bcm-qos-note bcm-qos-preset-desc' }, [sc.descHw]);
				scenarioRefs.push({ def: sc, tagEl: tagEl, descEl: descEl });
				return E('div', { class: 'bcm-qos-card bcm-qos-preset-card' }, [
					E('div', { class: 'bcm-qos-card-head' }, [E('h3', {}, [sc.title])]),
					E('div', { class: 'bcm-qos-card-body' }, [
						tagEl,
						descEl,
						E('button', {
							type: 'button',
							class: 'btn cbi-button bcm-qos-preset-action' + (sc.id === 'clear' ? ' is-danger' : ''),
							disabled: !canWrite ? 'disabled' : null,
							click: function() { applyScenario(sc.id, sc.title, lastRefresh); }
						}, [sc.id === 'clear' ? _('Reset Now') : _('Apply Scenario')])
					])
				]);
			}))
		]);
		var lastScenarioDpi = null;

		var liveMount = E('div', {}, [kpiMount, tcamMount, qCard, pillMount, scenarioCard]);

		function renderLive(data) {
			var dpi = data.dpi || {};
			var rnr = data.rnr || {};
			var rnrQos = data.rnr_qos || {};
			var rnrCores = data.rnr_cores || {};
			var rnrDpi = data.rnr_dpi || {};
			var rnrTcam = data.rnr_tcam || {};
			var tq = rnrCores.tx_qos || {};
			var fe = data.fe_summary || {};
			var hp = data.hostpol || {};
			var ar = data.autorate || {};
			var nft = data.nft || {};
			var curPreset = data.queue_preset || 'smart_default';
			var cnplActive = rnrQos.active_count != null ? rnrQos.active_count : (rnrQos.active || 0);
			var cnplGreen = fe.cnpl_green != null ? fe.cnpl_green : (rnrQos.green_total || tq.cnpl_green || 0);
			var cnplYellow = fe.cnpl_yellow != null ? fe.cnpl_yellow : (rnrQos.yellow_total || tq.cnpl_yellow || 0);
			var cnplRed = fe.cnpl_red != null ? fe.cnpl_red : (rnrQos.red_total || tq.cnpl_red || 0);
			var txQosPkts = fe.tx_qos_pkts != null ? fe.tx_qos_pkts : (tq.pkts || 0);
			var txQosDrops = fe.tx_qos_drops != null ? fe.tx_qos_drops : (tq.drops || 0);
			var txQosBytes = fe.tx_qos_bytes != null ? fe.tx_qos_bytes : (tq.tx_bytes || 0);
			var txQosActive = !!(fe.tx_qos_active || tq.active);

			/* 1. Top 4 KPI Cards (Broadcom BCM68560_B1 Runner Core 0 / Core 1 / Core 2 / Autorate) */
			var dpiAvail = !!(dpi.available || rnrDpi.available);
			var dpiTone = !dpiAvail ? 'info' : ((dpi.enabled || rnrDpi.active) ? 'good' : 'warn');
			var dpiText = !dpiAvail ? _('Software Only') : ((dpi.enabled || rnrDpi.active) ? _('Runner Core 2 Active') : _('Engine Standby'));
			var dpiCard = qos.card(_('Runner Core 2 L7 DPI'), qos.badge(dpiText, dpiTone), dpiAvail ? [
				E('div', { class: 'bcm-qos-kpi' }, [_('%s pkts inspected').format(Number(rnrDpi.pkts || dpi.total_pkts || 0).toLocaleString())]),
				E('p', { class: 'bcm-qos-note' }, [
					_('SNI %d · HTTP %d · DNS %d · QUIC %d · P2P %d · SSH %d').format(
						rnrDpi.tls_sni || dpi.sni_hits || 0,
						rnrDpi.http_host || dpi.http_hits || 0,
						rnrDpi.dns || dpi.dns_hits || 0,
						rnrDpi.quic || dpi.quic_hits || 0,
						rnrDpi.p2p || dpi.bt_hits || 0,
						rnrDpi.ssh || dpi.ssh_hits || 0)
				]),
				E('p', { class: 'bcm-qos-note' }, [
					_('HW Rules %d/16 · Rule Hits %d · FakeIP %d · Audit Seq %d').format(
						(rnrDpi.rules || []).length || dpi.dom_rules || 0,
						rnrDpi.rule_hits || dpi.rule_hits || 0,
						rnrDpi.fakeip || dpi.fakeip_hits || 0,
						rnrDpi.audit_seq || dpi.audit_seq || 0)
				])
			] : [
				E('div', { class: 'bcm-qos-kpi' }, [_('Linux CAKE + nftables')]),
				E('p', { class: 'bcm-qos-note' }, [
					_('DiffServ8 DSCP marking, dnsmasq nftset app matching, per-host rate limits, and CAKE/ETS port shaping are active.')
				])
			]);

			var natcFlows = Number(rnr.active_flows || rnr.entries || 0);
			var natcHits = Number(rnr.natc_hits || 0);
			var feCard = qos.card(_('Runner Core 0 NATC Offload'), qos.badge(rnr.enabled ? _('0% Steady CPU') : _('Engine Standby'), rnr.enabled ? 'good' : 'warn'), [
				E('div', { class: 'bcm-qos-kpi' }, [_('%s NATC flows').format(natcFlows.toLocaleString())]),
				qos.meterBar(natcFlows, 16384, true),
				E('p', { class: 'bcm-qos-note' }, [
					_('NATC Hits %s · FakeIP Lock %s · Host limits %d/%d').format(
						natcHits.toLocaleString(),
						rnr.fakeip_bypass ? _('On') : _('Off'),
						hp.entries_used || 0,
						hp.entries_max || 128)
				])
			]);

			var cnplBadge = rnrQos.ready
				? qos.badge(_('%d CNPL Active').format(cnplActive), 'good')
				: qos.badge(txQosActive ? _('Core 1 Active') : _('Engine Standby'), txQosActive ? 'good' : '');
			var pipeCard = qos.card(_('Runner Core 1 QoS & CNPL'), cnplBadge, [
				E('div', { class: 'bcm-qos-kpi' }, [
					_('Q0–Q7: %s pkts').format(Number(txQosPkts).toLocaleString())
				]),
				E('p', { class: 'bcm-qos-note' }, [
					_('Q7 %d · Q6 %d · Q5–Q4 %d · Q3–Q2 %d · Q1–Q0 %d · TX %s').format(
						tq.q7 || 0, tq.q6 || 0,
						(tq.q5 || 0) + (tq.q4 || 0),
						(tq.q3 || 0) + (tq.q2 || 0),
						(tq.q1 || 0) + (tq.q0 || 0),
						qos.formatBytes(txQosBytes))
				]),
				E('p', { class: 'bcm-qos-note' }, [
					_('CNPL Green %d · Yellow %d · Red %d · Policers %d/%d').format(
						cnplGreen,
						cnplYellow,
						cnplRed,
						cnplActive,
						rnrQos.total_policers || 96)
				])
			]);

			var arTone = ar.running ? (ar.action === 'decay' ? 'warn' : 'good') : '';
			var arBadge = ar.running ? _('%s · %s').format(ar.action || 'active', ar.backend || 'auto') : _('Engine Standby');
			var arCard = qos.card(_('RTT Autorate Shaper'), qos.badge(arBadge, arTone), [
				E('div', { class: 'bcm-qos-kpi' }, [
					ar.running ? qos.formatKbpsLimit(ar.up_kbps) : _('Not Enabled')
				]),
				E('p', { class: 'bcm-qos-note' }, [
					ar.running
						? _('RTT %sms · EWMA %sms · Dev %s (%s)').format(
							ar.rtt_ms != null ? ar.rtt_ms : '—',
							ar.rtt_ewma_ms != null ? ar.rtt_ewma_ms : '—',
							ar.wan_dev || 'eth0',
							ar.reflector || '—')
						: _('Enable RTT Autorate in Port Shaping & Autorate to dynamically adapt CAKE / CNPL uplink rate against ISP bufferbloat.')
				])
			]);

			/* 2. Core 0 Hardware TCAM QoS Offload Strip */
			var tcamRules = Array.isArray(rnrTcam.rules) ? rnrTcam.rules : [];
			var tcamQosCnt = 0;
			var tcamManualCnt = 0;
			tcamRules.forEach(function(r) {
				if (r.slot >= 32 && r.slot <= 63 && String(r.name || '').indexOf('qos_') === 0)
					tcamQosCnt++;
				else
					tcamManualCnt++;
			});
			var tcamActive = Number(rnrTcam.active != null ? rnrTcam.active : tcamRules.length);
			var tcamUserSlots = Number(rnrTcam.user_slots || 64);
			var tcamBadge = !rnrTcam.available
				? qos.badge(_('Unavailable'), '')
				: (rnrTcam.ready && rnrTcam.enabled
					? qos.badge(_('%d / %d active').format(tcamActive, tcamUserSlots), tcamQosCnt > 0 ? 'good' : 'info')
					: qos.badge(_('Engine Standby'), 'warn'));

			var tcamStrip = qos.card(_('Core 0 Hardware TCAM QoS Offload'), tcamBadge, [
				E('div', { style: 'display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px 16px' }, [
					E('div', { class: 'bcm-qos-pill-cloud', style: 'margin-top:0' }, [
						E('span', { class: 'bcm-qos-hit-pill' }, [
							E('strong', {}, [_('Managed QoS (#32–#63)')]),
							E('span', { class: 'bcm-qos-pill-cnt' }, [tcamQosCnt + ' / 32'])
						]),
						E('span', { class: 'bcm-qos-hit-pill' }, [
							E('strong', {}, [_('Manual (#0–#31)')]),
							E('span', { class: 'bcm-qos-pill-cnt' }, [tcamManualCnt + ' / 32'])
						]),
						E('span', { class: 'bcm-qos-hit-pill' }, [
							E('strong', {}, [_('QoS Classify')]),
							E('span', { class: 'bcm-qos-pill-cnt' }, [Number(rnrTcam.fp_qos || 0).toLocaleString()])
						]),
						E('span', { class: 'bcm-qos-hit-pill' }, [
							E('strong', {}, [_('HW Drop')]),
							E('span', { class: 'bcm-qos-pill-cnt' }, [Number(rnrTcam.fp_drop || 0).toLocaleString()])
						]),
						E('span', { class: 'bcm-qos-hit-pill' }, [
							E('strong', {}, [_('Proxy Bypass')]),
							E('span', { class: 'bcm-qos-pill-cnt' }, [Number(rnrTcam.fp_bypass || 0).toLocaleString()])
						])
					]),
					E('a', {
						href: L.url(qos.ROUTES.accel_tcam),
						class: 'btn cbi-button bcm-qos-btn-sm'
					}, [_('Manage Core 0 TCAM ↗')])
				])
			]);

			/* 3. BCM6856 Core 1 Native 8-Queue Hardware Telemetry (Q7 Highest .. Q0 Lowest) */
			var spMask = fe.tx_sp_mask != null ? Number(fe.tx_sp_mask) : (tq.sp_mask != null ? Number(tq.sp_mask) : 0xc0);
			var hwQuanta = Array.isArray(fe.tx_quanta) && fe.tx_quanta.length === 8
				? fe.tx_quanta
				: (Array.isArray(tq.quanta) && tq.quanta.length === 8 ? tq.quanta : [1, 2, 6, 8, 12, 20, 32, 32]);
			var core1List = (Array.isArray(fe.core1_queues) && fe.core1_queues.length === 8)
				? fe.core1_queues
				: qos.QUEUE_META.map(function(def) {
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
			var spCnt = 0;
			core1List.forEach(function(item) {
				totalC1Pkts += Number(item.packets || 0);
				if (item.sp) spCnt++;
			});
			var hwSchedTag = spCnt === 8
				? _('HW 8-SP')
				: (spCnt === 0 ? _('HW 8-WRR') : _('HW %d-SP + %d-WRR').format(spCnt, 8 - spCnt));
			var qRows = core1List.map(function(item) {
				var qIdx = item.q != null ? Number(item.q) : 2;
				var def = qos.QUEUE_BY_COS[qIdx] || { label: 'Q' + qIdx, dscp: '—', wrr: 1, sp: false };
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

			strictDefaultOpt.textContent = _('Preset Default SP (live: %d SP)').format(spCnt);
			qPresets.forEach(function(p) {
				if (qPresetBtns[p.id])
					qPresetBtns[p.id].classList.toggle('is-active', curPreset === p.id);
			});
			dom.content(qBadgeMount, [
				qos.badge(txQosActive ? _('%s · Active').format(hwSchedTag) : _('%s · Standby').format(hwSchedTag), txQosActive ? 'good' : 'info')
			]);
			dom.content(qRowsMount, qRows);
			qNoteEl.textContent = _('Core 1 TX QoS: %s pkts (%s) · Drops: %s · CNPL trTCM Green %s / Yellow %s / Red %s').format(
				Number(txQosPkts).toLocaleString(),
				qos.formatBytes(txQosBytes),
				Number(txQosDrops).toLocaleString(),
				Number(cnplGreen).toLocaleString(),
				Number(cnplYellow).toLocaleString(),
				Number(cnplRed).toLocaleString()
			);

			/* 4. Per-App & Rule Hit Pills */
			var pills = [];
			(data.dpi_apps || []).slice(0, 24).forEach(function(a) {
				pills.push(E('span', { class: 'bcm-qos-hit-pill', title: a.app_id + ' · ' + qos.sourceLabel(a.source) + ' · ' + qos.formatBytes(a.bytes) }, [
					E('strong', {}, [a.app_name || a.app_id]),
					E('span', {}, ['→']),
					qos.queueTag(a.cos),
					E('span', { class: 'bcm-qos-pill-cnt' }, ['(' + a.hits + ')'])
				]));
			});

			var specialNft = [
				{ k: '__pure_ack', name: _('Pure TCP ACK'), cos: 6 },
				{ k: '__web_jhash', name: _('Web Multi-Queue Hash'), cos: 4 },
				{ k: '__small_pkt', name: _('Small Interactive'), cos: 6 },
				{ k: '__dscp_scrub', name: _('WAN DSCP Scrubbed'), cos: 2 }
			];
			specialNft.forEach(function(sp) {
				var r = (nft.rules || {})[sp.k];
				if (r && r.packets > 0) {
					pills.push(E('span', { class: 'bcm-qos-hit-pill' }, [
						E('strong', {}, [sp.name]),
						E('span', {}, ['→']),
						qos.queueTag(sp.cos),
						E('span', { class: 'bcm-qos-pill-cnt' }, ['(' + r.packets + 'p)'])
					]));
				}
			});

			var auditMib = data.audit_mib || {};
			var pol2Pills = [];
			if (auditMib.available && auditMib.enabled) {
				(auditMib.groups || []).filter(function(g) { return (g.total_bytes || 0) > 0; }).slice(0, 8).forEach(function(g) {
					pol2Pills.push(E('span', { class: 'bcm-qos-hit-pill', title: _('Group #%d').format(g.grp) + ' · ↑' + qos.formatBytes(g.ul_bytes || 0) + ' ↓' + qos.formatBytes(g.dl_bytes || 0) }, [
						E('span', { class: 'bcm-qos-hw-tag' }, ['DPI']),
						E('strong', {}, [_(g.label || ('#' + g.grp))]),
						E('span', { class: 'bcm-qos-pill-cnt' }, [qos.formatBytes(g.total_bytes || 0)])
					]));
				});
			}

			var pillCard = qos.card(_('Live App & Classification Hit Pills'), qos.badge(_('%d active signatures').format(pills.length), pills.length ? 'good' : ''), [
				pills.length
					? E('div', { class: 'bcm-qos-pill-cloud' }, pills)
					: E('p', { class: 'bcm-qos-note' }, [_('No L7 DPI or nftables classification hits yet. Open a game, video, or website to watch real-time per-app hits appear here.')]),
				pol2Pills.length ? E('div', { style: 'margin-top:10px;padding-top:10px;border-top:1px solid var(--bcm-qos-border)' }, [
					E('div', { style: 'display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:6px;margin-bottom:4px' }, [
						E('span', { class: 'bcm-qos-note', style: 'margin:0;font-weight:600' }, [
							_('Group Meter Traffic (%s total):').format(qos.formatBytes(auditMib.total_bytes || 0))
						]),
						dpiAvail ? E('a', { href: L.url(qos.ROUTES.audit), class: 'btn cbi-button bcm-qos-btn-sm' }, [_('Open Network Behavior Audit ↗')]) : null
					]),
					E('div', { class: 'bcm-qos-pill-cloud' }, pol2Pills)
				]) : (dpiAvail ? E('div', { class: 'bcm-qos-actions-row' }, [
					E('a', { href: L.url(qos.ROUTES.audit), class: 'btn cbi-button bcm-qos-btn-sm' }, [_('Open Network Behavior Audit ↗')])
				]) : null)
			]);

			if (lastScenarioDpi !== dpiAvail) {
				lastScenarioDpi = dpiAvail;
				scenarioRefs.forEach(function(item) {
					item.tagEl.textContent = dpiAvail ? item.def.tagDpi : item.def.tagHw;
					item.descEl.textContent = dpiAvail ? item.def.descDpi : item.def.descHw;
				});
			}

			dom.content(kpiMount, [dpiCard, feCard, pipeCard, arCard]);
			dom.content(tcamMount, [tcamStrip]);
			dom.content(pillMount, [pillCard]);
		}

		return qos.setupLivePage(
			_('Live Smart Hardware SQM Cockpit'),
			_('Real-time BCM6856 Core 1 8-Queue + CNPL trTCM + Core 0 TCAM telemetry, Runner Core 2 L7 DPI, Elephant & PPS Guard protection, and RTT Autorate status with zero steady-state CPU overhead.'),
			liveMount,
			function(data) { renderLive(data); refreshNpuBadge(); },
			null,
			{
				statusScope: 'cockpit',
				extraControls: [
					function() { return npuBadgeMount; },
					function(refreshFn) {
						lastRefresh = refreshFn;
						if (!canWrite)
							return null;
						return E('button', {
							type: 'button',
							class: 'btn cbi-button',
							click: function() {
								qos.callResetCounters().then(function(res) {
									if (res && res.ok === false) {
										luciUi.addNotification(null, E('p', {}, [_('Failed: %s').format(res.error || _('Unknown error'))]), 'warning');
										return;
									}
									luciUi.addNotification(null, E('p', {}, [_('DPI & nftables hit counters reset.')]), 'info');
									refreshFn();
								}).catch(function(err) {
									luciUi.addNotification(null, E('p', {}, [_('Failed: %s').format(err && err.message ? err.message : String(err))]), 'error');
								});
							}
						}, [_('Reset Counters')]);
					}
				]
			}
		);
	}
});
