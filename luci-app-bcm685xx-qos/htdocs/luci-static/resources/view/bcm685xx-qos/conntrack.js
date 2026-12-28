// SPDX-License-Identifier: GPL-2.0-or-later
'use strict';
'require dom';
'require rpc';
'require ui as luciUi';
'require view';
'require bcm685xx-ui.ui as ui';
'require bcm685xx-qos.common as qos';

var callRnrTcamAddRule = (qos && typeof qos.callRnrTcamAddRule === 'function')
	? qos.callRnrTcamAddRule
	: rpc.declare({
		object: 'luci.bcm6856-rnr',
		method: 'tcam_add_rule',
		params: ['slot', 'enabled', 'action', 'q', 'dscp_rmk', 'port', 'vlan', 'et', 'proto', 'dscp', 'src', 'dst', 'sport', 'dport', 'smac', 'dmac', 'name'],
		expect: { '': {} },
		reject: true
	});

function isIpv4Flow(f) {
	if (!f) return false;
	if (Number(f.family) === 4) return true;
	var s = String(f.src || ''), d = String(f.dst || '');
	return s.indexOf('.') > 0 && s.indexOf(':') < 0 && d.indexOf('.') > 0 && d.indexOf(':') < 0;
}

function makeTcamRuleName(prefix, flow) {
	var raw = String(flow.host || flow.app_name || flow.dst || 'flow').replace(/[^A-Za-z0-9_.-]/g, '');
	return (prefix + (raw || 'flow')).slice(0, 30);
}

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,

	load: function() {
		return qos.callHostHints().catch(function() { return {}; });
	},

	render: function(rawHints) {
		var hints = qos.normalizeHints(rawHints);
		var liveMount = E('div');
		var initQuery = '';
		try {
			var sp = new URLSearchParams(window.location.search || '');
			initQuery = sp.get('q') || '';
		} catch (e) {}
		var searchQuery = initQuery;
		var queueFilter = 'all';
		var sortBy = 'rate';
		var pageIdx = 0;
		var PAGE_SIZE = 50;
		var prevBytes = {};
		var prevPkts = {};
		var prevTsMs = 0;
		var lastData = null;
		var enrichedFlows = [];
		var lastCounts = { total: 0, natc: 0, ft: 0, cpu: 0, dpi: 0, bt: 0 };
		var lastRefresh = null;
		var rowCache = {};
		var canWrite = L.hasViewPermission();

		function resolveClient(flow) {
			var srcIp = String(flow.src || '').toLowerCase();
			var dstIp = String(flow.dst || '').toLowerCase();
			var mac = String(flow.mac || '').toLowerCase();
			var rec = (mac && hints[mac]) || hints._byIp[srcIp] || hints._byIp[dstIp];
			return {
				mac: mac || (rec ? rec.mac : ''),
				name: rec && rec.name ? rec.name : '',
				ip: hints._byIp[srcIp] ? flow.src : (hints._byIp[dstIp] ? flow.dst : flow.src)
			};
		}

		function doTcamQuickAction(flow, action) {
			if (!isIpv4Flow(flow)) {
				luciUi.addNotification(null, E('p', {}, [_('Core 0 TCAM IPv4 quick actions apply to IPv4 flows only.')]), 'warning');
				return;
			}
			var protoNum = Number(flow.proto_num || (flow.proto === 'udp' ? 17 : (flow.proto === 'tcp' ? 6 : 0)));
			var protoStr = protoNum > 0 ? String(protoNum) : '';
			var isDrop = action === 'hw_drop';
			var qVal = 6;
			var dscpRmk = isDrop ? -1 : 46;
			var dportStr = Number(flow.dport || 0) > 0 ? String(flow.dport) : '';
			var ruleName = makeTcamRuleName(isDrop ? 'ct_drop_' : 'ct_q6_', flow);

			function execRule() {
				callRnrTcamAddRule(
					-1, true, action, qVal, dscpRmk,
					'', '', '0x0800', protoStr, '',
					flow.src + '/32', flow.dst + '/32', '', dportStr,
					'', '', ruleName
				).then(function(res) {
					if (res && res.ok) {
						var slotTxt = res.slot != null ? ('#' + res.slot) : '';
						luciUi.addNotification(null, E('p', {}, [
							isDrop
								? _('Programmed Core 0 TCAM HW Drop rule %s for %s → %s:%s (0% CPU). ').format(slotTxt, flow.src, flow.dst, dportStr || '*')
								: _('Programmed Core 0 TCAM Q6 RT Boost rule %s (EF remark) for %s → %s:%s. ').format(slotTxt, flow.src, flow.dst, dportStr || '*'),
							E('a', { href: L.url(qos.ROUTES.accel_tcam) }, [_('Manage in Core 0 TCAM ↗')])
						]), 'info');
					} else {
						luciUi.addNotification(null, E('p', {}, [
							_('TCAM rule programming failed: %s').format((res && res.error) ? res.error : _('unknown error'))
						]), 'warning');
					}
					if (lastRefresh) lastRefresh();
				}).catch(function(err) {
					luciUi.addNotification(null, E('p', {}, [err && err.message ? err.message : String(err)]), 'error');
				});
			}

			if (isDrop) {
				luciUi.showModal(_('Confirm Core 0 TCAM Hardware Drop'), [
					E('div', { class: 'bcm-qos-cat-modal' }, [
						E('p', { class: 'bcm-qos-note', style: 'margin:0' }, [
							_('Install a persistent 0% CPU wire-speed HW Drop entry in BCM6856 Core 0 TCAM matching this IPv4 flow?')
						]),
						E('div', { class: 'bcm-qos-notice bcm-qos-mono', style: 'margin:0' }, [
							'%s %s/32 → %s/32%s'.format(
								String(flow.proto || 'ip').toUpperCase(),
								flow.src,
								flow.dst,
								dportStr ? (':' + dportStr) : ''
							)
						]),
						E('div', { class: 'bcm-qos-cat-footer' }, [
							E('button', { type: 'button', class: 'btn cbi-button', click: luciUi.hideModal }, [_('Cancel')]),
							E('button', {
								type: 'button',
								class: 'btn cbi-button cbi-button-remove',
								click: function() {
									luciUi.hideModal();
									execRule();
								}
							}, [_('Confirm TCAM HW Drop')])
						])
					])
				]);
			} else {
				execRule();
			}
		}

		function doConsoleBoost(client) {
			qos.callQuickConsoleBoost(client.ip, client.mac, client.name || client.ip, 6, false).then(function(res) {
				if (res && res.ok)
					luciUi.addNotification(null, E('p', {}, [_('Console Game UDP Boost (UDP ≠ 80,443 → Q6) activated for %s.').format(client.name || client.ip)]), 'info');
				else
					luciUi.addNotification(null, E('p', {}, [_('Console boost failed: %s').format(res ? res.error : '')]), 'warning');
				if (lastRefresh) lastRefresh();
			}).catch(function(err) {
				luciUi.addNotification(null, E('p', {}, [err.message || String(err)]), 'error');
			});
		}

		function openHostLimitModal(client) {
			var inpMac = E('input', { type: 'text', value: client.mac || '', placeholder: 'aa:bb:cc:dd:ee:ff' });
			var inpName = E('input', { type: 'text', value: client.name || '' });
			var inpDown = E('input', { type: 'number', min: '0', max: '32767999', step: '1000', value: '50000', placeholder: '0 = unlimited' });
			var inpUp = E('input', { type: 'number', min: '0', max: '32767999', step: '1000', value: '10000', placeholder: '0 = unlimited' });

			luciUi.showModal(_('Quick Per-Device Rate Limit (Core 0 TCAM + nftables MAC)'), [
				E('div', { class: 'bcm-qos-cat-modal' }, [
					E('p', { class: 'bcm-qos-note', style: 'margin:0' }, [
						_('Enforces per-device bandwidth caps via BCM6856 Core 0 TCAM proxy_bypass + nftables per-MAC metering (persists across reboot). Set 0 for unlimited (stats only).')
					]),
					E('div', { class: 'bcm-qos-cat-form-grid' }, [
						E('div', { class: 'bcm-qos-cat-field' }, [E('label', {}, [_('Device MAC')]), inpMac]),
						E('div', { class: 'bcm-qos-cat-field' }, [E('label', {}, [_('Remark / Hostname')]), inpName]),
						E('div', { class: 'bcm-qos-cat-field' }, [E('label', {}, [_('Download Limit (kbps)')]), inpDown]),
						E('div', { class: 'bcm-qos-cat-field' }, [E('label', {}, [_('Upload Limit (kbps)')]), inpUp])
					]),
					E('div', { class: 'bcm-qos-cat-footer' }, [
						E('button', {
							type: 'button', class: 'btn cbi-button cbi-button-remove',
							click: function() {
								var v = qos.validUnicastMac(inpMac.value);
								if (v !== true) { luciUi.addNotification(null, E('p', {}, [v]), 'warning'); return; }
								qos.callQuickHostLimit(inpMac.value.trim(), inpName.value.trim(), 0, 0, true).then(function(res) {
									luciUi.hideModal();
									if (res && res.ok === false)
										luciUi.addNotification(null, E('p', {}, [_('Failed: %s').format(res.error || '')]), 'warning');
									else
										luciUi.addNotification(null, E('p', {}, [_('Removed per-MAC rate limit for %s.').format(inpMac.value.trim())]), 'info');
								}).catch(function(err) {
									luciUi.hideModal();
									luciUi.addNotification(null, E('p', {}, [_('Failed: %s').format(err && err.message ? err.message : String(err))]), 'error');
								});
							}
						}, [_('Remove Limit')]),
						E('button', { type: 'button', class: 'btn cbi-button', click: luciUi.hideModal }, [_('Cancel')]),
						E('button', {
							type: 'button', class: 'btn cbi-button cbi-button-apply',
							click: function() {
								var v = qos.validUnicastMac(inpMac.value);
								if (v !== true) { luciUi.addNotification(null, E('p', {}, [v]), 'warning'); return; }
								qos.callQuickHostLimit(inpMac.value.trim(), inpName.value.trim(),
									parseInt(inpUp.value, 10) || 0, parseInt(inpDown.value, 10) || 0, false)
									.then(function(res) {
										luciUi.hideModal();
										if (res && res.ok)
											luciUi.addNotification(null, E('p', {}, [_('Per-MAC rate limit applied to %s.').format(inpMac.value.trim())]), 'info');
										else
											luciUi.addNotification(null, E('p', {}, [_('Failed: %s').format(res ? res.error : '')]), 'warning');
									}).catch(function(err) {
										luciUi.hideModal();
										luciUi.addNotification(null, E('p', {}, [_('Failed: %s').format(err && err.message ? err.message : String(err))]), 'error');
									});
							}
						}, [_('Apply MAC Limit')])
					])
				])
			]);
		}

		function setFilter(val) {
			queueFilter = val;
			filterSel.value = val;
			pageIdx = 0;
			if (lastData) {
				renderFilterChips(lastCounts, !!(lastData && lastData.dpi_available) || lastCounts.dpi > 0 || lastCounts.bt > 0);
				renderFilteredTable();
			}
		}

		var onSearchDebounced = ui.debounce(function(val) {
			searchQuery = val;
			pageIdx = 0;
			if (lastData) renderFilteredTable();
		}, 150);

		var searchInput = E('input', {
			type: 'search',
			value: initQuery,
			placeholder: _('Multi-token filter: IP, port, SNI, app, MAC, natc, tbl0, tbl1, eth0, Q6…'),
			input: function(ev) { onSearchDebounced(ev.target.value); }
		});
		var filterSel = E('select', {
			change: function(ev) {
				queueFilter = ev.target.value;
				pageIdx = 0;
				if (lastData) {
					renderFilterChips(lastCounts, !!(lastData && lastData.dpi_available) || lastCounts.dpi > 0 || lastCounts.bt > 0);
					renderFilteredTable();
				}
			}
		}, [
			E('option', { value: 'all' }, [_('All Connections')]),
			E('option', { value: 'natc' }, [_('NATC HW Only')]),
			E('option', { value: 'hw' }, [_('All Offloaded (NATC + Flowtable)')]),
			E('option', { value: 'dpi' }, [_('DPI / SNI Matched')]),
			E('option', { value: 'bt' }, [_('BT / P2P Detected')]),
			E('option', { value: 'q7' }, ['Q7']),
			E('option', { value: 'q6' }, ['Q6']),
			E('option', { value: 'q5' }, ['Q5']),
			E('option', { value: 'q4' }, ['Q4']),
			E('option', { value: 'q3' }, ['Q3']),
			E('option', { value: 'q2' }, ['Q2']),
			E('option', { value: 'q1' }, ['Q1']),
			E('option', { value: 'q0' }, ['Q0'])
		]);
		var sortSel = E('select', {
			change: function(ev) { sortBy = ev.target.value; pageIdx = 0; if (lastData) renderFilteredTable(); }
		}, [
			E('option', { value: 'rate' }, [_('Sort: Live Rate')]),
			E('option', { value: 'bytes' }, [_('Sort: Total Bytes')]),
			E('option', { value: 'pps' }, [_('Sort: Live PPS')]),
			E('option', { value: 'cos' }, [_('Sort: Queue Priority')])
		]);

		var natcSummaryMount = E('div');
		var filterChipsMount = E('div', { style: 'margin-bottom:10px' });
		var tbodyEl = E('tbody');
		var emptyRowEl = E('tr', {}, [E('td', { colspan: '6', class: 'bcm-qos-note' }, [_('No matching active connections.')])]);
		var pagerInfoEl = E('span', { class: 'bcm-qos-note', style: 'margin:0' });
		var prevPageBtn = E('button', {
			type: 'button',
			class: 'btn cbi-button bcm-qos-btn-sm',
			click: function() { if (pageIdx > 0) { pageIdx--; renderFilteredTable(); } }
		}, [_('← Previous')]);
		var nextPageBtn = E('button', {
			type: 'button',
			class: 'btn cbi-button bcm-qos-btn-sm',
			click: function() { pageIdx++; renderFilteredTable(); }
		}, [_('Next →')]);
		var pagerBar = E('div', { class: 'bcm-qos-pager', style: 'display:none' }, [
			pagerInfoEl,
			E('div', { style: 'display:flex;gap:6px;align-items:center' }, [prevPageBtn, nextPageBtn])
		]);
		var tableWrap = E('div', {}, [
			E('div', { class: 'bcm-qos-table-wrap' }, [
				E('table', { class: 'bcm-qos-table' }, [
					E('thead', {}, [E('tr', {}, [
						E('th', {}, [_('LAN Client')]),
						E('th', {}, [_('Remote Endpoint / App & SNI')]),
						E('th', {}, [_('Offload / Path')]),
						E('th', {}, [_('Queue / Engine')]),
						E('th', {}, [_('Live Rate / Total')]),
						E('th', {}, [_('Instant Actions')])
					])]),
					tbodyEl
				])
			]),
			pagerBar
		]);
		var summaryBadge = E('span', { class: 'bcm-qos-badge' }, ['0']);
		var tipNote = E('p', { class: 'bcm-qos-note', style: 'margin-top:10px' }, [
			_('Tip: NATC Tbl0 (IPv4) / Tbl1 (IPv6) badges identify flows accelerated directly in BCM6856 Runner NATC hardware tables. For IPv4 flows, TCAM Q6 Boost programs a Core 0 hardware TCAM entry into Core 1 Q6 (Games / Voice / EF 46) and TCAM HW Drop installs a wire-speed 0% CPU drop rule. Game boosts Console UDP traffic and Limit applies Core 0 TCAM proxy_bypass + nftables per-MAC metering.')
		]);

		function syncDpiControls(dpiAvail, hasTagged) {
			var showDpi = dpiAvail || hasTagged;
			Array.prototype.forEach.call(filterSel.options, function(opt) {
				if (opt.value === 'dpi' || opt.value === 'bt') {
					opt.hidden = !showDpi;
					opt.disabled = !showDpi;
				}
			});
			if (!showDpi && (queueFilter === 'dpi' || queueFilter === 'bt')) {
				queueFilter = 'all';
				filterSel.value = 'all';
			}
			tipNote.textContent = dpiAvail
				? _('Tip: NATC Tbl0 (IPv4) / Tbl1 (IPv6) badges identify flows accelerated directly in BCM6856 Runner NATC hardware tables. For IPv4 flows, TCAM Q6 Boost programs a Core 0 hardware TCAM entry into Core 1 Q6 (Games / Voice / EF 46) and TCAM HW Drop installs a wire-speed 0% CPU drop rule. Game boosts Console UDP traffic and Limit applies Core 0 TCAM proxy_bypass + nftables per-MAC metering.')
				: _('Tip: Runner Core 2 L7 DPI is currently standby/unavailable. NATC Tbl0/Tbl1 hardware offload detection, IPv4 Core 0 TCAM Q6 Boost / HW Drop, Console UDP boost, and per-MAC rate limiting remain active.');
		}
		syncDpiControls(false, false);

		function renderNatcStrip(data, counts) {
			var natc = (data && data.natc_summary) || { available: false, total: 0, v4: 0, v6: 0, matched: 0 };
			var ctTotal = counts.total;
			var matched = natc.matched != null ? Number(natc.matched) : counts.natc;
			var matchPct = ctTotal > 0 ? Math.round((matched / ctTotal) * 100) : 0;
			var dpiAvail = !!(data && data.dpi_available);

			dom.content(natcSummaryMount, [
				qos.card(
					_('BCM6856 NATC Dual-Stack Hardware Offload'),
					E('div', { style: 'display:flex;align-items:center;gap:8px;flex-wrap:wrap' }, [
						qos.badge(
							natc.available
								? (natc.total > 0 ? _('NATC Active') : _('NATC Ready'))
								: _('NATC Unavailable'),
							natc.available ? (natc.total > 0 ? 'good' : 'info') : 'warn'
						),
						E('a', {
							href: L.url(qos.ROUTES.accel_offload),
							class: 'btn cbi-button bcm-qos-btn-sm'
						}, [_('NATC Hardware Table ↗')])
					]),
					[
						E('div', { class: 'bcm-qos-drill-kpis' }, [
							E('div', { class: 'bcm-qos-drill-kpi' }, [
								E('div', { class: 'bcm-qos-drill-kpi-lbl' }, [_('NATC HW Flows')]),
								E('div', { class: 'bcm-qos-drill-kpi-val' }, [String(natc.total || 0)]),
								E('div', { class: 'bcm-qos-drill-kpi-sub' }, [
									_('%d IPv4 (Tbl0) · %d IPv6 (Tbl1)').format(natc.v4 || 0, natc.v6 || 0)
								])
							]),
							E('div', { class: 'bcm-qos-drill-kpi' }, [
								E('div', { class: 'bcm-qos-drill-kpi-lbl' }, [_('Matched in Conntrack')]),
								E('div', { class: 'bcm-qos-drill-kpi-val', style: matched > 0 ? 'color:var(--bcm-qos-good)' : '' }, [String(matched)]),
								E('div', { class: 'bcm-qos-drill-kpi-sub' }, [
									_('%d%% of displayed conntrack flows').format(matchPct)
								])
							]),
							E('div', { class: 'bcm-qos-drill-kpi' }, [
								E('div', { class: 'bcm-qos-drill-kpi-lbl' }, [_('Total Conntrack')]),
								E('div', { class: 'bcm-qos-drill-kpi-val' }, [String(ctTotal)]),
								E('div', { class: 'bcm-qos-drill-kpi-sub' }, [
									_('%d NATC · %d Flowtable · %d CPU').format(counts.natc, counts.ft, counts.cpu)
								])
							]),
							E('div', { class: 'bcm-qos-drill-kpi' }, [
								E('div', { class: 'bcm-qos-drill-kpi-lbl' }, [_('Runner Core 2 L7 DPI')]),
								E('div', { class: 'bcm-qos-drill-kpi-val' }, [
									dpiAvail ? _('%d Tagged').format(counts.dpi) : _('Engine Standby')
								]),
								E('div', { class: 'bcm-qos-drill-kpi-sub' }, [
									dpiAvail ? _('SNI / Host / App joined') : _('Enable Core 2 for L7 tagging')
								])
							])
						])
					]
				)
			]);
		}

		function renderFilterChips(counts, showDpi) {
			var defs = [
				{ val: 'all', lbl: _('All (%d)').format(counts.total) },
				{ val: 'natc', lbl: _('NATC HW Only (%d)').format(counts.natc) },
				{ val: 'hw', lbl: _('All Offloaded (%d)').format(counts.natc + counts.ft) }
			];
			if (showDpi) {
				defs.push({ val: 'dpi', lbl: _('DPI / SNI (%d)').format(counts.dpi) });
				defs.push({ val: 'bt', lbl: _('BT / P2P (%d)').format(counts.bt) });
			}
			dom.content(filterChipsMount, [
				E('div', { class: 'bcm-qos-applim-pills', style: 'margin-top:0' }, defs.map(function(d) {
					return E('button', {
						type: 'button',
						class: 'bcm-qos-applim-pill' + (queueFilter === d.val ? ' is-active' : ''),
						click: function() { setFilter(d.val); }
					}, [d.lbl]);
				}))
			]);
		}

		function getOrUpdateRow(item) {
			var f = item.flow;
			var cli = item.cli;
			var fid = item.fid;
			var entry = rowCache[fid];
			if (!entry) {
				var cliNameEl = E('div', { style: 'font-weight:600' });
				var cliSubEl = E('div', { class: 'bcm-qos-mono bcm-qos-note', style: 'margin:0' });
				var remMainEl = E('div', { class: 'bcm-qos-mono' });
				var remAppEl = E('div', { style: 'display:none;flex-wrap:wrap;gap:6px;margin-top:2px;font-size:11.5px' });
				var appNameEl = E('strong');
				var appHostEl = E('span', { class: 'bcm-qos-mono', style: 'color:var(--bcm-qos-accent)' });
				remAppEl.appendChild(appNameEl);
				remAppEl.appendChild(appHostEl);
				var offloadTd = E('td', { class: 'bcm-qos-wrap' });
				var queueTd = E('td');
				var rateMainEl = E('div', { style: 'font-weight:600' });
				var rateSubEl = E('div', { class: 'bcm-qos-note', style: 'margin:0' });
				var btnQ6 = null, btnDrop = null, btnGame = null, btnLim = null, actsTd;

				entry = {
					flow: f,
					cli: cli,
					offloadKey: '',
					queueKey: '',
					tr: null,
					cliNameEl: cliNameEl,
					cliSubEl: cliSubEl,
					remMainEl: remMainEl,
					remAppEl: remAppEl,
					appNameEl: appNameEl,
					appHostEl: appHostEl,
					offloadTd: offloadTd,
					queueTd: queueTd,
					rateMainEl: rateMainEl,
					rateSubEl: rateSubEl,
					btnQ6: null,
					btnDrop: null,
					btnLim: null
				};

				if (canWrite) {
					btnQ6 = E('button', {
						type: 'button',
						class: 'bcm-qos-btn-xs',
						title: _('Program Core 0 TCAM Q6 Boost rule (Games/Voice · DSCP EF 46)'),
						click: function() { doTcamQuickAction(entry.flow, 'qos_classify'); }
					}, [_('TCAM Q6 Boost')]);
					btnDrop = E('button', {
						type: 'button',
						class: 'bcm-qos-btn-xs',
						style: 'color:var(--bcm-qos-danger)',
						title: _('Program Core 0 TCAM wire-speed HW Drop rule (0% CPU)'),
						click: function() { doTcamQuickAction(entry.flow, 'hw_drop'); }
					}, [_('TCAM HW Drop')]);
					btnGame = E('button', {
						type: 'button',
						class: 'bcm-qos-btn-xs',
						title: _('One-Click Console Game UDP Boost (≠80,443 → Q6)'),
						click: function() { doConsoleBoost(entry.cli); }
					}, [_('Game')]);
					btnLim = E('button', {
						type: 'button',
						class: 'bcm-qos-btn-xs',
						title: _('Per-MAC Rate Limit (Core 0 TCAM + nftables)'),
						click: function() { openHostLimitModal(entry.cli); }
					}, [_('HW Rate Limit')]);
					entry.btnQ6 = btnQ6;
					entry.btnDrop = btnDrop;
					entry.btnLim = btnLim;
					actsTd = E('td', {}, [E('div', { class: 'bcm-qos-inline-acts' }, [btnQ6, btnDrop, btnGame, btnLim])]);
				} else {
					actsTd = E('td', {}, ['—']);
				}

				entry.tr = E('tr', {}, [
					E('td', { class: 'bcm-qos-wrap' }, [cliNameEl, cliSubEl]),
					E('td', { class: 'bcm-qos-wrap' }, [remMainEl, remAppEl]),
					offloadTd,
					queueTd,
					E('td', { class: 'bcm-qos-mono' }, [rateMainEl, rateSubEl]),
					actsTd
				]);
				rowCache[fid] = entry;
			}

			entry.flow = f;
			entry.cli = cli;

			entry.cliNameEl.textContent = cli.name || f.src;
			entry.cliSubEl.textContent = f.src + ':' + f.sport + (cli.mac ? (' · ' + cli.mac) : '');
			entry.remMainEl.textContent = String(f.proto || 'ip').toUpperCase() + ' ' + f.dst + ':' + f.dport;

			if (f.app_name || f.host) {
				entry.remAppEl.style.display = 'flex';
				entry.appNameEl.textContent = f.app_name || '';
				entry.appNameEl.style.display = f.app_name ? '' : 'none';
				entry.appHostEl.textContent = f.host || '';
				entry.appHostEl.style.display = f.host ? '' : 'none';
			} else {
				entry.remAppEl.style.display = 'none';
			}

			var offloadKey;
			if (f.natc_offloaded) {
				var isTbl1 = (Number(f.natc_tbl) === 1) || (Number(f.family) === 6);
				var iface = f.natc_iface || (f.natc_port != null ? ('port' + f.natc_port) : '—');
				var idxStr = f.natc_idx != null ? String(f.natc_idx) : '—';
				offloadKey = 'n|' + (isTbl1 ? 1 : 0) + '|' + idxStr + '|' + iface + '|' + Number(f.natc_pkts || 0) + '|' + Number(f.natc_bytes || 0);
				if (entry.offloadKey !== offloadKey) {
					entry.offloadKey = offloadKey;
					var hwTip = _('DDR #%s · %s · %d pkts / %s').format(
						idxStr, iface, Number(f.natc_pkts || 0), qos.formatBytes(Number(f.natc_bytes || 0))
					);
					var natcBadge = qos.badge(isTbl1 ? _('NATC Tbl1 (IPv6)') : _('NATC Tbl0 (IPv4)'), 'good');
					natcBadge.setAttribute('title', hwTip);
					dom.content(entry.offloadTd, [
						E('div', {}, [
							natcBadge,
							E('div', { class: 'bcm-qos-mono bcm-qos-note', style: 'margin:2px 0 0;font-size:11px', title: hwTip }, [
								'DDR #' + idxStr + ' · ' + iface + ' · ' + Number(f.natc_pkts || 0) + 'p / ' + qos.formatBytes(Number(f.natc_bytes || 0))
							])
						])
					]);
				}
			} else if (f.offloaded) {
				offloadKey = 'ft';
				if (entry.offloadKey !== offloadKey) {
					entry.offloadKey = offloadKey;
					dom.content(entry.offloadTd, [qos.badge(_('Linux Flowtable'), 'info')]);
				}
			} else {
				offloadKey = 'cpu';
				if (entry.offloadKey !== offloadKey) {
					entry.offloadKey = offloadKey;
					dom.content(entry.offloadTd, [qos.badge(_('CPU'), '')]);
				}
			}

			var queueKey = String(f.cos) + '|' + String(f.source || '') + '|' + (f.bt ? '1' : '0');
			if (entry.queueKey !== queueKey) {
				entry.queueKey = queueKey;
				var qChildren = [
					qos.queueTag(f.cos, ((f.cos == null || Number(f.cos) < 0) && (!f.source || f.source === 'none')) ? { unclassified: true } : null),
					E('span', { class: 'bcm-qos-note', style: 'margin:0' }, [qos.sourceLabel(f.source)])
				];
				if (f.bt) qChildren.push(qos.badge('BT', 'danger'));
				dom.content(entry.queueTd, [E('div', { style: 'display:flex;align-items:center;gap:5px;flex-wrap:wrap' }, qChildren)]);
			}

			entry.rateMainEl.textContent = item.bps > 0 ? qos.formatBps(item.bps) : '0 bps';
			entry.rateSubEl.textContent = '%s pps · %s'.format(item.pps.toFixed(1), qos.formatBytes(item.effBytes));

			if (canWrite) {
				var isV4 = isIpv4Flow(f);
				var protoNum = Number(f.proto_num || (f.proto === 'udp' ? 17 : (f.proto === 'tcp' ? 6 : 0)));
				var canTcam = isV4 && (protoNum === 6 || protoNum === 17);
				entry.btnQ6.style.display = canTcam ? '' : 'none';
				entry.btnDrop.style.display = canTcam ? '' : 'none';
				entry.btnLim.style.display = cli.mac ? '' : 'none';
			}

			return entry.tr;
		}

		function ingestData(data) {
			lastData = data;
			var dpiAvail = !!(data && data.dpi_available);
			var nowMs = data.uptime_ms || Date.now();
			var dtSec = (prevTsMs > 0 && nowMs > prevTsMs) ? ((nowMs - prevTsMs) / 1000) : 0;
			var nextBytes = {}, nextPkts = {};
			var counts = { total: 0, natc: 0, ft: 0, cpu: 0, dpi: 0, bt: 0 };
			var activeFids = {};

			enrichedFlows = (data.flows || []).map(function(f) {
				var fid = f.id || (f.family + '|' + f.proto_num + '|' + f.src + '|' + f.sport + '|' + f.dst + '|' + f.dport);
				activeFids[fid] = true;
				var effBytes = Math.max(Number(f.bytes_total || 0), Number(f.natc_bytes || 0));
				var effPkts = Math.max(Number(f.pkts_total || 0), Number(f.natc_pkts || 0));
				nextBytes[fid] = effBytes;
				nextPkts[fid] = effPkts;
				var bps = 0, pps = 0;
				if (dtSec > 0.2 && prevBytes[fid] != null) {
					var db = Math.max(0, effBytes - prevBytes[fid]);
					var dp = Math.max(0, effPkts - prevPkts[fid]);
					bps = (db * 8) / dtSec;
					pps = dp / dtSec;
				}
				counts.total++;
				if (f.natc_offloaded) counts.natc++;
				else if (f.offloaded) counts.ft++;
				else counts.cpu++;
				if (f.app_name || f.host) counts.dpi++;
				if (f.bt) counts.bt++;

				var cli = resolveClient(f);
				var isV6 = (Number(f.natc_tbl) === 1) || (Number(f.family) === 6);
				var offloadTokens = f.natc_offloaded
					? ('hw offload natc ' + (isV6 ? 'tbl1 ipv6' : 'tbl0 ipv4') + ' ' + (f.natc_iface || '') + ' ddr#' + (f.natc_idx != null ? f.natc_idx : ''))
					: (f.offloaded ? 'hw offload flowtable linux' : 'cpu');
				var hay = [
					f.proto, f.src, f.sport, f.dst, f.dport,
					cli.name, cli.mac, f.app_name, f.host, f.source,
					f.cos >= 0 ? ('q' + f.cos) : '',
					offloadTokens,
					f.bt ? 'bt p2p' : ''
				].join(' ').toLowerCase();

				return { fid: fid, flow: f, cli: cli, bps: bps, pps: pps, effBytes: effBytes, effPkts: effPkts, hay: hay };
			});

			/* Evict expired flows from rowCache to keep memory bounded */
			var cacheKeys = Object.keys(rowCache);
			if (cacheKeys.length > 240) {
				for (var ck = 0; ck < cacheKeys.length; ck++) {
					if (!activeFids[cacheKeys[ck]])
						delete rowCache[cacheKeys[ck]];
				}
			}

			lastCounts = counts;
			prevBytes = nextBytes;
			prevPkts = nextPkts;
			prevTsMs = nowMs;

			syncDpiControls(dpiAvail, counts.dpi > 0 || counts.bt > 0);
			renderNatcStrip(data, counts);
			renderFilterChips(counts, dpiAvail || counts.dpi > 0 || counts.bt > 0);
			renderFilteredTable();
		}

		function renderFilteredTable() {
			var tokens = String(searchQuery || '').trim().toLowerCase().split(/\s+/).filter(Boolean);
			var filtered = enrichedFlows.filter(function(item) {
				var f = item.flow;
				if (queueFilter === 'natc' && !f.natc_offloaded) return false;
				if (queueFilter === 'dpi' && !f.app_name && !f.host) return false;
				if (queueFilter === 'hw' && !f.offloaded && !f.natc_offloaded) return false;
				if (queueFilter === 'bt' && !f.bt) return false;
				if (/^q[0-7]$/.test(queueFilter) && f.cos !== parseInt(queueFilter.slice(1), 10)) return false;

				if (tokens.length) {
					for (var i = 0; i < tokens.length; i++) {
						if (item.hay.indexOf(tokens[i]) < 0) return false;
					}
				}
				return true;
			});

			filtered.sort(function(a, b) {
				if (sortBy === 'rate') return (b.bps - a.bps) || (b.effBytes - a.effBytes);
				if (sortBy === 'pps') return (b.pps - a.pps) || (b.effPkts - a.effPkts);
				if (sortBy === 'cos') return (b.flow.cos - a.flow.cos) || (b.effBytes - a.effBytes);
				return b.effBytes - a.effBytes;
			});

			var totalMatched = filtered.length;
			var totalPages = Math.max(1, Math.ceil(totalMatched / PAGE_SIZE));
			if (pageIdx >= totalPages) pageIdx = totalPages - 1;
			if (pageIdx < 0) pageIdx = 0;

			summaryBadge.textContent = _('%d / %d flows').format(totalMatched, enrichedFlows.length);

			var start = pageIdx * PAGE_SIZE;
			var pageItems = filtered.slice(start, start + PAGE_SIZE);

			if (!pageItems.length) {
				if (tbodyEl.children.length !== 1 || tbodyEl.firstChild !== emptyRowEl)
					dom.content(tbodyEl, [emptyRowEl]);
			} else {
				var targetRows = pageItems.map(getOrUpdateRow);
				for (var r = 0; r < targetRows.length; r++) {
					var tr = targetRows[r];
					if (tbodyEl.children[r] !== tr)
						tbodyEl.insertBefore(tr, tbodyEl.children[r] || null);
				}
				while (tbodyEl.children.length > targetRows.length)
					tbodyEl.removeChild(tbodyEl.lastChild);
			}

			if (totalMatched > PAGE_SIZE) {
				pagerBar.style.display = 'flex';
				pagerInfoEl.textContent = _('Showing %d–%d of %d matching flows (Page %d / %d)').format(
					start + 1, start + pageItems.length, totalMatched, pageIdx + 1, totalPages
				);
				prevPageBtn.disabled = (pageIdx <= 0);
				nextPageBtn.disabled = (pageIdx >= totalPages - 1);
			} else {
				pagerBar.style.display = 'none';
			}
		}

		dom.content(liveMount, [
			natcSummaryMount,
			qos.card(
				_('Active Conntrack & NATC Hardware Flow Inspector'),
				E('div', { style: 'display:flex;align-items:center;gap:8px;flex-wrap:wrap' }, [
					summaryBadge,
					E('a', {
						href: L.url(qos.ROUTES.accel_tcam),
						class: 'btn cbi-button bcm-qos-btn-sm'
					}, [_('Core 0 TCAM ↗')])
				]),
				[
					E('div', { class: 'bcm-qos-toolbar' }, [searchInput, filterSel, sortSel]),
					filterChipsMount,
					tableWrap,
					tipNote
				]
			)
		]);

		return qos.setupLivePage(
			_('Live Connection & L7 DPI Inspector'),
			_('Linux nf_conntrack + BCM6856 NATC Dual-Stack Hardware Flow Table + Runner Core 2 L7 DPI inspection with Core 0 TCAM hardware actions, console UDP game boost, and per-MAC rate limiting.'),
			liveMount,
			function(data) { ingestData(data); },
			null,
			{
				interval: 3,
				cacheKey: 'bcm_qos_s_v1_conntrack',
				fetcher: function() { return qos.callConntrack(120); },
				extraControls: [
					function(refreshFn) { lastRefresh = refreshFn; return null; }
				]
			}
		);
	}
});
