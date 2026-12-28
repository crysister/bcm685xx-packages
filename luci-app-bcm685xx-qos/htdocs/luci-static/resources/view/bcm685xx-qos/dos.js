// SPDX-License-Identifier: GPL-2.0-or-later
'use strict';
'require view';
'require dom';
'require form';
'require ui as luciUi';
'require uci';
'require bcm685xx-qos.common as q';
'require bcm685xx-qos.rnr_hook as rnrHook';

var DOS_RULES = [
	{ id: 'null_scan', label: _('TCP NULL Scan (all TCP flags zero)') },
	{ id: 'xma_scan', label: _('TCP Xmas Scan (FIN+URG+PSH flags set)') },
	{ id: 'syn_fin_scan', label: _('TCP SYN+FIN Scan (illegal combined flags)') },
	{ id: 'blat_attacks', label: _('Blat Attack (SYN+RST illegal flags)') },
	{ id: 'icmp_fragment', label: _('ICMP Fragment Attack (fragmented ICMP packets)') },
	{ id: 'syn_flood', label: _('TCP SYN Flood (rate-limited half-open bursts)') },
	{ id: 'fin_flood', label: _('TCP FIN Flood (rate-limited teardown bursts)') },
	{ id: 'icmp_flood', label: _('ICMP / ICMPv6 Flood (rate-limited ping bursts)') }
];

var DOS_ALERT_CODE_LABELS = {
	1: _('LAND'),
	2: _('Xmas / NULL Scan'),
	3: _('SYN+FIN / SYN+RST'),
	4: _('Bad Frag / IHL'),
	5: _('ICMP Frag / PoD'),
	6: _('Bogon Source'),
	7: _('SYN Flood / Port Scan'),
	8: _('Smurf / Fraggle'),
	9: _('IPv6 Hop0 / RH0'),
	11: _('Blat')
};

var TCAM_PORT_LABELS = {
	'6': 'pon0 (PON)',
	'5': 'eth0 (2.5G)',
	'2': 'eth1 (1G)',
	'1': 'eth2 (1G)',
	'0': 'eth3 (1G)'
};

var TCAM_PROTO_LABELS = {
	'6': 'TCP',
	'17': 'UDP',
	'1': 'ICMP',
	'58': 'ICMPv6'
};

function fmtNum(n) {
	if (n == null || !isFinite(Number(n)))
		return '—';
	return Number(n).toLocaleString();
}

function decodeAlertCode(code) {
	var c = Number(code || 0);
	if (DOS_ALERT_CODE_LABELS[c])
		return DOS_ALERT_CODE_LABELS[c];
	return c > 0 ? _('Alert #%d').format(c) : _('Unknown');
}

function isValidAlertIp(ip) {
	if (!ip) return false;
	var s = String(ip).trim();
	return s !== '' && s !== '0.0.0.0' && s !== '-' && s !== '—';
}

function statTile(label, value, sub, tone) {
	var boxStyle = '';
	var valStyle = '';
	if (tone === 'danger') {
		boxStyle = 'border-color:var(--bcm-qos-danger-line);background:var(--bcm-qos-danger-soft)';
		valStyle = 'color:var(--bcm-qos-danger)';
	} else if (tone === 'warn') {
		boxStyle = 'border-color:var(--bcm-qos-warn-line);background:var(--bcm-qos-warn-soft)';
		valStyle = 'color:var(--bcm-qos-warn)';
	} else if (tone === 'good') {
		boxStyle = 'border-color:var(--bcm-qos-good-line);background:var(--bcm-qos-good-soft)';
		valStyle = 'color:var(--bcm-qos-good)';
	}
	return E('div', { class: 'bcm-qos-drill-kpi', style: boxStyle }, [
		E('div', { class: 'bcm-qos-drill-kpi-lbl' }, [label]),
		E('div', { class: 'bcm-qos-drill-kpi-val', style: valStyle }, [value]),
		sub ? E('div', { class: 'bcm-qos-drill-kpi-sub' }, [sub]) : null
	]);
}

function formatTcamMatch(r) {
	var tags = [];
	if (r.port && r.port !== 'any')
		tags.push(E('span', { class: 'bcm-qos-drill-tag' }, [_('Port %s').format(TCAM_PORT_LABELS[r.port] || ('p' + r.port))]));
	if (r.vlan && r.vlan !== 'any')
		tags.push(E('span', { class: 'bcm-qos-drill-tag is-accent' }, ['VLAN ' + r.vlan]));
	if (r.et && r.et !== 'any')
		tags.push(E('span', { class: 'bcm-qos-drill-tag' }, ['ET ' + r.et]));
	if (r.proto && r.proto !== 'any')
		tags.push(E('span', { class: 'bcm-qos-drill-tag is-accent' }, [TCAM_PROTO_LABELS[r.proto] || ('Proto ' + r.proto)]));
	if (r.src && r.src !== 'any')
		tags.push(E('span', { class: 'bcm-qos-drill-tag bcm-qos-mono' }, [_('Src %s').format(r.src)]));
	if (r.dst && r.dst !== 'any')
		tags.push(E('span', { class: 'bcm-qos-drill-tag bcm-qos-mono' }, [_('Dst %s').format(r.dst)]));
	if (r.sport && r.sport !== 'any')
		tags.push(E('span', { class: 'bcm-qos-drill-tag bcm-qos-mono' }, ['SP ' + r.sport]));
	if (r.dport && r.dport !== 'any')
		tags.push(E('span', { class: 'bcm-qos-drill-tag bcm-qos-mono' }, ['DP ' + r.dport]));
	if (r.dscp && r.dscp !== 'any')
		tags.push(E('span', { class: 'bcm-qos-drill-tag' }, ['DSCP ' + r.dscp]));
	if (r.smac && r.smac !== 'any')
		tags.push(E('span', { class: 'bcm-qos-drill-tag bcm-qos-mono' }, ['SMAC ' + r.smac]));
	if (r.dmac && r.dmac !== 'any')
		tags.push(E('span', { class: 'bcm-qos-drill-tag bcm-qos-mono' }, ['DMAC ' + r.dmac]));
	return E('div', { style: 'display:flex;flex-wrap:wrap;gap:4px' }, tags.length ? tags : [E('span', { class: 'bcm-qos-note', style: 'margin:0' }, ['—'])]);
}

return view.extend({
	load: function() {
		return uci.load('bcm685xx_qos');
	},

	render: function() {
		var topLiveMount = E('div');
		var tcamHeadMount = E('div', { style: 'display:inline-flex;align-items:center;gap:8px;flex-wrap:wrap' });
		var tcamLiveMount = E('div');
		var bottomLiveMount = E('div');
		var rnrBadgeMount = E('span', { style: 'display:inline-flex;align-items:center' });
		var refreshRnrBadge = rnrHook.mountBadge(rnrBadgeMount, ['natc', 'hash', 'dos'], _('Runner HW Shield'));
		var lastRefresh = null;
		var canWrite = L.hasViewPermission();
		var hashTestResult = null;
		var hashTestBusy = false;

		function notifyRpcErr(err, fallback) {
			var msg = (err && err.message) ? err.message : (err ? String(err) : fallback);
			luciUi.addNotification(null, E('p', {}, [msg || _('Operation failed')]), 'error');
		}

		function triggerRefresh(forceBadge) {
			if (forceBadge) refreshRnrBadge(true);
			if (lastRefresh) lastRefresh();
		}

		function setCoreRole(btn, coreId, targetRole, onLabel) {
			if (btn) btn.disabled = true;
			q.callRnrSetCoreRole(coreId, targetRole).then(function(res) {
				if (btn) btn.disabled = false;
				if (res && res.ok === false) {
					luciUi.addNotification(null, E('p', {}, [_('Core %d switch failed: %s').format(coreId, res.error || _('Unknown error'))]), 'warning');
					return;
				}
				luciUi.addNotification(null, E('p', {}, [
					targetRole === 'idle'
						? _('Runner Core %d placed into idle power-saving mode.').format(coreId)
						: _('Runner Core %d armed (%s).').format(coreId, onLabel || targetRole)
				]), 'info');
				triggerRefresh(true);
			}).catch(function(err) {
				if (btn) btn.disabled = false;
				notifyRpcErr(err, _('Failed to switch Runner core role'));
			});
		}

		function addQuickHwDrop(btn, params, desc) {
			if (btn) btn.disabled = true;
			return q.callRnrTcamAddRule(
				params.slot != null ? params.slot : -1,
				true,
				'hw_drop',
				0,
				-1,
				params.port || '',
				params.vlan || '',
				params.et || '',
				params.proto || '',
				params.dscp || '',
				params.src || '',
				params.dst || '',
				params.sport || '',
				params.dport || '',
				params.smac || '',
				params.dmac || '',
				params.name || ''
			).then(function(res) {
				if (btn) btn.disabled = false;
				if (!res || res.ok === false) {
					luciUi.addNotification(null, E('p', {}, [_('TCAM HW Drop failed: %s').format((res && res.error) || _('Unknown error'))]), 'warning');
					return false;
				}
				luciUi.addNotification(null, E('p', {}, [
					_('Programmed Core 0 TCAM HW_DROP rule at slot #%d (%s).').format(res.slot != null ? res.slot : 0, desc || params.name || 'hw_drop')
				]), 'info');
				triggerRefresh(false);
				return true;
			}).catch(function(err) {
				if (btn) btn.disabled = false;
				notifyRpcErr(err, _('TCAM HW Drop RPC failed'));
				return false;
			});
		}

		/* Persistent Layer 3 TCAM Quick-Block Form Bar (mounted ONCE outside 3s poll mount) */
		var inpSrc = E('input', {
			type: 'text',
			placeholder: _('e.g. 192.168.1.50/32'),
			disabled: canWrite ? null : 'disabled'
		});
		var inpSmac = E('input', {
			type: 'text',
			placeholder: _('e.g. aa:bb:cc:dd:ee:ff'),
			disabled: canWrite ? null : 'disabled'
		});
		var selProto = E('select', { disabled: canWrite ? null : 'disabled' }, [
			E('option', { value: '' }, [_('Any')]),
			E('option', { value: '6' }, ['TCP']),
			E('option', { value: '17' }, ['UDP']),
			E('option', { value: '1' }, ['ICMP'])
		]);
		var inpDport = E('input', {
			type: 'text',
			placeholder: _('e.g. 443 or 23'),
			disabled: canWrite ? null : 'disabled'
		});
		var inpName = E('input', {
			type: 'text',
			maxlength: '30',
			placeholder: _('e.g. block_attacker'),
			disabled: canWrite ? null : 'disabled'
		});
		var addDropBtn = E('button', {
			type: 'button',
			class: 'btn cbi-button cbi-button-action bcm-qos-btn-sm',
			style: 'min-height:var(--v-ctl-h, 34px);width:100%',
			disabled: canWrite ? null : 'disabled',
			click: function() {
				var srcVal = inpSrc.value.trim();
				var smacVal = inpSmac.value.trim();
				var protoVal = selProto.value;
				var dportVal = inpDport.value.trim();
				var nameVal = inpName.value.trim();
				if (!srcVal && !smacVal && !protoVal && !dportVal) {
					luciUi.addNotification(null, E('p', {}, [
						_('Please enter at least one match condition (Source IPv4/CIDR, Source MAC, Protocol, or Dest Port).')
					]), 'warning');
					return;
				}
				if (srcVal && srcVal.indexOf('/') < 0 && /^[0-9]{1,3}(\.[0-9]{1,3}){3}$/.test(srcVal))
					srcVal = srcVal + '/32';
				addQuickHwDrop(addDropBtn, {
					slot: -1,
					proto: protoVal,
					src: srcVal,
					dport: dportVal,
					smac: smacVal,
					name: nameVal
				}, nameVal || srcVal || smacVal || dportVal || protoVal).then(function(ok) {
					if (ok) {
						inpSrc.value = '';
						inpSmac.value = '';
						selProto.value = '';
						inpDport.value = '';
						inpName.value = '';
					}
				});
			}
		}, [_('Add HW Drop Rule')]);

		var tcamFormBar = E('div', {
			style: 'padding:12px 14px;border-radius:var(--bcm-qos-radius-ctl);background:var(--bcm-qos-inset);border:1px solid var(--bcm-qos-border);margin-bottom:14px'
		}, [
			E('div', { class: 'bcm-qos-cat-form-grid', style: 'grid-template-columns:repeat(auto-fit,minmax(min(100%,155px),1fr));align-items:end' }, [
				E('div', { class: 'bcm-qos-cat-field' }, [
					E('label', {}, [_('Source IPv4 / CIDR')]),
					inpSrc
				]),
				E('div', { class: 'bcm-qos-cat-field' }, [
					E('label', {}, [_('Source MAC')]),
					inpSmac
				]),
				E('div', { class: 'bcm-qos-cat-field' }, [
					E('label', {}, [_('Protocol')]),
					selProto
				]),
				E('div', { class: 'bcm-qos-cat-field' }, [
					E('label', {}, [_('Dest Port')]),
					inpDport
				]),
				E('div', { class: 'bcm-qos-cat-field' }, [
					E('label', {}, [_('Rule Name')]),
					inpName
				]),
				E('div', { class: 'bcm-qos-cat-field', style: 'justify-content:flex-end' }, [
					addDropBtn
				])
			]),
			E('p', { class: 'bcm-qos-note', style: 'margin:8px 0 0' }, [
				_('Programs a 256-bit ternary HW_DROP entry in BCM68560_B1 Core 0 TCAM (slots #0–#63) for single-cycle 0% CPU wire-speed drop. Blank fields act as hardware wildcards.')
			])
		]);

		var tcamCard = q.card(
			_('Layer 3 · Core 0 Hardware TCAM HW_DROP ACL (0% CPU Wire-Speed Drop)'),
			tcamHeadMount,
			[tcamFormBar, tcamLiveMount]
		);

		var pageContent = E('div', {}, [
			topLiveMount,
			tcamCard,
			bottomLiveMount
		]);

		function renderLayer1Dos(data, rnrAvailable) {
			var rdos = (data && data.rnr_dos) || {};
			var core5Rec = (data && data.rnr_cores && data.rnr_cores.by_id) ? data.rnr_cores.by_id['5'] : null;
			var active = !!(rdos.active || (core5Rec && core5Rec.active && core5Rec.role === 'dos_shield'));
			var alerts = Number(rdos.alerts || 0);
			var core5Btn = (canWrite && (rnrAvailable || rdos.available)) ? E('button', {
				type: 'button',
				class: 'btn cbi-button bcm-qos-btn-sm' + (active ? '' : ' cbi-button-action'),
				click: function() {
					setCoreRole(core5Btn, 5, active ? 'idle' : 'dos_shield', 'dos_shield');
				}
			}, [active ? _('Sleep Core 5') : _('Enable Core 5 (dos_shield)')]) : null;

			var headControls = E('div', { style: 'display:inline-flex;align-items:center;gap:8px;flex-wrap:wrap' }, [
				q.badge(
					(rdos.available || rnrAvailable) ? (active ? _('HW Active') : _('Idle / Standby')) : _('Unavailable'),
					(rdos.available || rnrAvailable) ? (active ? (alerts > 0 ? 'warn' : 'good') : '') : ''
				),
				core5Btn
			]);

			var anomalyChecks = [
				[_('LAND / Blat'), Number(rdos.land_blat || 0)],
				[_('Xmas / NULL Scan'), Number(rdos.xmas_null || 0)],
				[_('SYN+FIN / SYN+RST'), Number(rdos.syn_fin_rst || 0)],
				[_('Bad Frag / IHL'), Number(rdos.bad_frag_ihl || 0)],
				[_('ICMP Frag / PoD'), Number(rdos.icmp_pod || 0)],
				[_('Bogon Source'), Number(rdos.bogon_src || 0)],
				[_('SYN Flood / Port Scan'), Number(rdos.scan_alerts || 0)],
				[_('Smurf / Fraggle'), Number(rdos.smurf_fraggle || 0)],
				[_('IPv6 Hop0 / RH0'), Number(rdos.ipv6_anom || 0)]
			];

			var lastAlertBlock = null;
			if (isValidAlertIp(rdos.last_src)) {
				var srcIp = String(rdos.last_src).trim();
				var srcCidr = srcIp.indexOf('/') >= 0 ? srcIp : (srcIp + '/32');
				var dropIpBtn = canWrite ? E('button', {
					type: 'button',
					class: 'btn cbi-button cbi-button-remove bcm-qos-btn-sm',
					click: function() {
						addQuickHwDrop(dropIpBtn, {
							slot: -1,
							src: srcCidr,
							name: 'dos_' + srcIp.replace(/\./g, '_').replace(/[^0-9A-Za-z_-]/g, '')
						}, srcCidr);
					}
				}, [_('TCAM HW Drop IP')]) : null;

				lastAlertBlock = E('div', {
					class: 'bcm-qos-notice',
					style: 'margin:12px 0 0;border-color:var(--bcm-qos-danger-line);background:var(--bcm-qos-danger-soft);display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px'
				}, [
					E('div', { style: 'display:flex;flex-wrap:wrap;align-items:center;gap:8px;min-width:0' }, [
						q.badge(_('Last Alert: %s (#%d)').format(decodeAlertCode(rdos.last_code), Number(rdos.last_code || 0)), 'danger'),
						E('span', { class: 'bcm-qos-mono', style: 'font-weight:600;color:var(--bcm-qos-text)' }, [
							'%s:%d → %s:%d'.format(srcIp, Number(rdos.last_sport || 0), rdos.last_dst || '—', Number(rdos.last_dport || 0))
						])
					]),
					dropIpBtn
				]);
			} else {
				lastAlertBlock = E('p', { class: 'bcm-qos-note', style: 'margin:10px 0 0' }, [
					active
						? _('Core 5 hardware shield is armed and inspecting forwarded traffic. No malicious source IP alerts recorded yet.')
						: _('Core 5 (dos_shield) is currently sleeping (e.g. balanced profile). Click "Enable Core 5 (dos_shield)" above to arm silicon-level 14-check anomaly inspection.')
				]);
			}

			return q.card(
				_('Layer 1 · Runner Core 5 Hardware DoS Shield (14-Check Silicon Inspection)'),
				headControls,
				[
					E('div', { class: 'bcm-qos-drill-kpis', style: 'margin-bottom:10px' }, [
						statTile(_('Inspected Packets'), fmtNum(rdos.pkts || 0), _('Core 5 dos_shield'), ''),
						statTile(_('Hardware Checks'), fmtNum(rdos.checks || 0), _('14-check pipeline'), ''),
						statTile(_('Total Alerts'), fmtNum(alerts), alerts > 0 ? _('Anomalies detected') : _('Clean'), alerts > 0 ? 'danger' : 'good'),
						statTile(_('TCP SYN Seen'), fmtNum(rdos.syn_seen || 0), _('SYN tracker'), '')
					]),
					E('div', {
						style: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,155px),1fr));gap:8px'
					}, anomalyChecks.map(function(item) {
						return statTile(item[0], fmtNum(item[1]), null, item[1] > 0 ? 'warn' : '');
					})),
					lastAlertBlock
				]
			);
		}

		function renderLayer2Fdb(data, rnrAvailable) {
			var rfdb = (data && data.rnr_fdb) || {};
			var rhash = (data && data.rnr_hash) || {};
			var core4Rec = (data && data.rnr_cores && data.rnr_cores.by_id) ? data.rnr_cores.by_id['4'] : null;
			var active = !!(rfdb.active || (core4Rec && core4Rec.active && core4Rec.role === 'hash_l2_fdb'));
			var spoofLock = !!rfdb.spoof_lock;
			var ramCap = Number(rhash.ram_cap || 2048);
			var camCap = Number(rhash.cam_cap || 64);
			var camUsed = rfdb.cam_used != null ? Number(rfdb.cam_used) : Number(rhash.cam_used || 0);
			var entries = Array.isArray(rfdb.entries) ? rfdb.entries : [];

			var core4Btn = (canWrite && (rnrAvailable || rfdb.available)) ? E('button', {
				type: 'button',
				class: 'btn cbi-button bcm-qos-btn-sm' + (active ? '' : ' cbi-button-action'),
				click: function() {
					setCoreRole(core4Btn, 4, active ? 'idle' : 'hash_l2_fdb', 'hash_l2_fdb');
				}
			}, [active ? _('Sleep Core 4') : _('Enable Core 4 (hash_l2_fdb)')]) : null;

			var headControls = E('div', { style: 'display:inline-flex;align-items:center;gap:8px;flex-wrap:wrap' }, [
				q.badge(
					(rfdb.available || rnrAvailable) ? (active ? _('HW Active') : _('Idle / Standby')) : _('Unavailable'),
					(rfdb.available || rnrAvailable) ? (active ? (rfdb.spoof_alerts > 0 ? 'warn' : 'good') : '') : ''
				),
				spoofLock ? q.badge(_('MAC Spoof Lock ON'), 'info') : null,
				core4Btn
			]);

			function runFdbCtrl(btn, cmd, okMsg) {
				if (btn) btn.disabled = true;
				q.callRnrFdbCtrl(cmd).then(function(res) {
					if (btn) btn.disabled = false;
					if (!res || res.ok === false) {
						luciUi.addNotification(null, E('p', {}, [_('FDB command failed: %s').format((res && res.error) || _('Unknown error'))]), 'warning');
						return;
					}
					luciUi.addNotification(null, E('p', {}, [okMsg]), 'info');
					triggerRefresh(false);
				}).catch(function(err) {
					if (btn) btn.disabled = false;
					notifyRpcErr(err, _('FDB control RPC failed'));
				});
			}

			var spoofBtn = canWrite ? E('button', {
				type: 'button',
				class: 'btn cbi-button bcm-qos-btn-sm' + (spoofLock ? ' cbi-button-action' : ''),
				disabled: (!rfdb.available && !rnrAvailable) ? 'disabled' : null,
				click: function() {
					runFdbCtrl(
						spoofBtn,
						spoofLock ? 'spoof_lock 0' : 'spoof_lock 1',
						spoofLock ? _('MAC Spoof Lock disabled.') : _('MAC Spoof Lock enabled — port moves for learned MACs will raise spoof alerts.')
					);
				}
			}, [spoofLock ? _('MAC Spoof Lock: ON (Unlock)') : _('MAC Spoof Lock: OFF (Enable)')]) : null;

			var flushBtn = canWrite ? E('button', {
				type: 'button',
				class: 'btn cbi-button cbi-button-remove bcm-qos-btn-sm',
				disabled: (!rfdb.available && !rnrAvailable) ? 'disabled' : null,
				click: function() {
					runFdbCtrl(flushBtn, 'flush', _('Hardware L2 FDB table flushed.'));
				}
			}, [_('Flush FDB')]) : null;

			var selftestBtn = canWrite ? E('button', {
				type: 'button',
				class: 'btn cbi-button bcm-qos-btn-sm',
				disabled: (hashTestBusy || (!rhash.available && !rnrAvailable)) ? 'disabled' : null,
				click: function() {
					hashTestBusy = true;
					selftestBtn.disabled = true;
					selftestBtn.textContent = _('Testing HASH…');
					q.callRnrHashSelftest().then(function(res) {
						hashTestBusy = false;
						selftestBtn.disabled = false;
						selftestBtn.textContent = _('HASH Self-Test');
						var passed = !!(res && (res.passed || res.ok));
						var out = (res && res.output) ? String(res.output).trim() : (passed ? 'PASS' : 'FAIL');
						hashTestResult = { passed: passed, output: out };
						luciUi.addNotification(null, E('p', {}, [
							passed ? _('HASH engine silicon self-test passed: %s').format(out) : _('HASH engine self-test failed: %s').format(out)
						]), passed ? 'info' : 'warning');
						triggerRefresh(false);
					}).catch(function(err) {
						hashTestBusy = false;
						selftestBtn.disabled = false;
						selftestBtn.textContent = _('HASH Self-Test');
						hashTestResult = { passed: false, output: (err && err.message) ? err.message : String(err) };
						notifyRpcErr(err, _('HASH self-test failed'));
					});
				}
			}, [hashTestBusy ? _('Testing HASH…') : _('HASH Self-Test')]) : null;

			var fdbRows = entries.map(function(entry) {
				var mac = entry.mac || '—';
				var moves = Number(entry.moves || 0);
				var portLabel = entry.ifname ? (entry.ifname + ' (p' + entry.port + ')') : ('p' + entry.port);
				var dropMacBtn = (canWrite && entry.mac) ? E('button', {
					type: 'button',
					class: 'btn cbi-button cbi-button-remove bcm-qos-btn-xs',
					click: function() {
						addQuickHwDrop(dropMacBtn, {
							slot: -1,
							et: '0x0800',
							smac: entry.mac,
							name: 'fdb_' + entry.mac.replace(/:/g, '').slice(-6)
						}, entry.mac);
					}
				}, [_('TCAM HW Drop MAC')]) : null;

				return E('tr', {}, [
					E('td', { class: 'bcm-qos-mono' }, ['#' + entry.slot]),
					E('td', { class: 'bcm-qos-mono' }, [E('strong', {}, [mac])]),
					E('td', { class: 'bcm-qos-mono' }, [String(entry.vid != null ? entry.vid : 0)]),
					E('td', { class: 'bcm-qos-mono' }, [portLabel]),
					E('td', { class: 'bcm-qos-mono' }, [fmtNum(entry.hits || 0)]),
					E('td', {}, [moves > 0 ? q.badge(fmtNum(moves), 'warn') : E('span', { class: 'bcm-qos-mono' }, ['0'])]),
					E('td', {}, [dropMacBtn || E('span', { class: 'bcm-qos-note', style: 'margin:0' }, ['—'])])
				]);
			});

			if (!fdbRows.length) {
				fdbRows.push(E('tr', {}, [
					E('td', { colspan: 7, class: 'bcm-qos-note' }, [
						active
							? _('No learned hardware FDB entries reported yet.')
							: _('Core 4 (hash_l2_fdb) is idle. Enable Core 4 above to activate hardware L2 FDB learning and MAC Spoof Lock.')
					])
				]));
			}

			return q.card(
				_('Layer 2 · Runner Core 4 HASH L2 FDB (%s RAM + %s CAM) & MAC Spoof Lock').format(fmtNum(ramCap), fmtNum(camCap)),
				headControls,
				[
					E('div', { class: 'bcm-qos-drill-kpis', style: 'margin-bottom:12px' }, [
						statTile(
							_('HASH Capacity'),
							_('%s RAM + %s CAM').format(fmtNum(ramCap), fmtNum(camCap)),
							_('CAM Used %d/%d · PM Hits %s / %s').format(camUsed, camCap, fmtNum(rhash.pm_hits || 0), fmtNum(rhash.pm_srchs || 0)),
							rhash.ready ? 'good' : ''
						),
						statTile(
							_('FDB Lookups / Hits'),
							fmtNum(rfdb.lookups || 0) + ' / ' + fmtNum(rfdb.hits || 0),
							_('Ucast %s · Bcast %s · Mcast %s').format(fmtNum(rfdb.ucast || 0), fmtNum(rfdb.bcast || 0), fmtNum(rfdb.mcast || 0)),
							''
						),
						statTile(
							_('Learned Entries'),
							fmtNum(rfdb.learned || 0),
							_('Active table rows: %d · Misses: %s').format(entries.length, fmtNum(rhash.pm_miss || 0)),
							''
						),
						statTile(
							_('Port Moves / Spoof Alerts'),
							fmtNum(rfdb.moves || 0) + ' / ' + fmtNum(rfdb.spoof_alerts || 0),
							spoofLock ? _('Spoof Lock armed') : _('Spoof Lock unlocked'),
							(rfdb.spoof_alerts > 0) ? 'danger' : ((rfdb.moves > 0) ? 'warn' : 'good')
						)
					]),
					E('div', { class: 'bcm-qos-toolbar' }, [
						spoofBtn,
						flushBtn,
						selftestBtn,
						hashTestResult ? q.badge(
							(hashTestResult.passed ? _('HASH Self-Test PASS') : _('HASH Self-Test FAIL')),
							hashTestResult.passed ? 'good' : 'danger'
						) : null,
						hashTestResult ? E('span', { class: 'bcm-qos-mono bcm-qos-note', style: 'margin:0' }, [hashTestResult.output]) : null
					]),
					E('div', { class: 'bcm-qos-table-wrap' }, [
						E('table', { class: 'bcm-qos-table' }, [
							E('thead', {}, [E('tr', {}, [
								E('th', {}, [_('Slot')]),
								E('th', {}, [_('MAC')]),
								E('th', {}, [_('VLAN')]),
								E('th', {}, [_('Port')]),
								E('th', {}, [_('Hits')]),
								E('th', {}, [_('Port Moves')]),
								E('th', {}, [_('Action')])
							])]),
							E('tbody', {}, fdbRows)
						])
					])
				]
			);
		}

		function renderLayer3Tcam(data) {
			var rtcam = (data && data.rnr_tcam) || {};
			var rules = Array.isArray(rtcam.rules) ? rtcam.rules : [];
			var dropRules = rules.filter(function(r) { return r.action === 'hw_drop'; });
			var ready = !!rtcam.ready;
			var enabled = !!rtcam.enabled;
			var armed = ready && enabled && (rtcam.active || 0) > 0;

			dom.content(tcamHeadMount, [
				q.badge(
					!ready ? _('Unavailable') : (armed ? _('Active (%d HW_DROP)').format(dropRules.length) : (enabled ? _('Bypass (0 ns)') : _('Paused'))),
					!ready ? '' : (armed ? 'good' : (enabled ? 'info' : 'warn'))
				),
				E('a', {
					href: L.url(q.ROUTES.accel_tcam),
					class: 'btn cbi-button bcm-qos-btn-sm'
				}, [_('Full TCAM Classifier ↗')])
			]);

			var pausedNotice = null;
			if (ready && !enabled) {
				var enableTcamBtn = canWrite ? E('button', {
					type: 'button',
					class: 'btn cbi-button cbi-button-action bcm-qos-btn-sm',
					click: function() {
						enableTcamBtn.disabled = true;
						q.callRnrTcamSetEnabled(true).then(function(res) {
							enableTcamBtn.disabled = false;
							if (res && res.ok === false) {
								luciUi.addNotification(null, E('p', {}, [_('Failed to enable TCAM: %s').format(res.error || _('Unknown error'))]), 'warning');
								return;
							}
							luciUi.addNotification(null, E('p', {}, [_('Core 0 hardware TCAM ingress classifier enabled.')]), 'info');
							triggerRefresh(false);
						}).catch(function(err) {
							enableTcamBtn.disabled = false;
							notifyRpcErr(err, _('Failed to enable TCAM'));
						});
					}
				}, [_('Enable TCAM Engine')]) : null;

				pausedNotice = E('div', {
					class: 'bcm-qos-notice',
					style: 'border-color:var(--bcm-qos-warn-line);background:var(--bcm-qos-warn-soft);display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px'
				}, [
					E('span', {}, [_('Core 0 hardware TCAM engine is currently paused; HW_DROP rules will not enforce until TCAM is enabled.')]),
					enableTcamBtn
				]);
			}

			var ruleRows = dropRules.map(function(r) {
				var hits = Number(r.hits || 0);
				var toggleBtn = canWrite ? E('button', {
					type: 'button',
					class: 'btn cbi-button bcm-qos-btn-xs' + (r.enabled ? '' : ' cbi-button-action'),
					click: function() {
						toggleBtn.disabled = true;
						q.callRnrTcamToggleRule(r.slot, !r.enabled).then(function(res) {
							toggleBtn.disabled = false;
							if (res && res.ok === false) {
								luciUi.addNotification(null, E('p', {}, [_('Toggle failed: %s').format(res.error || _('Unknown error'))]), 'warning');
								return;
							}
							triggerRefresh(false);
						}).catch(function(err) {
							toggleBtn.disabled = false;
							notifyRpcErr(err, _('Failed to toggle TCAM rule'));
						});
					}
				}, [r.enabled ? _('Disable') : _('Enable')]) : null;

				var delBtn = canWrite ? E('button', {
					type: 'button',
					class: 'btn cbi-button cbi-button-remove bcm-qos-btn-xs',
					click: function() {
						delBtn.disabled = true;
						q.callRnrTcamDelRule(r.slot).then(function(res) {
							delBtn.disabled = false;
							if (res && res.ok === false) {
								luciUi.addNotification(null, E('p', {}, [_('Delete failed: %s').format(res.error || _('Unknown error'))]), 'warning');
								return;
							}
							luciUi.addNotification(null, E('p', {}, [_('Deleted TCAM HW_DROP rule #%d.').format(r.slot)]), 'info');
							triggerRefresh(false);
						}).catch(function(err) {
							delBtn.disabled = false;
							notifyRpcErr(err, _('Failed to delete TCAM rule'));
						});
					}
				}, [_('Delete')]) : null;

				return E('tr', {}, [
					E('td', { class: 'bcm-qos-mono' }, [E('strong', {}, ['#' + r.slot])]),
					E('td', {}, [
						E('span', { style: 'font-weight:500' }, [r.name || _('Rule #%d').format(r.slot)]),
						!r.enabled ? E('span', { style: 'margin-left:6px' }, [q.badge(_('Paused'), '')]) : null
					]),
					E('td', { class: 'bcm-qos-wrap' }, [formatTcamMatch(r)]),
					E('td', { class: 'bcm-qos-mono', style: hits > 0 ? 'color:var(--bcm-qos-danger);font-weight:600' : '' }, [fmtNum(hits)]),
					E('td', {}, [toggleBtn || q.badge(r.enabled ? _('Enabled') : _('Paused'), r.enabled ? 'good' : '')]),
					E('td', {}, [delBtn || E('span', { class: 'bcm-qos-note', style: 'margin:0' }, ['—'])])
				]);
			});

			if (!ruleRows.length) {
				ruleRows.push(E('tr', {}, [
					E('td', { colspan: 6, class: 'bcm-qos-note' }, [
						_('No active TCAM HW_DROP rules installed. Add a rule above or click "TCAM HW Drop" on an alert/FDB entry; other TCAM rule types can be managed in Full TCAM Classifier.')
					])
				]));
			}

			dom.content(tcamLiveMount, [
				pausedNotice,
				E('div', { class: 'bcm-qos-drill-kpis', style: 'margin-bottom:12px' }, [
					statTile(_('TCAM HW Drops'), fmtNum(rtcam.fp_drop || 0), _('0% CPU wire-speed drop'), (rtcam.fp_drop || 0) > 0 ? 'warn' : ''),
					statTile(_('TCAM 256-Bit Hits'), fmtNum(rtcam.hit256 || 0), _('HW Searches: %s').format(fmtNum(rtcam.srch256 || 0)), ''),
					statTile(_('Total FP TCAM Hits'), fmtNum(rtcam.fp_hits || 0), _('Bypass %s · Direct %s · QoS %s').format(fmtNum(rtcam.fp_bypass || 0), fmtNum(rtcam.fp_direct || 0), fmtNum(rtcam.fp_qos || 0)), ''),
					statTile(_('Active HW_DROP Rules'), fmtNum(dropRules.length), _('All TCAM rules: %d / %d slots').format(Number(rtcam.active || 0), Number(rtcam.user_slots || 64)), dropRules.length > 0 ? 'good' : '')
				]),
				E('div', { class: 'bcm-qos-table-wrap' }, [
					E('table', { class: 'bcm-qos-table' }, [
						E('thead', {}, [E('tr', {}, [
							E('th', {}, [_('Slot')]),
							E('th', {}, [_('Name')]),
							E('th', {}, [_('Match')]),
							E('th', {}, [_('HW Hits')]),
							E('th', {}, [_('Toggle')]),
							E('th', {}, [_('Delete')])
						])]),
						E('tbody', {}, ruleRows)
					])
				])
			]);
		}

		function renderLayer4Netfilter(data) {
			var dos = (data && data.dos) || {};
			var enabled = !!dos.enabled;
			var disabledList = Array.isArray(dos.disabled_types) ? dos.disabled_types : [];
			var disabledSet = {};
			disabledList.forEach(function(id) { disabledSet[id] = true; });

			var byId = {};
			(dos.types || []).forEach(function(t) {
				var key = t.id || t.name;
				if (key) byId[key] = t;
			});

			var activeCount = 0;
			var rows = DOS_RULES.map(function(meta) {
				var live = byId[meta.id] || {};
				var isOn = (live.enabled != null) ? !!live.enabled : (enabled && !disabledSet[meta.id]);
				if (isOn) activeCount++;
				var statusBadge = !enabled
					? q.badge(_('Inactive'), '')
					: (isOn ? q.badge(_('Enabled'), 'good') : q.badge(_('Exempted'), 'warn'));
				var drops = Number(live.drops || 0);
				var bytes = Number(live.bytes || 0);
				return E('tr', {}, [
					E('td', { class: 'bcm-qos-mono' }, [meta.id]),
					E('td', {}, [meta.label]),
					E('td', {}, [statusBadge]),
					E('td', { class: 'bcm-qos-mono', style: drops > 0 ? 'color:var(--bcm-qos-warn);font-weight:600' : '' }, [fmtNum(drops)]),
					E('td', { class: 'bcm-qos-mono' }, [q.formatBytes(bytes)])
				]);
			});

			var totalDrops = dos.total_drops != null ? Number(dos.total_drops) : 0;

			var resetBtn = canWrite ? E('button', {
				type: 'button',
				class: 'btn cbi-button bcm-qos-btn-sm',
				click: function() {
					resetBtn.disabled = true;
					q.callClearDosFlood('all').then(function(res) {
						resetBtn.disabled = false;
						if (res && res.ok === false) {
							luciUi.addNotification(null, E('p', {}, [_('Reset failed: %s').format(res.error || _('Unknown error'))]), 'warning');
							return;
						}
						luciUi.addNotification(null, E('p', {}, [_('Netfilter DoS drop counters reset.')]), 'info');
						triggerRefresh(false);
					}).catch(function(err) {
						resetBtn.disabled = false;
						notifyRpcErr(err, _('Reset failed'));
					});
				}
			}, [_('Reset Counters')]) : null;

			return q.card(
				_('Layer 4 · Netfilter Rate-Limited Flood & Scan Shield (inet fw4 bcm685xx_qos_dos)'),
				E('div', { style: 'display:inline-flex;align-items:center;gap:8px;flex-wrap:wrap' }, [
					q.badge(enabled ? _('%d / 8 Active').format(activeCount) : _('Disabled'), enabled ? 'good' : ''),
					resetBtn
				]),
				[
					E('p', { class: 'bcm-qos-note', style: 'margin:0 0 10px' }, [
						_('Complements Core 5 hardware anomaly detection and Core 0 TCAM wire-speed drop with per-second SYN/FIN/ICMP rate-limited flood policing in prerouting. Dropped: %s · Thresholds: ICMP %s · SYN %s · FIN %s (pkt/s).').format(
							fmtNum(totalDrops),
							fmtNum(dos.icmp_th != null ? dos.icmp_th : 1000),
							fmtNum(dos.syn_th != null ? dos.syn_th : 2000),
							fmtNum(dos.fin_th != null ? dos.fin_th : 2000)
						)
					]),
					E('div', { class: 'bcm-qos-table-wrap' }, [
						E('table', { class: 'bcm-qos-table' }, [
							E('thead', {}, [E('tr', {}, [
								E('th', {}, [_('Rule ID')]),
								E('th', {}, [_('Protection Check')]),
								E('th', {}, [_('Status')]),
								E('th', {}, [_('Dropped Packets')]),
								E('th', {}, [_('Dropped Bytes')])
							])]),
							E('tbody', {}, rows)
						])
					])
				]
			);
		}

		function renderLiveDos(data) {
			var rnrAvailable = !!(data && (data.rnr_available || (data.rnr_cores && data.rnr_cores.available)));

			dom.content(topLiveMount, [
				q.guideCard(_('BCM68560_B1 3-Layer Hardware Security Shield + Netfilter Flood Policing'), [
					_('1. Layer 1 — Runner Core 5 (dos_shield) executes 14 silicon-level anomaly checks (LAND/Blat, Xmas/NULL, SYN+FIN/RST, Bad Frag/IHL, ICMP PoD, Bogon, Scan, Smurf/Fraggle, IPv6 Hop0/RH0).'),
					_('2. Layer 2 — Runner Core 4 (hash_l2_fdb) operates the 2,048 RAM + 64 CAM HASH engine for hardware L2 FDB learning, port-move detection, and MAC Spoof Lock.'),
					_('3. Layer 3 — Runner Core 0 512×256-bit TCAM HW_DROP enforces single-cycle 0% CPU wire-speed drop for malicious source IPs, CIDRs, MACs, and L4 ports.'),
					_('4. Layer 4 — Netfilter chain "inet fw4 bcm685xx_qos_dos" adds 8 configurable prerouting flood rate-limiters (SYN / FIN / ICMP pkt/s) before connection tracking.')
				]),
				renderLayer1Dos(data, rnrAvailable),
				renderLayer2Fdb(data, rnrAvailable)
			]);

			renderLayer3Tcam(data);

			dom.content(bottomLiveMount, [
				renderLayer4Netfilter(data)
			]);
		}

		var m = new form.Map('bcm685xx_qos', null, null);
		var sg = m.section(form.NamedSection, 'global', 'global', _('Netfilter DoS & Flood Protection Settings'));
		sg.anonymous = true;
		sg.addremove = false;

		var o;
		o = sg.option(form.Flag, 'dos_enabled', _('Enable Netfilter DoS & Flood Protection'),
			_('Installs the 8 nftables prerouting rules in "inet fw4 bcm685xx_qos_dos" before connection tracking and NATC offload.'));
		o.rmempty = false;
		o.default = '0';

		o = sg.option(form.Value, 'dos_icmp_th', _('ICMP Flood Threshold (1–65535 pkt/s)'),
			_('Maximum allowed ICMP rate before flood packets are dropped (leave blank for default 1000).'));
		o.depends('dos_enabled', '1');
		o.datatype = 'range(1,65535)';
		o.placeholder = '1000';
		o.rmempty = true;

		o = sg.option(form.Value, 'dos_syn_th', _('TCP SYN Flood Threshold (1–65535 pkt/s)'),
			_('Maximum allowed TCP SYN rate before flood packets are dropped (leave blank for default 2000).'));
		o.depends('dos_enabled', '1');
		o.datatype = 'range(1,65535)';
		o.placeholder = '2000';
		o.rmempty = true;

		o = sg.option(form.Value, 'dos_fin_th', _('TCP FIN Flood Threshold (1–65535 pkt/s)'),
			_('Maximum allowed TCP FIN rate before flood packets are dropped (leave blank for default 2000).'));
		o.depends('dos_enabled', '1');
		o.datatype = 'range(1,65535)';
		o.placeholder = '2000';
		o.rmempty = true;

		o = sg.option(form.MultiValue, 'dos_disabled_types', _('Exempted (Disabled) Attack Types'),
			_('All 8 rules are active when DoS protection is enabled. Select any individual rule here to exempt it if false positives occur.'));
		o.depends('dos_enabled', '1');
		o.rmempty = true;
		DOS_RULES.forEach(function(r) { o.value(r.id, r.label); });

		return m.render().then(function(formNode) {
			return q.setupLivePage(
				_('Hardware Security Shield (Core 5 DoS · Core 4 FDB · Core 0 TCAM)'),
				_('BCM68560_B1 3-layer hardware defense — Runner Core 5 14-check DoS Shield, Core 4 HASH L2 FDB & MAC Spoof Lock, Core 0 TCAM HW_DROP ACL — paired with Netfilter rate-limited flood policing.'),
				pageContent,
				function(next) { renderLiveDos(next); refreshRnrBadge(); },
				formNode,
				{
					statusScope: 'dos',
					eyebrow: _('Broadcom BCM68560_B1 Network Security · Core 5 DoS + Core 4 HASH FDB + Core 0 TCAM + Netfilter'),
					extraControls: [
						function(refreshFn) { lastRefresh = refreshFn; return rnrBadgeMount; }
					]
				}
			);
		});
	}
});
