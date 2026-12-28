// SPDX-License-Identifier: GPL-2.0-or-later
// Broadcom BCM68560_B1 512x256-bit Hardware TCAM Ingress Classifier (0x82e00000).
// Shared BBUS accelerator invoked on-demand by Core 0 (zero extra Runner cores,
// 3-cycle skip when 0 rules active, 1-cycle parallel ternary match when enabled).

'use strict';
'require view';
'require dom';
'require poll';
'require bcm6856-rnr.ui as rui';

var POLL_SECONDS = 3;
var CACHE_KEY = 'bcm6856_accel_tcam_v2';

var PORT_LABELS = {
	'6': 'pon0 (PON)',
	'5': 'eth0 (2.5G)',
	'2': 'eth1 (1G)',
	'1': 'eth2 (1G)',
	'0': 'eth3 (1G)'
};

var PROTO_LABELS = {
	'6': 'TCP',
	'17': 'UDP',
	'1': 'ICMP',
	'58': 'ICMPv6'
};

var QOS_LABELS = [
	_('Q0 · BT / P2P / Scavenger'),
	_('Q1 · Elephant / CDN Bulk'),
	_('Q2 · Default / Normal'),
	_('Q3 · Web Balanced'),
	_('Q4 · Video / Web Fast'),
	_('Q5 · Interactive / Remote'),
	_('Q6 · Games / Voice / ACK'),
	_('Q7 · Control / DNS / ICMP')
];

var ACTION_META = {
	hw_drop:         { label: _('HW Drop (0% CPU)'),       tone: 'err' },
	proxy_bypass:    { label: _('Proxy Bypass (mihomo)'),  tone: 'warn' },
	direct_fastpath: { label: _('Direct NATC Fastpath'),   tone: 'ok' },
	qos_classify:    { label: _('QoS Classify & Remark'),  tone: 'accent' }
};

var PRESETS = [
	{
		id: 'game_rt',
		title: _('Gaming / VoIP RT Q6'),
		desc: _('Match DSCP EF (46) UDP traffic into hardware Q6 Games/Voice queue with EF remark'),
		values: {
			name: 'game_voip_q6',
			action: 'qos_classify',
			q: '6',
			dscp_rmk: '46',
			proto: '17',
			dscp: '46'
		}
	},
	{
		id: 'drop_quic',
		title: _('Drop UDP/443 QUIC'),
		desc: _('Wire-speed 0% CPU drop for UDP/443 to force TCP/HTTP2 + GRO fallback'),
		values: {
			name: 'drop_quic_443',
			action: 'hw_drop',
			proto: '17',
			dport: '443'
		}
	},
	{
		id: 'client_proxy',
		title: _('Steer Client to Proxy'),
		desc: _('Force a specific LAN host CIDR to bypass NATC and enter ARM64 mihomo TPROXY'),
		values: {
			name: 'client_mihomo',
			action: 'proxy_bypass',
			q: '5',
			src: '192.168.1.50/32'
		}
	},
	{
		id: 'direct_exempt',
		title: _('Exempt Host to Direct'),
		desc: _('Exempt a NAS / gaming host from proxy guard and allow direct NATC offload'),
		values: {
			name: 'nas_direct_fp',
			action: 'direct_fastpath',
			src: '192.168.1.100/32'
		}
	}
];

function fmtMatchSummary(r) {
	var tags = [];
	if (r.port && r.port !== 'any')
		tags.push(rui.pill(_('Port ') + (PORT_LABELS[r.port] || ('p' + r.port)), '', { dot: false }));
	if (r.vlan && r.vlan !== 'any')
		tags.push(rui.pill('VLAN ' + r.vlan, 'accent', { dot: false }));
	if (r.et && r.et !== 'any')
		tags.push(rui.pill('ET ' + r.et, '', { dot: false }));
	if (r.proto && r.proto !== 'any')
		tags.push(rui.pill(PROTO_LABELS[r.proto] || ('Proto ' + r.proto), 'accent', { dot: false }));
	if (r.src && r.src !== 'any')
		tags.push(rui.pill(_('Src ') + r.src, '', { dot: false }));
	if (r.dst && r.dst !== 'any')
		tags.push(rui.pill(_('Dst ') + r.dst, '', { dot: false }));
	if (r.sport && r.sport !== 'any')
		tags.push(rui.pill('SP ' + r.sport, '', { dot: false }));
	if (r.dport && r.dport !== 'any')
		tags.push(rui.pill('DP ' + r.dport, '', { dot: false }));
	if (r.dscp && r.dscp !== 'any')
		tags.push(rui.pill('DSCP ' + r.dscp, '', { dot: false }));
	if (r.smac && r.smac !== 'any')
		tags.push(rui.pill('SMAC ' + r.smac, '', { dot: false }));
	if (r.dmac && r.dmac !== 'any')
		tags.push(rui.pill('DMAC ' + r.dmac, '', { dot: false }));
	return E('div', { 'class': 'rnr-row', style: 'gap:4px;flex-wrap:wrap' }, tags.length ? tags : [E('span', {}, ['—'])]);
}

function fmtActionCell(r) {
	var meta = ACTION_META[r.action] || { label: String(r.action || '—'), tone: '' };
	var kids = [rui.pill(meta.label, meta.tone, { dot: false })];
	var rName = String(r.name || '');
	var qEnabled = (r.q_en === true || r.q_en === 1 || r.q_en === '1');
	var showQueue = (r.action === 'qos_classify') ||
		(r.action === 'proxy_bypass' && qEnabled &&
			!rName.startsWith('qos_lim_') && !rName.startsWith('mwan_'));
	if (showQueue) {
		var rawQ = rui.toNum(r.q);
		var qIdx = (rawQ === null || isNaN(rawQ))
			? (r.action === 'qos_classify' ? 6 : 2)
			: Math.max(0, Math.min(7, rawQ));
		kids.push(rui.pill(QOS_LABELS[qIdx], 'accent', { dot: false }));
	}
	if (r.action === 'qos_classify' && r.dscp_rmk != null && r.dscp_rmk >= 0) {
		kids.push(rui.pill(_('DSCP→%d').format(r.dscp_rmk), 'ok', { dot: false }));
	}
	return E('div', { 'class': 'rnr-row', style: 'gap:4px;flex-wrap:wrap' }, kids);
}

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
		var kpiSlot = E('div');
		var rulesSlot = E('div');
		var selftestSlot = E('div');

		var lastRes = null;
		var canWrite = L.hasViewPermission();
		var busy = false;
		var testBusy = false;
		var testOutcome = null;
		var refreshInFlight = null;
		var pollFn = null;

		function flashMsg(text, tone) {
			dom.content(msgSlot, text ? rui.notice(text, tone || '') : '');
		}

		/* Persistent form inputs (built ONCE so 3s live poll never loses focus) */
		var fSlot = E('input', { type: 'number', min: '0', max: '23', placeholder: _('Auto (0–23)'), style: 'width:100%' });
		var fName = E('input', { type: 'text', maxlength: '30', placeholder: _('e.g. game_q6 / block_iot'), style: 'width:100%' });
		var fAction = E('select', { style: 'width:100%' }, [
			E('option', { value: 'qos_classify' }, [_('QoS Classify & DSCP Remark')]),
			E('option', { value: 'hw_drop' }, [_('Wire-Speed HW Drop (0% CPU ACL)')]),
			E('option', { value: 'proxy_bypass' }, [_('Force Proxy Bypass (mihomo TPROXY)')]),
			E('option', { value: 'direct_fastpath' }, [_('Force Direct NATC Fastpath')])
		]);
		var fQueueNoneOpt = E('option', { value: '-1' }, [_('No Queue Override')]);
		var fQueue = E('select', { style: 'width:100%' }, [
			fQueueNoneOpt,
			E('option', { value: '7' }, [_('Q7 · Control / DNS / ICMP (Highest)')]),
			E('option', { value: '6', selected: 'selected' }, [_('Q6 · Games / Voice / ACK')]),
			E('option', { value: '5' }, [_('Q5 · Interactive / Remote')]),
			E('option', { value: '4' }, [_('Q4 · Video / Web Fast')]),
			E('option', { value: '3' }, [_('Q3 · Web Balanced')]),
			E('option', { value: '2' }, [_('Q2 · Default / Normal')]),
			E('option', { value: '1' }, [_('Q1 · Elephant / CDN Bulk')]),
			E('option', { value: '0' }, [_('Q0 · BT / P2P / Scavenger (Lowest)')])
		]);
		var fDscpRmk = E('select', { style: 'width:100%' }, [
			E('option', { value: '-1' }, [_('Keep Original DSCP')]),
			E('option', { value: '48' }, [_('Remark CS6 (48) · Control / DNS')]),
			E('option', { value: '46' }, [_('Remark EF (46) · Games / VoIP')]),
			E('option', { value: '34' }, [_('Remark AF41 (34) · Interactive')]),
			E('option', { value: '26' }, [_('Remark AF31 (26) · Video / Fast')]),
			E('option', { value: '18' }, [_('Remark AF21 (18) · Web Balanced')]),
			E('option', { value: '0' },  [_('Remark BE (0) · Best Effort')]),
			E('option', { value: '10' }, [_('Remark AF11 (10) · CDN Bulk')]),
			E('option', { value: '8' },  [_('Remark CS1 (8) · BT / P2P')])
		]);

		var fPort = E('select', { style: 'width:100%' }, [
			E('option', { value: '' }, [_('Any Ingress Port')]),
			E('option', { value: '6' }, ['pon0 (PON · Port 6)']),
			E('option', { value: '5' }, ['eth0 (2.5G · Port 5)']),
			E('option', { value: '2' }, ['eth1 (1G · Port 2)']),
			E('option', { value: '1' }, ['eth2 (1G · Port 1)']),
			E('option', { value: '0' }, ['eth3 (1G · Port 0)'])
		]);
		var fVlan = E('input', { type: 'number', min: '1', max: '4094', placeholder: _('Any (1–4094)'), style: 'width:100%' });
		var fEt = E('select', { style: 'width:100%' }, [
			E('option', { value: '' }, [_('Any EtherType')]),
			E('option', { value: '0x0800' }, ['IPv4 (0x0800)']),
			E('option', { value: '0x86dd' }, ['IPv6 (0x86dd)']),
			E('option', { value: '0x0806' }, ['ARP (0x0806)'])
		]);
		var fProto = E('select', { style: 'width:100%' }, [
			E('option', { value: '' }, [_('Any Protocol')]),
			E('option', { value: '6' }, ['TCP (6)']),
			E('option', { value: '17' }, ['UDP (17)']),
			E('option', { value: '1' }, ['ICMP (1)']),
			E('option', { value: '58' }, ['ICMPv6 (58)'])
		]);
		var fDscp = E('input', { type: 'number', min: '0', max: '63', placeholder: _('Any (0–63)'), style: 'width:100%' });
		var fSrc = E('input', { type: 'text', placeholder: _('e.g. 192.168.1.0/24'), style: 'width:100%' });
		var fDst = E('input', { type: 'text', placeholder: _('e.g. 198.18.0.0/15'), style: 'width:100%' });
		var fSport = E('input', { type: 'text', placeholder: _('e.g. 53 or 8000/0xfff8'), style: 'width:100%' });
		var fDport = E('input', { type: 'text', placeholder: _('e.g. 443 or 3478'), style: 'width:100%' });
		var fSmac = E('input', { type: 'text', placeholder: _('e.g. aa:bb:cc:dd:ee:ff'), style: 'width:100%' });
		var fDmac = E('input', { type: 'text', placeholder: _('e.g. 01:00:5e:00:00:00/ff:ff:ff:00:00:00'), style: 'width:100%' });

		function syncActionFields() {
			var act = fAction.value;
			fQueueNoneOpt.disabled = (act === 'qos_classify');
			if (act === 'qos_classify' && fQueue.value === '-1')
				fQueue.value = '6';
			fQueue.disabled = (act !== 'qos_classify' && act !== 'proxy_bypass');
			fDscpRmk.disabled = (act !== 'qos_classify');
		}
		fAction.addEventListener('change', syncActionFields);
		syncActionFields();

		function resetForm() {
			fSlot.value = '';
			fName.value = '';
			fAction.value = 'qos_classify';
			fQueue.value = '6';
			fDscpRmk.value = '-1';
			fPort.value = '';
			fVlan.value = '';
			fEt.value = '';
			fProto.value = '';
			fDscp.value = '';
			fSrc.value = '';
			fDst.value = '';
			fSport.value = '';
			fDport.value = '';
			fSmac.value = '';
			fDmac.value = '';
			syncActionFields();
		}

		function applyPreset(p) {
			resetForm();
			var v = p.values || {};
			if (v.name != null) fName.value = v.name;
			if (v.action != null) fAction.value = v.action;
			if (v.q != null) fQueue.value = v.q;
			if (v.dscp_rmk != null) fDscpRmk.value = v.dscp_rmk;
			if (v.port != null) fPort.value = v.port;
			if (v.vlan != null) fVlan.value = v.vlan;
			if (v.et != null) fEt.value = v.et;
			if (v.proto != null) fProto.value = v.proto;
			if (v.dscp != null) fDscp.value = v.dscp;
			if (v.src != null) fSrc.value = v.src;
			if (v.dst != null) fDst.value = v.dst;
			if (v.sport != null) fSport.value = v.sport;
			if (v.dport != null) fDport.value = v.dport;
			if (v.smac != null) fSmac.value = v.smac;
			if (v.dmac != null) fDmac.value = v.dmac;
			syncActionFields();
			flashMsg(_('Preset loaded into rule editor: %s — adjust IP/port if needed and click Add Hardware TCAM Rule.').format(p.title), 'accent');
		}

		function submitRule() {
			if (busy || !canWrite) return;
			var hasMatch = !!(fPort.value || fVlan.value.trim() || fEt.value || fProto.value ||
				fDscp.value.trim() || fSrc.value.trim() || fDst.value.trim() ||
				fSport.value.trim() || fDport.value.trim() || fSmac.value.trim() || fDmac.value.trim());
			if (!hasMatch) {
				flashMsg(_('Please specify at least one match condition (Port, VLAN, CIDR, Protocol, Port, DSCP, or MAC).'), 'warn');
				return;
			}
			var rawSlot = fSlot.value.trim();
			var slotVal = -1;
			if (rawSlot !== '') {
				if (!/^[0-9]+$/.test(rawSlot)) {
					flashMsg(_('Priority slot must be a number between 0 and 23 (slots 24–63 are reserved for Multi-WAN & Smart QoS).'), 'warn');
					return;
				}
				slotVal = parseInt(rawSlot, 10);
				if (isNaN(slotVal) || slotVal < 0 || slotVal > 23) {
					flashMsg(_('Priority slot must be a number between 0 and 23 (slots 24–63 are reserved for Multi-WAN & Smart QoS).'), 'warn');
					return;
				}
			}
			var qVal = -1;
			if (fAction.value === 'qos_classify') {
				var parsedQ = parseInt(fQueue.value, 10);
				qVal = (isNaN(parsedQ) || parsedQ < 0) ? 6 : Math.max(0, Math.min(7, parsedQ));
			} else if (fAction.value === 'proxy_bypass') {
				var parsedPq = parseInt(fQueue.value, 10);
				qVal = (!isNaN(parsedPq) && parsedPq >= 0 && parsedPq <= 7) ? parsedPq : -1;
			}
			var parsedDscp = parseInt(fDscpRmk.value, 10);
			var dscpRmkVal = (fAction.value === 'qos_classify' && !isNaN(parsedDscp)) ? parsedDscp : -1;

			busy = true;
			flashMsg(_('Programming 256-bit ternary entry into BCM68560_B1 TCAM hardware…'), '');
			rui.callSafe(function () {
				return rui.callTcamAddRule(
					slotVal, true, fAction.value, qVal, dscpRmkVal,
					fPort.value, fVlan.value.trim(), fEt.value, fProto.value, fDscp.value.trim(),
					fSrc.value.trim(), fDst.value.trim(), fSport.value.trim(), fDport.value.trim(),
					fSmac.value.trim(), fDmac.value.trim(), fName.value.trim()
				);
			}).then(function (r) {
				busy = false;
				if (r && r.ok) {
					flashMsg(_('TCAM hardware rule programmed at priority slot #%d').format(r.slot != null ? r.slot : 0), 'ok');
					resetForm();
				} else {
					flashMsg((r && (r.error || r.__rpcError)) || _('Failed to program TCAM rule'), 'err');
				}
				return refresh();
			});
		}

		function toggleMaster(nextOn) {
			if (busy || !canWrite) return;
			busy = true;
			rui.callSafe(function () { return rui.callTcamSetEnabled(!!nextOn); }).then(function (r) {
				busy = false;
				flashMsg(
					(r && r.ok)
						? (nextOn ? _('Hardware TCAM ingress classifier enabled') : _('Hardware TCAM ingress classifier paused (0-cycle bypass)'))
						: ((r && (r.error || r.__rpcError)) || _('Failed to toggle TCAM')),
					(r && r.ok) ? 'ok' : 'err'
				);
				return refresh();
			});
		}

		function toggleRule(slot, nextOn) {
			if (busy || !canWrite) return;
			busy = true;
			rui.callSafe(function () { return rui.callTcamToggleRule(slot, !!nextOn); }).then(function (r) {
				busy = false;
				if (!r || !r.ok)
					flashMsg((r && (r.error || r.__rpcError)) || _('Failed to update TCAM rule'), 'err');
				return refresh();
			});
		}

		function deleteRule(slot, name) {
			if (busy || !canWrite) return;
			rui.confirmModal(
				_('Delete TCAM Rule #%d').format(slot),
				_('Remove hardware TCAM rule #%d%s from BCM68560_B1 TCAM banks and UCI config?').format(slot, name ? (' (' + name + ')') : ''),
				{ confirmLabel: _('Delete'), danger: true }
			).then(function (ok) {
				if (!ok || busy) return;
				busy = true;
				rui.callSafe(function () { return rui.callTcamDelRule(slot); }).then(function (r) {
					busy = false;
					flashMsg((r && r.ok) ? _('TCAM rule #%d deleted').format(slot) : _('Delete failed'), (r && r.ok) ? 'ok' : 'err');
					return refresh();
				});
			});
		}

		function flushAll() {
			if (busy || !canWrite) return;
			rui.confirmModal(
				_('Flush Manual TCAM Rules'),
				_('Invalidate manual hardware TCAM entries (#0–#23) and clear saved manual rules? Managed Multi-WAN (#24–#31) and Smart QoS (#32–#63) slots are preserved. If no rules remain, Core 0 enters 3-cycle bypass mode.'),
				{ confirmLabel: _('Flush All'), danger: true }
			).then(function (ok) {
				if (!ok || busy) return;
				busy = true;
				rui.callSafe(rui.callTcamFlush).then(function (r) {
					busy = false;
					flashMsg((r && r.ok) ? _('Manual TCAM hardware rules (#0–#23) flushed; managed QoS and Multi-WAN slots preserved') : _('Flush failed'), (r && r.ok) ? 'ok' : 'err');
					return refresh();
				});
			});
		}

		function clearHits() {
			if (busy || !canWrite) return;
			busy = true;
			rui.callSafe(rui.callTcamClearHits).then(function (r) {
				busy = false;
				if (r && r.ok) flashMsg(_('Per-rule Core 0 TCAM hit counters reset'), 'ok');
				return refresh();
			});
		}

		function runSelftest() {
			if (testBusy || !canWrite) return;
			testBusy = true;
			if (lastRes) renderSelftest(lastRes);
			rui.callSafe(rui.callTcamSelftest).then(function (r) {
				testBusy = false;
				if (r && r.passed) {
					testOutcome = { label: _('PASS'), tone: 'ok', detail: r.output || 'PASS' };
					flashMsg(_('Hardware TCAM 256-bit ternary & 16B Context RAM self-test passed'), 'ok');
				} else {
					testOutcome = { label: _('FAIL'), tone: 'err', detail: (r && (r.output || r.__rpcError)) || 'FAIL' };
					flashMsg(_('Hardware TCAM self-test failed'), 'err');
				}
				if (lastRes) renderSelftest(lastRes);
			});
		}

		function field(label, inputEl) {
			return E('div', { 'class': 'rnr-stack', style: 'gap:4px;min-width:0' }, [
				E('label', { style: 'font-size:11.5px;color:var(--rnr-text-2);font-weight:500' }, [label]),
				inputEl
			]);
		}

		var presetsCard = rui.card(_('Quick Classification Presets'), [
			E('div', { 'class': 'rnr-grid rnr-grid-4', style: 'gap:10px' }, PRESETS.map(function (p) {
				return E('div', { 'class': 'rnr-feat-card' }, [
					E('div', { 'class': 'rnr-between', style: 'gap:6px' }, [
						E('span', { style: 'font-size:12.5px;font-weight:600;color:var(--rnr-text)' }, [p.title]),
						rui.button(_('Use'), { small: true, disabled: !canWrite, onClick: function () { applyPreset(p); } })
					]),
					E('div', { style: 'font-size:11px;color:var(--rnr-text-3);line-height:1.4' }, [p.desc])
				]);
			}))
		], {
			compact: true,
			icon: 'zap',
			subtitle: _('Click Use to pre-fill common home-gateway 2.5G rules into the editor below')
		});

		var editorCard = rui.card(_('Add Hardware TCAM Rule (256-Bit Single-Cycle Key)'), [
			E('div', { 'class': 'rnr-grid rnr-grid-4', style: 'gap:10px' }, [
				field(_('Priority Slot (0 = Highest)'), fSlot),
				field(_('Rule Name'), fName),
				field(_('Hardware Action'), fAction),
				field(_('Core 1 Hardware QoS Queue'), fQueue)
			]),
			E('div', { 'class': 'rnr-grid rnr-grid-4', style: 'gap:10px' }, [
				field(_('IPv4 DSCP Remark'), fDscpRmk),
				field(_('Ingress Port'), fPort),
				field(_('802.1Q VLAN ID'), fVlan),
				field(_('EtherType'), fEt)
			]),
			E('div', { 'class': 'rnr-grid rnr-grid-4', style: 'gap:10px' }, [
				field(_('L4 Protocol'), fProto),
				field(_('Source IPv4 / CIDR'), fSrc),
				field(_('Destination IPv4 / CIDR'), fDst),
				field(_('Match DSCP (0–63)'), fDscp)
			]),
			E('div', { 'class': 'rnr-grid rnr-grid-4', style: 'gap:10px' }, [
				field(_('Source Port (or port/mask)'), fSport),
				field(_('Destination Port (or port/mask)'), fDport),
				field(_('Source MAC (or MAC/mask)'), fSmac),
				field(_('Destination MAC (or MAC/mask)'), fDmac)
			]),
			E('div', { 'class': 'rnr-between', style: 'flex-wrap:wrap;gap:10px;padding-top:4px' }, [
				E('span', { style: 'font-size:11.5px;color:var(--rnr-text-3)' }, [
					_('All fields are combined with AND; blank fields are hardware ternary wildcards (Don\'t Care). Lower slot index wins first.')
				]),
				E('div', { 'class': 'rnr-row', style: 'gap:8px' }, [
					rui.button(_('Reset Form'), { small: true, disabled: !canWrite, onClick: resetForm }),
					rui.button(_('Add Hardware TCAM Rule'), { small: true, kind: 'primary', icon: 'check', disabled: !canWrite, onClick: submitRule })
				])
			])
		], {
			compact: true,
			icon: 'sliders',
			subtitle: _('Packs Port + VLAN + EtherType + IPv4 CIDR + Proto + DSCP + L4 Ports + SMAC/DMAC into one 32-byte TCAM lookup')
		});

		var hdrPillArmed = rui.pill(_('Offline'), 'warn');
		var hdrPillBanks = rui.pill(_('0/8 HW Banks'), '');
		var masterSwitch = rui.toggleSwitch(false, toggleMaster, { disabled: true, label: _('TCAM Engine') });
		var clearHitsBtn = rui.button(_('Clear Hits'), { small: true, disabled: true, onClick: clearHits });
		var flushAllBtn = rui.button(_('Flush All'), { small: true, kind: 'danger', icon: 'trash', disabled: true, onClick: flushAll });
		dom.content(headerSlot, rui.header(_('Hardware Classifier (TCAM)'), {
			icon: 'shield',
			subtitle: _('BCM68560_B1 512 × 256-bit On-Chip Ternary Classifier (0x82e00000) · Shared BBUS Accelerator (0 Extra Runner Cores)'),
			badges: [hdrPillArmed, hdrPillBanks, rui.pill('0x82e00000 · Op 0x44', '', { dot: false })],
			actions: [
				E('div', { 'class': 'rnr-row', style: 'gap:8px;padding:0 6px' }, [
					E('span', { style: 'font-size:12px;color:var(--rnr-text-2)' }, [_('TCAM Engine')]),
					masterSwitch
				]),
				clearHitsBtn,
				flushAllBtn,
				rui.button(_('Refresh'), { small: true, icon: 'refresh', onClick: refresh })
			]
		}));

		function renderHeader(res) {
			var ready = !!(res && res.ready);
			var en = !!(res && res.enabled);
			var active = (res && res.active) || 0;
			var bankMask = rui.toNum(res && res.bank_en);
			var banks = bankMask !== null ? rui.popcount8(bankMask) : 0;
			var armed = ready && en && active > 0;
			var dis = !canWrite || !ready || busy;

			rui.updatePill(hdrPillArmed, armed ? _('Active (%d Rules)').format(active) : (ready ? _('Bypass (0 ns)') : _('Offline')),
				armed ? 'ok' : (ready ? 'accent' : 'warn'));
			rui.updatePill(hdrPillBanks, _('%d/8 HW Banks').format(banks), banks === 8 ? 'ok' : '');
			rui.updateToggleSwitch(masterSwitch, en, dis);
			clearHitsBtn.disabled = dis;
			flushAllBtn.disabled = dis;
		}

		function renderKpis(res) {
			var active = (res && res.active) || 0;
			var cap = (res && res.capacity) || 512;
			var userSlots = (res && res.user_slots) || 64;
			var srch256 = (res && res.srch256) || 0;
			var hit256 = (res && res.hit256) || 0;
			var hitRate = srch256 > 0 ? ((hit256 / srch256) * 100).toFixed(1) + '%' : '—';
			var fpDrop = (res && res.fp_drop) || 0;
			var fpBypass = (res && res.fp_bypass) || 0;
			var fpDirect = (res && res.fp_direct) || 0;
			var fpQos = (res && res.fp_qos) || 0;

			dom.content(kpiSlot, rui.kpiGrid([
				rui.kpiCard({
					label: _('Active TCAM Rules'),
					value: rui.fmtNum(active),
					unit: '/ ' + userSlots,
					icon: 'shield',
					sub: _('Silicon Capacity %s × 256-bit · bank_en=%s').format(rui.fmtNum(cap), (res && res.bank_en) || '0xff')
				}),
				rui.kpiCard({
					label: _('HW 256b TCAM Hits'),
					value: rui.fmtNum(hit256),
					icon: 'activity',
					sub: _('HW Searches %s · Hit Rate %s').format(rui.fmtNum(srch256), hitRate)
				}),
				rui.kpiCard({
					label: _('ACL Drop / Proxy Steer'),
					value: rui.fmtNum(fpDrop + fpBypass),
					icon: 'alert',
					sub: _('HW Drop %s · Proxy Bypass %s').format(rui.fmtNum(fpDrop), rui.fmtNum(fpBypass))
				}),
				rui.kpiCard({
					label: _('Direct / QoS Classified'),
					value: rui.fmtNum(fpDirect + fpQos),
					icon: 'sliders',
					sub: _('Direct %s · QoS Classify %s').format(rui.fmtNum(fpDirect), rui.fmtNum(fpQos))
				})
			], 4));
		}

		function renderRules(res) {
			var rules = (res && Array.isArray(res.rules)) ? res.rules : [];
			var rows = rules.map(function (r) {
				var rName = String(r.name || '');
				var slotNum = Number(r.slot);
				var isQosManaged = rName.startsWith('qos_') || (slotNum >= 32 && slotNum <= 63);
				var isMwanManaged = !isQosManaged && (rName.startsWith('mwan_') || (slotNum >= 24 && slotNum <= 31));
				var isManaged = isQosManaged || isMwanManaged;
				var nameKids = [E('span', { style: 'font-weight:500;color:var(--rnr-text)' }, [r.name || _('Rule #%d').format(r.slot)])];
				if (isQosManaged)
					nameKids.push(rui.pill(_('QoS Managed'), 'accent', { dot: false }));
				else if (isMwanManaged)
					nameKids.push(rui.pill(_('Multi-WAN'), 'ok', { dot: false }));
				var ctrlCell;
				if (isManaged) {
					ctrlCell = rui.pill(_('Managed'), '', { dot: false, icon: 'lock', title: _('Slots #24–#63 are managed automatically by Multi-WAN & Smart QoS') });
				} else {
					var sw = rui.toggleSwitch(!!r.enabled, function (nextOn) {
						toggleRule(r.slot, nextOn);
					}, { disabled: !canWrite || busy });
					var delBtn = rui.button(_('Delete'), {
						small: true,
						kind: 'danger',
						disabled: !canWrite || busy,
						onClick: function () { deleteRule(r.slot, r.name); }
					});
					ctrlCell = E('div', { 'class': 'rnr-row', style: 'gap:8px;flex-wrap:nowrap' }, [sw, delBtn]);
				}
				return [
					E('span', { 'class': 'rnr-mono', style: 'font-weight:600' }, ['#' + r.slot]),
					E('div', { 'class': 'rnr-row', style: 'gap:6px;flex-wrap:wrap' }, nameKids),
					fmtMatchSummary(r),
					fmtActionCell(r),
					E('span', { 'class': 'rnr-num rnr-mono', style: 'font-weight:600' }, [rui.fmtNum(r.hits || 0)]),
					ctrlCell
				];
			});

			dom.content(rulesSlot, rui.card(_('Active Hardware TCAM Rules'), [
				rui.table([
					{ label: _('Slot'), mono: true },
					{ label: _('Rule Name') },
					{ label: _('256-Bit Match Criteria') },
					{ label: _('Hardware Action') },
					{ label: _('HW Hits'), numeric: true },
					{ label: _('Control') }
				], rows, {
					emptyText: _('No TCAM rules configured — Core 0 is running in 3-cycle bypass mode (0 ns lookup overhead). Add a rule above or pick a preset.')
				})
			], {
				compact: true,
				icon: 'layers',
				badge: rui.pill(_('%d Rules').format(rules.length), rules.length > 0 ? 'accent' : ''),
				subtitle: _('Priority-ordered hardware ternary rules (slot #0 highest priority); rules persist in /etc/config/bcm6856_rnr')
			}));
		}

		function renderSelftest(res) {
			var ready = !!(res && res.ready);
			var badge, detail;
			if (testBusy) {
				badge = rui.pill(_('Running'), 'warn');
				detail = _('Verifying reserved slot #509 ternary CIDR write, CPU indirect COMPARE, 16B Context RAM readback & invalidate…');
			} else if (testOutcome) {
				badge = rui.pill(testOutcome.label, testOutcome.tone);
				detail = testOutcome.detail;
			} else {
				badge = rui.pill(_('Not Run'), '');
				detail = _('Non-destructive silicon self-test on reserved slot #509 (does not disturb active user rules #0–#63).');
			}

			dom.content(selftestSlot, rui.card(_('Hardware TCAM Silicon Verification'), [
				E('div', {
					'class': 'rnr-between',
					style: 'flex-wrap:wrap;gap:10px;padding:10px 12px;border-radius:8px;background:var(--rnr-elevated)'
				}, [
					E('div', { style: 'min-width:0;flex:1 1 260px;display:flex;flex-direction:column;gap:4px' }, [
						E('div', { 'class': 'rnr-row', style: 'gap:8px;flex-wrap:wrap' }, [
							E('span', { style: 'font-size:12.5px;font-weight:600;color:var(--rnr-text)' }, [_('TCAM 256-Bit Ternary & Context RAM Self-Test')]),
							badge
						]),
						E('span', { 'class': 'rnr-mono', style: 'font-size:11.5px;color:var(--rnr-text-2);overflow-wrap:anywhere' }, [detail])
					]),
					rui.button(testBusy ? _('Running…') : _('Run TCAM HW Self-Test'), {
						small: true,
						icon: 'activity',
						disabled: !canWrite || !ready || testBusy,
						onClick: runSelftest
					})
				])
			], {
				compact: true,
				icon: 'activity',
				subtitle: _('Verifies real 0x82e00000 ternary bit-masking, priority index encoding, and 128-bit Context RAM')
			}));
		}

		function apply(res) {
			if (!res || res.__rpcError) {
				dom.content(alertSlot, rui.notice(
					_('Unable to query luci.bcm6856-rnr TCAM backend') + (res && res.__rpcError ? (': ' + res.__rpcError) : ''),
					'err'
				));
				return;
			}
			lastRes = res;
			if (!res.ready) {
				dom.content(alertSlot, rui.notice(_('Hardware TCAM driver is not initialized (bcm6856_natc module missing or TCAM MMIO unavailable).'), 'warn'));
			} else {
				dom.content(alertSlot, '');
			}
			renderHeader(res);
			renderKpis(res);
			renderRules(res);
			renderSelftest(res);
		}

		function refresh() {
			if (refreshInFlight) return refreshInFlight;
			refreshInFlight = rui.callSafe(rui.callTcamStatus).then(function (res) {
				if (res && !res.__rpcError) rui.cacheSetThrottled(CACHE_KEY, res, 15000);
				apply(res);
			}).finally(function () {
				refreshInFlight = null;
			});
			return refreshInFlight;
		}

		var pageRoot = E('div', { 'class': 'bcm-rnr-page' }, [
			headerSlot,
			alertSlot,
			msgSlot,
			kpiSlot,
			presetsCard,
			editorCard,
			rulesSlot,
			selftestSlot
		]);

		renderHeader({});
		var cached = rui.cacheGet(CACHE_KEY, 300000);
		if (cached) { try { apply(cached); } catch (e) {} }
		refresh();

		function onVisChange() {
			if (!document.hidden && pollFn)
				refresh();
		}

		function stopPoll() {
			if (pollFn) {
				try { poll.remove(pollFn); } catch (e) {}
				pollFn = null;
			}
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

		return pageRoot;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
