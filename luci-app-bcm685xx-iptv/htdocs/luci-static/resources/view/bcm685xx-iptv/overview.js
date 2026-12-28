// SPDX-License-Identifier: GPL-2.0-or-later
//
// Broadcom BCM685xx IPTV — Overview & Topology.
// Live poll.add updates only telemetry containers so unsaved form edits stay intact.
// Interactive topologyFlow updates immediately on every mode/VLAN/toggle edit.

'use strict';
'require view';
'require dom';
'require poll';
'require rpc';
'require ui as luciUi';
'require bcm685xx-ui.ui as ui';

var callOverview = rpc.declare({
	object: 'luci.bcm685xx-iptv',
	method: 'overview',
	params: []
});

var callSetIgmp = rpc.declare({
	object: 'luci.bcm685xx-iptv',
	method: 'setIgmpSnooping',
	params: ['bridge', 'enabled']
});

var callSetFusionConfig = rpc.declare({
	object: 'luci.bcm685xx-iptv',
	method: 'setFusionConfig',
	params: [
		'enabled', 'mode',
		'service_vlan', 'mcast_vlan', 'service_port', 'mcast_port',
		'iface', 'mcast_iface', 'ip4table',
		'sync_opt121_main', 'anti_mac_flap', 'static_fdb_mac',
		'omcproxy_enabled', 'igmpproxy_enabled',
		'dhcp_opt60', 'dhcp_opt61', 'dhcp_opt121', 'dhcp_opt249'
	]
});

var MODE_CARDS = [
	{ id: 'off', title: _('Off'), desc: _('Disable IPTV routing, bridge guard, and proxy services.') },
	{ id: 'routed', title: _('Routed'), desc: _('L3 DHCP Option 121/249 into isolated table with unicast proxy.') },
	{ id: 'bridge', title: _('Bridge'), desc: _('L2 passthrough with Error-1302 anti-MAC-flap port isolation.') },
	{ id: 'single_wire', title: _('Single-Wire'), desc: _('Hybrid L2 multicast and L3 service over a single trunk.') }
];

var ISP_PRESETS = [
	{
		id: 'ct_single',
		label: _('Telecom VLAN 43'),
		apply: { mode: 'routed', service_vlan: '43', mcast_vlan: '', dhcp_opt60: '', dhcp_opt121: true, dhcp_opt249: true, omcproxy_enabled: false, igmpproxy_enabled: false, ip4table: 108 }
	},
	{
		id: 'ct_dual',
		label: _('Telecom Dual 45+51'),
		apply: { mode: 'routed', service_vlan: '45', mcast_vlan: '51', dhcp_opt60: 'CTCIPTV', dhcp_opt121: true, dhcp_opt249: true, omcproxy_enabled: true, igmpproxy_enabled: false, ip4table: 108 }
	},
	{
		id: 'cu_dual',
		label: _('Unicom Dual 3964+4000'),
		apply: { mode: 'single_wire', service_vlan: '3964', mcast_vlan: '4000', dhcp_opt60: 'CUIPTV', dhcp_opt121: true, dhcp_opt249: true, omcproxy_enabled: true, igmpproxy_enabled: false, ip4table: 108 }
	},
	{
		id: 'cm_single',
		label: _('Mobile VLAN 42'),
		apply: { mode: 'routed', service_vlan: '42', mcast_vlan: '', dhcp_opt60: '', dhcp_opt121: true, dhcp_opt249: true, omcproxy_enabled: false, igmpproxy_enabled: false, ip4table: 108 }
	}
];

var ENGINE_LIST = [
	{ name: 'bcm685xx-iptv-msd', role: _('Unicast proxy (built-in)') },
	{ name: 'rtp2httpd', role: _('Unicast proxy (FCC/RTSP)') },
	{ name: 'msd_lite', role: _('Unicast proxy (UDP relay)') },
	{ name: 'udpxy', role: _('Unicast proxy (legacy)') },
	{ name: 'omcproxy', role: _('IGMP/MLD proxy') },
	{ name: 'igmpproxy', role: _('IGMPv2/v3 proxy') },
	{ name: 'bcm685xx-iptv-m2u-joiner', role: _('IGMP group keeper') }
];

function callSafe(fn) {
	return Promise.resolve().then(fn).then(null, function(err) {
		return { __rpcError: (err && err.message) ? err.message : '' };
	});
}

function boxErrorText(box) {
	if (box && box.__rpcError)
		return _('RPC request failed') + (box.__rpcError ? ': ' + box.__rpcError : '');
	if (box && box.error)
		return box.error;
	return _('no data');
}

function modeTitle(id) {
	for (var i = 0; i < MODE_CARDS.length; i++) {
		if (MODE_CARDS[i].id === id) return MODE_CARDS[i].title;
	}
	return _('Off');
}

function navLink(label, route, iconName) {
	var kids = [];
	if (iconName) kids.push(ui.icon(iconName, 14));
	kids.push(document.createTextNode(label));
	return E('a', {
		'class': 'bcm-btn bcm-btn-sm',
		href: L.url.apply(L, route.split('/'))
	}, kids);
}

function fmtSpeed(mbps) {
	if (!mbps || mbps <= 0) return 'UP';
	if (mbps >= 10000) return '10G';
	if (mbps >= 2500) return '2.5G';
	if (mbps >= 1000) return '1G';
	return mbps + 'M';
}

function detectUplinkDev(data) {
	var ifaces = (data && data.interfaces) || {};
	if (Array.isArray(ifaces.pon) && ifaces.pon.length > 0 && ifaces.pon[0].name)
		return ifaces.pon[0].name;
	if (ifaces.default_uplink)
		return ifaces.default_uplink;
	return 'eth0';
}

function findIfaceInfo(data, name) {
	var ifaces = (data && data.interfaces) || {};
	var lists = [ifaces.pon, ifaces.wan_candidates, ifaces.lan_ports, ifaces.all];
	for (var i = 0; i < lists.length; i++) {
		var arr = lists[i];
		if (!Array.isArray(arr)) continue;
		for (var j = 0; j < arr.length; j++) {
			if (arr[j] && arr[j].name === name)
				return arr[j];
		}
	}
	return null;
}

var IPTV_OV_CACHE_KEY = 'bcm_iptv_ov_v1';

function createSyncSwitch(initialOn, onToggle, label, disabled) {
	var isOn = !!initialOn;
	var isDis = !!disabled;
	var labelSpan = E('span', {}, [String(label || '')]);
	var btn = E('button', {
		type: 'button',
		role: 'switch',
		'aria-checked': isOn ? 'true' : 'false',
		disabled: isDis ? 'disabled' : null,
		'class': 'bcm-switch' + (isOn ? ' is-on' : '') + (isDis ? ' is-disabled' : ''),
		style: 'border:0;background:transparent;padding:0;font-family:inherit;color:var(--bcm-text);font-size:13px;'
	}, [
		E('span', { 'class': 'bcm-switch-track' }, [
			E('span', { 'class': 'bcm-switch-thumb' })
		]),
		labelSpan
	]);
	function sync(nextOn, nextDis, nextLabel) {
		isOn = !!nextOn;
		isDis = !!nextDis;
		btn.setAttribute('aria-checked', isOn ? 'true' : 'false');
		btn.classList.toggle('is-on', isOn);
		btn.classList.toggle('is-disabled', isDis);
		btn.disabled = isDis;
		if (nextLabel !== undefined)
			labelSpan.textContent = String(nextLabel);
	}
	btn.addEventListener('click', function() {
		if (isDis) return;
		var next = !isOn;
		sync(next, isDis);
		if (onToggle) onToggle(next, btn, sync);
	});
	return { el: btn, sync: sync };
}

return view.extend({
	load: function() {
		ui.loadCss();
		var cached = ui.cacheGet(IPTV_OV_CACHE_KEY, 300000);
		if (cached && !cached.__rpcError)
			return Promise.resolve({ data: cached, fromCache: true });
		return callSafe(callOverview).then(function(res) {
			if (res && !res.__rpcError)
				ui.cacheSet(IPTV_OV_CACHE_KEY, res);
			return { data: res, fromCache: false };
		});
	},

	render: function(loaded) {
		var fromCache = !!(loaded && loaded.fromCache);
		var initial = (loaded && loaded.data !== undefined) ? loaded.data : loaded;
		var lastData = (initial && !initial.__rpcError) ? initial : null;
		var formLoaded = false;
		var dirty = false;
		var saving = false;
		var lastConfigSig = '';
		var lastPreset = '';
		var pending = null;
		var disposed = false;
		var mounted = false;
		var lastUpdated = lastData ? new Date() : null;
		var root = null;

		var draft = {
			enabled: false,
			mode: 'off',
			iface: 'iptv',
			mcast_iface: 'iptv_mcast',
			service_vlan: '',
			mcast_vlan: '',
			service_port: '',
			mcast_port: '',
			ip4table: 108,
			sync_opt121_main: true,
			anti_mac_flap: true,
			static_fdb_mac: '',
			omcproxy_enabled: false,
			igmpproxy_enabled: false,
			dhcp_opt60: '',
			dhcp_opt61: '',
			dhcp_opt121: true,
			dhcp_opt249: true
		};

		var headerHost = E('div', {});
		var alertHost = E('div', {});
		var kpiHost = E('div', {});
		var topoHost = E('div', {});
		var ifacesHost = E('div', {});
		var enableSwitchHost = E('div', {});
		var modeGridHost = E('div', {});
		var presetHost = E('div', {});
		var togglesHost = E('div', {});
		var guardHost = E('div', {});
		var engineHost = E('div', {});
		var dhcpHost = E('div', {});
		var bridgesHost = E('div', {});
		var bridgesMsg = E('span', { 'class': 'bcm-row' });
		var formMsg = E('span', { 'class': 'bcm-row' });
		var updatedBadge = E('span', { 'class': 'bcm-pill bcm-num' }, [_('Waiting', 'bcm685xx-iptv')]);
		var headerBadgesHost = E('span', { 'class': 'bcm-row', style: 'gap:6px;flex-wrap:wrap' });
		var lastHeaderBadgeSig = null;
		var headerMounted = false;
		var lastBridgeSig = null;
		var bridgeRowRefs = {};
		var topoDebounceTimer = null;

		var refreshBtn = ui.button(_('Refresh'), { icon: 'refresh', small: true });
		var saveBtn = ui.button(_('Save and apply'), { kind: 'primary', icon: 'check', disabled: !L.hasViewPermission() || fromCache });

		function syncSaveBtn() {
			saveBtn.disabled = !L.hasViewPermission() || saving || !formLoaded;
		}

		var initUplink = detectUplinkDev(lastData);
		var inIface = E('input', { type: 'text', placeholder: 'iptv' });
		var inMcastIface = E('input', { type: 'text', placeholder: 'iptv_mcast' });
		var inSvcVlan = E('input', { type: 'text', 'class': 'bcm-num', placeholder: '43' });
		var inMcastVlan = E('input', { type: 'text', 'class': 'bcm-num', placeholder: '51' });
		var inSvcPort = E('input', { type: 'text', 'class': 'bcm-mono', placeholder: initUplink + '.43' });
		var inMcastPort = E('input', { type: 'text', 'class': 'bcm-mono', placeholder: initUplink + '.51' });
		var inTable = E('input', { type: 'number', min: '1', max: '252', value: '108' });
		var inStaticFdb = E('input', { type: 'text', 'class': 'bcm-mono', placeholder: 'aa:bb:cc:dd:ee:ff' });
		var inOpt60 = E('input', { type: 'text', placeholder: 'CTCIPTV' });
		var inOpt61 = E('input', { type: 'text', placeholder: _('Optional client ID') });

		function syncInputsFromDraft() {
			inIface.value = draft.iface || 'iptv';
			inMcastIface.value = draft.mcast_iface || 'iptv_mcast';
			inSvcVlan.value = draft.service_vlan || '';
			inMcastVlan.value = draft.mcast_vlan || '';
			inSvcPort.value = draft.service_port || '';
			inMcastPort.value = draft.mcast_port || '';
			inTable.value = String(draft.ip4table != null ? draft.ip4table : 108);
			inStaticFdb.value = draft.static_fdb_mac || '';
			inOpt60.value = draft.dhcp_opt60 || '';
			inOpt61.value = draft.dhcp_opt61 || '';
		}

		function readInputsIntoDraft() {
			draft.iface = inIface.value.trim() || 'iptv';
			draft.mcast_iface = inMcastIface.value.trim();
			draft.service_vlan = inSvcVlan.value.trim();
			draft.mcast_vlan = inMcastVlan.value.trim();
			draft.service_port = inSvcPort.value.trim();
			draft.mcast_port = inMcastPort.value.trim();
			var t = parseInt(inTable.value, 10);
			draft.ip4table = isNaN(t) ? 108 : t;
			draft.static_fdb_mac = inStaticFdb.value.trim();
			draft.dhcp_opt60 = inOpt60.value.trim();
			draft.dhcp_opt61 = inOpt61.value.trim();
		}

		function renderHeader() {
			var msd = (lastData && lastData.msd) || {};
			var g = msd.global || {};
			var mc = msd.config || {};
			var mode = g.mode || 'off';
			updatedBadge.textContent = lastUpdated
				? _('Updated %s · 5s refresh').format(lastUpdated.toLocaleTimeString())
				: _('Awaiting initial read');

			var badgeSig = mode + '|' + (mc.enabled ? (mc.engine || 'bcm685xx-iptv-msd') : 'off');
			if (lastHeaderBadgeSig !== badgeSig) {
				lastHeaderBadgeSig = badgeSig;
				dom.content(headerBadgesHost, [
					ui.pill(_('Mode') + ': ' + modeTitle(mode), mode === 'off' ? '' : 'accent'),
					ui.pill(mc.enabled ? (mc.engine || 'bcm685xx-iptv-msd') : _('Proxy off'), mc.enabled ? 'ok' : '')
				]);
			}

			if (!headerMounted) {
				headerMounted = true;
				dom.content(headerHost, [ui.header(_('IPTV'), {
					icon: 'tv',
					subtitle: _('Broadcom BCM685xx VLAN topology, DHCP Option 60/61/121/249, Error-1302 bridge guard, and IGMP snooping.'),
					badges: [headerBadgesHost],
					actions: [updatedBadge, refreshBtn]
				})]);
			}
		}

		function renderKpis() {
			var msd = (lastData && lastData.msd) || {};
			var g = msd.global || {};
			var mc = msd.config || {};
			var rt = msd.runtime || null;
			var m2 = msd.m2u || {};
			var lease = msd.lease || {};
			var opt121 = msd.opt121 || [];
			var engs = (lastData && lastData.engines) || {};
			var runner = (lastData && lastData.runner) || {};
			var m2uHw = runner.m2u_hw || {};
			var core6 = runner.core6 || null;
			var activeEng = mc.engine || 'bcm685xx-iptv-msd';
			var engRunning = !!(engs[activeEng] && engs[activeEng].running);
			var joinRunning = !!(engs['bcm685xx-iptv-m2u-joiner'] && engs['bcm685xx-iptv-m2u-joiner'].running);
			var core6On = !!(core6 && core6.online && core6.role === 'm2u_tunnel');
			var mode = g.mode || 'off';

			dom.content(kpiHost, [ui.kpiGrid([
				ui.kpiCard({
					label: _('Operating Mode'),
					value: modeTitle(mode),
					badge: ui.pill(g.enabled ? _('Enabled') : _('Off'), g.enabled ? 'ok' : ''),
					icon: 'layers',
					sub: g.service_vlan ? ('VLAN ' + g.service_vlan + (g.mcast_vlan ? (' + ' + g.mcast_vlan) : '')) : _('No VLAN assigned')
				}),
				ui.kpiCard({
					label: _('HTTP Unicast Proxy'),
					value: engRunning ? ui.fmtKbps(rt ? (Number(rt.total_kbps) || 0) : 0) : (':' + (mc.port || 4088)),
					badge: ui.pill(engRunning ? _('Running') : (mc.enabled ? _('Configured') : _('Off')), engRunning ? 'ok' : (mc.enabled ? 'warn' : '')),
					icon: 'globe',
					sub: (rt && engRunning)
						? (_('%d ch · %d clients').format(rt.active_channels || 0, rt.active_clients || 0))
						: activeEng
				}),
				ui.kpiCard({
					label: _('Runner Core 6 M2U'),
					value: core6On
						? (ui.fmtNum(m2uHw.m2u_replicas || 0) + ' ' + _('replicas'))
						: (joinRunning ? _('%d groups').format((m2.groups && m2.groups.length) || 0) : _('Idle')),
					badge: ui.pill(core6On ? _('m2u_tunnel') : (joinRunning ? _('Joiner') : _('Idle')), core6On ? 'ok' : (joinRunning ? 'accent' : '')),
					icon: 'cpu',
					sub: core6On
						? (_('Mcast %s · IGMP %s').format(ui.fmtNum(m2uHw.mcast_v4 || 0), ui.fmtNum(m2uHw.igmp || 0)))
						: _('BCM6856 Core 6 offload & group keeper')
				}),
				ui.kpiCard({
					label: _('DHCP Lease & Routes'),
					value: lease.ip || _('No lease'),
					badge: ui.pill(opt121.length + ' ' + _('routes'), opt121.length ? 'accent' : '', { dot: false }),
					icon: 'network',
					sub: _('Table %s').format(String(lease.table || draft.ip4table || 108))
				})
			], 4)]);
		}

		function renderTopology() {
			var active = draft.enabled && draft.mode !== 'off';
			var pon = (lastData && lastData.pon) || {};
			var uplinkDev = detectUplinkDev(lastData);
			var isPonUplink = /^pon[0-9]+$/.test(uplinkDev);
			var uplinkIf = findIfaceInfo(lastData, uplinkDev);
			inSvcPort.placeholder = uplinkDev + '.43';
			inMcastPort.placeholder = uplinkDev + '.51';
			var svcTag = draft.service_vlan ? (uplinkDev + '.' + draft.service_vlan) : (draft.service_port || uplinkDev);
			var mcastTag = draft.mcast_vlan ? (uplinkDev + '.' + draft.mcast_vlan) : (draft.mcast_port || '');
			var vlanVal = mcastTag ? (svcTag + ' + ' + mcastTag) : svcTag;
			var vlanSub = draft.mode === 'routed'
				? (_('L3 Table %s').format(String(draft.ip4table || 108)) + (draft.dhcp_opt60 ? (' · Opt60') : ''))
				: draft.mode === 'bridge'
					? _('L2 Transparent Passthrough')
					: draft.mode === 'single_wire'
						? _('Hybrid L2 + L3 Trunk')
						: _('Idle');

			var igmpProxyName = draft.omcproxy_enabled ? 'omcproxy' : (draft.igmpproxy_enabled ? 'igmpproxy' : '');
			var midTitle = igmpProxyName ? (_('Bridge Guard & %s').format(igmpProxyName)) : _('Bridge Guard');
			var midVal = (draft.anti_mac_flap ? _('Error-1302 On') : _('Guard Off')) +
				(igmpProxyName ? (' · ' + igmpProxyName) : '');
			var midSub = draft.static_fdb_mac
				? (_('Pinned FDB: %s').format(draft.static_fdb_mac))
				: (draft.service_port || draft.mcast_port
					? [draft.service_port, draft.mcast_port].filter(Boolean).join(' / ')
					: _('Port isolation ready'));

			var msdCfg = (lastData && lastData.msd && lastData.msd.config) || {};
			var lanVal = msdCfg.enabled
				? ((msdCfg.engine || 'bcm685xx-iptv-msd') + ':' + (msdCfg.port || 4088))
				: (draft.mode === 'bridge' ? _('Dedicated STB') : _('LAN / Proxy Off'));
			var lanSub = (draft.dhcp_opt121 || draft.dhcp_opt249)
				? (draft.sync_opt121_main ? _('Opt121/249 · Synced to main') : _('Opt121/249 · Isolated'))
				: _('Standard routing');

			var uplinkSub = active
				? (isPonUplink
					? (pon.available ? (_('ONU %s · %s').format(pon.onu_state || 'O1', pon.active_mode || 'pon')) : _('Optical ingress active'))
					: (uplinkIf
						? (uplinkIf.carrier ? (_('2.5G HSGMII · %s').format(fmtSpeed(uplinkIf.speed_mbps))) : _('Link down'))
						: _('Ethernet uplink active')))
				: _('Pipeline disabled');
			var uplinkTone = active
				? ((isPonUplink && pon.available && !pon.link_up) || (!isPonUplink && uplinkIf && !uplinkIf.carrier) ? 'warn' : 'ok')
				: '';

			dom.content(topoHost, [
				ui.topologyFlow([
					{
						title: isPonUplink ? _('PON Uplink') : _('WAN Uplink'),
						value: uplinkDev,
						sub: uplinkSub,
						active: active,
						tone: uplinkTone
					},
					{
						title: mcastTag ? _('Service & Mcast VLAN') : _('Service VLAN'),
						value: vlanVal,
						sub: vlanSub,
						active: active,
						tone: active ? 'accent' : ''
					},
					{
						title: midTitle,
						value: midVal,
						sub: midSub,
						active: active && (draft.anti_mac_flap || !!igmpProxyName),
						tone: active && draft.anti_mac_flap ? 'ok' : (active && igmpProxyName ? 'accent' : '')
					},
					{
						title: _('LAN / Unicast Proxy'),
						value: lanVal,
						sub: lanSub,
						active: active && (msdCfg.enabled || draft.mode === 'bridge'),
						tone: active && msdCfg.enabled ? 'ok' : ''
					}
				])
			]);
		}

		function renderIfaces() {
			var ifaces = (lastData && lastData.interfaces) || {};
			var list = [];
			(ifaces.pon || []).forEach(function(p) {
				list.push({ name: p.name, up: !!p.carrier, speed: fmtSpeed(p.speed_mbps), downLabel: _('Link Down'), sub: _('Optical PON WAN') });
			});
			(ifaces.lan_ports || []).forEach(function(p) {
				list.push({
					name: p.name,
					up: !!p.carrier,
					speed: fmtSpeed(p.speed_mbps),
					downLabel: _('Link Down'),
					sub: p.role === 'eth_2g5' ? _('2.5G HSGMII (eth0)') : _('LAN Ethernet')
				});
			});
			(ifaces.bridges || []).forEach(function(p) {
				list.push({ name: p.name, up: !!p.carrier, speed: 'BR', downLabel: _('Link Down'), sub: _('Linux Bridge') });
			});
			if (!list.length) {
				dom.content(ifacesHost, [E('div', { 'class': 'bcm-empty' }, _('No BCM685xx physical interfaces detected.'))]);
				return;
			}
			dom.content(ifacesHost, [ui.portStrip(list)]);
		}

		function renderControls() {
			dom.content(enableSwitchHost, [
				ui.toggleSwitch(draft.enabled, function(on) {
					draft.enabled = on;
					if (!on)
						draft.mode = 'off';
					else if (draft.mode === 'off')
						draft.mode = 'routed';
					dirty = true;
					renderControls();
					renderTopology();
				}, {
					label: _('Enable IPTV'),
					disabled: !L.hasViewPermission()
				})
			]);

			dom.content(modeGridHost, [
				E('div', { 'class': 'bcm-grid bcm-grid-4' }, MODE_CARDS.map(function(m) {
					var sel = (draft.mode === m.id);
					var el = E('div', {
						'class': 'bcm-choice-card' + (sel ? ' is-selected' : '') + (!L.hasViewPermission() ? ' is-disabled' : ''),
						role: 'button',
						tabindex: L.hasViewPermission() ? '0' : '-1'
					}, [
						E('div', { 'class': 'bcm-between' }, [
							E('strong', { style: 'font-size:14px' }, m.title),
							sel ? ui.pill(_('Selected'), 'accent', { dot: false }) : ''
						]),
						E('div', { 'class': 'bcm-field-help' }, m.desc)
					]);
					el.addEventListener('click', function() {
						if (!L.hasViewPermission()) return;
						draft.mode = m.id;
						draft.enabled = (m.id !== 'off');
						dirty = true;
						lastPreset = '';
						renderControls();
						renderTopology();
					});
					return el;
				}))
			]);

			var ponMcastVlans = (lastData && lastData.pon && Array.isArray(lastData.pon.mcast_vlans)) ? lastData.pon.mcast_vlans : [];
			var presetRows = [
				E('div', { 'class': 'bcm-row', style: 'gap:10px;flex-wrap:wrap' }, [
					E('span', { 'class': 'bcm-field-label' }, _('ISP Quick Presets')),
					ui.presetPills(ISP_PRESETS.map(function(p) {
						return { value: p.id, label: p.label };
					}), lastPreset, function(id) {
						if (!L.hasViewPermission()) return;
						var found = ISP_PRESETS.find(function(p) { return p.id === id; });
						if (!found) return;
						Object.assign(draft, found.apply);
						draft.enabled = true;
						dirty = true;
						lastPreset = id;
						syncInputsFromDraft();
						renderControls();
						renderTopology();
						luciUi.addNotification(null, E('p', _('Preset loaded. Review VLAN IDs and click Save and apply.')), 'info');
					})
				])
			];
			if (ponMcastVlans.length) {
				presetRows.push(E('div', { 'class': 'bcm-row', style: 'gap:8px;flex-wrap:wrap' }, [
					E('span', { 'class': 'bcm-field-label' }, _('OMCI Detected Multicast VLANs')),
					ui.presetPills(ponMcastVlans.map(function(v) {
						return { value: String(v), label: 'VLAN ' + String(v) };
					}), draft.mcast_vlan, function(v) {
						if (!L.hasViewPermission()) return;
						draft.mcast_vlan = String(v);
						inMcastVlan.value = String(v);
						dirty = true;
						renderTopology();
					})
				]));
			}
			dom.content(presetHost, presetRows);

			dom.content(togglesHost, [
				E('div', { 'class': 'bcm-grid bcm-grid-3', style: 'gap:12px' }, [
					ui.toggleSwitch(draft.anti_mac_flap, function(on) {
						draft.anti_mac_flap = on;
						dirty = true;
						renderTopology();
					}, { label: _('Error-1302 anti-MAC-flap guard'), disabled: !L.hasViewPermission() }),
					ui.toggleSwitch(draft.omcproxy_enabled, function(on) {
						draft.omcproxy_enabled = on;
						if (on) draft.igmpproxy_enabled = false;
						dirty = true;
						renderControls();
						renderTopology();
					}, { label: _('omcproxy IGMP proxy'), disabled: !L.hasViewPermission() }),
					ui.toggleSwitch(draft.igmpproxy_enabled, function(on) {
						draft.igmpproxy_enabled = on;
						if (on) draft.omcproxy_enabled = false;
						dirty = true;
						renderControls();
						renderTopology();
					}, { label: _('igmpproxy IGMP proxy'), disabled: !L.hasViewPermission() }),
					ui.toggleSwitch(draft.sync_opt121_main, function(on) {
						draft.sync_opt121_main = on;
						dirty = true;
						renderTopology();
					}, { label: _('Sync Option 121 to main table'), disabled: !L.hasViewPermission() }),
					ui.toggleSwitch(draft.dhcp_opt121, function(on) {
						draft.dhcp_opt121 = on;
						dirty = true;
						renderTopology();
					}, { label: _('DHCP Option 121'), disabled: !L.hasViewPermission() }),
					ui.toggleSwitch(draft.dhcp_opt249, function(on) {
						draft.dhcp_opt249 = on;
						dirty = true;
						renderTopology();
					}, { label: _('DHCP Option 249'), disabled: !L.hasViewPermission() })
				])
			]);
		}

		function renderEngines() {
			var engines = (lastData && lastData.engines) || {};
			var activeEngine = (lastData && lastData.msd && lastData.msd.config && lastData.msd.config.engine) || 'bcm685xx-iptv-msd';
			dom.content(engineHost, [ui.table([
				{ key: 'name', label: _('Engine'), mono: true },
				{ key: 'role', label: _('Role') },
				{ key: 'status', label: _('Status') },
				{ key: 'path', label: _('Path'), mono: true }
			], ENGINE_LIST.map(function(item) {
				var st = engines[item.name] || {};
				var statusNode = st.running
					? ui.pill(_('Running'), 'ok')
					: (st.installed ? ui.pill(_('Installed'), 'accent') : ui.pill(_('Missing'), ''));
				return {
					name: E('span', { 'class': 'bcm-row', style: 'gap:8px' }, [
						E('span', {}, item.name),
						item.name === activeEngine ? ui.pill(_('Active'), 'accent', { dot: false }) : ''
					]),
					role: item.role,
					status: statusNode,
					path: st.path || '-'
				};
			}))]);
		}

		function renderGuard() {
			var guard = (lastData && lastData.bridge_guard) || {};
			var rows = [];
			['service_port', 'mcast_port'].forEach(function(key) {
				var g = guard[key];
				if (!g) return;
				rows.push({
					port: g.port,
					role: key === 'service_port' ? _('WAN Service') : _('Multicast'),
					learning: g.learning === '0' ? ui.pill(_('Off'), 'ok') : (g.learning === '1' ? ui.pill(_('On'), 'warn') : '-'),
					isolated: g.isolated === '1' ? ui.pill(_('On'), 'ok') : (g.isolated === '0' ? ui.pill(_('Off'), '') : '-'),
					ucast: g.unicast_flood != null ? g.unicast_flood : '-',
					bcast: g.broadcast_flood != null ? g.broadcast_flood : '-',
					mrouter: g.multicast_router != null ? g.multicast_router : '-'
				});
			});
			dom.content(guardHost, [ui.table([
				{ key: 'port', label: _('Port'), mono: true },
				{ key: 'role', label: _('Role') },
				{ key: 'learning', label: _('Learning') },
				{ key: 'isolated', label: _('Isolated') },
				{ key: 'ucast', label: _('Unicast Flood'), numeric: true },
				{ key: 'bcast', label: _('Broadcast Flood'), numeric: true },
				{ key: 'mrouter', label: _('Mcast Router'), numeric: true }
			], rows, { emptyText: _('No active bridge port guard sysfs nodes detected.') })]);
		}

		function renderDhcp() {
			var msd = (lastData && lastData.msd) || {};
			var lease = msd.lease;
			var routes = msd.opt121 || [];

			var leaseNode = (lease && lease.ip)
				? ui.kvList([
					[_('Lease IP'), lease.ip, 'bcm-mono'],
					[_('Gateway'), lease.router || '-', 'bcm-mono'],
					[_('Route table'), lease.table || '108', 'bcm-num'],
					[_('Option 121 routes'), String(lease.opt121_count || routes.length), 'bcm-num'],
					[_('Updated'), lease.updated || '-', 'bcm-num']
				])
				: E('div', { 'class': 'bcm-empty' }, _('No active DHCP lease recorded in /var/run/bcm685xx-iptv/lease.env.'));

			var routesNode = ui.table([
				{ key: 'dest', label: _('Destination CIDR'), mono: true },
				{ key: 'gw', label: _('Gateway'), mono: true }
			], routes, { emptyText: _('No Option 121/249 routes installed.') });

			dom.content(dhcpHost, [E('div', { 'class': 'bcm-stack', style: 'gap:12px' }, [leaseNode, routesNode])]);
		}

		function renderBridges() {
			var box = lastData && lastData.bridges;
			if (!box || !box.ok) {
				var errSig = 'err:' + boxErrorText(box);
				if (lastBridgeSig !== errSig) {
					lastBridgeSig = errSig;
					bridgeRowRefs = {};
					dom.content(bridgesHost, [ui.notice(_('Bridge configuration unavailable') + ': ' + boxErrorText(box), 'err')]);
				}
				return;
			}
			var list = box.data || [];
			if (!list.length) {
				if (lastBridgeSig !== 'empty') {
					lastBridgeSig = 'empty';
					bridgeRowRefs = {};
					dom.content(bridgesHost, [E('div', { 'class': 'bcm-empty' }, _('No bridge device configured in /etc/config/network.'))]);
				}
				return;
			}

			var sig = list.map(function(b) {
				return (b.name || '') + '|' + (b.kind || '') + '|' + ((b.ports && b.ports.length) ? b.ports.join(' ') : '-');
			}).join(';');

			if (lastBridgeSig !== sig) {
				lastBridgeSig = sig;
				bridgeRowRefs = {};
				var rows = list.map(function(b) {
					var on = (b.igmp_snooping === '1');
					var isLan = (b.name === 'br-lan' || b.section === 'lan');
					var pillSlot = E('span', {});
					var rowRef = {
						pillSlot: pillSlot,
						busy: false,
						lastOn: null,
						isLan: isLan
					};
					var sw = createSyncSwitch(on, function(targetBool, btnEl, syncFn) {
						var target = targetBool ? 1 : 0;
						if (isLan && target === 1 && !confirm(_('Enabling IGMP snooping on %s may disrupt mDNS/HomeKit. Continue?').format(b.name))) {
							syncFn(false, !L.hasViewPermission(), _('Off'));
							return;
						}
						rowRef.busy = true;
						syncFn(targetBool, true, targetBool ? _('On') : _('Off'));
						dom.content(bridgesMsg, [ui.pill(_('Applying'), '')]);
						callSafe(function() { return callSetIgmp(b.name, target); }).then(function(res) {
							rowRef.busy = false;
							if (res && res.ok) {
								dom.content(bridgesMsg, [ui.pill(res.warning ? (_('Updated with warning') + ': ' + res.warning) : _('IGMP snooping updated'), res.warning ? 'warn' : 'ok')]);
								refreshLive();
							}
							else {
								dom.content(bridgesMsg, [ui.pill(_('Failed') + ': ' + (res && res.error ? res.error : _('no response')), 'err')]);
								syncFn(!targetBool, !L.hasViewPermission(), !targetBool ? _('On') : _('Off'));
							}
						});
					}, on ? _('On') : _('Off'), !L.hasViewPermission());
					rowRef.sw = sw;
					bridgeRowRefs[b.name] = rowRef;

					return {
						name: b.name,
						type: b.kind === 'device' ? _('Device') : _('Net Interface'),
						ports: (b.ports && b.ports.length) ? b.ports.join(' ') : '-',
						snooping: pillSlot,
						toggle: sw.el
					};
				});

				dom.content(bridgesHost, [ui.table([
					{ key: 'name', label: _('Bridge'), mono: true },
					{ key: 'type', label: _('Type') },
					{ key: 'ports', label: _('Ports'), mono: true },
					{ key: 'snooping', label: _('IGMP Snooping') },
					{ key: 'toggle', label: _('Toggle') }
				], rows)]);
			}

			/* Update bridge snooping pills & switch state in place across 5s polls */
			list.forEach(function(b) {
				var r = bridgeRowRefs[b.name];
				if (!r) return;
				var on = (b.igmp_snooping === '1');
				if (r.lastOn !== on) {
					r.lastOn = on;
					dom.content(r.pillSlot, [on ? ui.pill(_('Enabled'), r.isLan ? 'warn' : 'ok') : ui.pill(_('Disabled'), '')]);
				}
				if (!r.busy)
					r.sw.sync(on, !L.hasViewPermission(), on ? _('On') : _('Off'));
			});
		}

		function configSignature(data) {
			var msd = (data && data.msd) || {};
			return JSON.stringify({ g: msd.global || {}, up: msd.uplink || {} });
		}

		function hydrateDraft(isLive) {
			var msd = (lastData && lastData.msd) || {};
			var g = msd.global || {};
			var up = msd.uplink || {};
			draft.mode = g.mode || 'off';
			draft.enabled = !!g.enabled && draft.mode !== 'off';
			draft.iface = up.iface || 'iptv';
			draft.mcast_iface = up.mcast_iface || 'iptv_mcast';
			draft.service_vlan = g.service_vlan || '';
			draft.mcast_vlan = g.mcast_vlan || '';
			draft.service_port = g.service_port || '';
			draft.mcast_port = g.mcast_port || '';
			draft.ip4table = up.ip4table != null ? up.ip4table : 108;
			draft.sync_opt121_main = up.sync_opt121_main !== false;
			draft.anti_mac_flap = up.anti_mac_flap !== false;
			draft.static_fdb_mac = up.static_fdb_mac || '';
			draft.omcproxy_enabled = !!up.omcproxy_enabled;
			draft.igmpproxy_enabled = !!up.igmpproxy_enabled && !draft.omcproxy_enabled;
			draft.dhcp_opt60 = up.dhcp_opt60 || '';
			draft.dhcp_opt61 = up.dhcp_opt61 || '';
			draft.dhcp_opt121 = up.dhcp_opt121 !== false;
			draft.dhcp_opt249 = up.dhcp_opt249 !== false;
			syncInputsFromDraft();
			if (isLive) {
				formLoaded = true;
				dirty = false;
				lastConfigSig = configSignature(lastData);
			}
			syncSaveBtn();
		}

		function refreshLiveContainers() {
			dom.content(alertHost, lastData ? [] : [ui.notice(_('Failed to read IPTV status. Retrying automatically.'), 'warn')]);
			renderHeader();
			renderKpis();
			renderTopology();
			renderIfaces();
			renderEngines();
			renderGuard();
			renderDhcp();
			renderBridges();
		}

		function refreshLive() {
			if (disposed || (mounted && root && !root.isConnected))
				return Promise.resolve();
			if (pending) return pending;
			refreshBtn.disabled = true;
			pending = callSafe(callOverview).then(function(res) {
				if (disposed || (mounted && root && !root.isConnected))
					return;
				if (res && !res.__rpcError) {
					ui.cacheSet(IPTV_OV_CACHE_KEY, res);
					lastData = res;
					lastUpdated = new Date();
					var nextSig = configSignature(res);
					if (!dirty && (!formLoaded || nextSig !== lastConfigSig)) {
						hydrateDraft(true);
						renderControls();
					}
					else if (!formLoaded) {
						formLoaded = true;
						lastConfigSig = nextSig;
						syncSaveBtn();
					}
				}
				refreshLiveContainers();
			}).finally(function() {
				pending = null;
				refreshBtn.disabled = false;
			});
			return pending;
		}

		function scheduleTopologyRender() {
			if (topoDebounceTimer)
				window.clearTimeout(topoDebounceTimer);
			topoDebounceTimer = window.setTimeout(function() {
				topoDebounceTimer = null;
				if (!disposed)
					renderTopology();
			}, 150);
		}

		[inIface, inMcastIface, inSvcVlan, inMcastVlan, inSvcPort, inMcastPort, inTable, inStaticFdb, inOpt60, inOpt61].forEach(function(inp) {
			inp.addEventListener('input', function() {
				dirty = true;
				readInputsIntoDraft();
				scheduleTopologyRender();
			});
		});

		refreshBtn.addEventListener('click', refreshLive);

		saveBtn.addEventListener('click', function() {
			if (!L.hasViewPermission() || saving || !formLoaded)
				return;
			readInputsIntoDraft();
			var modeToSave = draft.enabled ? (draft.mode === 'off' ? 'routed' : draft.mode) : 'off';
			saving = true;
			syncSaveBtn();
			dom.content(formMsg, [ui.pill(_('Applying'), '')]);
			callSafe(function() {
				return callSetFusionConfig(
					modeToSave === 'off' ? 0 : 1,
					modeToSave,
					draft.service_vlan,
					draft.mcast_vlan,
					draft.service_port,
					draft.mcast_port,
					draft.iface || 'iptv',
					draft.mcast_iface,
					draft.ip4table,
					draft.sync_opt121_main ? 1 : 0,
					draft.anti_mac_flap ? 1 : 0,
					draft.static_fdb_mac,
					draft.omcproxy_enabled ? 1 : 0,
					draft.igmpproxy_enabled ? 1 : 0,
					draft.dhcp_opt60,
					draft.dhcp_opt61,
					draft.dhcp_opt121 ? 1 : 0,
					draft.dhcp_opt249 ? 1 : 0
				);
			}).then(function(res) {
				saving = false;
				if (res && res.ok) {
					dom.content(formMsg, [ui.pill(_('Saved and applied'), 'ok')]);
					luciUi.addNotification(null, E('p', _('IPTV topology configuration saved and applied.')), 'info');
					dirty = false;
					formLoaded = false;
					syncSaveBtn();
					refreshLive();
				}
				else {
					syncSaveBtn();
					dom.content(formMsg, [ui.pill(_('Failed') + ': ' + (res && res.error ? res.error : _('no response')), 'err')]);
				}
			});
		});

		if (lastData)
			hydrateDraft(!fromCache);
		else
			syncSaveBtn();
		renderControls();
		refreshLiveContainers();
		if (fromCache)
			refreshLive();

		root = ui.page([
			headerHost,
			alertHost,
			kpiHost,
			ui.card(_('Live Data-Plane Topology'), [
				topoHost,
				E('div', { 'class': 'bcm-field-help' }, _('Updates immediately as you change mode, VLANs, ports, or toggles below before saving.'))
			], {
				icon: 'network',
				actions: [
					navLink(_('Unicast Proxy'), 'admin/network/bcm685xx_iptv/proxy', 'globe'),
					navLink(_('M2U Offload'), 'admin/network/bcm685xx_iptv/m2u', 'cpu')
				]
			}),
			ui.card(_('Detected BCM685xx Interfaces'), ifacesHost, {
				icon: 'server',
				compact: true,
				subtitle: _('Physical WAN/PON (pon0, eth0 2.5G) and LAN ports (eth0..eth3 / lan1..lan4 / br-lan).')
			}),
			ui.card(_('Operating Mode & Quick Presets'), [
				enableSwitchHost,
				modeGridHost,
				presetHost
			], { icon: 'layers' }),
			ui.card(_('VLANs, DHCP Options & Guard Controls'), [
				togglesHost,
				E('div', { 'class': 'bcm-form-grid bcm-form-grid-3' }, [
					ui.field(_('Uplink L3 interface'), inIface),
					ui.field(_('Multicast interface'), inMcastIface),
					ui.field(_('Service VLAN ID'), inSvcVlan),
					ui.field(_('Multicast VLAN ID'), inMcastVlan),
					ui.field(_('Isolated route table ID'), inTable),
					ui.field(_('Service bridge port'), inSvcPort),
					ui.field(_('Multicast bridge port'), inMcastPort),
					ui.field(_('DHCP Option 60 (Vendor)'), inOpt60),
					ui.field(_('DHCP Option 61 (Client ID)'), inOpt61)
				]),
				ui.field(_('Static FDB MAC (optional)'), inStaticFdb, _('Pins service MAC on the service port to prevent Error-1302 flapping.')),
				E('div', { 'class': 'bcm-row' }, [saveBtn, formMsg])
			], { icon: 'shield' }),
			E('div', { 'class': 'bcm-grid bcm-grid-2' }, [
				ui.card(_('Live Bridge Port Guard'), guardHost, { icon: 'lock' }),
				ui.card(_('Engine Availability'), engineHost, { icon: 'server' })
			]),
			E('div', { 'class': 'bcm-grid bcm-grid-2' }, [
				ui.card(_('DHCP Lease and Option 121 Routes'), dhcpHost, { icon: 'network' }),
				ui.card(_('Bridge IGMP Snooping'), [
					ui.notice(_('Keep br-lan IGMP snooping disabled (0) so mDNS and HomeKit discovery remain intact. Enable only on dedicated IPTV bridges.'), '', { icon: 'alert' }),
					bridgesHost,
					bridgesMsg
				], { icon: 'layers' })
			])
		]);

		var stopVisible = null;
		var onPageHide = null;
		var pollFn = null;

		function cleanup() {
			if (disposed)
				return;
			disposed = true;
			if (topoDebounceTimer) {
				window.clearTimeout(topoDebounceTimer);
				topoDebounceTimer = null;
			}
			if (pollFn)
				poll.remove(pollFn);
			if (stopVisible)
				stopVisible();
			if (onPageHide && typeof window !== 'undefined')
				window.removeEventListener('pagehide', onPageHide);
		}

		pollFn = function() {
			if (disposed) {
				poll.remove(pollFn);
				return;
			}
			if (root.isConnected) {
				mounted = true;
			}
			else if (mounted) {
				cleanup();
				return;
			}
			if (typeof document !== 'undefined' && document.hidden)
				return;
			return refreshLive();
		};

		onPageHide = function() { cleanup(); };
		if (typeof window !== 'undefined') {
			window.addEventListener('pagehide', onPageHide);
			window.setTimeout(function() { mounted = true; }, 0);
		}
		poll.add(pollFn, 5);
		stopVisible = ui.onVisible(root, function() {
			if (disposed || !root.isConnected) {
				cleanup();
				return;
			}
			refreshLive();
		});

		return root;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
