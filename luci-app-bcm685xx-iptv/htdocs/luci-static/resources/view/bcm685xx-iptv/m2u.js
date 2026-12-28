// SPDX-License-Identifier: GPL-2.0-or-later
//
// Broadcom BCM685xx IPTV — Runner Core 6 (m2u_tunnel) Hardware M2U Offload:
//   - Live 4s poll.add KPIs (Runner Core 6 status, M2U replicas & packet delta, Active Groups, Joiner Status)
//   - Direct Runner Core 6 role toggle (m2u_tunnel / idle with BPCM power gating)
//   - Hardware M2U subscriber table management (add/clear via bcm6856-rnr-ctl / m2u_status)
//   - Multicast Group Keeper (bcm685xx-iptv-m2u-joiner) with inline Add / Delete
//   - XRDP / NATC & Runner Core 4 HASH L2 FDB dataplane health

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

var callSetM2uConfig = rpc.declare({
	object: 'luci.bcm685xx-iptv',
	method: 'setM2uConfig',
	params: ['enabled', 'ifname', 'rejoin_sec', 'groups']
});

var callSetRunnerM2u = rpc.declare({
	object: 'luci.bcm685xx-iptv',
	method: 'setRunnerM2u',
	params: ['enabled']
});

var callSetM2uSubscriber = rpc.declare({
	object: 'luci.bcm685xx-iptv',
	method: 'setM2uSubscriber',
	params: ['action', 'port', 'ip', 'mac']
});

var PORT_OPTIONS = [
	{ port: 5, label: 'eth0 (port 5 · 2.5G HSGMII)' },
	{ port: 2, label: 'eth1 (port 2 · 1G EGPHY)' },
	{ port: 1, label: 'eth2 (port 1 · 1G EGPHY)' },
	{ port: 0, label: 'eth3 (port 0 · 1G EGPHY)' }
];

function isNum(v) { return typeof v === 'number' && isFinite(v); }
function fmtInt(v) { return isNum(v) ? Math.round(v).toLocaleString() : '-'; }

function callSafe(fn) {
	return Promise.resolve().then(fn).then(null, function(err) {
		return { __rpcError: (err && err.message) ? err.message : '' };
	});
}

function validMcastIpv4(s) {
	if (!/^([0-9]{1,3}\.){3}[0-9]{1,3}$/.test(s)) return false;
	var p = s.split('.').map(Number);
	if (p[0] < 224 || p[0] > 239 || p[1] > 255 || p[2] > 255 || p[3] > 255) return false;
	if (p[0] === 224 && p[1] === 0 && p[2] === 0) return false;
	return true;
}

function validIpv4(s) {
	if (!/^([0-9]{1,3}\.){3}[0-9]{1,3}$/.test(s)) return false;
	var p = s.split('.').map(Number);
	return p[0] <= 255 && p[1] <= 255 && p[2] <= 255 && p[3] <= 255;
}

function validMac(s) {
	return /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/.test(s) && s.toLowerCase() !== '00:00:00:00:00:00';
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
		var prevPkts = null;
		var lastPktDelta = null;
		var joinerLoaded = false;
		var joinerDirty = false;
		var joinEnabled = false;
		var groupList = [];
		var pending = null;
		var busy = false;
		var rnrBusy = false;
		var curCore6Active = false;
		var curDriverLoaded = false;
		var disposed = false;
		var mounted = false;
		var root = null;
		var lastUpdated = lastData ? new Date() : null;

		var headerHost = E('div', {});
		var alertHost = E('div', {});
		var kpiHost = E('div', {});
		var runnerCtrlHost = E('div', {});
		var runnerStatsHost = E('div', {});
		var joinSwitchHost = E('div', {});
		var groupTableHost = E('div', {});
		var xrdpHost = E('div', {});
		var rnrMsg = E('span', { 'class': 'bcm-row' });
		var subMsg = E('span', { 'class': 'bcm-row' });
		var joinerMsg = E('span', { 'class': 'bcm-row' });
		var updatedBadge = E('span', { 'class': 'bcm-pill bcm-num' }, [_('Waiting', 'bcm685xx-iptv')]);
		var headerBadgesHost = E('span', { 'class': 'bcm-row', style: 'gap:6px;flex-wrap:wrap' });
		var headerMounted = false;
		var lastHeaderBadgeSig = null;
		var runnerCtrlMounted = false;
		var core6NoticeEl = null;
		var core6Switch = null;
		var wakeSleepBtn = null;

		var refreshBtn = ui.button(_('Refresh'), { icon: 'refresh', small: true });
		var openRunnerLink = E('a', {
			href: L.url('admin/network/bcm6856_accel/runner'),
			'class': 'bcm-btn bcm-btn-sm'
		}, [_('Configure Runner Coprocessor ↗')]);
		var addGroupBtn = ui.button(_('Add Group'), { kind: 'primary', icon: 'plus', disabled: !L.hasViewPermission() });
		var joinSaveBtn = ui.button(_('Save interface & interval'), { icon: 'check', small: true, disabled: !L.hasViewPermission() });
		var addSubBtn = ui.button(_('Add Subscriber'), { kind: 'primary', icon: 'plus', small: true, disabled: !L.hasViewPermission() });
		var clearSubBtn = ui.button(_('Clear All'), { kind: 'danger', icon: 'trash', small: true, disabled: !L.hasViewPermission() });

		var inJoinIf = E('input', { type: 'text', placeholder: _('default multicast IF') });
		var inJoinRejoin = E('input', { type: 'number', min: '0', max: '3600', value: '60' });
		var inNewGroup = E('input', { type: 'text', 'class': 'bcm-mono', placeholder: '239.45.3.1' });

		var inSubPort = E('select', {}, PORT_OPTIONS.map(function(p) {
			return E('option', { value: String(p.port) }, p.label);
		}));
		var inSubIp = E('input', { type: 'text', 'class': 'bcm-mono', placeholder: '192.168.1.50' });
		var inSubMac = E('input', { type: 'text', 'class': 'bcm-mono', placeholder: 'aa:bb:cc:dd:ee:01' });

		function persistJoiner(nextEnabled, nextGroups, successMsg, onRollback) {
			if (busy) return;
			busy = true;
			dom.content(joinerMsg, [ui.pill(_('Applying'), '')]);
			var rej = parseInt(inJoinRejoin.value, 10);
			if (!isFinite(rej) || rej < 0) rej = 60;
			callSafe(function() {
				return callSetM2uConfig(
					nextEnabled ? 1 : 0,
					inJoinIf.value.trim(),
					rej,
					nextGroups
				);
			}).then(function(r) {
				busy = false;
				if (r && r.ok) {
					joinEnabled = nextEnabled;
					groupList = nextGroups.slice();
					joinerDirty = false;
					dom.content(joinerMsg, [ui.pill(successMsg || _('Saved %d groups').format(r.count || groupList.length), 'ok')]);
					renderJoinerSwitch();
					renderGroupTable();
					refreshLive();
				}
				else {
					if (onRollback) onRollback();
					dom.content(joinerMsg, [ui.pill(_('Failed') + ': ' + (r && r.error ? r.error : _('no response')), 'err')]);
					renderJoinerSwitch();
					renderGroupTable();
				}
			});
		}

		function renderJoinerSwitch() {
			dom.content(joinSwitchHost, [
				ui.toggleSwitch(joinEnabled, function(checked) {
					var prev = joinEnabled;
					joinEnabled = checked;
					persistJoiner(checked, groupList, checked ? _('Group keeper enabled') : _('Group keeper disabled'), function() {
						joinEnabled = prev;
					});
				}, {
					label: _('Enable Multicast Group Keeper (bcm685xx-iptv-m2u-joiner)'),
					disabled: !L.hasViewPermission()
				})
			]);
		}

		function renderGroupTable() {
			var rows = groupList.map(function(g, idx) {
				return {
					idx: String(idx + 1),
					group: g,
					action: ui.button(_('Delete'), {
						kind: 'danger',
						small: true,
						icon: 'trash',
						disabled: !L.hasViewPermission(),
						onClick: function() {
							var prev = groupList.slice();
							var next = groupList.slice();
							next.splice(idx, 1);
							groupList = next;
							renderGroupTable();
							persistJoiner(joinEnabled, next, _('Removed %s').format(g), function() {
								groupList = prev;
							});
						}
					})
				};
			});

			dom.content(groupTableHost, [ui.table([
				{ key: 'idx', label: '#', numeric: true },
				{ key: 'group', label: _('IPv4 Multicast Group'), mono: true },
				{ key: 'action', label: _('Action') }
			], rows, { emptyText: _('No multicast groups configured.') })]);
		}

		function renderLive() {
			var res = lastData || {};
			var eng = (res.engines && res.engines['bcm685xx-iptv-m2u-joiner']) || {};
			var runner = res.runner || {};
			var core6 = runner.core6 || null;
			var core4 = runner.core4 || null;
			var m2uHw = runner.m2u_hw || {};
			var natc = runner.natc || {};
			var fp = runner.fastpath || {};
			var fdb = runner.fdb || {};

			var core6Active = !!(core6 && core6.online && core6.role === 'm2u_tunnel');
			var m2uActive = !!(m2uHw && m2uHw.active);

			updatedBadge.textContent = lastUpdated
				? _('Updated %s · 4s refresh').format(lastUpdated.toLocaleTimeString())
				: _('Awaiting initial read');

			var hSig = (core6Active ? '1' : '0') + '|' + (eng.running ? '1' : '0');
			if (lastHeaderBadgeSig !== hSig) {
				lastHeaderBadgeSig = hSig;
				dom.content(headerBadgesHost, [
					ui.pill(core6Active ? _('Core 6: m2u_tunnel') : _('Core 6: Idle'), core6Active ? 'ok' : '', { dot: true }),
					ui.pill(eng.running ? _('Joiner running') : _('Joiner stopped'), eng.running ? 'ok' : '')
				]);
			}
			if (!headerMounted) {
				headerMounted = true;
				dom.content(headerHost, [ui.header(_('M2U Offload'), {
					icon: 'cpu',
					subtitle: _('BCM6856 Runner Core 6 (m2u_tunnel) hardware multicast-to-unicast offload, IGMP group keeper, and XRDP dataplane health.'),
					badges: [headerBadgesHost],
					actions: [updatedBadge, openRunnerLink, refreshBtn]
				})]);
			}

			var alerts = [];
			if (!lastData)
				alerts.push(ui.notice(_('Failed to read M2U status. Retrying automatically.'), 'warn'));
			else if (!runner.driver_loaded)
				alerts.push(ui.notice(_('bcm6856_natc kernel driver is not loaded. Hardware Runner Core 6 telemetry is unavailable; the userspace group keeper can still hold IGMP memberships.'), 'warn'));
			dom.content(alertHost, alerts);

			var pktVal = m2uActive && isNum(m2uHw.pkts)
				? m2uHw.pkts
				: (core6 && isNum(core6.pkts) ? core6.pkts : null);
			if (pktVal != null) {
				if (prevPkts != null && pktVal >= prevPkts)
					lastPktDelta = pktVal - prevPkts;
				prevPkts = pktVal;
			}

			var core6StateLabel = !core6
				? _('Unavailable')
				: (!core6.powered ? _('BPCM Off') : (core6Active ? _('m2u_tunnel') : _('Halted')));

			dom.content(kpiHost, [ui.kpiGrid([
				ui.kpiCard({
					label: _('Runner Core 6'),
					value: core6StateLabel,
					badge: core6
						? ui.pill(core6Active ? _('Online') : (core6.powered ? _('Halted') : _('Power-Gated')), core6Active ? 'ok' : '')
						: ui.pill(_('Offline'), ''),
					icon: 'cpu',
					sub: core6
						? (_('Util %.1f%% · Faults %s · PC %s').format(Number(core6.util_pct || 0), fmtInt(core6.faults || 0), core6.pc || '0x0000'))
						: _('Hardware-bound to m2u_tunnel role')
				}),
				ui.kpiCard({
					label: _('HW M2U Replicas'),
					value: m2uActive ? fmtInt(m2uHw.m2u_replicas || 0) : '-',
					badge: lastPktDelta != null
						? ui.pill((lastPktDelta > 0 ? '+' : '') + fmtInt(lastPktDelta) + ' pkts', lastPktDelta > 0 ? 'ok' : '')
						: '',
					icon: 'activity',
					sub: m2uActive
						? (_('Mcast v4 %s · IGMP %s · Subs %d/16').format(fmtInt(m2uHw.mcast_v4 || 0), fmtInt(m2uHw.igmp || 0), m2uHw.subs || 0))
						: _('Enable Runner Core 6 m2u_tunnel below')
				}),
				ui.kpiCard({
					label: _('Active Groups'),
					value: groupList.length + ' / 32',
					badge: ui.pill(joinEnabled ? _('Enabled') : _('Off'), joinEnabled ? 'ok' : ''),
					icon: 'radio',
					sub: _('Configured IPv4 multicast groups')
				}),
				ui.kpiCard({
					label: _('Joiner Status'),
					value: eng.running ? _('Running') : _('Stopped'),
					badge: ui.pill(eng.installed ? _('Installed') : _('Missing'), eng.installed ? 'ok' : 'warn'),
					icon: 'server',
					sub: 'bcm685xx-iptv-m2u-joiner'
				})
			], 4)]);

			curCore6Active = core6Active;
			curDriverLoaded = !!runner.driver_loaded;

			function toggleCore6(checked) {
				if (rnrBusy || !curDriverLoaded) return;
				rnrBusy = true;
				if (core6Switch) core6Switch.sync(checked, true);
				if (wakeSleepBtn) wakeSleepBtn.disabled = true;
				dom.content(rnrMsg, [ui.pill(_('Applying'), '')]);
				callSafe(function() { return callSetRunnerM2u(checked ? 1 : 0); }).then(function(r) {
					rnrBusy = false;
					if (r && r.ok) {
						dom.content(rnrMsg, [ui.pill(checked ? _('Core 6 m2u_tunnel started') : _('Core 6 halted & power-gated'), 'ok')]);
						luciUi.addNotification(null, E('p', checked ? _('BCM6856 Runner Core 6 (m2u_tunnel) enabled.') : _('BCM6856 Runner Core 6 halted and BPCM power-gated.')), 'info');
						refreshLive();
					}
					else {
						dom.content(rnrMsg, [ui.pill(_('Failed') + ': ' + (r && r.error ? r.error : _('no response')), 'err')]);
						renderLive();
					}
				});
			}

			if (!runnerCtrlMounted) {
				runnerCtrlMounted = true;
				core6NoticeEl = ui.notice(
					_('Runner Core 6 (m2u_tunnel) boots BPCM power-gated OFF in the default balanced profile. Click Wake Core 6 or toggle below to power on hardware M2U offload.'),
					'',
					{ icon: 'power' }
				);
				core6Switch = createSyncSwitch(
					core6Active,
					function(on) { toggleCore6(on); },
					_('Enable BCM6856 Runner Core 6 (m2u_tunnel hardware offload)'),
					!L.hasViewPermission() || !curDriverLoaded
				);
				wakeSleepBtn = ui.button('', {
					icon: 'power',
					small: true,
					disabled: !L.hasViewPermission() || !curDriverLoaded,
					onClick: function() { toggleCore6(!curCore6Active); }
				});
				dom.content(runnerCtrlHost, [
					core6NoticeEl,
					E('div', { 'class': 'bcm-between', style: 'flex-wrap:wrap;gap:12px' }, [
						core6Switch.el,
						E('div', { 'class': 'bcm-row', style: 'gap:8px;flex-wrap:wrap' }, [rnrMsg, wakeSleepBtn])
					])
				]);
			}

			/* Sync persistent Core 6 notice, toggle switch & action button in place across 4s polls */
			core6NoticeEl.style.display = (curDriverLoaded && !core6Active) ? '' : 'none';
			if (!rnrBusy) {
				core6Switch.sync(core6Active, !L.hasViewPermission() || !curDriverLoaded);
				wakeSleepBtn.disabled = !L.hasViewPermission() || !curDriverLoaded;
			}
			wakeSleepBtn.classList.toggle('bcm-btn-primary', !core6Active);
			var btnLbl = core6Active ? _('Sleep Core 6 (BPCM Off)') : _('Wake Core 6 (m2u_tunnel)');
			var lblNode = wakeSleepBtn.lastChild;
			if (lblNode && lblNode.nodeType === 3) {
				if (lblNode.nodeValue !== btnLbl)
					lblNode.nodeValue = btnLbl;
			} else {
				wakeSleepBtn.appendChild(document.createTextNode(btnLbl));
			}

			dom.content(runnerStatsHost, [ui.kpiGrid([
				ui.kpiCard({ label: _('IPv4 Multicast'), value: m2uActive ? fmtInt(m2uHw.mcast_v4 || 0) : '-', sub: m2uActive ? (_('Last group') + ': ' + (m2uHw.last_grp || '-')) : '-' }),
				ui.kpiCard({ label: _('IGMP Snooped'), value: m2uActive ? fmtInt(m2uHw.igmp || 0) : '-', sub: m2uActive ? (_('IPv6 Mcast') + ': ' + fmtInt(m2uHw.mcast_v6 || 0)) : '-' }),
				ui.kpiCard({ label: _('Hardware Subscribers'), value: m2uActive ? ((m2uHw.subs || 0) + ' / 16') : '-', sub: m2uActive ? (_('Bytes') + ': ' + ui.fmtBytes(m2uHw.bytes || 0)) : '-' }),
				ui.kpiCard({ label: _('Tunnel Offload'), value: m2uActive ? fmtInt((m2uHw.vxlan || 0) + (m2uHw.gre || 0)) : '-', sub: m2uActive ? ('VXLAN ' + fmtInt(m2uHw.vxlan || 0) + ' · GRE ' + fmtInt(m2uHw.gre || 0)) : '-' })
			], 4)]);

			dom.content(xrdpHost, [ui.kpiGrid([
				ui.kpiCard({
					label: _('NATC Active Flows'),
					value: runner.driver_loaded ? fmtInt(natc.active_flows || 0) : '-',
					badge: ui.pill(natc.enabled ? _('Enabled') : _('Off'), natc.enabled ? 'ok' : ''),
					sub: runner.driver_loaded ? ('IPv4 ' + fmtInt(natc.active_v4 || 0) + ' · IPv6 ' + fmtInt(natc.active_v6 || 0)) : '-'
				}),
				ui.kpiCard({
					label: _('NATC Table 0 Hits'),
					value: runner.driver_loaded ? fmtInt(natc.tbl0_hits || 0) : '-',
					sub: runner.driver_loaded ? (_('FT bindings') + ': ' + fmtInt(natc.ft_bindings || 0)) : '-'
				}),
				ui.kpiCard({
					label: _('Core 0 Fastpath Hits'),
					value: fp.available ? fmtInt((fp.hits || 0) + (fp.v6_hits || 0)) : '-',
					sub: fp.available ? ('VLAN ' + fmtInt(fp.vlan || 0) + ' · PPPoE ' + fmtInt(fp.pppoe || 0)) : '-'
				}),
				ui.kpiCard({
					label: _('Core 4 HASH L2 FDB'),
					value: (fdb && fdb.active) ? fmtInt(fdb.hits || 0) : (core4 && core4.online ? _('Active') : _('Idle')),
					badge: ui.pill((fdb && fdb.active) ? _('Active') : _('Idle'), (fdb && fdb.active) ? 'ok' : ''),
					sub: (fdb && fdb.active)
						? (_('Learned %s · Moves %s · CAM %d/48').format(fmtInt(fdb.learned || 0), fmtInt(fdb.moves || 0), fdb.cam_used || 0))
						: _('BCM6856 Core 4 hardware FDB')
				})
			], 4)]);
		}

		function hydrateJoiner(isLive) {
			var m2uCfg = (lastData && lastData.msd && lastData.msd.m2u) || {};
			joinEnabled = !!m2uCfg.enabled;
			inJoinIf.value = m2uCfg.ifname || '';
			inJoinRejoin.value = String(m2uCfg.rejoin_sec != null ? m2uCfg.rejoin_sec : 60);
			groupList = Array.isArray(m2uCfg.groups) ? m2uCfg.groups.slice() : [];
			if (isLive) {
				joinerLoaded = true;
				joinerDirty = false;
			}
			renderJoinerSwitch();
			renderGroupTable();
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
					if (!joinerLoaded && !joinerDirty)
						hydrateJoiner(true);
					else if (!joinerLoaded)
						joinerLoaded = true;
				}
				renderLive();
			}).finally(function() {
				pending = null;
				refreshBtn.disabled = false;
			});
			return pending;
		}

		[inJoinIf, inJoinRejoin].forEach(function(inp) {
			inp.addEventListener('input', function() { joinerDirty = true; });
		});

		refreshBtn.addEventListener('click', refreshLive);

		addSubBtn.addEventListener('click', function() {
			if (!L.hasViewPermission()) return;
			var port = parseInt(inSubPort.value, 10);
			var ip = inSubIp.value.trim();
			var mac = inSubMac.value.trim();
			if (!validIpv4(ip)) {
				dom.content(subMsg, [ui.pill(_('Enter a valid subscriber IPv4 address'), 'err')]);
				return;
			}
			if (!validMac(mac)) {
				dom.content(subMsg, [ui.pill(_('Enter a valid subscriber MAC address (aa:bb:cc:dd:ee:ff)'), 'err')]);
				return;
			}
			addSubBtn.disabled = true;
			dom.content(subMsg, [ui.pill(_('Applying'), '')]);
			callSafe(function() {
				return callSetM2uSubscriber('add', port, ip, mac);
			}).then(function(r) {
				addSubBtn.disabled = !L.hasViewPermission();
				if (r && r.ok) {
					inSubIp.value = '';
					inSubMac.value = '';
					dom.content(subMsg, [ui.pill(_('Hardware M2U subscriber added'), 'ok')]);
					refreshLive();
				}
				else {
					dom.content(subMsg, [ui.pill(_('Failed') + ': ' + (r && r.error ? r.error : _('no response')), 'err')]);
				}
			});
		});

		clearSubBtn.addEventListener('click', function() {
			if (!L.hasViewPermission()) return;
			clearSubBtn.disabled = true;
			dom.content(subMsg, [ui.pill(_('Clearing'), '')]);
			callSafe(function() {
				return callSetM2uSubscriber('clear', 0, '', '');
			}).then(function(r) {
				clearSubBtn.disabled = !L.hasViewPermission();
				if (r && r.ok) {
					dom.content(subMsg, [ui.pill(_('Hardware M2U subscribers cleared'), 'ok')]);
					refreshLive();
				}
				else {
					dom.content(subMsg, [ui.pill(_('Failed') + ': ' + (r && r.error ? r.error : _('no response')), 'err')]);
				}
			});
		});

		addGroupBtn.addEventListener('click', function() {
			var g = inNewGroup.value.trim();
			if (!validMcastIpv4(g)) {
				dom.content(joinerMsg, [ui.pill(_('Enter a valid IPv4 multicast address (224.0.1.0 - 239.255.255.255)'), 'err')]);
				return;
			}
			if (groupList.indexOf(g) !== -1) {
				dom.content(joinerMsg, [ui.pill(_('Group already in list'), 'warn')]);
				return;
			}
			if (groupList.length >= 32) {
				dom.content(joinerMsg, [ui.pill(_('Maximum 32 multicast groups reached'), 'warn')]);
				return;
			}
			var prev = groupList.slice();
			var next = groupList.slice();
			next.push(g);
			groupList = next;
			inNewGroup.value = '';
			renderGroupTable();
			persistJoiner(joinEnabled, next, _('Added %s').format(g), function() {
				groupList = prev;
			});
		});

		inNewGroup.addEventListener('keydown', function(ev) {
			if (ev.key === 'Enter') {
				ev.preventDefault();
				addGroupBtn.click();
			}
		});

		joinSaveBtn.addEventListener('click', function() {
			persistJoiner(joinEnabled, groupList, _('Group keeper settings saved'));
		});

		if (lastData)
			hydrateJoiner(!fromCache);
		else {
			renderJoinerSwitch();
			renderGroupTable();
		}
		renderLive();
		if (fromCache)
			refreshLive();

		root = ui.page([
			headerHost,
			alertHost,
			kpiHost,
			ui.card(_('BCM6856 Runner Core 6 (m2u_tunnel)'), [
				runnerCtrlHost,
				runnerStatsHost,
				E('div', { 'class': 'bcm-form-grid bcm-form-grid-3', style: 'padding-top:8px;border-top:1px solid var(--bcm-line)' }, [
					ui.field(_('Egress UNIMAC Port'), inSubPort),
					ui.field(_('Subscriber IPv4'), inSubIp),
					ui.field(_('Subscriber MAC'), inSubMac)
				]),
				E('div', { 'class': 'bcm-row' }, [addSubBtn, clearSubBtn, subMsg])
			], { icon: 'cpu', subtitle: _('Hardware M2U replication table (up to 16 subscribers via /sys/kernel/bcm6856_rnr/m2u_status).') }),
			ui.card(_('Multicast Group Keeper'), [
				joinSwitchHost,
				E('div', { 'class': 'bcm-row', style: 'align-items:flex-end;gap:12px;flex-wrap:wrap' }, [
					E('div', { style: 'flex:1 1 220px;min-width:200px' }, [ui.field(_('Add IPv4 multicast group'), inNewGroup)]),
					addGroupBtn
				]),
				groupTableHost,
				E('div', { 'class': 'bcm-form-grid', style: 'padding-top:8px;border-top:1px solid var(--bcm-line)' }, [
					ui.field(_('Uplink interface'), inJoinIf),
					ui.field(_('Rejoin interval (s)'), inJoinRejoin)
				]),
				E('div', { 'class': 'bcm-row' }, [joinSaveBtn, joinerMsg])
			], { icon: 'radio', subtitle: _('bcm685xx-iptv-m2u-joiner · Max 32 IPv4 multicast groups') }),
			ui.card(_('XRDP / NATC & Runner Dataplane Health'), xrdpHost, { icon: 'activity', compact: true })
		]);

		var stopVisible = null;
		var onPageHide = null;
		var pollFn = null;

		function cleanup() {
			if (disposed)
				return;
			disposed = true;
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
		poll.add(pollFn, 4);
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
