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

function makeTable(headers, rows, emptyText) {
	if (!rows.length)
		return E('p', { class: 'bcm-qos-note' }, [emptyText]);
	return E('div', { class: 'bcm-qos-table-wrap' }, [
		E('table', { class: 'bcm-qos-table' }, [
			E('thead', {}, [E('tr', {}, headers.map(function(h) { return E('th', {}, [h]); }))]),
			E('tbody', {}, rows)
		])
	]);
}

function statTile(label, value, sub, tone) {
	var boxStyle = '';
	var valStyle = '';
	if (tone === 'good') {
		boxStyle = 'border-color:var(--bcm-qos-good-line);background:var(--bcm-qos-good-soft)';
		valStyle = 'color:var(--bcm-qos-good)';
	} else if (tone === 'warn') {
		boxStyle = 'border-color:var(--bcm-qos-warn-line);background:var(--bcm-qos-warn-soft)';
		valStyle = 'color:var(--bcm-qos-warn)';
	}
	return E('div', { class: 'bcm-qos-drill-kpi', style: boxStyle }, [
		E('div', { class: 'bcm-qos-drill-kpi-lbl' }, [label]),
		E('div', { class: 'bcm-qos-drill-kpi-val', style: valStyle }, [value]),
		sub ? E('div', { class: 'bcm-qos-drill-kpi-sub' }, [sub]) : null
	]);
}

function renderLiveVpn(container, data, canWrite, onToggleCore6) {
	var vpn = (data && data.vpn) || {};
	var kmods = vpn.kmods || [];
	var tools = vpn.tools || [];
	var ifaces = vpn.interfaces || [];
	var crypto = vpn.crypto || {};
	var tunnel = vpn.tunnel || {};
	var feats = crypto.features || {};
	var rnrAvailable = !!(data && (data.rnr_available || tunnel.available || (vpn.rnr_cores && vpn.rnr_cores.available)));

	var kmodReady = kmods.filter(function(m) { return m.loaded || m.built_in; }).length;
	var toolReady = tools.filter(function(t) { return t.present; }).length;
	var upIfaces = ifaces.filter(function(i) { return i.operstate === 'up' || i.operstate === 'unknown'; }).length;

	var envRows = [];
	kmods.forEach(function(m) {
		var statusBadge;
		if (m.built_in)
			statusBadge = q.badge(_('Kernel Built-in'), 'good');
		else if (m.loaded)
			statusBadge = q.badge(_('Loaded (ref %d)').format(m.refcnt), 'good');
		else
			statusBadge = q.badge(_('Not loaded'), '');
		envRows.push(E('tr', {}, [
			E('td', { class: 'bcm-qos-mono' }, [m.name]),
			E('td', {}, [_('Kernel Module')]),
			E('td', {}, [statusBadge]),
			E('td', { class: 'bcm-qos-wrap' }, [m.role ? _(m.role) : '—'])
		]));
	});
	tools.forEach(function(t) {
		var sb;
		if (!t.present)
			sb = q.badge(_('Not installed'), '');
		else if (t.running === true)
			sb = q.badge(_('Running'), 'good');
		else if (t.name === 'urngd' && crypto.has_trng)
			sb = q.badge(_('Optional (HW TRNG active)'), 'info');
		else
			sb = q.badge(_('Installed'), 'info');
		envRows.push(E('tr', {}, [
			E('td', { class: 'bcm-qos-mono' }, [t.name]),
			E('td', {}, [_('Userspace Tool')]),
			E('td', {}, [sb]),
			E('td', { class: 'bcm-qos-wrap' }, [(t.role ? _(t.role) : '') + (t.path ? (' (' + t.path + ')') : '')])
		]));
	});

	var ifaceRows = ifaces.map(function(i) {
		var isUp = (i.operstate === 'up' || i.operstate === 'unknown');
		return E('tr', {}, [
			E('td', { class: 'bcm-qos-mono' }, [E('strong', {}, [i.name])]),
			E('td', { class: 'bcm-qos-mono' }, [String(i.mtu || '—')]),
			E('td', { class: 'bcm-qos-mono' }, [q.formatBytes(i.rx_bytes || 0) + ' / ' + q.formatBytes(i.tx_bytes || 0)]),
			E('td', {}, [q.badge(isUp ? _('Active') : (i.operstate || _('Link Down')), isUp ? 'good' : 'warn')])
		]);
	});

	var algos = crypto.algorithms || [];
	var bestByAlgo = {};
	algos.forEach(function(a) {
		if (a.selftest === 'passed' && (bestByAlgo[a.name] == null || a.priority > bestByAlgo[a.name]))
			bestByAlgo[a.name] = a.priority;
	});
	var cryptoRows = algos.map(function(a) {
		var isDefault = a.selftest === 'passed' && bestByAlgo[a.name] === a.priority;
		return E('tr', {}, [
			E('td', { class: 'bcm-qos-mono' }, [a.name]),
			E('td', { class: 'bcm-qos-mono' }, [a.driver]),
			E('td', {}, [a.hw_engine ? q.badge(_('ARMv8 Crypto CE'), 'good') : q.badge(_('ARMv8 NEON SIMD'), 'info')]),
			E('td', { class: 'bcm-qos-mono' }, [String(a.priority)]),
			E('td', {}, [
				a.selftest === 'passed'
					? q.badge(isDefault ? _('Passed · Kernel Default') : _('Passed'), isDefault ? 'good' : '')
					: q.badge(a.selftest || _('unknown'), 'warn')
			])
		]);
	});

	var capSpecs = [
		['AES-CE', !!feats.aes],
		['PMULL', !!feats.pmull],
		['SHA2-CE', !!feats.sha2],
		['SHA1-CE', !!feats.sha1],
		['CRC32', !!feats.crc32],
		['ASIMD / NEON', !!feats.asimd]
	];
	var capPills = E('div', { style: 'display:flex;flex-wrap:wrap;gap:6px;margin:8px 0 10px' }, capSpecs.map(function(spec) {
		return q.badge(spec[0], spec[1] ? 'good' : '');
	}));

	var core6Rec = (vpn.rnr_cores && vpn.rnr_cores.by_id) ? vpn.rnr_cores.by_id['6'] : null;
	var tunnelActive = !!(tunnel.active || (core6Rec && core6Rec.active && core6Rec.role === 'm2u_tunnel'));
	var core6Btn = (canWrite && rnrAvailable) ? E('button', {
		type: 'button',
		class: 'btn cbi-button bcm-qos-btn-sm' + (tunnelActive ? '' : ' cbi-button-action'),
		click: function() {
			if (onToggleCore6) onToggleCore6(core6Btn, tunnelActive);
		}
	}, [tunnelActive ? _('Sleep Core 6') : _('Enable Core 6 (m2u_tunnel)')]) : null;

	var lastGrp = (tunnel.last_grp && tunnel.last_grp !== '' && tunnel.last_grp !== '0.0.0.0') ? tunnel.last_grp : '—';
	var lastVni = (tunnel.last_vni != null && Number(tunnel.last_vni) > 0) ? String(tunnel.last_vni) : '—';
	var entropyBits = Number(crypto.entropy_avail || 0);

	dom.content(container, [
		E('div', { class: 'bcm-qos-grid' }, [
			q.card(
				_('ARMv8 Crypto Extensions · Broadcom Brahma-B53 (2× 1.50 GHz ARMv8-A)'),
				q.badge(crypto.available ? _('CE Active') : _('NEON / SW'), crypto.available ? 'good' : 'warn'),
				[
					E('div', { class: 'bcm-qos-note', style: 'margin:0;color:var(--bcm-qos-text-2);font-weight:500' }, [
						crypto.device || _('Broadcom Brahma-B53 ARMv8 Crypto Extensions')
					]),
					capPills,
					E('p', { class: 'bcm-qos-note', style: 'margin-top:auto' }, [
						_('HW CE drivers: %d · NEON drivers: %d').format(
							(crypto.hw_algos || []).length, (crypto.sw_algos || []).length
						)
					])
				]
			),
			q.card(
				_('Broadcom Hardware TRNG (iproc-rng200)'),
				q.badge(crypto.has_trng ? _('Active · /dev/hwrng') : _('Unavailable'), crypto.has_trng ? 'good' : 'warn'),
				[
					E('div', { class: 'bcm-qos-kpi bcm-qos-mono' }, [crypto.trng || '—']),
					E('p', { class: 'bcm-qos-note', style: 'color:var(--bcm-qos-text);font-weight:500' }, [
						_('Kernel Entropy Pool: %s bits · IRQs: %s').format(fmtNum(entropyBits), fmtNum(crypto.irq_total || 0))
					]),
					E('p', { class: 'bcm-qos-note', style: 'margin-top:auto' }, [
						crypto.has_trng
							? _('Direct /dev/hwrng kernel entropy feeding is active; urngd is optional/redundant.')
							: _('No hardware TRNG bound to /dev/hwrng; fallback software entropy daemon (urngd) recommended.')
					])
				]
			),
			q.card(
				_('Active VPN / Tunnel Interfaces'),
				upIfaces > 0 ? q.badge(_('%d active').format(upIfaces), 'good') : q.badge(_('None active'), ''),
				[
					E('div', { class: 'bcm-qos-kpi' }, [_('%d interfaces').format(ifaces.length)]),
					E('p', { class: 'bcm-qos-note', style: 'margin-top:auto' }, [
						_('Kernel components ready: %d / %d · Userspace tools: %d / %d').format(kmodReady, kmods.length, toolReady, tools.length)
					])
				]
			)
		]),
		q.card(
			_('Runner Core 6 M2U & Tunnel Offload (m2u_tunnel)'),
			E('div', { style: 'display:inline-flex;align-items:center;gap:8px;flex-wrap:wrap' }, [
				q.badge(
					rnrAvailable ? (tunnelActive ? _('HW Active') : _('Idle / Standby')) : _('Unavailable'),
					rnrAvailable ? (tunnelActive ? 'good' : '') : ''
				),
				core6Btn
			]),
			[
				E('div', { class: 'bcm-qos-drill-kpis', style: 'margin-bottom:10px' }, [
					statTile(
						_('Tunnel & Mcast Packets'),
						fmtNum(tunnel.pkts || 0),
						_('Ops %s · Volume %s').format(fmtNum(tunnel.ops || 0), q.formatBytes(tunnel.bytes || 0)),
						tunnelActive ? 'good' : ''
					),
					statTile(
						_('VXLAN / GRE / MAP-T'),
						fmtNum(tunnel.vxlan || 0) + ' / ' + fmtNum(tunnel.gre || 0) + ' / ' + fmtNum(tunnel.mapt_6in4 || 0),
						_('VXLAN · GRE · MAP-T / 6in4'),
						''
					),
					statTile(
						_('Multicast v4 / v6'),
						fmtNum(tunnel.mcast_v4 || 0) + ' / ' + fmtNum(tunnel.mcast_v6 || 0),
						_('M2U Replicas %s · IGMP %s').format(fmtNum(tunnel.m2u_replicas || 0), fmtNum(tunnel.igmp || 0)),
						''
					),
					statTile(
						_('M2U Subscribers'),
						fmtNum(tunnel.subs || 0),
						_('Last VNI %s · Last Group %s').format(lastVni, lastGrp),
						''
					)
				]),
				E('p', { class: 'bcm-qos-note', style: 'margin:0' }, [
					tunnelActive
						? _('VXLAN: %s · GRE: %s · MAP-T/6in4: %s · IPv4 Mcast: %s · IPv6 Mcast: %s · M2U Replicas: %s · Subscribers: %s · Last VNI: %s · Last Group: %s').format(
							fmtNum(tunnel.vxlan || 0), fmtNum(tunnel.gre || 0), fmtNum(tunnel.mapt_6in4 || 0),
							fmtNum(tunnel.mcast_v4 || 0), fmtNum(tunnel.mcast_v6 || 0), fmtNum(tunnel.m2u_replicas || 0),
							fmtNum(tunnel.subs || 0), lastVni, lastGrp
						)
						: _('Core 6 (m2u_tunnel) is currently sleeping. Click "Enable Core 6 (m2u_tunnel)" above to arm hardware VXLAN / GRE / MAP-T and multicast-to-unicast acceleration.')
				])
			]
		),
		q.card(
			_('Active Tunnel & VPN Network Interfaces'),
			q.badge(_('%d detected').format(ifaces.length), ifaces.length ? 'good' : ''),
			[makeTable(
				[_('Net Interface'), _('MTU'), _('RX / TX Volume'), _('State')],
				ifaceRows,
				_('No active WireGuard, TUN/TAP, L2TP, PPTP, GRE, or VXLAN interfaces detected.')
			)]
		),
		q.card(
			_('Crypto & Tunnel Kernel Components / Tools'),
			q.badge(_('%d / %d ready').format(kmodReady, kmods.length), kmodReady > 0 ? 'good' : ''),
			[makeTable(
				[_('Component'), _('Category'), _('Status'), _('Role / Path')],
				envRows,
				_('Unable to read module and daemon status.')
			)]
		),
		q.card(
			_('Kernel Crypto Priority Table (/proc/crypto)'),
			q.badge('/proc/crypto', ''),
			[makeTable(
				[_('Algorithm'), _('Driver'), _('Execution Unit'), _('Priority'), _('Self-Test & Selection')],
				cryptoRows,
				_('Unable to read /proc/crypto algorithm list.')
			)]
		)
	]);
}

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,

	render: function() {
		var guideEl = q.guideCard(_('BCM6856 ARMv8 Crypto Extensions, TRNG & Runner Core 6 Tunnels'), [
			_('1. Broadcom Brahma-B53 (2× 1.50 GHz ARMv8-A) provides hardware ARMv8 AES-CE, PMULL, SHA2-CE, SHA1-CE, CRC32, and ASIMD / NEON ChaCha20-Poly1305 acceleration for WireGuard, IPsec, OpenVPN, and kTLS.'),
			_('2. Broadcom iproc-rng200 hardware TRNG feeds /dev/hwrng directly into the Linux kernel entropy pool; userspace urngd is optional/redundant while iproc-rng200 is active.'),
			_('3. Runner Core 6 (m2u_tunnel) accelerates VXLAN, GRE, MAP-T/6in4, and IPv4/IPv6 multicast-to-unicast offload counters and can be armed or slept directly below.')
		]);
		var liveMount = E('div');
		var rnrMount = E('div');
		var refreshRnr = rnrHook.mount(rnrMount, ['m2u', 'natc'], _('BCM6856 Runner Core 6 Tunnel & Multicast Offload'), false);
		var combinedLive = E('div', {}, [guideEl, liveMount, rnrMount]);
		var lastRefresh = null;
		var canWrite = L.hasViewPermission();

		function toggleCore6(btn, currentlyActive) {
			var nextRole = currentlyActive ? 'idle' : 'm2u_tunnel';
			if (btn) btn.disabled = true;
			q.callRnrSetCoreRole(6, nextRole).then(function(res) {
				if (btn) btn.disabled = false;
				if (res && res.ok === false) {
					luciUi.addNotification(null, E('p', {}, [_('Core 6 switch failed: %s').format(res.error || _('Unknown error'))]), 'warning');
					return;
				}
				luciUi.addNotification(null, E('p', {}, [
					nextRole === 'idle'
						? _('Runner Core 6 placed into idle power-saving mode.')
						: _('Runner Core 6 armed (m2u_tunnel).')
				]), 'info');
				refreshRnr(true);
				if (lastRefresh) lastRefresh();
			}).catch(function(err) {
				if (btn) btn.disabled = false;
				luciUi.addNotification(null, E('p', {}, [(err && err.message) ? err.message : String(err)]), 'error');
			});
		}

		return q.setupLivePage(
			_('ARMv8 Crypto, VPN & Tunnel Acceleration'),
			_('Live Broadcom Brahma-B53 (2× 1.50 GHz ARMv8-A) AES-CE/PMULL/SHA2/CRC32, ChaCha20-Poly1305 NEON, iproc-rng200 TRNG, Runner Core 6 VXLAN/GRE/MAP-T/M2U, and VPN interfaces.'),
			combinedLive,
			function(next) {
				renderLiveVpn(liveMount, next, canWrite, toggleCore6);
				refreshRnr();
			},
			null,
			{
				hideApply: true,
				statusScope: 'vpn',
				eyebrow: _('Broadcom BCM68560_B1 Network Security · Brahma-B53 ARMv8 Crypto + iproc-rng200 TRNG + Runner Core 6'),
				extraControls: [
					function(refreshFn) { lastRefresh = refreshFn; return null; }
				]
			}
		);
	}
});
