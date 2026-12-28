// SPDX-License-Identifier: GPL-2.0-or-later
'use strict';
'require view';
'require dom';
'require form';
'require rpc';
'require ui as luciUi';
'require uci';
'require bcm685xx-qos.common as q';

var callMirrorCmd = rpc.declare({
	object: 'luci.bcm685xx-qos',
	method: 'mirror_cmd',
	params: ['cmd'],
	expect: { '': {} },
	reject: true
});

var UNIMAC_PORTS = [
	['eth0', 'eth0 (2.5G WAN / YT8821C)', 2500],
	['eth1', 'eth1 (LAN3 / EGPHY 1G)', 1000],
	['eth2', 'eth2 (LAN2 / EGPHY 1G)', 1000],
	['eth3', 'eth3 (LAN1 / EGPHY 1G)', 1000]
];

var UNIMAC_META = {};
UNIMAC_PORTS.forEach(function(p) {
	UNIMAC_META[p[0]] = { label: p[1], maxSpeed: p[2] };
});

function fmtNum(n) {
	if (n == null || !isFinite(Number(n)))
		return '—';
	return Number(n).toLocaleString();
}

function fmtPortSpeed(info) {
	if (!info || !info.carrier)
		return '—';
	if (info.speed > 0)
		return _('%d Mbps').format(info.speed) + (info.duplex ? (' · ' + info.duplex) : '');
	return _('Link Up');
}

function getUciList(raw) {
	if (Array.isArray(raw))
		return raw.map(function(s) { return String(s).trim(); }).filter(Boolean);
	if (typeof raw === 'string' && raw.trim())
		return raw.trim().split(/[\s,;]+/).filter(Boolean);
	return [];
}

return view.extend({
	load: function() {
		return uci.load('bcm685xx_qos');
	},

	render: function() {
		var dynamicMount = E('div');
		var guideEl = q.guideCard(_('How BCM6856 UNIMAC Port Mirroring Works'), [
			_('1. Mirrors traffic from selected BCM6856 UNIMAC ports (eth0–eth3) to a dedicated monitor port using Linux tc clsact + matchall mirred rules.'),
			_('2. The target monitor port is automatically excluded from source ports to prevent loopback storms.'),
			_('3. Disable mirroring or click "Clear Mirror Rules" after packet capture to avoid consuming monitor port bandwidth.')
		]);
		var liveMount = E('div', {}, [guideEl, dynamicMount]);
		var lastRefresh = null;
		var canWrite = L.hasViewPermission();

		function renderLiveMirror(data) {
			var mirror = (data && data.mirror) || {};
			var niPorts = Array.isArray(data && data.ni_ports) ? data.ni_ports : [];
			var rnr = (data && data.rnr) || {};
			var enabled = !!mirror.enabled;
			var sources = Array.isArray(mirror.sources) ? mirror.sources : [];

			var uciEnabled = uci.get('bcm685xx_qos', 'global', 'mirror_enabled') === '1';
			var uciMonitorPort = uci.get('bcm685xx_qos', 'global', 'mirror_port') || '';
			var uciSources = getUciList(uci.get('bcm685xx_qos', 'global', 'mirror_src'));

			var monitorPort = mirror.monitor_port || (uciEnabled ? uciMonitorPort : '') || null;
			var activeSourceDevs = sources.length
				? sources.map(function(s) { return s.dev; }).filter(Boolean)
				: (uciEnabled ? uciSources.filter(function(d) { return d !== monitorPort; }) : []);

			var sourceSet = {};
			activeSourceDevs.forEach(function(d) { sourceSet[d] = true; });

			var portByDev = {};
			niPorts.forEach(function(p) {
				if (p && p.device) portByDev[p.device] = p;
			});

			var monInfo = monitorPort ? (portByDev[monitorPort] || null) : null;
			var monSpeed = (monInfo && monInfo.carrier && monInfo.speed > 0)
				? Number(monInfo.speed)
				: (monitorPort && UNIMAC_META[monitorPort] ? UNIMAC_META[monitorPort].maxSpeed : 0);

			/* Detect link-down monitor port and speed-mismatch warnings */
			var warnings = [];
			if (monitorPort && monInfo && !monInfo.carrier) {
				warnings.push(
					_('Monitor port %s is currently link-down. Mirrored frames transmitted to a link-down port are dropped — connect a capture host before starting Wireshark/tcpdump.').format(monitorPort)
				);
			}
			if (monitorPort && activeSourceDevs.length > 0 && monSpeed > 0) {
				var slowerNotes = [];
				activeSourceDevs.forEach(function(dev) {
					var sInfo = portByDev[dev] || null;
					var sSpeed = (sInfo && sInfo.carrier && sInfo.speed > 0)
						? Number(sInfo.speed)
						: (UNIMAC_META[dev] ? UNIMAC_META[dev].maxSpeed : 0);
					if (sSpeed > monSpeed) {
						slowerNotes.push(_('%s (%d Mbps) → %s (%d Mbps)').format(dev, sSpeed, monitorPort, monSpeed));
					}
				});
				if (slowerNotes.length) {
					warnings.push(
						_('Monitor bandwidth bottleneck: %s. Mirroring a faster port into a slower monitor port can cause egress drops during bursts — consider mirroring a single direction or capturing a specific host.').format(slowerNotes.join(', '))
					);
				}
			}

			var warningNodes = warnings.map(function(msg) {
				return E('div', {
					class: 'bcm-qos-notice',
					style: 'border-color:var(--bcm-qos-warn-line);background:var(--bcm-qos-warn-soft)'
				}, [
					E('strong', { style: 'color:var(--bcm-qos-warn)' }, [_('Port Warning: ')]),
					msg
				]);
			});

			var natcNotice = (rnr && rnr.enabled) ? E('div', {
				class: 'bcm-qos-notice',
				style: 'border-color:var(--bcm-qos-accent-line);background:var(--bcm-qos-accent-soft)'
			}, [
				E('div', { style: 'display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px' }, [
					E('div', { style: 'flex:1 1 320px;min-width:0' }, [
						E('div', { style: 'display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:4px' }, [
							E('strong', {}, [_('NATC Hardware Fastpath Capture Notice')]),
							q.badge(_('NATC Active · %s flows').format(fmtNum(rnr.active_flows || 0)), 'info')
						]),
						E('span', {}, [
							_('Runner Core 0 NATC hardware-offloaded flows bypass Linux tc clsact/mirred, so only CPU-path packets are mirrored while NATC is active. To capture a single host in full without disabling global 2.5G hardware offload, add a TCAM Proxy Bypass rule for that host IP/MAC.')
						])
					]),
					E('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;align-items:center' }, [
						E('a', {
							href: L.url(q.ROUTES.accel_tcam),
							class: 'btn cbi-button cbi-button-action bcm-qos-btn-sm'
						}, [_('TCAM Proxy Bypass ↗')]),
						E('a', {
							href: L.url(q.ROUTES.accel_offload),
							class: 'btn cbi-button bcm-qos-btn-sm'
						}, [_('Hardware Offload ↗')])
					])
				])
			]) : null;

			var clearBtn = canWrite ? E('button', {
				type: 'button',
				class: 'btn cbi-button cbi-button-remove bcm-qos-btn-sm',
				click: function() {
					clearBtn.disabled = true;
					callMirrorCmd('clear').then(function(res) {
						clearBtn.disabled = false;
						if (res && res.ok === false) {
							luciUi.addNotification(null, E('p', {}, [_('Clear failed: %s').format(res.error || _('Unknown error'))]), 'warning');
							return;
						}
						luciUi.addNotification(null, E('p', {}, [_('Cleared BCM6856 port mirror rules.')]), 'info');
						if (lastRefresh) lastRefresh();
					}).catch(function(err) {
						clearBtn.disabled = false;
						luciUi.addNotification(null, E('p', {}, [err && err.message ? err.message : String(err)]), 'error');
					});
				}
			}, [_('Clear Mirror Rules')]) : null;

			var rows = sources.map(function(s) {
				var dirs = [];
				if (s.ingress) dirs.push(q.badge(_('Ingress (RX)'), 'info'));
				if (s.egress) dirs.push(q.badge(_('Egress (TX)'), 'info'));
				if (!dirs.length) dirs.push(q.badge(_('None'), ''));

				var sInfo = s.dev ? (portByDev[s.dev] || null) : null;
				var tgtDev = s.target || monitorPort || '—';
				var tInfo = portByDev[tgtDev] || null;
				var speedMismatch = !!(sInfo && tInfo && sInfo.carrier && tInfo.carrier && sInfo.speed > 0 && tInfo.speed > 0 && sInfo.speed > tInfo.speed);

				return E('tr', {}, [
					E('td', { class: 'bcm-qos-mono' }, [
						E('strong', {}, [s.dev || '—']),
						sInfo ? E('span', { class: 'bcm-qos-note', style: 'margin-left:6px' }, [fmtPortSpeed(sInfo)]) : null
					]),
					E('td', {}, [E('div', { style: 'display:flex;flex-wrap:wrap;gap:6px' }, dirs)]),
					E('td', { class: 'bcm-qos-mono' }, [
						tgtDev,
						speedMismatch ? E('span', { style: 'margin-left:6px' }, [q.badge(_('Slower Target'), 'warn')]) : null
					]),
					E('td', {}, [q.badge(_('tc clsact / mirred'), 'info')])
				]);
			});
			if (!rows.length) {
				rows.push(E('tr', {}, [
					E('td', { colspan: 4, class: 'bcm-qos-note' }, [_('No active tc mirred rules installed.')])
				]));
			}

			var portRows = UNIMAC_PORTS.map(function(meta) {
				var dev = meta[0];
				var p = portByDev[dev] || null;
				var isMon = (monitorPort === dev);
				var isSrc = !!sourceSet[dev];
				var roleBadge = isMon
					? q.badge(_('Monitor Target'), (p && !p.carrier) ? 'warn' : 'info')
					: (isSrc ? q.badge(_('Mirrored Source'), 'warn') : q.badge(_('Idle'), ''));
				var linkBadge = !p
					? q.badge(_('Unavailable'), '')
					: (p.carrier ? q.badge(_('Link Up'), 'good') : q.badge(_('Link Down'), isMon ? 'warn' : ''));
				return E('tr', {}, [
					E('td', { class: 'bcm-qos-mono' }, [E('strong', {}, [dev])]),
					E('td', {}, [meta[1]]),
					E('td', {}, [linkBadge]),
					E('td', { class: 'bcm-qos-mono' }, [fmtPortSpeed(p)]),
					E('td', { class: 'bcm-qos-mono' }, [p ? (q.formatBytes(p.rx_bytes) + ' / ' + q.formatBytes(p.tx_bytes)) : '—']),
					E('td', {}, [roleBadge])
				]);
			});

			var monBadgeText = !monitorPort ? _('None')
				: (!monInfo ? _('Assigned')
					: (monInfo.carrier ? (monInfo.speed > 0 ? _('%d Mbps Up').format(monInfo.speed) : _('Link Up')) : _('Link Down')));
			var monBadgeTone = !monitorPort ? '' : (!monInfo ? 'info' : (monInfo.carrier ? 'good' : 'warn'));

			dom.content(dynamicMount, [
				natcNotice
			].concat(warningNodes).concat([
				E('div', { class: 'bcm-qos-grid' }, [
					q.card(
						_('Mirror Session Status'),
						q.badge(enabled ? _('Mirroring Active') : _('Disabled'), enabled ? 'warn' : 'good'),
						[
							E('div', { class: 'bcm-qos-kpi' }, [
								enabled ? _('%d source port(s)').format(sources.length) : _('Inactive')
							]),
							E('p', { class: 'bcm-qos-note' }, [
								_('Backend: %s').format(mirror.backend || 'bcm6856_tc_mirred')
							])
						]
					),
					q.card(
						_('Target Monitor Port'),
						q.badge(monBadgeText, monBadgeTone),
						[
							E('div', { class: 'bcm-qos-kpi bcm-qos-mono' }, [monitorPort || '—']),
							E('p', { class: 'bcm-qos-note' }, [
								monInfo
									? _('Link: %s · Speed: %s · RX / TX: %s / %s').format(
										monInfo.carrier ? _('Link Up') : _('Link Down'),
										fmtPortSpeed(monInfo),
										q.formatBytes(monInfo.rx_bytes),
										q.formatBytes(monInfo.tx_bytes)
									)
									: _('Connect your capture host running Wireshark or tcpdump to this Ethernet port.')
							])
						]
					)
				]),
				q.card(
					_('Live UNIMAC Port Status (eth0–eth3)'),
					q.badge(_('%d / %d up').format(
						UNIMAC_PORTS.filter(function(m) { return portByDev[m[0]] && portByDev[m[0]].carrier; }).length,
						UNIMAC_PORTS.length
					), 'info'),
					[
						E('div', { class: 'bcm-qos-table-wrap' }, [
							E('table', { class: 'bcm-qos-table' }, [
								E('thead', {}, [E('tr', {}, [
									E('th', {}, [_('Port')]),
									E('th', {}, [_('PHY / Role')]),
									E('th', {}, [_('Link State')]),
									E('th', {}, [_('Negotiated Speed')]),
									E('th', {}, [_('RX / TX Bytes')]),
									E('th', {}, [_('Mirror Role')])
								])]),
								E('tbody', {}, portRows)
							])
						])
					]
				),
				q.card(
					_('Active Port Mirror Rules'),
					clearBtn || q.badge(enabled ? _('Active') : _('Idle'), ''),
					[
						E('div', { class: 'bcm-qos-table-wrap' }, [
							E('table', { class: 'bcm-qos-table' }, [
								E('thead', {}, [E('tr', {}, [
									E('th', {}, [_('Source Port')]),
									E('th', {}, [_('Direction')]),
									E('th', {}, [_('Target Port')]),
									E('th', {}, [_('Engine')])
								])]),
								E('tbody', {}, rows)
							])
						])
					]
				)
			]));
		}

		var m = new form.Map('bcm685xx_qos', null, null);
		var sg = m.section(form.NamedSection, 'global', 'global', _('BCM6856 Port Mirroring Settings'));
		sg.anonymous = true;
		sg.addremove = false;

		var o;
		o = sg.option(form.Flag, 'mirror_enabled', _('Enable Port Mirroring'),
			_('Installs tc clsact + matchall mirred rules to copy selected UNIMAC port frames to the target monitor port.'));
		o.default = '0';
		o.rmempty = false;

		o = sg.option(form.MultiValue, 'mirror_src', _('Source Ports to Mirror'),
			_('Select one or more UNIMAC ports to mirror. The target monitor port is automatically excluded from sources.'));
		o.depends('mirror_enabled', '1');
		o.rmempty = true;
		UNIMAC_PORTS.forEach(function(p) { o.value(p[0], p[1]); });

		o = sg.option(form.ListValue, 'mirror_dir', _('Mirror Direction'));
		o.depends('mirror_enabled', '1');
		o.default = 'both';
		o.value('both', _('Ingress + Egress (RX + TX)'));
		o.value('ingress', _('Ingress (RX) only'));
		o.value('egress', _('Egress (TX) only'));

		o = sg.option(form.ListValue, 'mirror_port', _('Target Monitor Port'),
			_('Packets copied from source ports are transmitted out of this Ethernet port.'));
		o.depends('mirror_enabled', '1');
		o.default = 'eth3';
		UNIMAC_PORTS.forEach(function(p) { o.value(p[0], p[1]); });

		return m.render().then(function(formNode) {
			return q.setupLivePage(
				_('BCM6856 UNIMAC Port Mirroring'),
				_('Mirror selected Broadcom BCM6856 UNIMAC ports (eth0–eth3) to a dedicated capture port via tc matchall mirred.'),
				liveMount,
				function(next) { renderLiveMirror(next); },
				formNode,
				{
					statusScope: 'mirror',
					eyebrow: _('Broadcom BCM68560_B1 Network Security · UNIMAC tc clsact/mirred & NATC Capture Guidance'),
					extraControls: [
						function(refreshFn) { lastRefresh = refreshFn; return null; }
					]
				}
			);
		});
	}
});
