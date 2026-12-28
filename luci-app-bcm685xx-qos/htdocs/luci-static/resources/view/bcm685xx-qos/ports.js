// SPDX-License-Identifier: GPL-2.0-or-later
'use strict';
'require dom';
'require form';
'require uci';
'require view';
'require bcm685xx-qos.common as qos';
'require bcm685xx-qos.rnr_hook as rnrHook';

return view.extend({
	load: function() {
		return uci.load('bcm685xx_qos');
	},

	render: function() {
		var dynamicMount = E('div');
		var adviceCard = qos.card(_('BCM6856 SQM & Hardware CNPL Usage Advice'), qos.badge(_('Best Practice'), 'info'), [
			E('ul', { class: 'bcm-qos-note', style: 'margin:0;padding-left:18px;line-height:1.8' }, [
				E('li', {}, [
					E('strong', {}, [_('CAKE DiffServ8 on WAN (eth0 / pppoe-wan):')]), ' ',
					_('Pairs directly with bcm685xx_qos_mangle DiffServ8 DSCP marking (Q7=CS6, Q6=EF, Q5=AF41, Q4=AF31, Q3=AF21, Q2=CS0, Q1=AF11, Q0=CS1) and per-host fairness (dual-srchost / dual-dsthost).')
				]),
				E('li', {}, [
					E('strong', {}, [_('BCM6856 Runner Core 1 CNPL trTCM Hardware Policers:')]), ' ',
					_('Enable CNPL per-port CIR/PIR hardware policing for 0% CPU wire-speed port capping while keeping Runner Core 0 NATC fastpath active.')
				]),
				E('li', {}, [
					E('strong', {}, [_('IFB Ingress CAKE:')]), ' ',
					_('Redirects WAN RX traffic through ifb4<dev> into CAKE ingress mode so downstream downloads never saturate the modem queue.')
				])
			])
		]);
		var liveMount = E('div', {}, [dynamicMount, adviceCard]);
		var rnrBadgeMount = E('span', { style: 'display:inline-flex;align-items:center' });
		var refreshRnrBadge = rnrHook.mountBadge(rnrBadgeMount, ['qos'], _('Runner Core 1 QoS'));

		function formatShaperRate(eg) {
			if (eg && eg.rate_kbps > 0) {
				if (eg.rate_kbps >= 1000000 && eg.rate_kbps % 1000000 === 0)
					return (eg.rate_kbps / 1000000) + ' Gbps';
				if (eg.rate_kbps >= 1000) {
					var mbps = eg.rate_kbps / 1000;
					return (eg.rate_kbps % 1000 === 0 ? mbps.toFixed(0) : mbps.toFixed(1).replace(/\.0$/, '')) + ' Mbps';
				}
				return eg.rate_kbps + ' kbps';
			}
			return (eg && eg.rate) ? eg.rate : '';
		}

		function formatEgressState(eg) {
			if (!eg) return _('Default / Unlimited');
			if (eg.mode === 'cake') {
				var bw = eg.cake_bandwidth_kbps > 0 ? formatShaperRate(eg) : _('Unlimited');
				return _('CAKE (%s · %s)').format(eg.cake_diffserv || 'diffserv8', bw);
			}
			if (eg.mode === 'tbf+ets')
				return _('Linux tc ETS (%d SP + WRR) + TBF %s').format(eg.strict || 0, formatShaperRate(eg));
			if (eg.mode === 'tbf+sp')
				return _('Linux tc Strict Priority + TBF %s').format(formatShaperRate(eg));
			if (eg.mode === 'tbf+fq_codel')
				return _('FQ-CoDel + TBF %s').format(formatShaperRate(eg));
			if (eg.mode === 'tbf')
				return _('TBF Shaper %s (burst %s)').format(formatShaperRate(eg), eg.burst || '64Kb');
			if (eg.mode === 'sp') return _('Linux tc Strict Priority (8-Band)');
			if (eg.mode === 'ets') return _('Linux tc ETS (%d SP + WRR)').format(eg.strict || 0);
			if (eg.mode === 'fq_codel') return _('FQ-CoDel AQM');
			return _('Default / Unlimited');
		}

		function renderLive(data) {
			var ports = data.ni_ports || [];
			var ar = data.autorate || {};
			var cnpl = data.rnr_qos || {};

			var arCard = qos.card(_('RTT Autorate Dynamic Shaper Telemetry'),
				qos.badge(ar.running ? _('%s · %s').format(ar.action || 'running', ar.backend || 'auto') : _('Disabled / Standby'), ar.running ? 'good' : ''),
				[
					E('div', { class: 'bcm-qos-kpi' }, [
						ar.running ? qos.formatKbpsLimit(ar.up_kbps) : _('Autorate Not Running')
					]),
					E('p', { class: 'bcm-qos-note' }, [
						ar.running
							? _('Reflector %s · Current RTT %sms · EWMA %sms · Range [%s .. %s] · Dev %s').format(
								ar.reflector || '—',
								ar.rtt_ms != null ? ar.rtt_ms : '—',
								ar.rtt_ewma_ms != null ? ar.rtt_ewma_ms : '—',
								qos.formatKbpsLimit(ar.up_min_kbps),
								qos.formatKbpsLimit(ar.up_max_kbps),
								ar.wan_dev || 'eth0')
							: _('Monitors reflector RTT EWMA and dynamically adjusts Linux CAKE bandwidth, BCM6856 CNPL hardware policer, or tc TBF to eliminate ISP bufferbloat.')
					])
				]
			);

			var rows = ports.map(function(p) {
				var qd = p.qdisc || { mode: 'none' };
				var cp = p.cnpl || null;
				var cnplText = (cp && cp.enabled)
					? _('CIR %s / PIR %s (R:%d)').format(qos.formatKbpsLimit(cp.cir_kbps), qos.formatKbpsLimit(cp.pir_kbps), cp.red || 0)
					: _('Unlimited');
				var ps = p.pause || {};
				var pauseText = !p.carrier ? '—' : ((ps.rx && ps.tx) ? _('RX / TX') : (ps.rx ? _('RX only') : (ps.tx ? _('TX only') : _('Off'))));
				return E('tr', {}, [
					E('td', { class: 'bcm-qos-mono' }, [E('strong', {}, [p.device])]),
					E('td', {}, [qos.badge(p.carrier ? (p.speed ? _('%d Mbps').format(p.speed) : _('Link Up')) : _('No Link'), p.carrier ? 'good' : '')]),
					E('td', {}, [pauseText]),
					E('td', {}, [formatEgressState(qd)]),
					E('td', { class: 'bcm-qos-mono' }, [cnplText])
				]);
			});

			var portCard = qos.card(
				_('Live BCM6856 UNIMAC Port Queueing, CAKE & CNPL Policers'),
				qos.badge(_('%d ports · %d CNPL active').format(ports.length, cnpl.active_count != null ? cnpl.active_count : (cnpl.active || 0)), 'info'),
				[
					E('div', { class: 'bcm-qos-table-wrap' }, [
						E('table', { class: 'bcm-qos-table' }, [
							E('thead', {}, [E('tr', {}, [
								E('th', {}, [_('Net Interface')]),
								E('th', {}, [_('Link Speed')]),
								E('th', {}, [_('802.3x Pause')]),
								E('th', {}, [_('Linux tc Egress Qdisc')]),
								E('th', {}, [_('CNPL Hardware Policer')])
							])]),
							E('tbody', {}, rows)
						])
					])
				]
			);

			dom.content(dynamicMount, [arCard, portCard]);
		}

		var m = new form.Map('bcm685xx_qos');

		/* Section 1: RTT Autorate Configuration */
		var sAr = m.section(form.NamedSection, 'autorate', 'autorate', _('RTT Autorate Dynamic Shaping Daemon'));
		sAr.addremove = false;
		sAr.anonymous = false;

		var o = sAr.option(form.Flag, 'enabled', _('Enable RTT Autorate Daemon'),
			_('Runs lightweight procd-managed latency probes (<0.3% CPU) and scales uplink shaping rate down during latency spikes and back up when clean.'));
		o.default = '0'; o.rmempty = false;

		o = sAr.option(form.ListValue, 'target_mode', _('Shaping Backend'));
		o.value('auto', _('Auto (Prefer CAKE if active, else CNPL Hardware Policer, else tc TBF)'));
		o.value('cnpl_policer', _('BCM6856 Runner Core 1 CNPL Hardware Policer'));
		o.value('tc_cake', _('Linux CAKE Root Bandwidth Only'));
		o.value('tc_tbf', _('Linux tc TBF Shaper Only'));
		o.default = 'auto'; o.rmempty = false;

		o = sAr.option(form.Value, 'wan_dev', _('WAN Device (auto / eth0 / pppoe-wan)'));
		o.default = 'auto';

		o = sAr.option(form.Value, 'cnpl_port', _('CNPL Hardware Port Index (0..6, default 5 = eth0 WAN, 6 = pon0)'));
		o.datatype = 'range(0,6)'; o.default = '5';

		o = sAr.option(form.Value, 'reflectors', _('Ping Reflectors (space-separated)'));
		o.default = '223.5.5.5 119.29.29.29 114.114.114.114';

		o = sAr.option(form.Value, 'interval_ms', _('Probe Interval (ms)'));
		o.datatype = 'range(250,60000)'; o.default = '500';

		o = sAr.option(form.Value, 'up_min_kbps', _('Minimum Rate Floor (kbps)'));
		o.datatype = 'range(128,10000000)'; o.default = '30000';

		o = sAr.option(form.Value, 'up_base_kbps', _('Starting Base Rate (kbps)'));
		o.datatype = 'range(128,10000000)'; o.default = '100000';

		o = sAr.option(form.Value, 'up_max_kbps', _('Maximum Rate Ceiling (kbps)'));
		o.datatype = 'range(128,10000000)'; o.default = '150000';

		o = sAr.option(form.Value, 'rtt_low_ms', _('Clean RTT Threshold (ms, ramp up)'));
		o.datatype = 'range(1,2000)'; o.default = '10';

		o = sAr.option(form.Value, 'rtt_high_ms', _('Congestion RTT Threshold (ms, step down)'));
		o.datatype = 'range(2,5000)'; o.default = '25';

		/* Section 2: Per-Port CNPL Hardware trTCM Policing & Linux tc Shaping */
		var sPort = m.section(form.GridSection, 'port', _('CNPL Hardware trTCM Port Policing & Linux tc (CAKE / ETS / TBF) Shaping'),
			_('Configure BCM6856 Runner Core 1 CNPL hardware trTCM port rate limiting (0% CPU) and/or Linux tc shaping (CAKE DiffServ8, ETS, Strict Priority, FQ-CoDel, TBF, IFB ingress) per interface.'));
		sPort.addremove = true;
		sPort.anonymous = true;

		o = sPort.option(form.Flag, 'enabled', _('Enabled'));
		o.default = '1'; o.rmempty = false; o.forcewrite = true; o.editable = true;

		o = sPort.option(form.ListValue, 'device', _('Port Interface'));
		['eth0', 'eth1', 'eth2', 'eth3', 'pppoe-wan', 'pon0', 'wan', 'lan1', 'lan2', 'lan3', 'lan4'].forEach(function(d) { o.value(d, d); });
		o.rmempty = false;
		o.validate = function(section_id, value) {
			var val = String(value || '').trim();
			if (!val || !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$/.test(val))
				return _('Please select a valid network port');
			var dup = false;
			uci.sections('bcm685xx_qos', 'port', function(sec) {
				if (sec['.name'] !== section_id && sec.device === val)
					dup = true;
			});
			if (dup)
				return _('A configuration rule already exists for this port; please edit the existing row');
			return true;
		};

		o = sPort.option(form.ListValue, 'egress_mode', _('Egress Scheduler'));
		o.value('cake', _('CAKE SQM (DiffServ8 + Per-Host Fairness)'));
		o.value('ets', _('Linux tc ETS (SP + WRR, 8-Band)'));
		o.value('sp', _('Linux tc Strict Priority (8-Band)'));
		o.value('fq_codel', _('FQ-CoDel AQM'));
		o.value('none', _('None (Default Qdisc / TBF Only)'));
		o.default = 'cake';
		o.rmempty = false;
		o.forcewrite = true;

		o = sPort.option(form.ListValue, 'cake_diffserv', _('CAKE DiffServ Tier'));
		o.value('diffserv8', _('diffserv8 (8-Tier QoS Match)'));
		o.value('diffserv4', _('diffserv4 (4-Tier Video/Voice/Bulk)'));
		o.value('besteffort', _('besteffort (Single-Tier Fairness)'));
		o.default = 'diffserv8';
		o.depends('egress_mode', 'cake');
		o.modalonly = true;

		o = sPort.option(form.Value, 'strict_bands', _('Strict Top Queues (0..8)'));
		o.datatype = 'range(0,8)'; o.default = '2'; o.rmempty = false;
		o.depends('egress_mode', 'ets');
		o.modalonly = true;

		o = sPort.option(form.Value, 'shaper_kbps', _('Egress Cap (kbps)'),
			_('0 = Unlimited. Recommended 90%–95% of contracted WAN uplink speed for CAKE / TBF bufferbloat elimination.'));
		o.datatype = 'range(0,10000000)';
		o.default = '0';
		o.placeholder = '0';
		o.rmempty = false;
		o.forcewrite = true;

		o = sPort.option(form.Flag, 'ingress_enable', _('Ingress Shaping'));
		o.default = '0'; o.rmempty = false;

		o = sPort.option(form.ListValue, 'ingress_mode', _('Ingress Engine'));
		o.value('ifb_cake', _('IFB + CAKE Ingress (Recommended)'));
		o.value('police', _('tc flower Action Police'));
		o.default = 'ifb_cake';
		o.depends('ingress_enable', '1');
		o.modalonly = true;

		o = sPort.option(form.Value, 'ingress_cir_kbps', _('Ingress Rate (kbps)'));
		o.datatype = 'range(1,10000000)';
		o.depends('ingress_enable', '1');
		o.rmempty = false;

		o = sPort.option(form.Flag, 'cnpl_enable', _('CNPL HW Policer'));
		o.default = '0'; o.rmempty = false;

		o = sPort.option(form.Value, 'cnpl_cir_kbps', _('CNPL CIR (kbps)'));
		o.datatype = 'range(0,10000000)';
		o.default = '0';
		o.depends('cnpl_enable', '1');
		o.modalonly = true;

		o = sPort.option(form.Value, 'cnpl_pir_kbps', _('CNPL PIR (kbps)'));
		o.datatype = 'range(0,10000000)';
		o.default = '0';
		o.depends('cnpl_enable', '1');
		o.modalonly = true;

		o = sPort.option(form.Value, 'cnpl_burst_kb', _('CNPL Burst (KB)'));
		o.datatype = 'range(1,4096)';
		o.default = '64';
		o.depends('cnpl_enable', '1');
		o.modalonly = true;

		return m.render().then(function(formNode) {
			return qos.setupLivePage(
				_('Port Shaping (CNPL trTCM / Linux tc) & RTT Autorate'),
				_('Configure BCM6856 CNPL hardware trTCM port rate limiting, Linux tc shaping (CAKE / ETS / TBF / IFB ingress), and RTT autorate.'),
				liveMount,
				function(data) { renderLive(data); refreshRnrBadge(); },
				formNode,
				{
					statusScope: 'ports',
					extraControls: [
						function() { return rnrBadgeMount; }
					]
				}
			);
		});
	}
});
