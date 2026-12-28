// SPDX-License-Identifier: GPL-2.0-or-later
// Per-client traffic, throughput, IPv4/IPv6, active flows, and BCM6856 NATC
// hardware-offload widget for LuCI Status Overview.

'use strict';
'require baseclass';
'require rpc';
'require uci';
'require bcm685xx-ui.ui as ui';

ui.loadCss();

var MAX_OVERVIEW_CLIENTS = 15;
var HINTS_CACHE_MS = 45000;
var _cachedHints = null;
var _cachedHintsAt = 0;

var callStats = rpc.declare({
	object: 'luci.bcm685xx-client-stats',
	method: 'stats',
	expect: { '': {} },
	reject: true
});

var callHostHints = rpc.declare({
	object: 'luci-rpc',
	method: 'getHostHints',
	expect: { '': {} }
});

function pickV6(hint, fallbackList) {
	var arr = [];
	if (hint && Array.isArray(hint.ip6addrs))
		arr = arr.concat(hint.ip6addrs);
	if (Array.isArray(fallbackList))
		arr = arr.concat(fallbackList);
	var seen = {};
	var out = [];
	arr.forEach(function (raw) {
		var addr = String(raw || '').replace(/\/128$/, '');
		if (!addr) return;
		var low = addr.toLowerCase();
		var key = low.indexOf('fe80') === 0 ? 'll'
			: ((low.indexOf('fd') === 0 || low.indexOf('fc') === 0) ? 'ula' : low.split(':').slice(0, 4).join(':'));
		if (!seen[key]) {
			seen[key] = true;
			out.push(addr);
		}
	});
	return out;
}

function fmtRateBps(bytesPerSec) {
	var bps = (Number(bytesPerSec) || 0) * 8;
	return ui.fmtBps(bps);
}

return baseclass.extend({
	title: _('Active LAN Clients'),

	load: function () {
		var now = Date.now();
		var hintsPromise = (_cachedHints != null && (now - _cachedHintsAt) < HINTS_CACHE_MS)
			? Promise.resolve(_cachedHints)
			: callHostHints().then(function (h) {
				_cachedHints = h || {};
				_cachedHintsAt = Date.now();
				return _cachedHints;
			}).catch(function () { return _cachedHints || {}; });

		return Promise.all([
			callStats().catch(function () { return {}; }),
			hintsPromise,
			uci.load('luci').then(function () {
				return uci.get('luci', 'main', 'hide_client_ipv6');
			}).catch(function () { return null; })
		]).then(function (res) {
			return {
				stats: res[0] || {},
				hints: res[1] || {},
				showV6: res[2] != '1'
			};
		});
	},

	render: function (data) {
		ui.loadCss();

		var stats = (data && data.stats) || {};
		var hosts = stats.hosts || {};
		var natc = stats.natc || {};
		var hints = (data && data.hints) || {};
		var showV6 = !(data && data.showV6 === false);

		var macSet = {};
		Object.keys(hosts).forEach(function (m) { macSet[m.toLowerCase()] = true; });
		Object.keys(hints).forEach(function (m) {
			var h = hints[m];
			if (h && (Array.isArray(h.ipaddrs) && h.ipaddrs.length || Array.isArray(h.ip6addrs) && h.ip6addrs.length))
				macSet[m.toLowerCase()] = true;
		});

		var clients = [];
		var sumRxBps = 0;
		var sumTxBps = 0;
		var sumTotalBytes = 0;
		var sumHwFlows = 0;

		Object.keys(macSet).forEach(function (mac) {
			var st = hosts[mac] || { rx: 0, tx: 0, rx_rate: 0, tx_rate: 0, flows: 0, hw_flows: 0, hw_offload: false };
			var h = hints[mac.toUpperCase()] || hints[mac] || {};
			var rxBytes = Number(st.rx) || 0;
			var txBytes = Number(st.tx) || 0;
			var rxRate = Number(st.rx_rate) || 0;
			var txRate = Number(st.tx_rate) || 0;
			var flows = Number(st.flows) || 0;
			var hwFlows = Number(st.hw_flows) || 0;
			var total = rxBytes + txBytes;

			sumRxBps += rxRate * 8;
			sumTxBps += txRate * 8;
			sumTotalBytes += total;
			sumHwFlows += hwFlows;

			clients.push({
				mac: mac,
				name: h.name || st.name || '',
				ip4: (Array.isArray(h.ipaddrs) && h.ipaddrs.length) ? String(h.ipaddrs[0]) : (st.ip4 || '-'),
				ip6: showV6 ? pickV6(h, st.ip6) : [],
				rxRate: rxRate,
				txRate: txRate,
				rxBytes: rxBytes,
				txBytes: txBytes,
				totalBytes: total,
				flows: flows,
				hwFlows: hwFlows,
				hwOffload: !!st.hw_offload || hwFlows > 0
			});
		});

		clients.sort(function (a, b) {
			if (b.totalBytes !== a.totalBytes) return b.totalBytes - a.totalBytes;
			return a.mac < b.mac ? -1 : (a.mac > b.mac ? 1 : 0);
		});

		var topClients = clients.slice(0, MAX_OVERVIEW_CLIENTS);
		var maxTotal = topClients.reduce(function (m, c) { return c.totalBytes > m ? c.totalBytes : m; }, 1);
		var cols = [
			{ label: _('Client') },
			{ label: showV6 ? _('IPv4 / IPv6') : _('IPv4'), mono: true },
			{ label: _('MAC'), mono: true },
			{ label: _('Flows'), numeric: true },
			{ label: _('Uplink Rate'), numeric: true },
			{ label: _('Downlink Rate'), numeric: true },
			{ label: _('Total Traffic') }
		];

		var rows = topClients.map(function (c) {
			var nameKids = [
				c.name
					? E('span', { style: 'font-weight:500' }, c.name)
					: E('span', { style: 'color:var(--bcm-text-3)' }, _('Unnamed'))
			];
			if (c.hwOffload) {
				nameKids.push(ui.pill(_('HW NATC'), 'ok', { dot: false }));
			}

			var addrKids = [E('div', { 'class': 'bcm-mono' }, c.ip4)];
			if (showV6 && c.ip6.length) {
				addrKids.push(E('div', { 'class': 'bcm-mono', style: 'font-size:11px;color:var(--bcm-text-3)' }, c.ip6[0]));
			}

			var flowText = c.hwFlows > 0
				? (String(c.flows) + ' (' + _('HW') + ' ' + c.hwFlows + ')')
				: String(c.flows);

			var shareBar = ui.capacityBar(c.totalBytes, maxTotal, {
				label: ui.fmtBytes(c.rxBytes) + ' / ' + ui.fmtBytes(c.txBytes),
				rightText: sumTotalBytes > 0 ? ((c.totalBytes / sumTotalBytes) * 100).toFixed(1) + '%' : '0.0%'
			});

			return [
				E('div', { 'class': 'bcm-row', style: 'gap:6px' }, nameKids),
				E('div', {}, addrKids),
				c.mac,
				flowText,
				fmtRateBps(c.rxRate),
				fmtRateBps(c.txRate),
				E('div', { style: 'min-width:160px' }, [shareBar])
			];
		});

		var natcFlowsDisplay = Math.max(Number(natc.active_flows) || 0, sumHwFlows);
		var summaryKids = [
			ui.pill(_('Online Clients') + ' ' + clients.length, clients.length > 0 ? 'accent' : ''),
			ui.pill(_('UL') + ' ' + ui.fmtBps(sumRxBps), ''),
			ui.pill(_('DL') + ' ' + ui.fmtBps(sumTxBps), '')
		];
		if (natc.available) {
			summaryKids.push(ui.pill(
				_('NATC HW') + ' ' + natcFlowsDisplay + ' ' + _('flows'),
				natc.enabled ? 'ok' : ''
			));
		}
		summaryKids.push(
			stats.mode === 'unavailable'
				? ui.pill(_('Conntrack Unavailable'), 'warn')
				: ui.pill(_('Total') + ' ' + ui.fmtBytes(sumTotalBytes), 'ok')
		);

		var widgetKids = [
			E('div', { 'class': 'bcm-row' }, summaryKids),
			ui.table(cols, rows, { emptyText: _('No active clients recorded.') })
		];
		if (clients.length > MAX_OVERVIEW_CLIENTS) {
			widgetKids.push(E('div', { 'class': 'bcm-between', style: 'font-size:12px;color:var(--bcm-text-3);padding:2px 4px 0' }, [
				E('span', {}, [_('Showing top %d of %d active clients').format(MAX_OVERVIEW_CLIENTS, clients.length)]),
				E('a', { href: L.url('admin/status/bcm685xx_client_stats'), style: 'font-weight:500' }, [_('View All Clients ↗')])
			]));
		}

		return E('div', { 'class': 'bcm-widget' }, widgetKids);
	}
});
