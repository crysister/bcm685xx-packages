// SPDX-License-Identifier: GPL-2.0-or-later
'use strict';
'require baseclass';
'require dom';
'require rpc';

var callRnrStatus = rpc.declare({
	object: 'luci.bcm6856-rnr',
	method: 'status',
	expect: { '': {} },
	reject: false
});

var RNR_CACHE_TTL_MS = 15000;
var _rnrCache = { ts: 0, data: null, inflight: null };

function fetchRnrStatusCached(force) {
	var now = Date.now();
	if (!force && _rnrCache.data !== null && (now - _rnrCache.ts) < RNR_CACHE_TTL_MS)
		return Promise.resolve(_rnrCache.data);
	if (!force && _rnrCache.inflight)
		return _rnrCache.inflight;
	var req = callRnrStatus().then(function(st) {
		_rnrCache.ts = Date.now();
		_rnrCache.data = st || {};
		_rnrCache.inflight = null;
		return _rnrCache.data;
	}).catch(function(err) {
		_rnrCache.inflight = null;
		throw err;
	});
	_rnrCache.inflight = req;
	return req;
}

var CORE_ROLES = [
	{ id: 0, key: 'natc', label: 'Core 0 · NATC Fastpath' },
	{ id: 1, key: 'qos', label: 'Core 1 · TX QoS & CNPL' },
	{ id: 2, key: 'dpi', label: 'Core 2 · L7 DPI & Audit' },
	{ id: 3, key: 'rxdma', label: 'Core 3 · RX DMA Engine' },
	{ id: 4, key: 'hash', label: 'Core 4 · HASH / L2 FDB' },
	{ id: 5, key: 'dos', label: 'Core 5 · DoS Shield' },
	{ id: 6, key: 'm2u', label: 'Core 6 · M2U & Tunnels' },
	{ id: 7, key: 'rx_dma_rss', label: 'Core 7 · RSS RX Q1 (CPU1)' }
];

var ROLE_ALIAS = {
	natc: 0, fastpath: 0, offload: 0,
	sqm: 1, sqm_ul: 1, sqm_dl: 1, qos: 1, cnpl: 1,
	dpi: 2, audit: 2, dpi_audit: 2,
	rxdma: 3, rx: 3,
	hash: 4, fdb: 4,
	dos: 5, shield: 5,
	m2u: 6, mcast: 6, tunnel: 6, tunnel_decap: 6, vpn: 6,
	rx_dma_rss: 7, rss: 7
};

function badge(text, tone) {
	return E('span', { class: 'bcm-qos-badge' + (tone ? ' bcm-qos-' + tone : '') }, text);
}

function resolveCores(featureIds) {
	var seen = {};
	var out = [];
	(featureIds || []).forEach(function(fid) {
		var cid = ROLE_ALIAS[fid];
		if (cid != null && !seen[cid]) {
			seen[cid] = true;
			out.push(CORE_ROLES[cid]);
		}
	});
	return out;
}

return baseclass.extend({
	mount: function(container, featureIds, title, showSummary) {
		var wanted = resolveCores(featureIds);
		var lastSig = null;

		function refresh(force) {
			return fetchRnrStatusCached(!!force).then(function(st) {
				if (!st || (st.available === false && !st.enabled && !st.cores)) {
					if (lastSig !== '') {
						lastSig = '';
						dom.content(container, []);
					}
					return;
				}
				var enabled = st.enabled !== false;
				var cores = Array.isArray(st.cores) ? st.cores : [];
				var coreById = {};
				cores.forEach(function(c) {
					if (c && c.id != null) coreById[c.id] = c;
				});

				var summaryText = wanted.map(function(w) {
					var live = coreById[w.id];
					var pktsVal = live ? (live.pkts != null ? live.pkts : live.heartbeat) : null;
					var pkts = pktsVal != null ? (' (' + Number(pktsVal).toLocaleString() + ' pkts)') : '';
					return _(w.label) + pkts;
				}).join(' + ');

				var activeCnt = showSummary
					? cores.filter(function(c) { return c && c.online && c.clock_on; }).length
					: -1;
				var sig = (enabled ? '1' : '0') + '|' + summaryText + '|' + activeCnt;
				if (sig === lastSig)
					return;
				lastSig = sig;

				var extraText = null;
				if (showSummary) {
					extraText = E('div', { class: 'bcm-qos-note', style: 'margin:4px 0 0' }, [
						_('BCM68560_B1 XRDP Runner · %d / 8 cores active · NATC + CNPL + QM + L7 DPI + DoS Shield').format(activeCnt)
					]);
				}

				dom.content(container, [
					E('div', { class: 'bcm-qos-card' }, [
						E('div', {
							class: 'bcm-qos-card-head',
							style: 'flex-wrap:wrap;gap:10px;border-bottom:none;padding-bottom:14px'
						}, [
							E('div', { style: 'min-width:0;flex:1 1 280px' }, [
								E('div', { style: 'display:flex;align-items:center;gap:8px;flex-wrap:wrap' }, [
									E('h3', { class: 'bcm-qos-title', style: 'margin:0' }, [title || _('BCM6856 Hardware Runner Engine')]),
									badge(enabled ? _('Runner Active') : _('Engine Standby'), enabled ? 'good' : 'warn')
								]),
								E('div', { class: 'bcm-qos-note', style: 'margin:4px 0 0;color:var(--bcm-qos-text-2)' }, [summaryText || _('8-Core XRDP Runner Dataplane')]),
								extraText
							]),
							E('a', {
								href: L.url('admin/network/bcm6856_accel/runner'),
								class: 'btn cbi-button bcm-qos-btn-sm'
							}, [_('Open Runner Offload ↗')])
						])
					])
				]);
			}).catch(function() {
				if (lastSig !== '') {
					lastSig = '';
					dom.content(container, []);
				}
			});
		}

		refresh();
		return refresh;
	},

	mountBadge: function(container, featureIds, shortLabel) {
		var wanted = resolveCores(featureIds);
		var lastSig = null;

		function refresh(force) {
			return fetchRnrStatusCached(!!force).then(function(st) {
				if (!st || (st.available === false && !st.enabled && !st.cores)) {
					if (lastSig !== '') {
						lastSig = '';
						dom.content(container, []);
					}
					return;
				}
				var enabled = st.enabled !== false;
				var prefix = shortLabel || _('Runner');
				var ids = wanted.map(function(w) { return 'Core ' + w.id; }).join(' / ');
				var text = prefix + (ids ? (' · ' + ids) : '') + ' ↗';
				var tip = wanted.map(function(w) { return _(w.label); }).join(' + ') + ' — ' + _('Open Runner Offload ↗');
				var sig = (enabled ? '1' : '0') + '|' + text + '|' + tip;
				if (sig === lastSig)
					return;
				lastSig = sig;
				dom.content(container, [
					E('a', {
						href: L.url('admin/network/bcm6856_accel/runner'),
						class: 'bcm-qos-badge' + (enabled ? ' bcm-qos-good' : ' bcm-qos-warn'),
						style: 'text-decoration:none;cursor:pointer',
						title: tip
					}, [text])
				]);
			}).catch(function() {
				if (lastSig !== '') {
					lastSig = '';
					dom.content(container, []);
				}
			});
		}

		refresh();
		return refresh;
	}
});
