// SPDX-License-Identifier: GPL-2.0-or-later
'use strict';
'require view';
'require poll';
'require ui as luciUi';
'require bcm685xx-multiwan.common as mw';
'require bcm685xx-multiwan.charts as charts';

var MW_CACHE_KEY = 'bcm685xx_mwan_cockpit_v2';
var _lastCockpitCacheTs = 0;

function readCockpitCache() {
	return mw.readViewCache(MW_CACHE_KEY, 300000);
}

function writeCockpitCache(arr, force) {
	try {
		if (!arr || !arr[0] || !arr[0].ok)
			return;
		var now = Date.now();
		if (!force && (now - _lastCockpitCacheTs) < 15000)
			return;
		_lastCockpitCacheTs = now;
		mw.writeViewCache(MW_CACHE_KEY, [ arr[0], arr[1] || {}, arr[2] || null, arr[3] || {}, arr[4] || null ]);
	} catch (e) {}
}

function learnSnapshotVersion(lrn, tel) {
	var l = lrn || {};
	var tcn = l.tcn || (tel && tel.tcn) || null;
	var wans = (tcn && tcn.wans) || {};
	var wSig = Object.keys(wans).sort().map(function(k) {
		var w = wans[k] || {};
		return k + ':' + (w.risk != null ? Number(w.risk).toFixed(3) : '') + ':' + (w.factor != null ? Number(w.factor).toFixed(2) : '');
	}).join(',');
	return String(l.updated || 0) + '|' +
		(tcn ? ((tcn.samples || 0) + ':' + (tcn.train_steps || 0) + ':' + Number(tcn.rolling_mae || 0).toFixed(3) + ':' + (tcn.breaker_tripped ? 1 : 0)) : 'none') +
		'|' + wSig;
}

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,

	load: function() {
		mw.ensureCss();
		var cached = readCockpitCache();
		if (cached)
			return Promise.resolve([ cached[0], cached[1], cached[2], cached[3], cached[4], true ]);
		var hintPro = false;
		try {
			hintPro = !!(window.localStorage && window.localStorage.getItem('bcm685xx_mwan_ui_mode') === 'pro');
		} catch (e) {}
		var reqs = [ mw.callStatus(), mw.callTelemetry(), mw.callAutopilotStatus() ];
		if (hintPro)
			reqs.push(mw.callLearnStatus().catch(function() { return {}; }));
		return Promise.all(reqs).then(function(resArr) {
			var st0 = resArr[0] || {};
			var isPro = (mw.getUiMode(st0) === 'pro');
			if (isPro && !hintPro) {
				return mw.callLearnStatus().catch(function() { return {}; }).then(function(lrn) {
					var res = [ resArr[0], resArr[1], lrn, resArr[2], null, false ];
					writeCockpitCache(res, true);
					return res;
				});
			}
			var res = [ resArr[0], resArr[1], isPro ? (resArr[3] || {}) : null, resArr[2], null, false ];
			writeCockpitCache(res, true);
			return res;
		});
	},

	openPinModal: function(item, st, onDone) {
		var cfg = (st && st.config) || {};
		var svcs = (cfg.services || []).filter(function(s) {
			return s.enabled && mw.isRouteMode(s.mode) && s.defaultroute !== false;
		});
		var pools = (cfg.pools || []).filter(function(p) { return p.enabled; });
		var tgtOpts = [];
		svcs.forEach(function(s, i) {
			tgtOpts.push(E('option', { 'value': s.id, 'selected': i === 0 ? 'selected' : null }, _('WAN:') + ' ' + (s.name || s.id)));
		});
		pools.forEach(function(p) {
			tgtOpts.push(E('option', { 'value': 'pool:' + p.id }, _('Pool:') + ' ' + (p.name || p.id)));
		});
		var fTarget = E('select', {}, tgtOpts.length ? tgtOpts : [ E('option', { 'value': '', 'selected': 'selected' }, _('No Routed WAN Available')) ]);
		var defDom = item.root_domain || (item.host && item.host.indexOf('.') >= 0 && item.host.indexOf(':') < 0 && !/^[0-9./]+$/.test(item.host) ? item.host : '');
		var defIp = !defDom ? (item.slash24 || item.dst_ip || item.key || '') : '';
		var fDomain = E('input', { 'type': 'text', 'value': defDom, 'placeholder': 'example.com' });
		var fDstIp = E('input', { 'type': 'text', 'value': defIp, 'placeholder': '120.55.10.0/24' });
		var fName = E('input', { 'type': 'text', 'value': _('Pin', 'bcm685xx-multiwan') + ' ' + (item.app_name || defDom || defIp) });
		var fSplit = E('input', { 'type': 'checkbox', 'checked': 'checked' });

		luciUi.showModal(_('Pin as Permanent Explicit Rule (Human Override)'), [
			E('div', { 'class': 'bcmmw' }, [
				E('p', { 'class': 'mw-subtitle', 'style': 'margin-bottom:10px' },
					_('Creates a highest-priority explicit rule at the top of Policy Steering. Explicit rules always override autonomous self-learning.')),
				E('div', { 'class': 'mw-form-grid' }, [
					E('div', { 'class': 'mw-field' }, [ E('label', {}, _('Rule Name')), fName ]),
					E('div', { 'class': 'mw-field' }, [ E('label', {}, _('Target Egress')), fTarget ]),
					E('div', { 'class': 'mw-field' }, [ E('label', {}, _('Domain Suffix (preferred)')), fDomain ]),
					E('div', { 'class': 'mw-field' }, [ E('label', {}, _('Or Destination IP / CIDR')), fDstIp ]),
					E('div', { 'class': 'mw-field', 'style': 'display:flex;align-items:flex-end' }, [
						E('label', { 'class': 'mw-check' }, [ fSplit, _('Per-WAN Split DNS') ])
					])
				]),
				E('div', { 'class': 'right', 'style': 'margin-top:14px;display:flex;gap:8px;justify-content:flex-end' }, [
					E('button', { 'class': 'btn cbi-button', 'click': luciUi.hideModal }, _('Cancel')),
					E('button', {
						'class': 'btn cbi-button cbi-button-positive',
						'click': function() {
							mw.callPinDiscovery(fDomain.value.trim(), fDstIp.value.trim(), fTarget.value, fName.value.trim(), !!fSplit.checked).then(function(res) {
								if (!res || !res.ok) {
									luciUi.addNotification(null, E('p', (res && res.error) || _('Save failed')), 'error');
									return;
								}
								luciUi.hideModal();
								luciUi.addNotification(null, E('p', _('Pinned permanent explicit rule:') + ' ' + res.id), 'info');
								if (onDone)
									onDone();
							}).catch(mw.showRpcError);
						}
					}, _('Pin Permanent Rule'))
				])
			])
		]);
	},

	openStickyModal: function(st) {
		var pools = ((st && st.config && st.config.pools) || []).filter(function(p) {
			return p.policy === 'src_dst_sticky' || p.policy === 'src_sticky';
		});
		var selPool = E('select', { 'style': 'max-width:220px' }, [
			E('option', { 'value': '', 'selected': 'selected' }, _('All Pools'))
		].concat(pools.map(function(p) {
			return E('option', { 'value': p.id }, p.name || p.id);
		})));
		var fSearch = E('input', { 'type': 'text', 'placeholder': _('Filter by Src/Dst IP or WAN...'), 'style': 'max-width:240px' });
		var tableSlot = E('div', { 'style': 'margin-top:12px' }, [
			E('p', { 'class': 'spinning' }, _('Loading active Smart Session Persistence table...'))
		]);
		var cachedEntries = [];

		function renderEntries() {
			var q = (fSearch.value || '').trim().toLowerCase();
			var filtered = cachedEntries.filter(function(e) {
				if (!q)
					return true;
				return (e.src_ip || '').toLowerCase().indexOf(q) >= 0 ||
					(e.dst_ip || '').toLowerCase().indexOf(q) >= 0 ||
					(e.service_id || '').toLowerCase().indexOf(q) >= 0 ||
					(e.pool_id || '').toLowerCase().indexOf(q) >= 0;
			});
			tableSlot.innerHTML = '';
			if (!filtered.length) {
				tableSlot.appendChild(E('div', { 'class': 'mw-empty' },
					_('No active session persistence entries matched.')));
				return;
			}
			var rows = filtered.slice(0, 150).map(function(e) {
				return E('tr', {}, [
					E('td', { 'class': 'mw-mono' }, e.pool_id),
					E('td', {}, mw.badge(e.service_id, 'accent')),
					E('td', { 'class': 'mw-mono' }, e.src_ip || '-'),
					E('td', { 'class': 'mw-mono' }, e.dst_ip || _('Any (Src-Only)')),
					E('td', { 'class': 'mw-mono' }, (e.family || 'v4').toUpperCase()),
					E('td', { 'class': 'mw-mono' }, mw.fmtDuration(e.ttl) + ' / ' + mw.fmtDuration(e.timeout))
				]);
			});
			tableSlot.appendChild(E('div', { 'class': 'mw-table-wrap', 'style': 'max-height:360px;overflow-y:auto' }, [
				E('table', { 'class': 'mw-table' }, [
					E('thead', {}, E('tr', {}, [
						E('th', {}, _('Pool')),
						E('th', {}, _('Pinned WAN')),
						E('th', {}, _('Source IP')),
						E('th', {}, _('Destination IP')),
						E('th', {}, _('Family')),
						E('th', {}, _('Remaining TTL'))
					])),
					E('tbody', {}, rows)
				])
			]));
		}

		function loadEntries() {
			mw.callListSticky(selPool.value, 300).then(function(res) {
				cachedEntries = (res && res.entries) || [];
				renderEntries();
			}, function(err) {
				tableSlot.innerHTML = '';
				tableSlot.appendChild(E('div', { 'class': 'mw-alert is-danger' }, String(err && err.message ? err.message : err)));
			});
		}

		selPool.addEventListener('change', loadEntries);
		fSearch.addEventListener('input', renderEntries);

		luciUi.showModal(_('Smart Session Persistence Inspector'), [
			E('div', { 'class': 'bcmmw' }, [
				E('div', { 'class': 'mw-actions', 'style': 'justify-content:space-between' }, [
					E('div', { 'class': 'mw-actions' }, [ selPool, fSearch ]),
					E('div', { 'class': 'mw-actions' }, [
						E('button', { 'class': 'btn cbi-button', 'click': loadEntries }, _('Refresh')),
						E('button', {
							'class': 'btn cbi-button cbi-button-negative',
							'click': function() {
								mw.callFlushSticky(selPool.value).then(function(r) {
									luciUi.addNotification(null, E('p', r && r.ok
										? _('Cleared dynamic session persistence entries.')
										: _('Flush failed')), r && r.ok ? 'info' : 'error');
									loadEntries();
								}).catch(mw.showRpcError);
							}
						}, _('Flush Persistence Table'))
					])
				]),
				tableSlot,
				E('div', { 'class': 'right', 'style': 'margin-top:14px' }, [
					E('button', { 'class': 'btn cbi-button', 'click': luciUi.hideModal }, _('Close'))
				])
			])
		]);
		loadEntries();
	},

	openSimulatorModal: function(st) {
		var presentPorts = (st && st.present_ports) || ['eth0', 'eth1', 'eth2', 'eth3'];
		var fFam = E('select', {}, [
			E('option', { 'value': 'ipv4', 'selected': 'selected' }, 'IPv4'),
			E('option', { 'value': 'ipv6' }, 'IPv6')
		]);
		var fPort = E('select', {}, [
			E('option', { 'value': '', 'selected': 'selected' }, _('Any LAN Port'))
		].concat(presentPorts.map(function(p) { return E('option', { 'value': p }, p); })));
		var fSrcIp = E('input', { 'type': 'text', 'value': '192.168.1.100', 'placeholder': '192.168.1.100' });
		var fSrcMac = E('input', { 'type': 'text', 'value': '', 'placeholder': 'aa:bb:cc:dd:ee:ff (optional)' });
		var fDst = E('input', { 'type': 'text', 'value': '223.5.5.5', 'placeholder': 'bilibili.com / 114.114.114.114 / 198.18.0.1' });
		var fProto = E('select', {}, [
			E('option', { 'value': 'tcp', 'selected': 'selected' }, 'TCP'),
			E('option', { 'value': 'udp' }, 'UDP'),
			E('option', { 'value': 'icmp' }, 'ICMP')
		]);
		var fDport = E('input', { 'type': 'number', 'min': '1', 'max': '65535', 'value': '443' });
		var fP2p = E('input', { 'type': 'checkbox' });
		var resultSlot = E('div', { 'style': 'margin-top:12px' });

		function runSim() {
			resultSlot.innerHTML = '';
			resultSlot.appendChild(E('p', { 'class': 'spinning' }, _('Simulating prerouting policy evaluation...')));
			mw.callSimulateRoute(
				fFam.value, fPort.value, fSrcIp.value.trim(), fSrcMac.value.trim(),
				fDst.value.trim(), fProto.value, parseInt(fDport.value, 10) || 443, !!fP2p.checked
			).then(function(res) {
				resultSlot.innerHTML = '';
				if (!res || !res.ok) {
					resultSlot.appendChild(E('div', { 'class': 'mw-alert is-danger' }, (res && res.error) || _('Simulation failed')));
					return;
				}
				var tone = res.action === 'steer' ? 'info' : (res.action === 'reject' ? 'danger' : 'warn');
				var headline = '';
				if (res.action === 'steer' && res.egress) {
					headline = _('Egress WAN:') + ' ' + (res.egress.name || res.egress.service_id) +
						' (' + res.egress.service_id + ' · tbl ' + (res.egress.table_id || '-') +
						' · ' + (res.egress.mark_hex || '-') + ')' +
						(res.sticky_hit ? (' · ' + _('Session Persistence HIT') + ' (' + mw.fmtDuration(res.sticky_ttl) + ')') : '');
				} else if (res.action === 'proxy_bypass') {
					headline = _('Transparent Proxy Fake-IP Bypass — Handed to Proxy');
				} else if (res.action === 'bypass') {
					headline = _('Local / Private Bypass — Routed via Main Table');
				} else if (res.action === 'reject') {
					headline = _('REJECTED (Strict No-Leak / All Offline)');
				} else {
					headline = _('Routed via Main Routing Table Metric');
				}

				var children = [
					E('div', { 'class': 'mw-alert is-' + tone }, [
						E('strong', {}, headline),
						res.resolved_from ? E('div', { 'class': 'mw-mono', 'style': 'margin-top:4px;font-size:11px' },
							res.resolved_from + ' -> ' + res.dst_ip)
							: (res.dst_domain ? E('div', { 'class': 'mw-mono', 'style': 'margin-top:4px;font-size:11px' },
								_('Domain') + ': ' + res.dst_domain) : '')
					])
				];
				if (res.trace && res.trace.length) {
					children.push(E('ol', { 'class': 'mw-sim-trace' }, res.trace.map(function(t) {
						return E('li', {}, t);
					})));
				}
				children.forEach(function(ch) { resultSlot.appendChild(ch); });
			}, function(err) {
				resultSlot.innerHTML = '';
				resultSlot.appendChild(E('div', { 'class': 'mw-alert is-danger' }, String(err && err.message ? err.message : err)));
			});
		}

		luciUi.showModal(_('Route & Steering Simulator'), [
			E('div', { 'class': 'bcmmw' }, [
				E('div', { 'class': 'mw-form-grid' }, [
					E('div', { 'class': 'mw-field' }, [ E('label', {}, _('Address Family')), fFam ]),
					E('div', { 'class': 'mw-field' }, [ E('label', {}, _('Ingress Port')), fPort ]),
					E('div', { 'class': 'mw-field' }, [ E('label', {}, _('Source IP')), fSrcIp ]),
					E('div', { 'class': 'mw-field' }, [ E('label', {}, _('Source MAC')), fSrcMac ]),
					E('div', { 'class': 'mw-field' }, [ E('label', {}, _('Destination IP or Hostname')), fDst ]),
					E('div', { 'class': 'mw-field' }, [ E('label', {}, _('Protocol')), fProto ]),
					E('div', { 'class': 'mw-field' }, [ E('label', {}, _('Destination Port')), fDport ]),
					E('div', { 'class': 'mw-field', 'style': 'display:flex;align-items:flex-end' }, [
						E('label', { 'class': 'mw-check' }, [ fP2p, _('Simulate P2P / BT Traffic') ])
					])
				]),
				resultSlot,
				E('div', { 'class': 'right', 'style': 'margin-top:14px;display:flex;gap:8px;justify-content:flex-end' }, [
					E('button', { 'class': 'btn cbi-button', 'click': luciUi.hideModal }, _('Close')),
					E('button', { 'class': 'btn cbi-button cbi-button-positive', 'click': runSim }, _('Simulate Route'))
				])
			])
		]);
	},

	buildInlineSimulator: function(st, state) {
		var presentPorts = (st && st.present_ports) || ['eth0', 'eth1', 'eth2', 'eth3'];
		var sv = state.simVals || (state.simVals = {
			fam: 'ipv4', port: '', src_ip: '192.168.1.100', src_mac: '',
			dst: '223.5.5.5', proto: 'tcp', dport: '443', p2p: false
		});
		var fFam = E('select', {}, [
			E('option', { 'value': 'ipv4', 'selected': sv.fam !== 'ipv6' ? 'selected' : null }, 'IPv4'),
			E('option', { 'value': 'ipv6', 'selected': sv.fam === 'ipv6' ? 'selected' : null }, 'IPv6')
		]);
		var fPort = E('select', {}, [
			E('option', { 'value': '', 'selected': !sv.port ? 'selected' : null }, _('Any LAN Port'))
		].concat(presentPorts.map(function(p) {
			return E('option', { 'value': p, 'selected': sv.port === p ? 'selected' : null }, p);
		})));
		var fSrcIp = E('input', { 'type': 'text', 'value': sv.src_ip, 'placeholder': '192.168.1.100' });
		var fDst = E('input', { 'type': 'text', 'value': sv.dst, 'placeholder': 'bilibili.com / 223.5.5.5 / 198.18.0.1' });
		var fProto = E('select', {}, [
			E('option', { 'value': 'tcp', 'selected': sv.proto === 'tcp' ? 'selected' : null }, 'TCP'),
			E('option', { 'value': 'udp', 'selected': sv.proto === 'udp' ? 'selected' : null }, 'UDP'),
			E('option', { 'value': 'icmp', 'selected': sv.proto === 'icmp' ? 'selected' : null }, 'ICMP')
		]);
		var fDport = E('input', { 'type': 'number', 'min': '1', 'max': '65535', 'value': String(sv.dport || '443') });
		var fP2p = E('input', { 'type': 'checkbox', 'checked': sv.p2p ? 'checked' : null });
		var resultSlot = E('div', { 'style': 'margin-top:10px' });

		function renderSimResult(res) {
			resultSlot.innerHTML = '';
			if (!res) {
				resultSlot.appendChild(E('div', { 'class': 'mw-empty', 'style': 'padding:14px' },
					_('Enter a 5-tuple or domain and click Trace Packet to inspect live prerouting mark, table, and policy match.')));
				return;
			}
			if (!res.ok) {
				resultSlot.appendChild(E('div', { 'class': 'mw-alert is-danger' }, res.error || _('Simulation failed')));
				return;
			}
			var tone = res.action === 'steer' ? 'info' : (res.action === 'reject' ? 'danger' : 'warn');
			var headline = '';
			if (res.action === 'steer' && res.egress) {
				headline = _('Egress WAN:') + ' ' + (res.egress.name || res.egress.service_id) +
					' (' + res.egress.service_id + ' · tbl ' + (res.egress.table_id || '-') +
					' · ' + (res.egress.mark_hex || '-') + ')' +
					(res.sticky_hit ? (' · ' + _('Session Persistence HIT') + ' (' + mw.fmtDuration(res.sticky_ttl) + ')') : '');
			} else if (res.action === 'proxy_bypass') {
				headline = _('Transparent Proxy Fake-IP Bypass — Handed to Proxy');
			} else if (res.action === 'bypass') {
				headline = _('Local / Private Bypass — Routed via Main Table');
			} else if (res.action === 'reject') {
				headline = _('REJECTED (Strict No-Leak / All Offline)');
			} else {
				headline = _('Routed via Main Routing Table Metric');
			}
			resultSlot.appendChild(E('div', { 'class': 'mw-alert is-' + tone }, [
				E('strong', {}, headline),
				res.resolved_from ? E('div', { 'class': 'mw-mono', 'style': 'margin-top:4px;font-size:11px' },
					res.resolved_from + ' -> ' + res.dst_ip)
					: (res.dst_domain ? E('div', { 'class': 'mw-mono', 'style': 'margin-top:4px;font-size:11px' },
						_('Domain') + ': ' + res.dst_domain) : '')
			]));
			if (res.trace && res.trace.length) {
				resultSlot.appendChild(E('ol', { 'class': 'mw-sim-trace' }, res.trace.map(function(t) {
					return E('li', {}, t);
				})));
			}
		}

		function runSim() {
			sv.fam = fFam.value;
			sv.port = fPort.value;
			sv.src_ip = fSrcIp.value.trim();
			sv.dst = fDst.value.trim();
			sv.proto = fProto.value;
			sv.dport = fDport.value.trim() || '443';
			sv.p2p = !!fP2p.checked;
			resultSlot.innerHTML = '';
			resultSlot.appendChild(E('p', { 'class': 'spinning' }, _('Simulating prerouting policy evaluation...')));
			mw.callSimulateRoute(
				sv.fam, sv.port, sv.src_ip, sv.src_mac, sv.dst, sv.proto, parseInt(sv.dport, 10) || 443, sv.p2p
			).then(function(res) {
				state.simResult = res;
				renderSimResult(res);
			}, function(err) {
				state.simResult = { ok: false, error: String(err && err.message ? err.message : err) };
				renderSimResult(state.simResult);
			});
		}

		renderSimResult(state.simResult);

		return E('div', { 'class': 'mw-card', 'style': 'margin-bottom:0' }, [
			E('div', { 'class': 'mw-card-head' }, [
				E('h3', { 'class': 'mw-card-title' }, _('Inline Packet Route Tracer')),
				E('button', { 'class': 'btn cbi-button cbi-button-positive', 'click': runSim }, _('Trace Packet'))
			]),
			E('div', { 'class': 'mw-form-grid', 'style': 'grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;margin-bottom:8px' }, [
				E('div', { 'class': 'mw-field' }, [ E('label', {}, _('Family')), fFam ]),
				E('div', { 'class': 'mw-field' }, [ E('label', {}, _('Ingress Port')), fPort ]),
				E('div', { 'class': 'mw-field' }, [ E('label', {}, _('Source IP')), fSrcIp ]),
				E('div', { 'class': 'mw-field' }, [ E('label', {}, _('Destination IP or Hostname')), fDst ]),
				E('div', { 'class': 'mw-field' }, [ E('label', {}, _('Protocol')), fProto ]),
				E('div', { 'class': 'mw-field' }, [ E('label', {}, _('Destination Port')), fDport ])
			]),
			E('label', { 'class': 'mw-check', 'style': 'font-size:12px' }, [ fP2p, _('Simulate P2P / BT Traffic') ]),
			resultSlot
		]);
	},

	ensureLiveMount: function(state, mode, hasAccelUi) {
		var self = this;
		if (state._liveMount && state._liveMount.mode === mode &&
		    (mode !== 'pro' || state._liveMount.hasAccelUi === !!hasAccelUi))
			return state._liveMount;

		var alertsSlot = E('div', {});

		if (mode === 'scene') {
			var orbNs = 'http://www.w3.org/2000/svg';
			var orbSvg = document.createElementNS(orbNs, 'svg');
			orbSvg.setAttribute('viewBox', '0 0 24 24');
			orbSvg.setAttribute('width', '24');
			orbSvg.setAttribute('height', '24');
			orbSvg.setAttribute('fill', 'none');
			orbSvg.setAttribute('stroke', 'currentColor');
			orbSvg.setAttribute('stroke-width', '2');
			orbSvg.setAttribute('stroke-linecap', 'round');
			orbSvg.setAttribute('stroke-linejoin', 'round');
			var orbPath = document.createElementNS(orbNs, 'path');
			orbSvg.appendChild(orbPath);

			var heroTitleEl = E('div', { 'class': 'mw-hero-title' }, '');
			var heroSubEl = E('div', { 'class': 'mw-hero-sub' }, '');
			var heroPillsEl = E('div', { 'class': 'mw-hero-pills' });
			var heroDownEl = E('div', { 'class': 'mw-hero-speed-v is-down' }, '');
			var heroUpEl = E('div', { 'class': 'mw-hero-speed-v is-up' }, '');
			var heroBanner = E('div', { 'class': 'mw-hero is-warn' }, [
				E('div', { 'class': 'mw-hero-left' }, [
					E('div', { 'class': 'mw-hero-orb' }, orbSvg),
					E('div', { 'style': 'min-width:0' }, [ heroTitleEl, heroSubEl, heroPillsEl ])
				]),
				E('div', { 'class': 'mw-hero-speeds' }, [
					E('div', { 'class': 'mw-hero-speed' }, [
						E('div', { 'class': 'mw-hero-speed-k' }, _('Live Download')),
						heroDownEl
					]),
					E('div', { 'class': 'mw-hero-speed' }, [
						E('div', { 'class': 'mw-hero-speed-k' }, _('Live Upload')),
						heroUpEl
					])
				])
			]);

			var wanCardsHost = E('div', {});
			var homeMetrics = [
				{ id: 'rx', label: _('Live Download') },
				{ id: 'tx', label: _('Live Upload') },
				{ id: 'rtt', label: _('Latency') }
			];
			var homeTabBtns = {};
			var homeTabBar = E('div', { 'class': 'mw-chart-tabs' }, homeMetrics.map(function(tb) {
				var btn = E('button', {
					'type': 'button',
					'class': 'mw-chart-tab',
					'click': function() {
						state.metric = tb.id;
						self.rerender(state, { liveOnly: true });
					}
				}, tb.label);
				homeTabBtns[tb.id] = btn;
				return btn;
			}));
			var homeChartSlot = E('div', {});
			var homeChartCard = E('div', { 'class': 'mw-card' }, [
				E('div', { 'class': 'mw-card-head' }, [
					E('h3', { 'class': 'mw-card-title' }, _('Live Internet Speed & Ping')),
					homeTabBar
				]),
				homeChartSlot
			]);

			var wrap = E('div', {}, [ alertsSlot, heroBanner, wanCardsHost, homeChartCard ]);
			state.liveSlot.innerHTML = '';
			state.liveSlot.appendChild(wrap);
			state._liveMount = {
				mode: 'scene',
				alertsSlot: alertsSlot,
				alertsSig: null,
				heroBanner: heroBanner,
				orbPath: orbPath,
				heroTitleEl: heroTitleEl,
				heroSubEl: heroSubEl,
				heroPillsEl: heroPillsEl,
				heroPillsSig: null,
				heroDownEl: heroDownEl,
				heroUpEl: heroUpEl,
				wanCardsHost: wanCardsHost,
				wanCardsSig: null,
				wanCardRefs: {},
				homeTabBtns: homeTabBtns,
				homeChartSlot: homeChartSlot,
				homeChartMounted: false
			};
			return state._liveMount;
		}

		/* Pro Mode persistent live mount */
		var nocOrchLed = E('span', { 'class': 'mw-led' });
		var nocOrchVal = E('strong', {}, '');
		var nocNftLed = E('span', { 'class': 'mw-led' });
		var nocNftVal = E('strong', {}, '');
		var nocNatcLed = E('span', { 'class': 'mw-led' });
		var nocNatcVal = E('strong', {}, '');
		var nocSmacVal = E('strong', {}, '');
		var nocEncapVal = E('strong', {}, '');
		var nocTcamLed = E('span', { 'class': 'mw-led' });
		var nocTcamVal = E('strong', {}, '');
		var nocRulesVal = E('strong', {}, '');
		var nocProxyLed = E('span', { 'class': 'mw-led' });
		var nocProxyVal = E('strong', {}, '');
		var nocMvLed = E('span', { 'class': 'mw-led' });
		var nocMvVal = E('strong', {}, '');

		var nocNatcAttrs = hasAccelUi
			? { 'class': 'mw-noc-item', 'href': L.url('admin/network/bcm6856_accel/offload'), 'style': 'text-decoration:none;color:inherit' }
			: { 'class': 'mw-noc-item' };
		var nocTcamAttrs = hasAccelUi
			? { 'class': 'mw-noc-item', 'href': L.url('admin/network/bcm6856_accel/tcam'), 'style': 'text-decoration:none;color:inherit', 'title': _('Core 0 TCAM Managed Slots #24-#31 (proxy_bypass)') }
			: { 'class': 'mw-noc-item', 'title': _('Core 0 TCAM Managed Slots #24-#31 (proxy_bypass)') };

		var nocStrip = E('div', { 'class': 'mw-noc-strip' }, [
			E('span', { 'class': 'mw-noc-item' }, [ nocOrchLed, E('span', {}, _('Orchestrator')), nocOrchVal ]),
			E('span', { 'class': 'mw-noc-sep' }),
			E('span', { 'class': 'mw-noc-item' }, [ nocNftLed, E('span', {}, 'NFT'), nocNftVal ]),
			E('span', { 'class': 'mw-noc-sep' }),
			E(hasAccelUi ? 'a' : 'span', nocNatcAttrs, [ nocNatcLed, E('span', {}, 'NATC'), nocNatcVal ]),
			E('span', { 'class': 'mw-noc-sep' }),
			E('span', { 'class': 'mw-noc-item', 'title': _('Core 0 PORT_SMAC_TBL (8 slots)') }, [ E('span', {}, 'SMAC'), nocSmacVal ]),
			E('span', { 'class': 'mw-noc-item', 'title': _('Core 0 ENCAP_TBL (16 slots)') }, [ E('span', {}, 'ENCAP'), nocEncapVal ]),
			E(hasAccelUi ? 'a' : 'span', nocTcamAttrs, [ nocTcamLed, E('span', {}, 'TCAM'), nocTcamVal ]),
			E('span', { 'class': 'mw-noc-sep' }),
			E('span', { 'class': 'mw-noc-item' }, [ E('span', {}, _('Rules', 'bcm685xx-multiwan')), nocRulesVal ]),
			E('span', { 'class': 'mw-noc-sep' }),
			E('span', { 'class': 'mw-noc-item' }, [ nocProxyLed, E('span', {}, _('Proxy')), nocProxyVal ]),
			E('span', { 'class': 'mw-noc-sep' }),
			E('span', { 'class': 'mw-noc-item' }, [ nocMvLed, E('span', {}, 'MACVLAN'), nocMvVal ])
		]);

		/* Persistent 4 KPI cards */
		var kpi1Down = E('div', { 'class': 'mw-kpi-val' }, '');
		var kpi1Up = E('div', { 'class': 'mw-mono', 'style': 'font-size:13px;color:var(--mw-muted);margin-top:2px' }, '');
		var kpi1BarFill = E('div', { 'class': 'mw-bar-fill is-good', 'style': 'width:0%' });
		var kpi1Bar = E('div', { 'class': 'mw-bar', 'style': 'display:none' }, [ kpi1BarFill ]);
		var kpi1Sub = E('div', { 'class': 'mw-kpi-sub' }, '');

		var kpi2Val = E('div', { 'class': 'mw-kpi-val' }, '');
		var kpi2BarFill = E('div', { 'class': 'mw-bar-fill is-good', 'style': 'width:0%' });
		var kpi2Sub = E('div', { 'class': 'mw-kpi-sub' }, '');

		var kpi3Val = E('div', { 'class': 'mw-kpi-val' }, '');
		var kpi3Sub1 = E('div', { 'class': 'mw-kpi-sub' }, '');
		var kpi3Sub2 = E('div', { 'class': 'mw-kpi-sub' }, '');

		var kpi4Val = E('div', { 'class': 'mw-kpi-val' }, '');
		var kpi4Sub = E('div', { 'class': 'mw-kpi-sub' }, '');
		var kpi4Badges = E('div', { 'class': 'mw-kpi-sub', 'style': 'display:flex;gap:5px;flex-wrap:wrap;margin-top:6px' });

		var kpis = E('div', { 'class': 'mw-grid' }, [
			E('div', { 'class': 'mw-kpi' }, [
				E('div', { 'class': 'mw-kpi-label' }, _('Aggregate WAN Throughput')),
				kpi1Down, kpi1Up, kpi1Bar, kpi1Sub
			]),
			E('div', {
				'class': 'mw-kpi mw-kpi-click',
				'title': _('Click to inspect active Smart Session Persistence entries'),
				'click': function() { self.openStickyModal(state.status); }
			}, [
				E('div', { 'class': 'mw-kpi-label' }, _('Smart Session Persistence')),
				kpi2Val,
				E('div', { 'class': 'mw-bar' }, [ kpi2BarFill ]),
				kpi2Sub
			]),
			E('div', { 'class': 'mw-kpi' }, [
				E('div', { 'class': 'mw-kpi-label' }, _('P2P / Multi-Thread Aggregation')),
				kpi3Val, kpi3Sub1, kpi3Sub2
			]),
			E('div', { 'class': 'mw-kpi' }, [
				E('div', { 'class': 'mw-kpi-label' }, _('BCM6856 NATC Hardware Offload (0% CPU)')),
				kpi4Val, kpi4Sub, kpi4Badges
			])
		]);

		/* Persistent Pro workspace tab bar */
		var wsMeta = [
			{ id: 'overview', label: _('Telemetry & Matrix') },
			{ id: 'kernel', label: _('Data-Plane & Kernel') },
			{ id: 'ai', label: _('AI & Self-Learning') },
			{ id: 'events', label: _('Event Audit Log') }
		];
		var wsBtns = {};
		var wsCnts = {};
		var wsBar = E('div', { 'class': 'mw-pro-ws-tabs', 'role': 'tablist' }, wsMeta.map(function(ws) {
			var cntEl = E('span', { 'class': 'mw-pro-ws-cnt' }, '');
			var btn = E('button', {
				'type': 'button',
				'role': 'tab',
				'class': 'mw-pro-ws-tab',
				'click': function() {
					state.proWs = ws.id;
					if (ws.id === 'kernel' && !state.proInspect) {
						self.rerender(state, { forceDetail: true });
						mw.callProInspect().then(function(r) {
							state.proInspect = r;
							self.rerender(state, { forceDetail: true });
						}, function() {
							self.rerender(state, { forceDetail: true });
						});
					} else {
						self.rerender(state, { forceDetail: true });
					}
				}
			}, [ E('span', {}, ws.label), cntEl ]);
			wsBtns[ws.id] = btn;
			wsCnts[ws.id] = cntEl;
			return btn;
		}));

		/* Persistent Pro Overview charts + ratio + pipeline */
		var metricTabs = [
			{ id: 'rx', label: _('Downlink RX') },
			{ id: 'tx', label: _('Uplink TX') },
			{ id: 'total', label: _('Total Rate') },
			{ id: 'rtt', label: _('Latency RTT') }
		];
		var proTabBtns = {};
		var chartTabBar = E('div', { 'class': 'mw-chart-tabs' }, metricTabs.map(function(tb) {
			var btn = E('button', {
				'type': 'button',
				'class': 'mw-chart-tab',
				'click': function() {
					state.metric = tb.id;
					self.rerender(state, { liveOnly: true });
				}
			}, tb.label);
			proTabBtns[tb.id] = btn;
			return btn;
		}));
		var proChartSlot = E('div', {});
		var chartCard = E('div', { 'class': 'mw-card' }, [
			E('div', { 'class': 'mw-card-head' }, [
				E('h3', { 'class': 'mw-card-title' }, _('Real-Time Multi-WAN Throughput & Latency (2m)')),
				chartTabBar
			]),
			proChartSlot
		]);

		var ratioEmptyEl = E('div', { 'class': 'mw-empty', 'style': 'display:none' }, _('Add routed WAN services to view distribution balance.'));
		var ratioDonutSlot = E('div', {});
		var ratioBarsSlot = E('div', { 'class': 'mw-ratio-bars' });
		var ratioLayout = E('div', { 'class': 'mw-ratio-layout' }, [ ratioDonutSlot, ratioBarsSlot ]);
		var ratioCard = E('div', { 'class': 'mw-card' }, [
			E('div', { 'class': 'mw-card-head' }, [
				E('h3', { 'class': 'mw-card-title' }, _('Configured Weight vs Actual Share'))
			]),
			ratioEmptyEl,
			ratioLayout
		]);

		var pipeEmptyEl = E('div', { 'class': 'mw-empty', 'style': 'display:none' }, _('Configure at least one routed WAN service to render the steering pipeline.'));
		var pipeSlot = E('div', {});
		var pipeCard = E('div', { 'class': 'mw-card' }, [
			E('div', { 'class': 'mw-card-head' }, [
				E('h3', { 'class': 'mw-card-title' }, _('Live Traffic Steering Topology')),
				E('div', { 'class': 'mw-actions' }, [
					E('button', { 'class': 'btn cbi-button', 'click': function() { self.openSimulatorModal(state.status); } }, _('Route Simulator')),
					E('button', { 'class': 'btn cbi-button', 'click': function() { self.openStickyModal(state.status); } }, _('Session Persistence Table'))
				])
			]),
			pipeEmptyEl,
			pipeSlot
		]);

		var proOverviewWrap = E('div', {}, [
			E('div', { 'class': 'mw-dash-split' }, [ chartCard, ratioCard ]),
			pipeCard
		]);

		var proWrap = E('div', {}, [ alertsSlot, nocStrip, kpis, wsBar, proOverviewWrap ]);
		state.liveSlot.innerHTML = '';
		state.liveSlot.appendChild(proWrap);
		state._liveMount = {
			mode: 'pro',
			hasAccelUi: !!hasAccelUi,
			alertsSlot: alertsSlot,
			alertsSig: null,
			nocOrchLed: nocOrchLed, nocOrchVal: nocOrchVal,
			nocNftLed: nocNftLed, nocNftVal: nocNftVal,
			nocNatcLed: nocNatcLed, nocNatcVal: nocNatcVal,
			nocSmacVal: nocSmacVal, nocEncapVal: nocEncapVal,
			nocTcamLed: nocTcamLed, nocTcamVal: nocTcamVal,
			nocRulesVal: nocRulesVal,
			nocProxyLed: nocProxyLed, nocProxyVal: nocProxyVal,
			nocMvLed: nocMvLed, nocMvVal: nocMvVal,
			kpi1Down: kpi1Down, kpi1Up: kpi1Up, kpi1Bar: kpi1Bar, kpi1BarFill: kpi1BarFill, kpi1Sub: kpi1Sub,
			kpi2Val: kpi2Val, kpi2BarFill: kpi2BarFill, kpi2Sub: kpi2Sub,
			kpi3Val: kpi3Val, kpi3Sub1: kpi3Sub1, kpi3Sub2: kpi3Sub2,
			kpi4Val: kpi4Val, kpi4Sub: kpi4Sub, kpi4Badges: kpi4Badges, kpi4BadgesSig: null,
			wsBtns: wsBtns, wsCnts: wsCnts,
			proOverviewWrap: proOverviewWrap,
			proTabBtns: proTabBtns,
			proChartSlot: proChartSlot,
			proChartMounted: false,
			ratioEmptyEl: ratioEmptyEl,
			ratioLayout: ratioLayout,
			ratioDonutSlot: ratioDonutSlot,
			ratioDonutMounted: false,
			ratioBarsSlot: ratioBarsSlot,
			ratioSig: null,
			ratioRefs: {},
			pipeEmptyEl: pipeEmptyEl,
			pipeSlot: pipeSlot,
			pipeMounted: false
		};
		return state._liveMount;
	},

	buildDashboard: function(st, tel, lrn, apData, state, skipDetail) {
		var self = this;
		var cfg = (st && st.config) || {};
		var g = cfg.global || {};
		var fe = (st && st.fe) || {};
		var res = fe.resources || {};
		var flows = fe.flows || {};
		var ft = fe.flowtables || {};
		var pon = (st && st.pon) || {};
		var qos = (st && st.qos_synergy) || {};
		var proxy = (st && st.proxy_compat) || {};
		var mv = (st && st.macvlan_hw_offload) || {};
		var trk = (st && st.trackd) || {};
		var val = (st && st.validation) || {};

		var tSum = (tel && tel.summary) || {};
		var tWans = (tel && tel.wans) || {};
		var tPools = (tel && tel.pools) || trk.pools || {};
		var tNft = (tel && tel.nft) || {};
		var history = (tel && tel.history) || [];
		var learnData = lrn || {};
		var tcn = learnData.tcn || (tel && tel.tcn) || null;

		var routeSvcs = (st.services || []).filter(function(s) {
			return s.enabled && mw.isRouteMode(s.mode);
		});
		var wanList = routeSvcs.map(function(s, idx) {
			var tw = tWans[s.id] || {};
			return {
				id: s.id,
				name: s.name || s.id,
				color: charts.wanColor(idx),
				rx_bps: Number(tw.rx_bps) || 0,
				tx_bps: Number(tw.tx_bps) || 0,
				rx_bytes: Number(tw.rx_bytes) || 0,
				tx_bytes: Number(tw.tx_bytes) || 0,
				down_mbps: Number(tw.down_mbps || s.down_mbps) || 0,
				up_mbps: Number(tw.up_mbps || s.up_mbps) || 0,
				rx_util_pct: tw.rx_util_pct,
				tx_util_pct: tw.tx_util_pct,
				latency_ms: (tw.latency_ms != null) ? tw.latency_ms : s.latency_ms,
				ewma_latency_ms: (tw.ewma_latency_ms != null) ? tw.ewma_latency_ms : s.ewma_latency_ms,
				loss_pct: (tw.loss_pct != null) ? tw.loss_pct : (s.loss_pct || 0),
				hw_flows: Number(tw.hw_flows) || 0,
				status: tw.status || s.health || 'unknown',
				up: tw.up != null ? !!tw.up : !!s.up,
				accel: s.accel,
				weight: s.weight || 1
			};
		});

		/* Validation alerts (updated in place only when text/tone changes) */
		var alertDefs = [];
		(val.errors || []).forEach(function(e) {
			alertDefs.push({ tone: 'danger', msg: e.message });
		});
		(val.warnings || []).forEach(function(w) {
			alertDefs.push({ tone: 'warn', msg: w.message });
		});
		if (st && !st.has_conntrack && g.flush_hw_on_failover) {
			alertDefs.push({
				tone: 'warn',
				msg: _('conntrack CLI is not installed; install conntrack package to enable targeted dead-flow eviction during fake-up failover.')
			});
		}
		var swBridgeSvcs = (st.services || []).filter(function(s) {
			return s.enabled && g.enabled && s.mode === 'bridge' && s.accel === 'sw_bridge';
		});
		if (swBridgeSvcs.length) {
			var missMap = {};
			var missList = [];
			swBridgeSvcs.forEach(function(s) {
				((s.bridge_hw && s.bridge_hw.missing_ports) || []).forEach(function(p) {
					if (!missMap[p]) {
						missMap[p] = true;
						missList.push(p);
					}
				});
			});
			alertDefs.push({
				tone: 'warn',
				msg: !ft.hw_offload
					? _('L2 Bridge hardware offload is inactive because Firewall Hardware Flow Offloading is disabled. Enable Software + Hardware Flow Offloading in Network -> Firewall.')
					: (_('L2 Bridge hardware offload is missing flowtable port bindings') + (missList.length ? (': ' + missList.join(', ')) : '') + '. ' + _('Click Apply Now or ensure the bridge interface is in a firewall zone with Hardware Flow Offloading enabled.'))
			});
		}
		var alertsSig = alertDefs.map(function(a) { return a.tone + ':' + a.msg; }).join('\n');

		function syncAlerts(lm) {
			if (lm.alertsSig === alertsSig)
				return;
			lm.alertsSig = alertsSig;
			lm.alertsSlot.innerHTML = '';
			alertDefs.forEach(function(a) {
				lm.alertsSlot.appendChild(E('div', { 'class': 'mw-alert is-' + a.tone }, a.msg));
			});
		}

		/* Compute session persistence hit ratio across all sticky pools */
		var stickyHitPkts = 0, pickPkts = 0;
		Object.keys(tNft.sticky_hits || {}).forEach(function(pid) {
			Object.keys(tNft.sticky_hits[pid] || {}).forEach(function(sid) {
				stickyHitPkts += (tNft.sticky_hits[pid][sid].packets || 0);
			});
		});
		Object.keys(tNft.pool_picks || {}).forEach(function(pid) {
			Object.keys(tNft.pool_picks[pid] || {}).forEach(function(sid) {
				pickPkts += (tNft.pool_picks[pid][sid].packets || 0);
			});
		});
		var stickyRatePct = (stickyHitPkts + pickPkts) > 0
			? Math.round((stickyHitPkts * 100) / (stickyHitPkts + pickPkts))
			: 0;

		var smacUsed = (res.source_mac && res.source_mac.used) || 0;
		var smacMax = (res.source_mac && res.source_mac.max) || 8;
		var encapUsed = (res.encap && res.encap.used) || (res.interface && res.interface.used) || 0;
		var encapMax = (res.encap && res.encap.max) || (res.interface && res.interface.max) || 16;
		var tcam = fe.tcam || {};
		var tcamMwanCnt = (tSum.tcam_mwan_slots != null) ? tSum.tcam_mwan_slots : (tcam.mwan_count || 0);
		var tcamFpBypass = (tSum.fp_bypass != null) ? tSum.fp_bypass : (tcam.fp_bypass || 0);
		var hwTotal = (tSum.fe_flows_total != null) ? tSum.fe_flows_total : (flows.total || (res.hash && res.hash.used) || 0);
		var aggDownPct = (tSum.total_down_mbps > 0)
			? Math.min(100, Math.round((Number(tSum.total_rx_bps || 0) * 100) / (tSum.total_down_mbps * 1e6)))
			: 0;

		/* Optional overflow threshold line for active overflow pool */
		var ovThresholdBps = null;
		(cfg.pools || []).forEach(function(p) {
			if (p.enabled && p.policy === 'overflow' && wanList.length && wanList[0].down_mbps > 0 && state.metric === 'rx')
				ovThresholdBps = wanList[0].down_mbps * 1e6 * ((p.overflow_pct || 80) / 100);
		});

		function refreshAll() {
			var reqs = [ mw.callStatus(), mw.callTelemetry(), mw.callAutopilotStatus() ];
			if (state.uiMode === 'pro')
				reqs.push(mw.callLearnStatus().catch(function() { return {}; }));
			return Promise.all(reqs).then(function(resArr) {
				if (resArr[0] && resArr[0].ok) state.status = resArr[0];
				if (resArr[1] && resArr[1].ok) state.telemetry = resArr[1];
				if (resArr[2] && resArr[2].ok) state.autopilot = resArr[2];
				if (resArr[3] && resArr[3].ok) {
					state.learn = resArr[3];
					state.learnLoaded = true;
				}
				self.rerender(state, { forceDetail: true });
			}).catch(mw.showRpcError);
		}

		function buildTcnGraphModel() {
			var tcnWansMap = (tcn && tcn.wans) || {};
			var recentHist = Array.isArray(history) ? history.slice(-16) : [];
			var tcnGraphWans = wanList.map(function(w) {
				var tw = tcnWansMap[w.id] || null;
				var rxCap = (w.down_mbps > 0 ? w.down_mbps : 500) * 1e6;
				var txCap = (w.up_mbps > 0 ? w.up_mbps : 100) * 1e6;
				var minRtt = null;
				recentHist.forEach(function(s) {
					var sw = s && s.wans && s.wans[w.id];
					if (sw && sw.latency_ms != null && sw.latency_ms > 0) {
						if (minRtt == null || sw.latency_ms < minRtt) minRtt = Number(sw.latency_ms);
					}
				});
				if (minRtt == null && w.ewma_latency_ms != null && w.ewma_latency_ms > 0)
					minRtt = Number(w.ewma_latency_ms);
				var ewma = minRtt != null ? minRtt : (Number(w.latency_ms) || 0);
				var seq = [];
				var padCnt = Math.max(0, 16 - recentHist.length);
				for (var pi = 0; pi < padCnt; pi++)
					seq.push([0, 0, 0, 0, 0]);
				recentHist.forEach(function(s) {
					var sw = (s && s.wans && s.wans[w.id]) || null;
					if (!sw) {
						seq.push([0, 0, 0, 0, 0]);
						return;
					}
					var rxU = Math.min(1, Math.max(0, (Number(sw.rx_bps) || 0) / rxCap));
					var txU = Math.min(1, Math.max(0, (Number(sw.tx_bps) || 0) / txCap));
					var curRtt = (sw.latency_ms != null) ? Number(sw.latency_ms) : ewma;
					var baseR = (minRtt != null && minRtt > 0) ? minRtt : curRtt;
					var drtt = curRtt > baseR ? Math.min(1, (curRtt - baseR) / 100) : 0;
					var jit = Math.min(1, Math.abs(curRtt - ewma) / 50);
					ewma = ewma > 0 ? (0.7 * ewma + 0.3 * curRtt) : curRtt;
					var loss = Math.min(1, Math.max(0, Number(sw.loss_pct != null ? sw.loss_pct : w.loss_pct) || 0) / 100);
					seq.push([rxU, txU, drtt, jit, loss]);
				});
				return {
					id: w.id,
					name: w.name,
					color: w.color,
					baseWeight: w.weight || 1,
					hasLiveTcn: !!tw,
					risk: tw && tw.risk != null ? Number(tw.risk) : null,
					stability: tw && tw.stability != null ? Number(tw.stability) : null,
					factor: tw && tw.factor != null ? Number(tw.factor) : null,
					effWeight: tw && tw.eff_weight != null ? Number(tw.eff_weight) : null,
					seq: seq
				};
			});
			return {
				wans: tcnGraphWans,
				params: (tcn && tcn.params) || 362,
				rollingMae: (tcn && tcn.rolling_mae) || 0,
				maeTrip: 0.28,
				breakerTripped: !!(tcn && tcn.breaker_tripped),
				trainSteps: (tcn && tcn.train_steps) || 0,
				samples: (tcn && tcn.samples) || 0,
				ringCap: 512,
				finetuneEnabled: g.learn_tcn_finetune !== false,
				orchestratorEnabled: !!g.enabled
			};
		}

		/* ==================== SCENE MODE COCKPIT (Persistent In-Place Live Updates) ==================== */
		if (state.uiMode === 'scene') {
			var lm = self.ensureLiveMount(state, 'scene', false);
			syncAlerts(lm);

			var onlineCnt = wanList.filter(function(w) { return w.status !== 'offline' && w.up; }).length;
			var apSum = (apData && apData.summary) || {};
			var heroTone = 'is-warn';
			var heroTitle = _('Multi-Broadband Standby');
			var heroSub = _('Your native router internet is running normally. Enable the orchestrator to activate multi-broadband speed-up and automatic failover.');
			if (g.enabled) {
				if (wanList.length > 0 && onlineCnt === wanList.length) {
					heroTone = 'is-good';
					heroTitle = _('All Broadband Lines Healthy');
					heroSub = _('%d of %d broadband lines online and sharing traffic smoothly.').format(onlineCnt, wanList.length);
				} else if (onlineCnt > 0) {
					heroTone = 'is-warn';
					heroTitle = _('Failover Protection Active');
					heroSub = _('%d of %d broadband lines online — traffic automatically steered to healthy lines.').format(onlineCnt, wanList.length);
				} else {
					heroTone = 'is-danger';
					heroTitle = _('No Active Broadband Lines');
					heroSub = _('Check your fiber or Ethernet uplinks, or bind an existing broadband interface below.');
				}
			}

			lm.heroBanner.className = 'mw-hero ' + heroTone;
			lm.orbPath.setAttribute('d', heroTone === 'is-good'
				? 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zm-4 10.2l2.7 2.8 5.3-5.6'
				: (heroTone === 'is-danger'
					? 'M12 9v4m0 4h.01M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z'
					: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zM2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z'));
			lm.heroTitleEl.textContent = heroTitle;
			lm.heroSubEl.textContent = heroSub;
			var pillsSig = [ g.scene_preset || '', onlineCnt, wanList.length, !!ft.hw_offload, !!g.autopilot_enabled ].join('|');
			if (lm.heroPillsSig !== pillsSig) {
				lm.heroPillsSig = pillsSig;
				lm.heroPillsEl.innerHTML = '';
				lm.heroPillsEl.appendChild(mw.badge(mw.scenePresetLabel(g.scene_preset), 'accent'));
				lm.heroPillsEl.appendChild(mw.badge(_('Lines Online') + ' ' + onlineCnt + '/' + wanList.length, onlineCnt > 0 ? 'good' : ''));
				lm.heroPillsEl.appendChild(mw.badge(ft.hw_offload ? _('0% CPU Offload') : _('SW Forwarding'), ft.hw_offload ? 'good' : 'warn'));
				lm.heroPillsEl.appendChild(mw.badge(g.autopilot_enabled ? _('Auto-Pilot On') : _('Auto-Pilot Off'), g.autopilot_enabled ? 'info' : ''));
			}
			lm.heroDownEl.textContent = '↓ ' + mw.fmtBps(tSum.total_rx_bps || 0);
			lm.heroUpEl.textContent = '↑ ' + mw.fmtBps(tSum.total_tx_bps || 0);

			/* Persistent per-WAN cards updated in place */
			var unboundExisting = (st.existing_wans || []).filter(function(ew) { return !ew.bound_service_id; });
			var wanCardsSig = wanList.length
				? ('wans:' + wanList.map(function(w) { return w.id; }).join(','))
				: ('empty:' + unboundExisting.map(function(ew) { return ew.iface; }).join(','));
			if (lm.wanCardsSig !== wanCardsSig) {
				lm.wanCardsSig = wanCardsSig;
				lm.wanCardRefs = {};
				lm.wanCardsHost.innerHTML = '';
				if (wanList.length) {
					var grid = E('div', { 'class': 'mw-wan-cards' });
					wanList.forEach(function(w) {
						var dot = E('span', { 'class': 'mw-pill-dot', 'style': 'background:' + w.color + ';width:10px;height:10px' });
						var nameEl = E('strong', { 'style': 'font-size:15px' }, w.name);
						var badgeSlot = E('span', {});
						var rxEl = E('div', { 'class': 'mw-wan-metric-v' }, '');
						var txEl = E('div', { 'class': 'mw-wan-metric-v' }, '');
						var latEl = E('div', { 'class': 'mw-wan-metric-v' }, '');
						var loadLbl = E('span', {}, '');
						var lossEl = E('span', { 'class': 'mw-mono' }, '');
						var barFill = E('div', { 'class': 'mw-bar-fill is-good', 'style': 'width:0%' });
						grid.appendChild(E('div', { 'class': 'mw-wan-card' }, [
							E('div', { 'class': 'mw-wan-card-top' }, [
								E('div', { 'style': 'display:flex;align-items:center;gap:8px' }, [ dot, nameEl ]),
								badgeSlot
							]),
							E('div', { 'class': 'mw-wan-metrics' }, [
								E('div', { 'class': 'mw-wan-metric' }, [ E('div', { 'class': 'mw-wan-metric-k' }, _('Live Download')), rxEl ]),
								E('div', { 'class': 'mw-wan-metric' }, [ E('div', { 'class': 'mw-wan-metric-k' }, _('Live Upload')), txEl ]),
								E('div', { 'class': 'mw-wan-metric' }, [ E('div', { 'class': 'mw-wan-metric-k' }, _('Latency')), latEl ])
							]),
							E('div', {}, [
								E('div', { 'style': 'display:flex;justify-content:space-between;font-size:11px;color:var(--mw-muted)' }, [ loadLbl, lossEl ]),
								E('div', { 'class': 'mw-bar', 'style': 'margin-top:4px' }, [ barFill ])
							])
						]));
						lm.wanCardRefs[w.id] = {
							dot: dot, nameEl: nameEl, badgeSlot: badgeSlot, lastStatus: null,
							rxEl: rxEl, txEl: txEl, latEl: latEl, loadLbl: loadLbl, lossEl: lossEl, barFill: barFill
						};
					});
					lm.wanCardsHost.appendChild(grid);
				} else {
					lm.wanCardsHost.appendChild(E('div', { 'class': 'mw-home-cta' }, [
						E('div', { 'style': 'flex:1 1 300px;min-width:0' }, [
							E('div', { 'style': 'font-size:14.5px;font-weight:700;color:var(--mw-text);margin-bottom:3px' },
								unboundExisting.length ? _('Ready to Connect Your Existing Broadband') : _('Add Your Broadband Lines to Get Started')),
							E('div', { 'style': 'font-size:12.5px;color:var(--mw-muted);line-height:1.5' },
								unboundExisting.length
									? (_('Detected existing OpenWrt WAN interface(s):') + ' ' + unboundExisting.map(function(ew) { return ew.iface; }).join(', ') + ' — ' + _('bind them with one click (zero-drop) in WAN Services & Port Binding first.'))
									: _('Add your optical or Ethernet broadband lines in one place for automatic failover and speed aggregation.'))
						]),
						E('a', { 'class': 'btn cbi-button cbi-button-positive', 'href': L.url('admin/network/bcm685xx_multiwan/services') },
							unboundExisting.length ? _('Bind Existing Broadband →') : _('Add Broadband Lines →'))
					]));
				}
			}
			wanList.forEach(function(w) {
				var r = lm.wanCardRefs[w.id];
				if (!r) return;
				var utilPct = Math.max(w.rx_util_pct || 0, w.tx_util_pct || 0);
				var latVal = (w.ewma_latency_ms != null) ? (Number(w.ewma_latency_ms).toFixed(1) + ' ms')
					: (w.latency_ms != null ? (Number(w.latency_ms).toFixed(1) + ' ms') : '-');
				r.dot.style.background = w.color;
				r.nameEl.textContent = w.name;
				if (r.lastStatus !== w.status) {
					r.lastStatus = w.status;
					r.badgeSlot.innerHTML = '';
					r.badgeSlot.appendChild(mw.healthBadge(w.status));
				}
				r.rxEl.textContent = mw.fmtBps(w.rx_bps);
				r.txEl.textContent = mw.fmtBps(w.tx_bps);
				r.latEl.textContent = latVal;
				r.loadLbl.textContent = _('Line Load') + (w.down_mbps ? (' (' + w.down_mbps + 'M)') : '');
				r.lossEl.textContent = (utilPct || 0) + '% · ' + _('Loss') + ' ' + (w.loss_pct || 0) + '%';
				r.barFill.className = 'mw-bar-fill ' + (utilPct >= 85 ? 'is-danger' : (utilPct >= 60 ? 'is-warn' : 'is-good'));
				r.barFill.style.width = Math.min(100, utilPct || 0) + '%';
			});

			/* Persistent Scene time-series chart updated in place */
			var curHomeMetric = (state.metric === 'tx' || state.metric === 'rtt') ? state.metric : 'rx';
			Object.keys(lm.homeTabBtns).forEach(function(k) {
				lm.homeTabBtns[k].className = 'mw-chart-tab' + (curHomeMetric === k ? ' is-active' : '');
			});
			var homeChartEl = charts.renderTimeSeriesChart(history, wanList, curHomeMetric, { thresholdBps: ovThresholdBps }, state.sceneChartVp);
			if (!lm.homeChartMounted) {
				lm.homeChartMounted = true;
				lm.homeChartSlot.appendChild(homeChartEl);
			}

			if (skipDetail)
				return { detail: null };

			var apCardScene = mw.buildAutopilotCard(apData, st, { mode: 'scene', onRefresh: refreshAll });
			var latestEv = (trk.events && trk.events.length) ? trk.events[trk.events.length - 1] : null;
			var homeTiles = E('div', { 'class': 'mw-home-tiles' }, [
				E('div', { 'class': 'mw-home-tile' }, [
					E('div', { 'class': 'mw-home-tile-k' }, _('Current Multi-Broadband Mode')),
					E('div', { 'class': 'mw-home-tile-v' }, mw.scenePresetLabel(g.scene_preset)),
					E('div', { 'class': 'mw-home-tile-sub' }, [
						g.autopilot_enabled
							? (_('Auto-Pilot active') + ' · ' + (apSum.classified || 0) + ' ' + _('apps optimized'))
							: _('Handles daily browsing, streaming, and automatic backup smoothly.'),
						' ',
						E('a', { 'href': L.url('admin/network/bcm685xx_multiwan/policy'), 'style': 'color:var(--mw-accent);font-weight:600' }, _('Change Scenario →'))
					])
				]),
				E('div', { 'class': 'mw-home-tile' }, [
					E('div', { 'class': 'mw-home-tile-k' }, _('Hardware Acceleration')),
					E('div', { 'class': 'mw-home-tile-v' }, ft.hw_offload ? _('Zero-CPU ASIC Acceleration') : _('Software Forwarding')),
					E('div', { 'class': 'mw-home-tile-sub' },
						mw.fmtCount(tSum.fe_flows_total || flows.total || 0) + ' ' + _('hardware-accelerated flows') + ' · ' +
						(ft.hw_offload ? _('Full line speed with minimal router heat and CPU load.') : _('Enable hardware flow offloading in Firewall for zero-CPU speeds.')))
				]),
				E('div', { 'class': 'mw-home-tile' }, [
					E('div', { 'class': 'mw-home-tile-k' }, _('Recent Line Health')),
					E('div', { 'class': 'mw-home-tile-v' }, latestEv ? ((latestEv.service || '-') + ' · ' + (latestEv.event || '-')) : _('Smooth & Stable')),
					E('div', { 'class': 'mw-home-tile-sub' },
						latestEv
							? (mw.fmtTimestamp(latestEv.ts) + (latestEv.detail ? (' · ' + latestEv.detail) : ''))
							: _('No line drops or failover switches recorded. Your connection is steady.'))
				])
			]);

			var sceneProHint = E('div', { 'class': 'mw-ap-banner', 'style': 'margin-bottom:0' }, [
				E('span', { 'style': 'font-size:13px;color:var(--mw-muted)' },
					_('Need zoomable topology canvas, 8-stage kernel pipeline, live ip rules, route tracer, or 1D-TCN telemetry?')),
				E('button', {
					'class': 'btn cbi-button',
					'click': function() {
						state.uiMode = 'pro';
						try { window.localStorage.setItem('bcm685xx_mwan_ui_mode', 'pro'); } catch (e) {}
						mw.callSaveGlobal({ ui_mode: 'pro' }).then(function() {}, function() {});
						if (state.onSwitchToPro) state.onSwitchToPro();
					}
				}, _('Switch to Pro Mode →'))
			]);

			return {
				detail: E('div', {}, [ apCardScene, homeTiles, sceneProHint ])
			};
		}

		/* ==================== PRO MODE LIVE STRIP (Persistent In-Place Updates) ==================== */
		var discList = learnData.active_discoveries || [];
		var proInsp = state.proInspect;
		var proWs = state.proWs || 'overview';
		var evFilter = state.evFilter || 'all';
		var ip4Cnt = proInsp && proInsp.ip4_rules ? proInsp.ip4_rules.split('\n').filter(Boolean).length : 0;
		var ip6Cnt = proInsp && proInsp.ip6_rules ? proInsp.ip6_rules.split('\n').filter(Boolean).length : 0;
		var tblCnt = (proInsp && proInsp.policy_tables) ? proInsp.policy_tables.length : 0;
		var allEvents = (trk.events || []).slice().reverse();
		var apSumPro = (apData && apData.summary) || {};
		var aiBadgeCnt = discList.length + (apSumPro.classified || 0);
		var hasAccelUi = !!(st && st.accel_ui_installed);

		var pm = self.ensureLiveMount(state, 'pro', hasAccelUi);
		syncAlerts(pm);

		/* Update persistent NOC strip in place */
		var nftUp = proInsp ? !!proInsp.nft_active : !!tNft.available;
		pm.nocOrchLed.className = 'mw-led ' + (g.enabled ? 'is-up' : 'is-warn');
		pm.nocOrchVal.textContent = g.enabled ? _('Active') : _('Standby', 'bcm685xx-multiwan');
		pm.nocNftLed.className = 'mw-led ' + (nftUp ? 'is-up' : '');
		pm.nocNftVal.textContent = nftUp ? 'inet bcm685xx_mwan' : _('Idle');
		pm.nocNatcLed.className = 'mw-led ' + (ft.hw_offload ? 'is-up' : 'is-warn');
		pm.nocNatcVal.textContent = mw.fmtCount(hwTotal) + ' ' + _('flows');
		pm.nocSmacVal.textContent = smacUsed + '/' + smacMax;
		pm.nocEncapVal.textContent = encapUsed + '/' + encapMax;
		pm.nocTcamLed.className = 'mw-led ' + (tcamMwanCnt > 0 ? 'is-up' : '');
		pm.nocTcamVal.textContent = tcamMwanCnt + '/8' + (tcamFpBypass ? (' · ' + mw.fmtCount(tcamFpBypass)) : '');
		pm.nocRulesVal.textContent = proInsp ? ('v4:' + ip4Cnt + ' v6:' + ip6Cnt + ' tbl:' + tblCnt) : String((cfg.rules || []).length);
		pm.nocProxyLed.className = 'mw-led ' + (g.proxy_compat !== false ? 'is-up' : 'is-warn');
		pm.nocProxyVal.textContent = g.proxy_compat !== false ? 'mangle+5' : _('Off');
		pm.nocMvLed.className = 'mw-led ' + (mv.supported ? 'is-up' : '');
		pm.nocMvVal.textContent = mv.supported ? _('HW') : _('SW');

		/* Update persistent 4 KPI cards in place */
		pm.kpi1Down.textContent = '↓ ' + mw.fmtBps(tSum.total_rx_bps || 0);
		pm.kpi1Up.textContent = '↑ ' + mw.fmtBps(tSum.total_tx_bps || 0);
		if (tSum.total_down_mbps > 0) {
			pm.kpi1Bar.style.display = '';
			pm.kpi1BarFill.className = 'mw-bar-fill' + (aggDownPct >= 85 ? ' is-danger' : (aggDownPct >= 65 ? ' is-warn' : ' is-good'));
			pm.kpi1BarFill.style.width = aggDownPct + '%';
		} else {
			pm.kpi1Bar.style.display = 'none';
		}
		pm.kpi1Sub.textContent = _('Online WANs') + ': ' + (tSum.online_wans || 0) + ' / ' + (tSum.total_wans || routeSvcs.length) +
			(tSum.total_down_mbps > 0 ? (' · ' + aggDownPct + '% / ' + tSum.total_down_mbps + 'M') : '');

		pm.kpi2Val.textContent = String(tSum.sticky_total || 0);
		pm.kpi2BarFill.style.width = stickyRatePct + '%';
		pm.kpi2Sub.textContent = _('Hit rate') + ': ' + stickyRatePct + '% · ' + _('Click to inspect');

		pm.kpi3Val.textContent = mw.fmtCount(tSum.p2p_packets || 0) + ' ' + _('pkts');
		pm.kpi3Sub1.textContent = g.p2p_accel_enabled
			? (_('Active pool') + ': ' + (g.p2p_accel_pool || '-') + ' · ' + mw.fmtBytes(tSum.p2p_bytes || 0))
			: _('Disabled — enable in Policy & Load Balancing');
		pm.kpi3Sub2.textContent = _('Tracked P2P endpoints') + ': ' + (tSum.p2p_ep_count || 0);

		pm.kpi4Val.textContent = String(hwTotal);
		pm.kpi4Sub.textContent = 'NATC v4 ' + (flows.ipv4 || 0) + ' · v6 ' + (flows.ipv6 || 0) + ' · L2 ' + (flows.bridge || 0) +
			' · SMAC ' + smacUsed + '/' + smacMax + ' · ENCAP ' + encapUsed + '/' + encapMax +
			(fe.cores_online ? (' · ' + fe.cores_online + '/' + (fe.cores_total || 8) + ' RNR') : '');
		var kpi4Sig = [ !!ft.hw_offload, tcamMwanCnt, tcamFpBypass, !!mv.supported ].join('|');
		if (pm.kpi4BadgesSig !== kpi4Sig) {
			pm.kpi4BadgesSig = kpi4Sig;
			pm.kpi4Badges.innerHTML = '';
			pm.kpi4Badges.appendChild(mw.badge(ft.hw_offload ? _('HW Flowtable On') : _('HW Flowtable Off'), ft.hw_offload ? 'good' : 'warn'));
			pm.kpi4Badges.appendChild(mw.badge(_('TCAM Bypass') + ' ' + tcamMwanCnt + '/8' + (tcamFpBypass ? (' · ' + mw.fmtCount(tcamFpBypass)) : ''), tcamMwanCnt > 0 ? 'info' : ''));
			pm.kpi4Badges.appendChild(mw.badge(mv.supported ? _('macvlan HW Ready') : _('macvlan SW Only'), mv.supported ? 'good' : 'info'));
		}

		/* Update persistent workspace tab bar */
		var wsCntVals = {
			overview: (tSum.online_wans || 0) + '/' + (tSum.total_wans || routeSvcs.length),
			kernel: proInsp ? ('tbl ' + tblCnt) : 'inspect',
			ai: String(aiBadgeCnt),
			events: String(allEvents.length)
		};
		Object.keys(pm.wsBtns).forEach(function(k) {
			pm.wsBtns[k].className = 'mw-pro-ws-tab' + (proWs === k ? ' is-active' : '');
			pm.wsCnts[k].textContent = wsCntVals[k];
		});

		/* Update persistent Pro Overview charts, ratio bars & topology in place */
		pm.proOverviewWrap.style.display = (proWs === 'overview') ? '' : 'none';
		if (proWs === 'overview') {
			Object.keys(pm.proTabBtns).forEach(function(k) {
				pm.proTabBtns[k].className = 'mw-chart-tab' + (state.metric === k ? ' is-active' : '');
			});
			var proChartEl = charts.renderTimeSeriesChart(history, wanList, state.metric, { thresholdBps: ovThresholdBps }, state.proChartVp);
			if (!pm.proChartMounted) {
				pm.proChartMounted = true;
				pm.proChartSlot.appendChild(proChartEl);
			}

			/* Configured Weight vs Actual Share (in-place donut + ratio bars) */
			var defPoolObj = null;
			(cfg.pools || []).forEach(function(p) {
				if (p.id === g.default_pool)
					defPoolObj = p;
			});
			var targetWeights = {};
			if (defPoolObj && defPoolObj.members && defPoolObj.members.length) {
				defPoolObj.members.forEach(function(ms) {
					var parts = String(ms).split(':');
					targetWeights[parts[0]] = Math.max(1, parseInt(parts[2], 10) || 1);
				});
			} else {
				wanList.forEach(function(w) { targetWeights[w.id] = w.weight || 1; });
			}
			var sumTargetW = 0, sumLiveRate = 0, sumSvcPkts = 0;
			wanList.forEach(function(w) {
				if (w.status !== 'offline')
					sumTargetW += (targetWeights[w.id] || 0);
				sumLiveRate += (w.rx_bps + w.tx_bps);
				sumSvcPkts += ((tNft.svc_counters && tNft.svc_counters[w.id] && tNft.svc_counters[w.id].packets) || 0);
			});

			if (wanList.length) {
				pm.ratioEmptyEl.style.display = 'none';
				pm.ratioLayout.style.display = '';
				var donutSegs = wanList.map(function(w) {
					var live = w.rx_bps + w.tx_bps;
					var pkts = (tNft.svc_counters && tNft.svc_counters[w.id] && tNft.svc_counters[w.id].packets) || 0;
					return { label: w.name, value: sumLiveRate > 0 ? live : pkts, color: w.color };
				});
				var donutEl = charts.renderDonutChart(donutSegs, charts.fmtRateShort(sumLiveRate), sumLiveRate > 0 ? _('Live Total') : _('By Connections'), state.donutVp);
				if (!pm.ratioDonutMounted) {
					pm.ratioDonutMounted = true;
					pm.ratioDonutSlot.appendChild(donutEl);
				}

				var ratioSig = wanList.map(function(w) { return w.id; }).join(',');
				if (pm.ratioSig !== ratioSig) {
					pm.ratioSig = ratioSig;
					pm.ratioRefs = {};
					pm.ratioBarsSlot.innerHTML = '';
					wanList.forEach(function(w) {
						var dot = E('span', { 'class': 'mw-pill-dot', 'style': 'background:' + w.color });
						var nameEl = E('strong', {}, w.name);
						var pctEl = E('span', { 'class': 'mw-mono', 'style': 'color:var(--mw-muted)' }, '');
						var tgtTrack = E('div', { 'class': 'mw-ratio-track' });
						var tgtFill = E('div', { 'class': 'mw-ratio-fill is-target', 'style': 'width:0%;background:' + w.color });
						tgtTrack.appendChild(tgtFill);
						var actTrack = E('div', { 'class': 'mw-ratio-track' });
						var actFill = E('div', { 'class': 'mw-ratio-fill', 'style': 'width:0%;background:' + w.color });
						actTrack.appendChild(actFill);
						var subEl = E('div', { 'class': 'mw-mono', 'style': 'font-size:11px;color:var(--mw-muted)' }, '');
						pm.ratioBarsSlot.appendChild(E('div', { 'class': 'mw-ratio-item' }, [
							E('div', { 'class': 'mw-ratio-head' }, [ E('span', {}, [ dot, nameEl ]), pctEl ]),
							tgtTrack, actTrack, subEl
						]));
						pm.ratioRefs[w.id] = {
							dot: dot, nameEl: nameEl, pctEl: pctEl,
							tgtTrack: tgtTrack, tgtFill: tgtFill,
							actTrack: actTrack, actFill: actFill, subEl: subEl
						};
					});
				}
				wanList.forEach(function(w) {
					var r = pm.ratioRefs[w.id];
					if (!r) return;
					var tw = (w.status !== 'offline') ? (targetWeights[w.id] || 0) : 0;
					var targetPct = sumTargetW > 0 ? Math.round((tw * 100) / sumTargetW) : 0;
					var live = w.rx_bps + w.tx_bps;
					var pkts = (tNft.svc_counters && tNft.svc_counters[w.id] && tNft.svc_counters[w.id].packets) || 0;
					var actualPct = sumLiveRate > 0
						? Math.round((live * 100) / sumLiveRate)
						: (sumSvcPkts > 0 ? Math.round((pkts * 100) / sumSvcPkts) : 0);
					r.dot.style.background = w.color;
					r.nameEl.textContent = w.name;
					r.pctEl.textContent = _('Target') + ' ' + targetPct + '% · ' + _('Actual') + ' ' + actualPct + '%';
					r.tgtTrack.title = _('Configured Weight Share') + ': ' + targetPct + '%';
					r.tgtFill.style.width = targetPct + '%';
					r.tgtFill.style.background = w.color;
					r.actTrack.title = _('Actual Traffic Share') + ': ' + actualPct + '%';
					r.actFill.style.width = actualPct + '%';
					r.actFill.style.background = w.color;
					r.subEl.textContent = '↓ ' + mw.fmtBps(w.rx_bps) + ' · ↑ ' + mw.fmtBps(w.tx_bps) + ' · HW ' + w.hw_flows;
				});
			} else {
				pm.ratioEmptyEl.style.display = '';
				pm.ratioLayout.style.display = 'none';
			}

			/* Interactive SVG Traffic Steering Pipeline (already persistent via state.topoVp) */
			if (wanList.length) {
				pm.pipeEmptyEl.style.display = 'none';
				pm.pipeSlot.style.display = '';
				var pipeSources = [
					{ id: 'src_lan', title: _('LAN Clients & Rules'), sub: (cfg.rules || []).filter(function(r) { return r.enabled; }).length + ' ' + _('active rules'), color: 'var(--mw-accent)' }
				];
				if (g.p2p_accel_enabled) {
					pipeSources.push({
						id: 'src_p2p',
						title: _('P2P / Multi-Thread'),
						sub: mw.fmtCount(tSum.p2p_packets || 0) + ' pkts · ' + (tSum.p2p_ep_count || 0) + ' eps',
						color: 'var(--mw-warn)'
					});
				}
				var enabledPools = (cfg.pools || []).filter(function(p) { return p.enabled; });
				var pipePools = enabledPools.map(function(p) {
					var prt = tPools[p.id] || {};
					var pSticky = 0;
					Object.keys((tNft.sticky_counts && tNft.sticky_counts[p.id]) || {}).forEach(function(sid) {
						pSticky += (tNft.sticky_counts[p.id][sid].total || 0);
					});
					var sub = p.policy + (pSticky > 0 ? (' · ' + pSticky + ' held') : '') + (prt.overflow_active ? ' · OVERFLOW' : '');
					return {
						id: 'pool_' + p.id,
						title: p.name || p.id,
						sub: sub,
						color: prt.overflow_active ? 'var(--mw-warn)' : 'var(--mw-info)'
					};
				});
				if (!pipePools.length)
					pipePools.push({ id: 'pool_main', title: _('Main Routing Table'), sub: _('Direct Metric'), color: 'var(--mw-muted)' });
				var pipeWans = wanList.map(function(w) {
					return {
						id: 'wan_' + w.id,
						title: w.name,
						sub: charts.fmtRateShort(w.rx_bps + w.tx_bps) + (w.latency_ms != null ? (' · ' + w.latency_ms + 'ms') : '') + ' · HW ' + w.hw_flows,
						color: w.color,
						offline: w.status === 'offline'
					};
				});
				var pipeEdges = [];
				pipePools.forEach(function(pp) {
					var isDef = (pp.id === 'pool_' + g.default_pool) || !g.default_pool;
					pipeEdges.push({ from: 'src_lan', to: pp.id, weight_pct: isDef ? 55 : 25, color: 'var(--mw-accent)', active: true });
				});
				if (g.p2p_accel_enabled && g.p2p_accel_pool) {
					pipeEdges.push({ from: 'src_p2p', to: 'pool_' + g.p2p_accel_pool, weight_pct: 45, color: 'var(--mw-warn)', active: (tSum.p2p_packets || 0) > 0, dashed: true });
				}
				if (enabledPools.length) {
					enabledPools.forEach(function(p) {
						var totalW = 0;
						(p.members || []).forEach(function(ms) { totalW += (parseInt(String(ms).split(':')[2], 10) || 1); });
						(p.members || []).forEach(function(ms) {
							var parts = String(ms).split(':');
							var sid = parts[0];
							var wObj = wanList.filter(function(x) { return x.id === sid; })[0];
							if (!wObj) return;
							var wPct = totalW > 0 ? ((parseInt(parts[2], 10) || 1) * 100 / totalW) : 50;
							pipeEdges.push({ from: 'pool_' + p.id, to: 'wan_' + sid, weight_pct: wPct, color: wObj.color, active: wObj.status !== 'offline' });
						});
					});
				} else {
					wanList.forEach(function(w) {
						pipeEdges.push({ from: 'pool_main', to: 'wan_' + w.id, weight_pct: 50, color: w.color, active: w.status !== 'offline' });
					});
				}
				var pipeEl = charts.renderFlowPipeline({
					sources: pipeSources,
					pools: pipePools,
					wans: pipeWans,
					edges: pipeEdges
				}, state.topoVp);
				if (!pm.pipeMounted) {
					pm.pipeMounted = true;
					pm.pipeSlot.appendChild(pipeEl);
				}
			} else {
				pm.pipeEmptyEl.style.display = '';
				pm.pipeSlot.style.display = 'none';
			}
		}

		if (skipDetail)
			return { detail: null };

		/* 4. Policy Rule Hit Leaderboard */
		var domCounts = tNft.dom_set_counts || {};
		var ruleRows = (cfg.rules || []).map(function(r) {
			var rc = (tNft.rule_counters && tNft.rule_counters[r.id]) || { packets: 0, bytes: 0, rejected: false };
			var dc = domCounts[r.id] ? (domCounts[r.id].total || 0) : 0;
			return { rule: r, packets: rc.packets || 0, bytes: rc.bytes || 0, rejected: !!rc.rejected, domIps: dc };
		});
		ruleRows.sort(function(a, b) { return b.bytes - a.bytes || b.packets - a.packets; });
		var ruleCard = E('div', { 'class': 'mw-card' }, [
			E('div', { 'class': 'mw-card-head' }, [
				E('h3', { 'class': 'mw-card-title' }, _('Policy Rule Hit Leaderboard')),
				E('div', { 'class': 'mw-actions' }, [
					E('button', {
						'class': 'btn cbi-button',
						'click': function() {
							mw.callResetCounters().then(function() {
								luciUi.addNotification(null, E('p', _('Rule counters reset.')), 'info');
							}).catch(mw.showRpcError);
						}
					}, _('Reset Counters')),
					E('a', { 'class': 'btn cbi-button', 'href': L.url('admin/network/bcm685xx_multiwan/policy') }, _('Manage Rules'))
				])
			]),
			ruleRows.length ? E('div', { 'class': 'mw-table-wrap' }, [
				E('table', { 'class': 'mw-table' }, [
					E('thead', {}, E('tr', {}, [
						E('th', {}, _('Rule')),
						E('th', {}, _('Target Egress')),
						E('th', {}, _('On Offline')),
						E('th', {}, _('Matched Packets')),
						E('th', {}, _('Matched Traffic')),
						E('th', {}, _('Status'))
					])),
					E('tbody', {}, ruleRows.map(function(it) {
						var r = it.rule;
						var metaBadges = [];
						if (r.match_isp)
							metaBadges.push(mw.badge('ISP:' + r.match_isp.toUpperCase(), 'info'));
						if (it.domIps > 0)
							metaBadges.push(mw.badge(it.domIps + ' ' + _('cached IPs'), 'good'));
						return E('tr', {}, [
							E('td', {}, [
								E('strong', {}, r.name || r.id),
								E('div', { 'class': 'mw-mono', 'style': 'color:var(--mw-muted)' }, r.id),
								metaBadges.length ? E('div', { 'style': 'display:flex;gap:4px;flex-wrap:wrap;margin-top:3px' }, metaBadges) : ''
							]),
							E('td', {}, mw.badge(r.target || '-', 'accent')),
							E('td', {}, r.on_offline === 'reject' ? mw.badge(_('Strict Reject'), 'danger') : mw.badge(_('Fallback'), '')),
							E('td', { 'class': 'mw-mono' }, mw.fmtCount(it.packets)),
							E('td', { 'class': 'mw-mono' }, mw.fmtBytes(it.bytes)),
							E('td', {}, !r.enabled
								? mw.badge(_('Disabled'), '')
								: (it.rejected ? mw.badge(_('Blocking (WAN Offline)'), 'danger') : mw.badge(_('Active'), 'good')))
						]);
					}))
				])
			]) : E('div', { 'class': 'mw-empty' }, _('No steering rules configured yet. All traffic follows the Default Multi-WAN Pool.'))
		]);

		/* 5. Ecosystem & Transparent Proxy Zero-Conflict Synergy Card */
		var proxyDet = (proxy.detected && proxy.detected.length) ? proxy.detected.join(', ') : _('None Detected');
		var appSum = (st && st.app_catalog_summary) || {};
		var splitDnsPkts = 0;
		Object.keys(tNft.split_dns_counters || {}).forEach(function(sid) {
			splitDnsPkts += (tNft.split_dns_counters[sid].packets || 0);
		});
		var synergyCard = E('div', { 'class': 'mw-card' }, [
			E('div', { 'class': 'mw-card-head' }, [
				E('h3', { 'class': 'mw-card-title' }, _('BCM6856 Ecosystem & Transparent Proxy Synergy')),
				E('div', { 'class': 'mw-actions' }, [
					E('a', { 'class': 'btn cbi-button', 'href': L.url('admin/network/bcm685xx_multiwan/services') }, _('Configure Services')),
					hasAccelUi ? E('a', { 'class': 'btn cbi-button', 'href': L.url('admin/network/bcm6856_accel/offload') }, _('HW Offload')) : '',
					hasAccelUi ? E('a', { 'class': 'btn cbi-button', 'href': L.url('admin/network/bcm6856_accel/tcam') }, _('TCAM Classifier')) : '',
					(st.iptv_v2 && st.iptv_v2.installed) ? E('a', { 'class': 'btn cbi-button', 'href': L.url('admin/network/bcm685xx_iptv/overview') }, _('Open IPTV v2')) : '',
					qos.installed ? E('a', { 'class': 'btn cbi-button', 'href': L.url('admin/network/bcm685xx_qos/cockpit') }, _('Open QoS v2')) : ''
				])
			]),
			E('div', { 'class': 'mw-form-grid' }, [
				E('div', { 'class': 'mw-port-box' }, [
					E('div', { 'class': 'mw-kpi-label' }, _('Transparent Proxy Zero-Conflict')),
					E('div', {}, [
						mw.badge(g.proxy_compat !== false ? _('Protected (mangle+5 / pref 15000)') : _('Compat Disabled'), g.proxy_compat !== false ? 'good' : 'warn'),
						' ',
						mw.badge(proxyDet, proxy.detected && proxy.detected.length ? 'info' : '')
					]),
					E('div', { 'class': 'mw-kpi-sub' }, _('Skips lower-16-bit proxy marks, TUN interfaces, and Fake-IP 198.18.0.0/15'))
				]),
				E('div', { 'class': 'mw-port-box' }, [
					E('div', { 'class': 'mw-kpi-label' }, _('App Catalog, ISP & Split DNS')),
					E('div', {}, [
						mw.badge((appSum.app_count || 0) + ' ' + (appSum.source_kind === 'qos_v2' ? _('apps (QoS v2)') : _('apps (Built-in)')), 'info'),
						' ',
						mw.badge((tSum.dom_set_total || 0) + ' ' + _('cached IPs'), 'good')
					]),
					E('div', { 'class': 'mw-kpi-sub' }, _('Split DNS queries') + ': ' + mw.fmtCount(splitDnsPkts) + ' · ' + _('5 offline ISP CIDR databases'))
				]),
				E('div', { 'class': 'mw-port-box' }, [
					E('div', { 'class': 'mw-kpi-label' }, _('ctmark Bit-Slice Isolation')),
					E('div', { 'class': 'mw-mono' }, 'QoS: 0xff000000 | MWAN: 0x00ff0000 | Proxy: 0x0000ffff'),
					E('div', { 'class': 'mw-kpi-sub' }, qos.dpi_loaded ? _('DPI module active alongside policy steering') : _('Zero-conflict mark mask ready for QoS v2 & DPI'))
				]),
				E('div', { 'class': 'mw-port-box' }, [
					E('div', { 'class': 'mw-kpi-label' }, _('Uplink, TCAM Bypass & trackd')),
					E('div', {}, [
						mw.badge(trk.running ? _('Running') : _('Stopped'), trk.running ? 'good' : ''),
						' ',
						E('span', { 'class': 'mw-mono' }, (pon.dev || g.uplink_dev || 'eth0') + ' ' + (pon.carrier ? 'UP' : 'DOWN'))
					]),
					E('div', { 'class': 'mw-kpi-sub' }, _('TCAM Bypass') + ': ' + tcamMwanCnt + '/8 (' + mw.fmtCount(tcamFpBypass) + ') · ' + _('Last telemetry') + ': ' + mw.fmtTimestamp((tel && tel.updated) || trk.updated))
				])
			])
		]);

		/* 6. Live Services & WAN Matrix */
		var presentPorts = st.present_ports || [];
		var svcRows = [];
		(st.services || []).forEach(function(s) {
			var tw = tWans[s.id] || {};
			var latVal = (tw.latency_ms != null) ? tw.latency_ms : s.latency_ms;
			var lossVal = (tw.loss_pct != null) ? tw.loss_pct : (s.loss_pct || 0);
			var latText = (latVal != null) ? (latVal + ' ms / ' + lossVal + '%') : '-';
			var isRoute = mw.isRouteMode(s.mode);
			var effUp = s.uplink_dev || (g.uplink_dev || 'eth0');
			var isEthUp = presentPorts.indexOf(effUp) >= 0;
			var vidLabel = s.vid ? ('VID ' + s.vid + (s.pcp ? ('.p' + s.pcp) : '')) : _('VLAN Untagged');
			var modeBadgeText = (s.mode === 'existing')
				? (_('Bound') + ': ' + (s.bind_iface || s.iface) + (s.bind_proto ? (' · ' + s.bind_proto) : ''))
				: s.mode;
			svcRows.push(E('tr', {}, [
				E('td', {}, [
					E('strong', {}, s.name || s.id),
					E('div', { 'class': 'mw-mono', 'style': 'color:var(--mw-muted)' }, s.id)
				]),
				E('td', {}, [
					mw.badge(s.type.toUpperCase(), s.type === 'iptv' ? 'info' : 'accent'),
					' ',
					mw.badge(modeBadgeText, s.mode === 'existing' ? 'info' : '')
				]),
				E('td', { 'class': 'mw-mono' }, [
					mw.badge(effUp, isEthUp ? 'info' : ''),
					' ',
					vidLabel
				]),
				E('td', { 'class': 'mw-mono' }, isRoute ? [
					E('div', {}, '↓ ' + mw.fmtBps(tw.rx_bps || 0) + (tw.rx_util_pct != null ? (' (' + tw.rx_util_pct + '%)') : '')),
					E('div', { 'style': 'color:var(--mw-muted)' }, '↑ ' + mw.fmtBps(tw.tx_bps || 0) + (tw.tx_util_pct != null ? (' (' + tw.tx_util_pct + '%)') : ''))
				] : '-'),
				E('td', { 'class': 'mw-mono' }, [
					E('div', {}, s.ipv4 || (s.mode === 'bridge' ? _('L2 Bridge') : '-')),
					s.gateway4 ? E('div', { 'style': 'color:var(--mw-muted)' }, 'gw ' + s.gateway4) : '',
					s.table_id ? E('div', { 'style': 'color:var(--mw-muted)' }, 'tbl ' + s.table_id + ' · ' + s.mark_hex) : ''
				]),
				E('td', {}, [
					isRoute ? mw.healthBadge(tw.status || s.health) : mw.badge(s.enabled ? _('Active') : _('Disabled'), s.enabled ? 'good' : ''),
					(isRoute && Array.isArray(s.errors) && s.errors.filter(function(e) { return e && e !== 'USER_REQUEST'; }).length)
						? E('div', { 'style': 'margin-top:3px' }, mw.badge(s.errors.filter(function(e) { return e && e !== 'USER_REQUEST'; })[0], 'danger'))
						: '',
					isRoute ? E('div', { 'class': 'mw-mono', 'style': 'color:var(--mw-muted);margin-top:3px' }, latText) : ''
				]),
				E('td', {}, [
					mw.accelBadge(s.accel),
					isRoute
						? E('div', { 'class': 'mw-mono', 'style': 'color:var(--mw-muted);margin-top:3px' },
							'HW ' + (tw.hw_flows || 0) + (tw.hw_flows_v6 ? (' (v6:' + tw.hw_flows_v6 + ')') : ''))
						: (s.mode === 'bridge'
							? E('div', { 'class': 'mw-mono', 'style': 'color:var(--mw-muted);margin-top:3px' },
								(s.accel === 'sw_bridge' && s.bridge_hw && s.bridge_hw.missing_ports && s.bridge_hw.missing_ports.length)
									? ('!ft: ' + s.bridge_hw.missing_ports.join(','))
									: ('L2 ' + (flows.bridge || 0)))
							: '')
				]),
				E('td', {}, isRoute ? E('button', {
					'class': 'btn cbi-button',
					'click': function() {
						mw.callFlushWan(s.id).then(function(r) {
							luciUi.addNotification(null, E('p', r.ok
								? (_('Flushed conntrack & hardware flows for') + ' ' + s.id)
								: (r.error || _('Flush failed'))), r.ok ? 'info' : 'error');
						}).catch(mw.showRpcError);
					}
				}, _('Flush HW Flows')) : '-')
			]));
		});

		var svcCard = E('div', { 'class': 'mw-card' }, [
			E('div', { 'class': 'mw-card-head' }, [
				E('h3', { 'class': 'mw-card-title' }, _('WAN Services & Hardware Acceleration Status')),
				E('div', { 'class': 'mw-actions' }, [
					E('button', {
						'class': 'btn cbi-button',
						'click': function() {
							mw.callProbeNow().then(function() {
								luciUi.addNotification(null, E('p', _('Triggered immediate health probe.')), 'info');
							}).catch(mw.showRpcError);
						}
					}, _('Probe Now'))
				])
			]),
			svcRows.length ? E('div', { 'class': 'mw-table-wrap' }, [
				E('table', { 'class': 'mw-table' }, [
					E('thead', {}, E('tr', {}, [
						E('th', {}, _('WAN Service')),
						E('th', {}, _('Type / Mode')),
						E('th', {}, _('Uplink Port / VLAN')),
						E('th', {}, _('Live Rate / Util')),
						E('th', {}, _('Address / Table')),
						E('th', {}, _('Health / Latency')),
						E('th', {}, _('Acceleration')),
						E('th', {}, _('Actions'))
					])),
					E('tbody', {}, svcRows)
				])
			]) : E('div', { 'class': 'mw-empty' }, _('No WAN services configured yet. Open Services & Port Binding to add broadband or IPTV lines.'))
		]);

		/* 6b. Stage 3 White-Box Self-Learning, 1D-TCN Forecast & Human-in-the-Loop Override Card */
		var lCounts = learnData.counts || {};
		var learnedList = learnData.learned_records || [];
		var cdnAlerts = learnData.shared_cdn_alerts || [];
		var ignoreList = learnData.learn_ignore || g.learn_ignore || [];

		function refreshLearn() {
			return Promise.all([ mw.callStatus(), mw.callLearnStatus() ]).then(function(pair) {
				if (pair[0] && pair[0].ok) state.status = pair[0];
				if (pair[1] && pair[1].ok) {
					state.learn = pair[1];
					state.learnLoaded = true;
				}
				self.rerender(state, { forceDetail: true });
			}).catch(mw.showRpcError);
		}

		var tcnStrip = '';
		if (g.learn_enabled !== false && g.learn_tcn_enabled !== false) {
			var tcnWans = (tcn && tcn.wans) || {};
			var tcnWanBars = wanList.map(function(w) {
				var tw = tcnWans[w.id];
				var riskPct = tw ? Math.round((tw.risk || 0) * 100) : null;
				var fac = tw ? Number(tw.factor || 1).toFixed(2) : '1.00';
				var toneCls = riskPct == null ? '' : (riskPct >= 70 ? ' is-danger' : (riskPct >= 40 ? ' is-warn' : ' is-good'));
				return E('div', { 'class': 'mw-port-box', 'style': 'padding:10px 12px' }, [
					E('div', { 'class': 'mw-ratio-head' }, [
						E('strong', {}, w.name),
						E('span', { 'class': 'mw-mono' }, riskPct != null ? (_('6s Risk') + ' ' + riskPct + '% · ×' + fac) : _('Warming up...'))
					]),
					E('div', { 'class': 'mw-bar', 'style': 'margin-top:6px' }, [
						E('div', { 'class': 'mw-bar-fill' + toneCls, 'style': 'width:' + (riskPct != null ? riskPct : 0) + '%' })
					])
				]);
			});

			/* Only redraw 1D-TCN graph when AI workspace is active AND learn snapshot version changed */
			var tcnGraphNode = '';
			if (state.uiMode === 'pro' && state.proWs === 'ai') {
				var curLearnVer = learnSnapshotVersion(learnData, tel);
				if (!state.tcnVp._widget || curLearnVer !== state.lastTcnLearnVer) {
					state.lastTcnLearnVer = curLearnVer;
					tcnGraphNode = charts.renderTcnConvGraph(buildTcnGraphModel(), state.tcnVp);
				} else {
					tcnGraphNode = state.tcnVp._widget.el;
				}
			}

			tcnStrip = E('div', { 'class': 'mw-sec-box', 'style': 'margin-bottom:14px' }, [
				E('div', { 'class': 'mw-sec-title' }, [
					E('span', {}, _('1D-TCN Dilated Causal Convolution Path & CBF Safety Shield')),
					E('div', { 'class': 'mw-actions' }, [
						tcn ? mw.badge(_('BCM685xx 1D-TCN C11 (FP32)'), 'good') : '',
						mw.badge((tcn && tcn.params ? tcn.params : 362) + ' params · 1.4 KB', 'info'),
						tcn && tcn.breaker_tripped
							? mw.badge(_('Circuit Breaker Fallback'), 'warn')
							: mw.badge(_('CBF Shield Active [0.25x–1.50x]'), 'good'),
						tcn ? E('span', { 'class': 'mw-mono', 'style': 'color:var(--mw-muted);font-size:11px' },
							'MAE ' + Number(tcn.rolling_mae || 0).toFixed(3) + ' · ' + _('SGD') + ' ' + (tcn.train_steps || 0) + ' · ' + _('Samples') + ' ' + (tcn.samples || 0)) : ''
					])
				]),
				tcnGraphNode,
				tcnWanBars.length ? E('div', { 'class': 'mw-form-grid', 'style': 'margin-bottom:0' }, tcnWanBars)
					: E('div', { 'class': 'mw-kpi-sub', 'style': 'margin:0' }, _('Pretrained 1D-TCN ready — add routed WANs and enable orchestrator to forecast per-WAN congestion.'))
			]);
		}

		var learnTabs = [
			{ id: 'discover', label: _('Live DPI Discovery') + ' (' + discList.length + ')' },
			{ id: 'learned', label: _('Auto-Learned Decisions') + ' (' + learnedList.length + ')' },
			{ id: 'cdn', label: _('Shared CDN & Exclusions') + ' (' + cdnAlerts.length + '/' + ignoreList.length + ')' }
		];
		var learnTabBar = E('div', { 'class': 'mw-chart-tabs', 'style': 'margin-bottom:12px' }, learnTabs.map(function(tb) {
			return E('button', {
				'type': 'button',
				'class': 'mw-chart-tab' + (state.learnTab === tb.id ? ' is-active' : ''),
				'click': function() {
					state.learnTab = tb.id;
					self.rerender(state);
				}
			}, tb.label);
		}));

		var learnBody;
		if (state.learnTab === 'learned') {
			learnBody = learnedList.length ? E('div', { 'class': 'mw-table-wrap', 'style': 'max-height:320px;overflow-y:auto' }, [
				E('table', { 'class': 'mw-table' }, [
					E('thead', {}, E('tr', {}, [
						E('th', {}, _('Type')),
						E('th', {}, _('Target Egress')),
						E('th', {}, _('Learned IP / Subnet')),
						E('th', {}, _('Reason')),
						E('th', {}, _('TTL')),
						E('th', {}, _('Human Override'))
					])),
					E('tbody', {}, learnedList.map(function(it) {
						var kTone = it.kind === 'shared_cdn_ip' ? 'warn' : (it.kind === 'slash24' || it.kind === 'affinity' ? 'good' : 'info');
						return E('tr', {}, [
							E('td', {}, mw.badge(it.kind, kTone)),
							E('td', {}, mw.badge(it.target || '-', 'accent')),
							E('td', { 'class': 'mw-mono' }, it.key || '-'),
							E('td', { 'style': 'font-size:12px' }, it.reason || '-'),
							E('td', { 'class': 'mw-mono' }, mw.fmtDuration(it.ttl)),
							E('td', {}, E('div', { 'class': 'mw-actions' }, [
								E('button', {
									'class': 'btn cbi-button',
									'click': function() { self.openPinModal({ host: it.host, key: it.key }, st, refreshLearn); }
								}, _('Pin Rule')),
								E('button', {
									'class': 'btn cbi-button cbi-button-negative',
									'click': function() {
										mw.callIgnoreLearned(it.key).then(function() {
											luciUi.addNotification(null, E('p', _('Added to self-learning exclusion list:') + ' ' + it.key), 'info');
											refreshLearn();
										}).catch(mw.showRpcError);
									}
								}, _('Ignore'))
							]))
						]);
					}))
				])
			]) : E('div', { 'class': 'mw-empty' }, _('No active autonomous decisions yet. As traffic flows through DPI, DoH IPs, safe /24 subnets, P2P endpoints, and low-latency paths appear here transparently.'));
		} else if (state.learnTab === 'cdn') {
			var cdnRows = cdnAlerts.map(function(a) {
				return E('tr', {}, [
					E('td', { 'class': 'mw-mono' }, a.ip),
					E('td', { 'class': 'mw-mono' }, (a.hosts || []).join(', ')),
					E('td', {}, (a.rules || []).map(function(rid) { return mw.badge(rid, 'accent'); })),
					E('td', {}, mw.badge(_('/24 Banned · TTL 60s · Kill-Switch Shielded'), 'warn')),
					E('td', {}, E('button', {
						'class': 'btn cbi-button cbi-button-negative',
						'click': function() {
							mw.callIgnoreLearned(a.ip).then(function() {
								luciUi.addNotification(null, E('p', _('Excluded Shared CDN IP:') + ' ' + a.ip), 'info');
								refreshLearn();
							}).catch(mw.showRpcError);
						}
					}, _('Exclude IP')))
				]);
			});
			var igPills = ignoreList.length ? E('div', { 'class': 'mw-pill-list', 'style': 'margin-top:8px' }, ignoreList.map(function(tok) {
				return E('span', { 'class': 'mw-chip' }, [
					E('span', { 'class': 'mw-mono' }, tok),
					E('button', {
						'type': 'button',
						'title': _('Remove'),
						'click': function() { mw.callUnignoreLearned(tok).then(refreshLearn).catch(mw.showRpcError); }
					}, '×')
				]);
			})) : E('div', { 'class': 'mw-kpi-sub' }, _('No domains or IPs excluded from self-learning.'));

			learnBody = E('div', {}, [
				E('div', { 'class': 'mw-alert is-info' },
					_('Shared CDN Guard: when one IP serves multiple distinct root domains across different rules, /24 promotion is automatically blocked, TTL shrinks to 60s, and strict-reject kill-switches skip that IP. For multi-domain Cloudflare Anycast collisions on the same host, use Per-WAN Split DNS or OpenClash Fake-IP.')),
				cdnRows.length ? E('div', { 'class': 'mw-table-wrap', 'style': 'margin-bottom:12px' }, [
					E('table', { 'class': 'mw-table' }, [
						E('thead', {}, E('tr', {}, [
							E('th', {}, _('Shared CDN IP')),
							E('th', {}, _('Observed Root Domains')),
							E('th', {}, _('Affected Rules')),
							E('th', {}, _('Active Protection')),
							E('th', {}, _('Action'))
						])),
						E('tbody', {}, cdnRows)
					])
				]) : E('div', { 'class': 'mw-empty', 'style': 'padding:12px' }, _('No Shared CDN IP collisions detected in the last 30 minutes.')),
				E('div', { 'class': 'mw-sec-box', 'style': 'margin-bottom:0' }, [
					E('div', { 'class': 'mw-sec-title' }, E('span', {}, _('Self-Learning Exclusion List (Never Auto-Learned)'))),
					igPills
				])
			]);
		} else {
			learnBody = discList.length ? E('div', { 'class': 'mw-table-wrap', 'style': 'max-height:320px;overflow-y:auto' }, [
				E('table', { 'class': 'mw-table' }, [
					E('thead', {}, E('tr', {}, [
						E('th', {}, _('Discovered Domain / App')),
						E('th', {}, _('Destination IP / Subnet')),
						E('th', {}, _('Flows / Traffic')),
						E('th', {}, _('Routing Status')),
						E('th', {}, _('Human Override'))
					])),
					E('tbody', {}, discList.slice(0, 40).map(function(d) {
						var stBadges = [];
						if (d.matched_rule) stBadges.push(mw.badge(d.matched_rule + ' -> ' + d.matched_target, 'good'));
						else stBadges.push(mw.badge(_('Default Pool'), ''));
						if (d.shared_cdn) stBadges.push(mw.badge(_('Shared CDN'), 'warn'));
						if (d.ignored) stBadges.push(mw.badge(_('Ignored'), 'danger'));
						var igKey = d.root_domain || d.dst_ip;
						return E('tr', {}, [
							E('td', {}, [
								E('strong', {}, d.host || d.app_name || '-'),
								E('div', { 'class': 'mw-mono', 'style': 'color:var(--mw-muted);font-size:11px' },
									(d.app_name ? (d.app_name + ' · ') : '') + (d.source || 'dpi'))
							]),
							E('td', { 'class': 'mw-mono' }, [
								E('div', {}, d.dst_ip || '-'),
								d.slash24 ? E('div', { 'style': 'color:var(--mw-muted);font-size:11px' }, d.slash24) : ''
							]),
							E('td', { 'class': 'mw-mono' }, d.flows + ' · ' + mw.fmtBytes(d.bytes)),
							E('td', {}, E('div', { 'style': 'display:flex;gap:4px;flex-wrap:wrap' }, stBadges)),
							E('td', {}, E('div', { 'class': 'mw-actions' }, [
								E('button', {
									'class': 'btn cbi-button',
									'click': function() { self.openPinModal(d, st, refreshLearn); }
								}, _('Pin Rule')),
								igKey ? E('button', {
									'class': 'btn cbi-button cbi-button-negative',
									'click': function() {
										mw.callIgnoreLearned(igKey).then(function() {
											luciUi.addNotification(null, E('p', _('Added to self-learning exclusion list:') + ' ' + igKey), 'info');
											refreshLearn();
										}).catch(mw.showRpcError);
									}
								}, _('Ignore')) : ''
							]))
						]);
					}))
				])
			]) : E('div', { 'class': 'mw-empty' }, _('No live flows discovered yet (populated from conntrack, BCM6856 NATC hardware flows, and Runner Core 2 L7 DPI).'));
		}

		var learnCard = E('div', { 'class': 'mw-card' }, [
			E('div', { 'class': 'mw-card-head' }, [
				E('h3', { 'class': 'mw-card-title' }, _('Autonomous Self-Learning, 1D-TCN & Human-in-the-Loop Discovery')),
				E('div', { 'class': 'mw-actions' }, [
					mw.badge(g.learn_enabled !== false ? _('Auto-Learning On') : _('Auto-Learning Paused'), g.learn_enabled !== false ? 'good' : 'warn'),
					cdnAlerts.length ? mw.badge(cdnAlerts.length + ' ' + _('Shared CDN Alerts'), 'warn') : '',
					E('button', {
						'class': 'btn cbi-button',
						'click': function() {
							mw.callClearLearned().then(function() {
								luciUi.addNotification(null, E('p', _('Cleared all autonomous learned sets.')), 'info');
								refreshLearn();
							}).catch(mw.showRpcError);
						}
					}, _('Clear Learned')),
					E('button', {
						'class': 'btn cbi-button',
						'click': function() {
							mw.callResetTcn().then(function() {
								luciUi.addNotification(null, E('p', _('Reset 1D-TCN weights to pretrained base.')), 'info');
								refreshLearn();
							}).catch(mw.showRpcError);
						}
					}, _('Reset 1D-TCN')),
					E('a', { 'class': 'btn cbi-button', 'href': L.url('admin/network/bcm685xx_multiwan/settings') }, _('Learning Settings'))
				])
			]),
			tcnStrip,
			learnTabBar,
			learnBody
		]);

		var apCard = mw.buildAutopilotCard(apData, st, { mode: state.uiMode || 'pro', onRefresh: refreshAll });

		/* Pane 2: 8-Stage Pipeline + 32-bit Register + Terminal Inspector + Inline Route Tracer */
		function buildKernelPane() {
			var proTabs = [
				{ id: 'rules', label: _('ip -4/-6 rule'), cmd: '$ ip -4 rule show && ip -6 rule show' },
				{ id: 'tables', label: _('Policy Tables (120–149)'), cmd: '$ ip route show table 120..149' },
				{ id: 'nft', label: _('Live nftables Table'), cmd: '$ nft list table inet bcm685xx_mwan' },
				{ id: 'natc', label: _('BCM6856 NATC / TCAM'), cmd: '$ cat /sys/kernel/bcm6856_rnr/{natc_status,tcam_rules} /sys/kernel/debug/bcm6856_rnr/natc_ctrs' }
			];
			var pipeWrap;
			var termPane;
			if (!proInsp) {
				pipeWrap = E('div', { 'class': 'mw-empty' }, _('Loading live kernel pipeline telemetry...'));
				termPane = E('div', { 'class': 'mw-empty' }, _('Click Refresh Kernel State to load live kernel tables.'));
			} else {
				pipeWrap = E('div', { 'class': 'mw-pipe-grid' }, (proInsp.pipeline || []).map(function(ps, idx) {
					var pkts = Number(ps.packets || 0);
					var num = (idx + 1 < 10 ? '0' : '') + (idx + 1);
					return E('div', { 'class': 'mw-pipe-stage' + (pkts > 0 ? ' is-hot' : '') }, [
						E('div', { 'class': 'mw-pipe-stage-top' }, [
							E('span', { 'class': 'mw-pipe-idx' }, num),
							E('span', { 'class': 'mw-led ' + (pkts > 0 ? 'is-up' : '') })
						]),
						E('div', { 'class': 'mw-pipe-stage-name' }, ps.label || ps.stage),
						E('div', { 'class': 'mw-pipe-stage-val' }, mw.fmtCount(pkts) + ' ' + _('pkts')),
						E('div', { 'class': 'mw-pipe-stage-sub' }, mw.fmtBytes(ps.bytes || 0) + (ps.sets ? (' · ' + ps.sets + ' ' + _('sets')) : ''))
					]);
				}));

				var activeTabObj = proTabs[0];
				for (var ti = 0; ti < proTabs.length; ti++) {
					if (proTabs[ti].id === state.proTab)
						activeTabObj = proTabs[ti];
				}
				var preTxt = '';
				if (state.proTab === 'tables') {
					preTxt = (proInsp.policy_tables || []).map(function(t) {
						return '=== ' + t.name + ' (' + t.service_id + ' · table ' + t.table_id + ' · ' + (t.mark_hex || '-') + ') ===\n' +
							(t.ipv4_routes || '(no ipv4 routes)') +
							(t.ipv6_routes ? ('\n-- IPv6 --\n' + t.ipv6_routes) : '');
					}).join('\n\n') || _('(No policy routing tables active)');
				} else if (state.proTab === 'nft') {
					preTxt = proInsp.nft_ruleset || _('(table inet bcm685xx_mwan not loaded)');
				} else if (state.proTab === 'natc') {
					preTxt = '=== /sys/kernel/bcm6856_rnr/natc_status ===\n' + (proInsp.natc_status || '(driver not loaded)') +
						'\n\n=== /sys/kernel/bcm6856_rnr/tcam_rules (Multi-WAN managed slots #24-#31) ===\n' + (proInsp.tcam_rules || '(unavailable)') +
						'\n\n=== /sys/kernel/debug/bcm6856_rnr/natc_ctrs ===\n' + (proInsp.natc_ctrs || '(unavailable)') +
						'\n\n=== /sys/kernel/bcm6856_xrdp/fastpath_stats ===\n' + (proInsp.fastpath_stats || '(unavailable)');
				} else {
					preTxt = '=== ip -4 rule ===\n' + (proInsp.ip4_rules || '(empty)') +
						'\n\n=== ip -6 rule ===\n' + (proInsp.ip6_rules || '(empty)');
				}

				var tabBar = E('div', { 'class': 'mw-chart-tabs', 'style': 'margin-bottom:10px' }, proTabs.map(function(tb) {
					return E('button', {
						'type': 'button',
						'class': 'mw-chart-tab' + (state.proTab === tb.id ? ' is-active' : ''),
						'click': function() {
							state.proTab = tb.id;
							self.rerender(state, { forceDetail: true });
						}
					}, tb.label);
				}));

				termPane = E('div', { 'class': 'mw-card', 'style': 'margin-bottom:0' }, [
					E('div', { 'class': 'mw-card-head' }, [
						E('h3', { 'class': 'mw-card-title' }, _('Live Kernel Routing & nftables Inspector')),
						E('div', { 'class': 'mw-actions' }, [
							mw.badge(proInsp.nft_active ? _('nftables Active') : _('nftables Idle'), proInsp.nft_active ? 'good' : 'warn'),
							E('button', {
								'class': 'btn cbi-button',
								'click': function() {
									mw.callProInspect().then(function(r) {
										state.proInspect = r;
										self.rerender(state, { forceDetail: true });
									}, function(err) {
										luciUi.addNotification(null, E('p', String(err && err.message ? err.message : err)), 'error');
									});
								}
							}, _('Refresh Kernel State'))
						])
					]),
					tabBar,
					E('div', { 'class': 'mw-term' }, [
						E('div', { 'class': 'mw-term-head' }, [
							E('span', {}, activeTabObj.cmd),
							mw.buildCopyButton(preTxt, _('Copy Output'))
						]),
						E('pre', { 'class': 'mw-code' }, preTxt)
					])
				]);
			}

			var pipeCardPro = E('div', { 'class': 'mw-card' }, [
				E('div', { 'class': 'mw-card-head' }, [
					E('h3', { 'class': 'mw-card-title' }, _('8-Stage Data-Plane Pipeline & Bitmask Isolation')),
					E('div', { 'class': 'mw-actions' }, [
						proInsp && proInsp.updated ? E('span', { 'class': 'mw-mono', 'style': 'font-size:11px;color:var(--mw-muted)' }, _('Sampled') + ' ' + mw.fmtTimestamp(proInsp.updated)) : '',
						E('button', {
							'class': 'btn cbi-button cbi-button-positive',
							'click': function() {
								mw.callProInspect().then(function(r) {
									state.proInspect = r;
									self.rerender(state, { forceDetail: true });
								}).catch(mw.showRpcError);
							}
						}, _('Refresh Kernel State'))
					])
				]),
				pipeWrap,
				mw.buildBitmaskBar(st)
			]);

			return E('div', {}, [
				pipeCardPro,
				E('div', { 'class': 'mw-pro-split' }, [
					termPane,
					self.buildInlineSimulator(st, state)
				])
			]);
		}

		/* Pane 4: Filterable NOC Event Audit Log */
		function buildEventsPane() {
			var evFilters = [
				{ id: 'all', label: _('All Events') + ' (' + allEvents.length + ')' },
				{ id: 'failover', label: _('Failover / Online') },
				{ id: 'overflow', label: _('Overflow / Degraded') },
				{ id: 'other', label: _('Probe / System') }
			];
			var filteredEvs = allEvents.filter(function(ev) {
				var k = String(ev.event || '').toLowerCase();
				if (evFilter === 'failover') return k === 'offline' || k === 'online';
				if (evFilter === 'overflow') return k === 'overflow' || k === 'degraded';
				if (evFilter === 'other') return k !== 'offline' && k !== 'online' && k !== 'overflow' && k !== 'degraded';
				return true;
			});
			var logText = filteredEvs.map(function(ev) {
				return mw.fmtTimestamp(ev.ts) + '  [' + String(ev.event || '-').toUpperCase() + ']  ' + (ev.service || '-') + '  ' + (ev.detail || '');
			}).join('\n');
			var rows = filteredEvs.slice(0, 60).map(function(ev) {
				var tone = ev.event === 'offline' ? 'danger' : (ev.event === 'online' ? 'good' : (ev.event === 'overflow' || ev.event === 'degraded' ? 'warn' : 'info'));
				return E('tr', {}, [
					E('td', { 'class': 'mw-mono' }, mw.fmtTimestamp(ev.ts)),
					E('td', { 'class': 'mw-mono' }, ev.service || '-'),
					E('td', {}, mw.badge(ev.event || '-', tone)),
					E('td', { 'class': 'mw-mono', 'style': 'font-size:11.5px' }, ev.detail || '')
				]);
			});
			return E('div', { 'class': 'mw-card' }, [
				E('div', { 'class': 'mw-card-head' }, [
					E('h3', { 'class': 'mw-card-title' }, _('NOC Failover, Overflow & Probe Audit Stream')),
					E('div', { 'class': 'mw-actions' }, [
						filteredEvs.length ? mw.buildCopyButton(logText, _('Copy Log')) : '',
						E('button', {
							'class': 'btn cbi-button',
							'click': function() {
								mw.callProbeNow().then(function() {
									luciUi.addNotification(null, E('p', _('Triggered immediate health probe.')), 'info');
									refreshAll();
								}).catch(mw.showRpcError);
							}
						}, _('Probe Now'))
					])
				]),
				E('div', { 'class': 'mw-chart-tabs', 'style': 'margin-bottom:10px' }, evFilters.map(function(ef) {
					return E('button', {
						'type': 'button',
						'class': 'mw-chart-tab' + (evFilter === ef.id ? ' is-active' : ''),
						'click': function() {
							state.evFilter = ef.id;
							self.rerender(state, { forceDetail: true });
						}
					}, ef.label);
				})),
				rows.length ? E('div', { 'class': 'mw-table-wrap', 'style': 'max-height:460px;overflow-y:auto' }, [
					E('table', { 'class': 'mw-table' }, [
						E('thead', {}, E('tr', {}, [
							E('th', {}, _('Timestamp')),
							E('th', {}, _('WAN Service')),
							E('th', {}, _('Event')),
							E('th', {}, _('Detail'))
						])),
						E('tbody', {}, rows)
					])
				]) : E('div', { 'class': 'mw-empty' }, _('No failover events recorded for this filter.'))
			]);
		}

		var detailNodes;
		if (proWs === 'kernel') {
			detailNodes = [ buildKernelPane() ];
		} else if (proWs === 'ai') {
			detailNodes = [ learnCard, apCard ];
		} else if (proWs === 'events') {
			detailNodes = [ buildEventsPane() ];
		} else {
			/* overview: live chart + topology in liveSlot; WAN matrix + split leaderboard/synergy in detailSlot */
			synergyCard.appendChild(mw.buildBitmaskBar(st));
			detailNodes = [
				svcCard,
				E('div', { 'class': 'mw-pro-split-eq' }, [ ruleCard, synergyCard ])
			];
		}

		return {
			detail: E('div', {}, detailNodes)
		};
	},

	rerender: function(state, opts) {
		var o = opts || {};
		var liveOnly = !!o.liveOnly;
		if (!state.liveSlot || !state.detailSlot)
			return;
		if (liveOnly && ((state.topoVp && (state.topoVp.dragging || state.topoVp.fullscreen)) ||
			(state.tcnVp && (state.tcnVp.dragging || state.tcnVp.fullscreen))))
			return;
		var ae = document.activeElement;
		var canvasBusy = !o.forceDetail && state.tcnVp && (state.tcnVp.dragging || state.tcnVp.fullscreen);
		var skipDetail = liveOnly || canvasBusy || (!o.forceDetail && ae && state.detailSlot.contains(ae) &&
			(ae.tagName === 'SELECT' || ae.tagName === 'INPUT' || ae.tagName === 'TEXTAREA'));
		var parts = this.buildDashboard(state.status, state.telemetry, state.learn, state.autopilot, state, skipDetail);
		if (!skipDetail && parts && parts.detail) {
			state.detailSlot.innerHTML = '';
			state.detailSlot.appendChild(parts.detail);
		}
	},

	render: function(initial) {
		var self = this;
		var st0 = (initial && initial[0]) || {};
		var tel0 = (initial && initial[1]) || {};
		var lrn0 = (initial && initial[2]) || null;
		var ap0 = (initial && initial[3]) || {};
		var insp0 = (initial && initial[4]) || null;
		var fromCache = !!(initial && initial[5]);
		var g = (st0.config && st0.config.global) || {};
		var initMode = mw.getUiMode(st0);
		var state = {
			status: st0,
			telemetry: tel0,
			learn: lrn0 || {},
			learnLoaded: !!lrn0,
			autopilot: ap0,
			uiMode: initMode,
			metric: 'rx',
			learnTab: 'discover',
			proWs: 'overview',
			evFilter: 'all',
			proTab: 'rules',
			proInspect: insp0,
			sceneChartVp: {},
			proChartVp: {},
			donutVp: {},
			topoVp: {},
			tcnVp: {},
			lastTcnLearnVer: null,
			_liveMount: null,
			simVals: null,
			simResult: null,
			tick: 0,
			lastIdleFlows: (tel0.summary && tel0.summary.fe_flows_total) || 0,
			headerSlot: E('div'),
			liveSlot: E('div'),
			detailSlot: E('div')
		};
		var rootEl = E('div', { 'class': 'bcmmw' + (initMode === 'pro' ? ' is-pro' : '') }, [
			state.headerSlot,
			state.liveSlot,
			state.detailSlot
		]);

		var pollInFlight = false;
		var pendingFullRefresh = false;
		var pendingForceDetail = false;
		var pendingForceCache = false;

		function refreshFullNow(forceDetail, forceCache) {
			if (pollInFlight) {
				pendingFullRefresh = true;
				pendingForceDetail = pendingForceDetail || !!forceDetail;
				pendingForceCache = pendingForceCache || !!forceCache;
				return Promise.resolve();
			}
			pollInFlight = true;
			var wantLearn = (state.uiMode === 'pro');
			var wantInspect = (state.uiMode === 'pro' && state.proWs === 'kernel');
			var reqs = [ mw.callStatus(), mw.callTelemetry(), mw.callAutopilotStatus() ];
			if (wantLearn)
				reqs.push(mw.callLearnStatus().catch(function() { return {}; }));
			if (wantInspect)
				reqs.push(mw.callProInspect().catch(function() { return null; }));
			return Promise.all(reqs).then(function(res) {
				if (res[0] && res[0].ok) state.status = res[0];
				if (res[1] && res[1].ok) state.telemetry = res[1];
				if (res[2] && res[2].ok) state.autopilot = res[2];
				var idx = 3;
				if (wantLearn) {
					if (res[idx] && res[idx].ok) {
						state.learn = res[idx];
						state.learnLoaded = true;
					}
					idx++;
				}
				if (wantInspect && res[idx])
					state.proInspect = res[idx];
				writeCockpitCache([ state.status, state.telemetry, state.learnLoaded ? state.learn : null, state.autopilot, state.proInspect ], !!forceCache);
				renderHeader();
				self.rerender(state, { liveOnly: false, forceDetail: !!forceDetail });
			}, function() {}).finally(function() {
				pollInFlight = false;
				if (pendingFullRefresh && rootEl.isConnected) {
					var fd = pendingForceDetail;
					var fc = pendingForceCache;
					pendingFullRefresh = false;
					pendingForceDetail = false;
					pendingForceCache = false;
					refreshFullNow(fd, fc);
				}
			});
		}

		function reloadInPlace() {
			mw.clearViewCaches();
			return refreshFullNow(true, true);
		}

		function switchMode(nextMode) {
			state.uiMode = nextMode;
			rootEl.className = 'bcmmw' + (nextMode === 'pro' ? ' is-pro' : '');
			renderHeader();
			if (nextMode === 'pro') {
				var needLearn = !state.learnLoaded;
				var needInsp = (state.proWs === 'kernel' && !state.proInspect);
				if (needLearn || needInsp) {
					self.rerender(state, { forceDetail: true });
					Promise.all([
						needLearn ? mw.callLearnStatus().catch(function() { return {}; }) : Promise.resolve(state.learn),
						needInsp ? mw.callProInspect().catch(function() { return null; }) : Promise.resolve(state.proInspect)
					]).then(function(pair) {
						if (needLearn) {
							state.learn = pair[0] || {};
							state.learnLoaded = true;
						}
						if (needInsp && pair[1])
							state.proInspect = pair[1];
						self.rerender(state, { forceDetail: true });
					}, function() {
						self.rerender(state, { forceDetail: true });
					});
					return;
				}
			}
			self.rerender(state, { forceDetail: true });
		}
		state.onSwitchToPro = function() { switchMode('pro'); };

		function buildHeader() {
			var curG = (state.status && state.status.config && state.status.config.global) || g;
			var isPro = (state.uiMode === 'pro');
			var toggleBtn = E('button', {
				'class': 'btn cbi-button ' + (curG.enabled ? 'cbi-button-negative' : 'cbi-button-positive'),
				'click': function() {
					var next = curG.enabled ? '0' : '1';
					mw.callSaveGlobal({ enabled: next }).then(function() {
						return mw.runApply(reloadInPlace);
					}).catch(mw.showRpcError);
				}
			}, curG.enabled ? _('Disable Orchestrator') : _('Enable & Apply'));

			var modeSwitch = mw.buildModeToggle(state.uiMode, switchMode);
			var toolActs = [];
			if (isPro) {
				toolActs.push(E('button', { 'class': 'btn cbi-button', 'click': function() { self.openSimulatorModal(state.status); } }, _('Route Simulator')));
				toolActs.push(E('button', { 'class': 'btn cbi-button', 'click': function() { mw.openExportModal('full', 'json'); } }, _('Export')));
				toolActs.push(E('button', { 'class': 'btn cbi-button', 'click': function() { mw.openImportModal(reloadInPlace); } }, _('Import')));
				toolActs.push(E('button', { 'class': 'btn cbi-button', 'click': function() { mw.showPreviewModal(); } }, _('Preview Topology')));
			} else {
				toolActs.push(E('a', { 'class': 'btn cbi-button', 'href': L.url('admin/network/bcm685xx_multiwan/services') }, _('Manage Broadband')));
				toolActs.push(E('a', { 'class': 'btn cbi-button', 'href': L.url('admin/network/bcm685xx_multiwan/policy') }, _('Change Scenario')));
			}
			var primaryActs = [
				E('button', {
					'class': 'btn cbi-button cbi-button-action',
					'click': function() { mw.runApply(reloadInPlace); }
				}, _('Apply Now')),
				toggleBtn
			];

			return E('div', { 'class': 'mw-header is-tiered' }, [
				E('div', { 'class': 'mw-header-top' }, [
					E('div', { 'class': 'mw-header-title' }, [
						E('div', { 'class': 'mw-eyebrow' }, isPro ? _('Pro Mode · Optical Gateway Control Plane') : _('Consumer Scene Mode · Multi-Broadband Overview')),
						E('h2', {}, isPro ? _('Multi-WAN Visual Dashboard & Hardware Cockpit') : _('Multi-Broadband Live Status & Smart Auto-Pilot')),
						E('p', { 'class': 'mw-subtitle' }, isPro
							? _('Real-time multi-line throughput, smart session persistence, P2P aggregation, 8-stage kernel pipeline inspector, 1D-TCN forecasting, and 0% CPU BCM6856 NATC hardware offload.')
							: _('Live broadband speeds, visual traffic flow, automatic app trial optimization, and zero-CPU ASIC hardware acceleration at a glance.'))
					]),
					E('div', { 'class': 'mw-header-pin' }, [ modeSwitch ])
				]),
				E('div', { 'class': 'mw-header-bar' }, [
					E('div', { 'class': 'mw-actions' }, toolActs),
					E('div', { 'class': 'mw-actions' }, primaryActs)
				])
			]);
		}

		function renderHeader() {
			state.headerSlot.innerHTML = '';
			state.headerSlot.appendChild(buildHeader());
		}

		renderHeader();
		this.rerender(state, { forceDetail: true });

		if (fromCache)
			refreshFullNow(false, true);

		/* Adaptive visibility-aware polling with automatic teardown on view detach / pagehide */
		var pollSec = g.enabled ? Math.max(3, Math.min(10, Number(g.telemetry_interval) || 3)) : 12;
		var cleaned = false;

		function cleanup() {
			if (cleaned)
				return;
			cleaned = true;
			try { poll.remove(pollFn); } catch (e) {}
			document.removeEventListener('visibilitychange', onVisChange);
			window.removeEventListener('pagehide', cleanup);
			[ state.sceneChartVp, state.proChartVp, state.topoVp, state.tcnVp ].forEach(function(vp) {
				if (vp && vp._widget && typeof vp._widget.destroy === 'function')
					vp._widget.destroy();
			});
		}

		function pollFn() {
			if (!rootEl.isConnected) {
				cleanup();
				return Promise.resolve();
			}
			if (document.hidden || pollInFlight)
				return Promise.resolve();
			state.tick++;
			var curG = (state.status && state.status.config && state.status.config.global) || g;
			if (!curG.enabled) {
				pollInFlight = true;
				return mw.callTelemetry().then(function(t) {
					if (!t || !t.ok || !rootEl.isConnected)
						return;
					state.telemetry = t;
					var nf = (t.summary && t.summary.fe_flows_total) || 0;
					if (nf !== state.lastIdleFlows) {
						state.lastIdleFlows = nf;
						self.rerender(state, { liveOnly: true });
					}
				}, function() {}).finally(function() {
					pollInFlight = false;
				});
			}
			var needFull = (state.tick % 5 === 0);
			if (!needFull) {
				pollInFlight = true;
				return mw.callTelemetry().then(function(t) {
					if (t && t.ok && rootEl.isConnected) {
						state.telemetry = t;
						self.rerender(state, { liveOnly: true });
					}
				}, function() {}).finally(function() {
					pollInFlight = false;
				});
			}
			return refreshFullNow(false);
		}

		function onVisChange() {
			if (!rootEl.isConnected) {
				cleanup();
				return;
			}
			if (!document.hidden && !pollInFlight)
				refreshFullNow(false);
		}

		poll.add(pollFn, pollSec);
		document.addEventListener('visibilitychange', onVisChange);
		window.addEventListener('pagehide', cleanup);

		return rootEl;
	}
});
