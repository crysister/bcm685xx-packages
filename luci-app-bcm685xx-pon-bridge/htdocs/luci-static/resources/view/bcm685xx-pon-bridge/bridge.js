// SPDX-License-Identifier: GPL-2.0-or-later
'use strict';
'require view';
'require rpc';
'require ui as luciUi';
'require dom';
'require poll';
'require bcm685xx-ui.ui as ui';

var callStatus = rpc.declare({
	object: 'luci.bcm685xx-pon-bridge',
	method: 'status',
	expect: {}
});

var callPreview = rpc.declare({
	object: 'luci.bcm685xx-pon-bridge',
	method: 'preview',
	params: ['config'],
	expect: {}
});

var callSaveConfig = rpc.declare({
	object: 'luci.bcm685xx-pon-bridge',
	method: 'save_config',
	params: ['config'],
	expect: {}
});

var callApply = rpc.declare({
	object: 'luci.bcm685xx-pon-bridge',
	method: 'apply',
	expect: {}
});

var callRollback = rpc.declare({
	object: 'luci.bcm685xx-pon-bridge',
	method: 'rollback',
	expect: {}
});

var callSetFdbCore = rpc.declare({
	object: 'luci.bcm685xx-pon-bridge',
	method: 'set_fdb_core',
	params: ['enabled'],
	expect: {}
});

var PB_CSS_VER = '20261226b';
var PB_CACHE_KEY = 'bcm_pon_bridge_v1';

function hasMenuRoute(tree, path) {
	if (!tree || !path)
		return false;
	var node = tree;
	var parts = String(path).split('/');
	for (var i = 0; i < parts.length; i++) {
		if (!node || !node.children || !node.children[parts[i]])
			return false;
		node = node.children[parts[i]];
	}
	return !!node;
}

var SERVICE_TYPES = [
	{ id: 'internet', label: _('Internet'), tone: 'good' },
	{ id: 'iptv', label: _('IPTV'), tone: 'info' },
	{ id: 'voip', label: _('VoIP'), tone: 'accent' },
	{ id: 'tr069', label: _('TR069'), tone: 'warn' },
	{ id: 'transparent', label: _('Transparent'), tone: 'accent' },
	{ id: 'custom', label: _('Custom'), tone: '' }
];

function ensureCss() {
	ui.loadCss();
	var href = L.resource('bcm685xx-pon-bridge/common.css') + '?v=' + PB_CSS_VER;
	var existing = document.getElementById('bcm685xx-pon-bridge-css');
	if (existing) {
		if (existing.getAttribute('href') !== href)
			existing.setAttribute('href', href);
		return;
	}
	var link = document.createElement('link');
	link.id = 'bcm685xx-pon-bridge-css';
	link.rel = 'stylesheet';
	link.href = href;
	document.head.appendChild(link);
}

function cloneObj(o) {
	return JSON.parse(JSON.stringify(o || {}));
}

function slugifyId(text, existingIds) {
	var base = String(text || 'br').toLowerCase().replace(/[^a-z0-9_]+/g, '_').replace(/^[^a-z]+/, '');
	if (!base)
		base = 'br';
	base = base.slice(0, 8);
	var cand = base;
	var n = 2;
	while (existingIds.indexOf(cand) >= 0) {
		var suf = String(n++);
		cand = base.slice(0, Math.max(1, 9 - suf.length)) + suf;
	}
	return cand;
}

function formatSpeed(port) {
	if (!port || !port.carrier)
		return _('Link Down');
	if (port.speed >= 10000)
		return '10G';
	if (port.speed >= 2500)
		return '2.5G';
	if (port.speed >= 1000)
		return '1G';
	if (port.speed > 0)
		return port.speed + 'M';
	return _('Link Up');
}

function formatBytes(n) {
	var v = Number(n || 0);
	if (v >= 1073741824)
		return (v / 1073741824).toFixed(2) + ' GiB';
	if (v >= 1048576)
		return (v / 1048576).toFixed(1) + ' MiB';
	if (v >= 1024)
		return (v / 1024).toFixed(1) + ' KiB';
	return v + ' B';
}

function serviceMeta(id) {
	for (var i = 0; i < SERVICE_TYPES.length; i++) {
		if (SERVICE_TYPES[i].id === id)
			return SERVICE_TYPES[i];
	}
	return SERVICE_TYPES[SERVICE_TYPES.length - 1];
}

function translateIssue(item) {
	if (!item)
		return '';
	switch (item.code) {
	case 'MULTIWAN_ACTIVE':
		return _('Multi-WAN plugin is currently enabled. Disable Multi-WAN or configure L2 bridging inside Multi-WAN to avoid conflicting br-lan / pon0 management.');
	case 'LAN_LOCKOUT':
		return _('At least one LAN port must stay in br-lan so you are not locked out of LuCI/SSH (leave one port unassigned or enable the override option).');
	case 'DUP_UPLINK_BRIDGE':
		return _('Multiple bridges share the same uplink %s. Combine their LAN ports into a single bridge rule to avoid kernel -EBUSY.').format(item.uplink || '');
	case 'DUP_PORT_UNTAGGED':
		return _('LAN port %s is assigned untagged to multiple bridges.').format(item.port || '');
	case 'DUP_PORT_TAGGED':
		return _('Tagged VLAN port %s is assigned to multiple bridges.').format(item.token || '');
	case 'PORT_UNTAGGED_TAGGED_OVERLAP':
		return _('LAN port %s cannot be assigned as both untagged and tagged (%s) on the same or transparent bridge.').format(item.port || '', item.token || item.port || '');
	case 'IPTV_CONFLICT':
		return item.vid != null
			? _('Bridge %s uses VLAN %s which is managed by active BCM685xx IPTV.').format(item.bridge || '', String(item.vid))
			: _('LAN port %s is already used by active BCM685xx IPTV.').format(item.port || '');
	case 'UNMANAGED_BRIDGE_CONFLICT':
		return _('Device %s is already enslaved in unmanaged bridge %s. Remove it in Network -> Interfaces -> Devices first.').format(item.device || '', item.owner || '');
	case 'UNMANAGED_VLAN_CONFLICT':
		return _('Unmanaged 802.1Q device %s conflicts with bridge %s. Remove it first.').format(item.device || '', item.bridge || '');
	case 'BRIDGE_NO_PORTS':
		return _('Bridge %s must have at least one downstream LAN port selected.').format(item.bridge || '');
	case 'BAD_BRIDGE_ID':
		return _('Invalid bridge ID. Use 1-9 lowercase letters, digits, or underscore starting with a letter.');
	case 'DUP_BRIDGE_ID':
		return _('Duplicate bridge ID "%s".').format(item.bridge || '');
	case 'BAD_VID':
		return _('Bridge %s has an invalid VLAN ID (expected 1-4094 or blank).').format(item.bridge || '');
	case 'BAD_PCP':
		return _('Bridge %s has an invalid 802.1p PCP priority (expected 0-7 or blank).').format(item.bridge || '');
	case 'BAD_PORT':
		return _('Bridge %s references unavailable LAN port %s.').format(item.bridge || '', item.port || '');
	case 'UPLINK_PORT_CONFLICT':
		return _('Bridge %s cannot use uplink %s as a downstream LAN port.').format(item.bridge || '', item.port || '');
	case 'BAD_TAGGED_PORT':
		return _('Bridge %s has an invalid tagged port entry "%s" (expected port:vid).').format(item.bridge || '', item.token || '');
	case 'TAGGED_NEEDS_VID':
		return _('Bridge %s tagged port %s requires an explicit VLAN ID when uplink is transparent.').format(item.bridge || '', item.port || '');
	case 'NATIVE_WAN_CONFLICT':
		return _('Active interface "%s" still uses %s. Enable auto-disable or disable it manually to avoid DHCP/PPPoE interference.').format(item.iface || '', item.device || '');
	case 'BRIDGE_FW_ZONE_UNMANAGED':
		return _('Firewall wan-zone auto-binding is off. Ensure every pb_* bridge interface belongs to a firewall zone with Hardware Flow Offloading enabled, otherwise L2 bridging falls back to CPU.');
	case 'HW_OFFLOAD_DISABLED':
		return _('Firewall Software/Hardware Flow Offloading is currently disabled. Enable it for hardware-accelerated L2 bridging.');
	case 'NO_ACTIVE_BRIDGES':
		return _('PON L2 Bridge is enabled, but no bridge rules are enabled yet.');
	case 'UPLINK_TRANSPARENT_MIX':
		return _('Uplink %s mixes a transparent bridge with a VLAN-tagged bridge. Prefer separate VLAN bridges when possible.').format(item.uplink || '');
	default:
		return item.message || item.code || '';
	}
}

function hwReasonText(hw) {
	if (!hw)
		return '';
	switch (hw.reason) {
	case 'flowtable_bound':
		return hw.hash_fdb_active
			? _('NATC + Core 4 HASH L2 FDB active')
			: _('HW flowtable bound (Core 4 FDB standby)');
	case 'ports_not_in_flowtable':
		return _('Missing in flowtable: %s').format((hw.missing_ports || []).join(', '));
	case 'hw_flowtable_inactive':
		return _('HW flowtable inactive');
	case 'rnr_disabled':
		return _('Runner NATC disabled');
	case 'pon_link_down':
		return _('PON optical link down');
	default:
		return hw.reason || '';
	}
}

function detectDefaultUplink(data) {
	if (data && data.default_uplink)
		return data.default_uplink;
	var pon = (data && data.pon) || {};
	if (pon.uplink_dev)
		return pon.uplink_dev;
	if (pon.exists)
		return 'pon0';
	return 'eth0';
}

function bridgesEqual(a, b, defaultUplink) {
	if (!a || !b)
		return false;
	var defUp = defaultUplink || 'eth0';
	return JSON.stringify({
		id: a.id,
		enabled: !!a.enabled,
		name: a.name || '',
		service_type: a.service_type || 'custom',
		uplink_dev: a.uplink_dev || defUp,
		vid: String(a.vid == null ? '' : a.vid),
		pcp: String(a.pcp == null ? '' : a.pcp),
		untagged_ports: a.untagged_ports || [],
		tagged_ports: a.tagged_ports || [],
		isolate: !!a.isolate,
		igmp_snooping: !!a.igmp_snooping
	}) === JSON.stringify({
		id: b.id,
		enabled: !!b.enabled,
		name: b.name || '',
		service_type: b.service_type || 'custom',
		uplink_dev: b.uplink_dev || defUp,
		vid: String(b.vid == null ? '' : b.vid),
		pcp: String(b.pcp == null ? '' : b.pcp),
		untagged_ports: b.untagged_ports || [],
		tagged_ports: b.tagged_ports || [],
		isolate: !!b.isolate,
		igmp_snooping: !!b.igmp_snooping
	});
}

function pill(text, tone, noDot) {
	var cls = 'pb-pill' + (tone ? (' is-' + tone) : '') + (noDot ? ' no-dot' : '');
	return E('span', { 'class': cls }, text);
}

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,

	load: function() {
		ensureCss();
		var cached = ui.cacheGet(PB_CACHE_KEY, 300000);
		if (cached && cached.ok)
			return Promise.resolve({ data: cached, fromCache: true });
		return callStatus().then(function(res) {
			if (res && res.ok)
				ui.cacheSet(PB_CACHE_KEY, res);
			return { data: res, fromCache: false };
		});
	},

	getDiscoveredVlanItems: function() {
		var pon = (this.data && this.data.pon) || {};
		if (Array.isArray(pon.discovered_vlans))
			return pon.discovered_vlans;
		var seen = {};
		var out = [];
		((pon.data_path && pon.data_path.vlans) || []).forEach(function(v) {
			if (!seen[v]) {
				seen[v] = true;
				out.push({ vid: v, source: 'omci', iface: '' });
			}
		});
		(pon.existing_vlans || []).forEach(function(v) {
			if (!seen[v]) {
				seen[v] = true;
				out.push({ vid: v, source: 'uci_dev', iface: '' });
			}
		});
		return out;
	},

	vlanSourceLabel: function(item) {
		if (!item)
			return '';
		if (item.source === 'omci')
			return 'OLT OMCI';
		if (item.source === 'omci_mcast')
			return _('OMCI Mcast');
		if (item.source === 'epon_oam')
			return 'EPON OAM';
		if (item.source === 'uci_iface' && item.iface)
			return _('Local %s').format(item.iface);
		return _('Local UCI');
	},

	getDefaultUplink: function() {
		return detectDefaultUplink(this.data);
	},

	detectPresetDefaults: function() {
		var uplink = this.getDefaultUplink();
		var allPorts = (this.data && this.data.ports) || [];
		var ports = allPorts.filter(function(p) { return p.name !== uplink; });
		if (!ports.length)
			ports = allPorts;
		var primary = ports.length > 0 ? ports[0].name : (uplink === 'eth0' ? 'eth1' : 'eth0');
		var bestSpeed = -1;
		for (var i = 0; i < ports.length; i++) {
			var sp = ports[i].speed || (ports[i].name === 'eth0' ? 2500 : 0);
			if (sp > bestSpeed) {
				bestSpeed = sp;
				primary = ports[i].name;
			}
		}
		if (bestSpeed <= 0 && ports.length > 0)
			primary = ports[0].name;

		var secondary = null;
		if (ports.length >= 3) {
			for (var j = 0; j < ports.length; j++) {
				if (ports[j].name !== primary) {
					secondary = ports[j].name;
					break;
				}
			}
		}

		var items = this.getDiscoveredVlanItems();
		var vid1 = items.length > 0 ? String(items[0].vid) : '';
		var vid2 = items.length > 1 ? String(items[1].vid) : '';
		var vid3 = items.length > 2 ? String(items[2].vid) : '';
		var vid4 = items.length > 3 ? String(items[3].vid) : '';
		return {
			uplink: uplink,
			primary: primary,
			secondary: secondary,
			vid1: vid1,
			vid2: vid2,
			vid3: vid3,
			vid4: vid4
		};
	},

	applyPresetConfig: function(kind, opts) {
		var uplink = (opts && opts.uplink) || this.getDefaultUplink();
		var primary = opts.primary;
		var secondary = opts.secondary;
		var vid1 = String(opts.vid1 || '').trim();
		var vid2 = String(opts.vid2 || '').trim();
		var vid3 = String(opts.vid3 || '').trim();
		var vid4 = String(opts.vid4 || '').trim();

		this.selectedPreset = kind;
		this.draft.global.enabled = true;
		this.draft.global.manage_firewall = true;
		this.draft.global.ensure_hw_offload = true;
		this.draft.global.disable_native_wan = true;

		if (kind === 'broadband') {
			this.draft.bridges = [{
				id: 'internet',
				enabled: true,
				name: _('Broadband Bridge'),
				service_type: 'internet',
				uplink_dev: uplink,
				vid: vid1,
				pcp: '',
				untagged_ports: [primary],
				tagged_ports: [],
				isolate: true,
				igmp_snooping: false
			}];
		} else if (kind === 'transparent') {
			this.draft.bridges = [{
				id: 'allpass',
				enabled: true,
				name: _('Full Transparent Bridge'),
				service_type: 'transparent',
				uplink_dev: uplink,
				vid: '',
				pcp: '',
				untagged_ports: [primary],
				tagged_ports: [],
				isolate: true,
				igmp_snooping: false
			}];
		} else if (kind === 'singleline') {
			this.draft.bridges = [
				{
					id: 'internet',
					enabled: true,
					name: _('Broadband Bridge'),
					service_type: 'internet',
					uplink_dev: uplink,
					vid: vid1,
					pcp: '',
					untagged_ports: [primary],
					tagged_ports: [],
					isolate: true,
					igmp_snooping: false
				},
				{
					id: 'iptv',
					enabled: true,
					name: _('IPTV Tagged Mux'),
					service_type: 'iptv',
					uplink_dev: uplink,
					vid: vid2,
					pcp: '4',
					untagged_ports: [],
					tagged_ports: [primary + ':' + vid2],
					isolate: true,
					igmp_snooping: true
				}
			];
		} else if (kind === 'dualport' && secondary) {
			this.draft.bridges = [
				{
					id: 'internet',
					enabled: true,
					name: _('Broadband Bridge'),
					service_type: 'internet',
					uplink_dev: uplink,
					vid: vid1,
					pcp: '',
					untagged_ports: [primary],
					tagged_ports: [],
					isolate: true,
					igmp_snooping: false
				},
				{
					id: 'iptv',
					enabled: true,
					name: _('IPTV Dedicated Port'),
					service_type: 'iptv',
					uplink_dev: uplink,
					vid: vid2,
					pcp: '4',
					untagged_ports: [secondary],
					tagged_ports: [],
					isolate: true,
					igmp_snooping: true
				}
			];
		} else if (kind === 'multiservice') {
			var list = [{
				id: 'internet',
				enabled: true,
				name: _('Internet Service'),
				service_type: 'internet',
				uplink_dev: uplink,
				vid: vid1,
				pcp: '0',
				untagged_ports: [primary],
				tagged_ports: [],
				isolate: true,
				igmp_snooping: false
			}];
			if (vid2) {
				list.push({
					id: 'iptv',
					enabled: true,
					name: _('IPTV Service'),
					service_type: 'iptv',
					uplink_dev: uplink,
					vid: vid2,
					pcp: '4',
					untagged_ports: secondary && opts.iptvDedicated ? [secondary] : [],
					tagged_ports: secondary && opts.iptvDedicated ? [] : [primary + ':' + vid2],
					isolate: true,
					igmp_snooping: true
				});
			}
			if (vid3) {
				list.push({
					id: 'voip',
					enabled: true,
					name: _('VoIP Service'),
					service_type: 'voip',
					uplink_dev: uplink,
					vid: vid3,
					pcp: '5',
					untagged_ports: [],
					tagged_ports: [primary + ':' + vid3],
					isolate: true,
					igmp_snooping: false
				});
			}
			if (vid4) {
				list.push({
					id: 'tr069',
					enabled: true,
					name: _('TR069 Management'),
					service_type: 'tr069',
					uplink_dev: uplink,
					vid: vid4,
					pcp: '0',
					untagged_ports: [],
					tagged_ports: [primary + ':' + vid4],
					isolate: true,
					igmp_snooping: false
				});
			}
			this.draft.bridges = list;
		}

		this.dirty = true;
		this.renderAll();
		luciUi.addNotification(null, E('p', {},
			_('Preset loaded into draft. Verify the VLAN IDs and LAN ports, then click "Save & Apply" to activate.')), 'info');
	},

	openPresetModal: function(kind) {
		var self = this;
		var def = this.detectPresetDefaults();
		if (kind === 'transparent') {
			this.applyPresetConfig('transparent', def);
			return;
		}
		var rawPorts = (this.data && this.data.ports) || [
			{ name: 'eth0', speed: 2500, carrier: false },
			{ name: 'eth1', speed: 1000, carrier: false }
		];
		var ports = rawPorts.filter(function(p) { return p.name !== def.uplink; });
		if (!ports.length)
			ports = rawPorts;
		var vlanItems = this.getDiscoveredVlanItems();
		var isMulti = (kind === 'multiservice');
		var needIptv = (kind === 'singleline' || kind === 'dualport');
		var needSecondPort = (kind === 'dualport');

		var fVid1 = E('input', {
			'type': 'text',
			'value': def.vid1,
			'placeholder': _('Enter your ISP broadband VLAN (1-4094)')
		});
		var fVid2 = E('input', {
			'type': 'text',
			'value': def.vid2,
			'placeholder': isMulti ? _('Optional IPTV VLAN (1-4094)') : _('Enter your ISP IPTV VLAN (1-4094)')
		});
		var fVid3 = E('input', {
			'type': 'text',
			'value': def.vid3,
			'placeholder': _('Optional VoIP VLAN (e.g. 46)')
		});
		var fVid4 = E('input', {
			'type': 'text',
			'value': def.vid4,
			'placeholder': _('Optional TR069 VLAN (e.g. 41)')
		});
		var fPort1 = E('select', {}, ports.map(function(p) {
			return E('option', {
				'value': p.name,
				'selected': p.name === def.primary ? 'selected' : null
			}, p.name + ' (' + (p.phy_hint ? p.phy_hint + ' · ' : '') + formatSpeed(p) + ')');
		}));
		var fPort2 = E('select', {}, ports.map(function(p) {
			return E('option', {
				'value': p.name,
				'selected': p.name === def.secondary ? 'selected' : null
			}, p.name + ' (' + (p.phy_hint ? p.phy_hint + ' · ' : '') + formatSpeed(p) + ')');
		}));
		var cbIptvDedicated = E('input', { 'type': 'checkbox' });
		var errBox = E('div', { 'class': 'pb-banner is-danger', 'style': 'display:none;margin-bottom:0;' });

		function makeChips(targetInput) {
			if (!vlanItems.length)
				return null;
			return E('div', { 'class': 'pb-chip-row', 'style': 'margin-top:2px;' }, vlanItems.map(function(it) {
				return E('button', {
					'type': 'button',
					'class': 'pb-chip',
					'click': function() { targetInput.value = String(it.vid); }
				}, 'VLAN ' + it.vid + ' · ' + self.vlanSourceLabel(it));
			}));
		}

		var fields = [
			E('div', { 'class': 'pb-field' }, [
				E('label', {}, _('Broadband / Internet VLAN ID (ISP)')),
				fVid1,
				makeChips(fVid1),
				E('small', {}, _('ISP VLAN varies by region and carrier. Check your original ONT or click a detected VLAN above.'))
			]),
			E('div', { 'class': 'pb-field' }, [
				E('label', {}, _('Primary Bridge LAN Port')),
				fPort1,
				E('small', {}, _('Detached from br-lan to connect to your main router WAN port (eth0 is 2.5G HSGMII).'))
			])
		];
		if (needIptv || isMulti) {
			fields.push(E('div', { 'class': 'pb-field' }, [
				E('label', {}, isMulti ? _('IPTV VLAN ID (optional, PCP 4)') : _('IPTV VLAN ID (ISP)')),
				fVid2,
				makeChips(fVid2),
				E('small', {}, _('Must differ from the broadband VLAN ID.'))
			]));
		}
		if (isMulti) {
			fields.push(E('div', { 'class': 'pb-field' }, [
				E('label', {}, _('VoIP VLAN ID (optional, PCP 5)')),
				fVid3,
				makeChips(fVid3),
				E('small', {}, _('Tagged VoIP service VLAN carried on the primary trunk port.'))
			]));
			fields.push(E('div', { 'class': 'pb-field' }, [
				E('label', {}, _('TR069 VLAN ID (optional)')),
				fVid4,
				makeChips(fVid4),
				E('small', {}, _('Tagged TR069 remote management VLAN carried on the primary trunk port.'))
			]));
		}
		if (needSecondPort) {
			fields.push(E('div', { 'class': 'pb-field' }, [
				E('label', {}, _('Dedicated IPTV LAN Port')),
				fPort2,
				E('small', {}, _('Must differ from the broadband port and leave at least one port in br-lan.'))
			]));
		}

		var extraNodes = [];
		if (isMulti && def.secondary) {
			extraNodes.push(E('label', { 'class': 'pb-opt-item' }, [
				cbIptvDedicated,
				E('div', { 'class': 'pb-opt-body' }, [
					E('div', { 'class': 'pb-opt-title' }, _('Put IPTV untagged on dedicated port %s').format(def.secondary)),
					E('div', { 'class': 'pb-opt-desc' }, _('Leave unchecked to trunk IPTV tagged over the primary port alongside VoIP and TR069.'))
				])
			]));
		}

		var titles = {
			broadband: _('Configure Broadband Pure Bridge Preset'),
			singleline: _('Configure Internet + IPTV Single-Line Preset'),
			dualport: _('Configure Internet + Dedicated IPTV Preset'),
			multiservice: _('Multi-Service Wizard (Internet + IPTV + VoIP + TR069)')
		};

		self.modalOpen = true;
		luciUi.showModal(titles[kind] || _('Configure Bridge Preset'), [
			E('div', { 'class': 'bcm-pb' }, [
				E('div', { 'class': 'pb-form' }, [
					errBox,
					E('div', { 'class': 'pb-form-grid' }, fields)
				].concat(extraNodes, [
					E('div', { 'class': 'pb-modal-footer' }, [
						E('button', {
							'type': 'button',
							'class': 'pb-btn pb-btn-ghost',
							'click': function() {
								self.modalOpen = false;
								luciUi.hideModal();
							}
						}, _('Cancel')),
						E('button', {
							'type': 'button',
							'class': 'pb-btn pb-btn-primary',
							'click': function() {
								var v1 = fVid1.value.trim();
								if (!/^[0-9]+$/.test(v1) || Number(v1) < 1 || Number(v1) > 4094) {
									errBox.style.display = 'flex';
									errBox.textContent = _('Please enter a valid broadband VLAN ID (1-4094).');
									return;
								}
								var seenV = {};
								seenV[String(Number(v1))] = true;
								var vid2 = fVid2.value.trim();
								var vid3 = fVid3.value.trim();
								var vid4 = fVid4.value.trim();
								if (needIptv && !vid2) {
									errBox.style.display = 'flex';
									errBox.textContent = _('Please enter a valid IPTV VLAN ID (1-4094).');
									return;
								}
								var optVids = [
									{ val: vid2, name: 'IPTV' },
									{ val: vid3, name: 'VoIP' },
									{ val: vid4, name: 'TR069' }
								];
								for (var k = 0; k < optVids.length; k++) {
									var ov = optVids[k].val;
									if (!ov) continue;
									if (!/^[0-9]+$/.test(ov) || Number(ov) < 1 || Number(ov) > 4094) {
										errBox.style.display = 'flex';
										errBox.textContent = _('Please enter a valid %s VLAN ID (1-4094).').format(optVids[k].name);
										return;
									}
									var key = String(Number(ov));
									if (seenV[key]) {
										errBox.style.display = 'flex';
										errBox.textContent = _('Duplicate VLAN ID %s across services. Each service must use a distinct VLAN.').format(key);
										return;
									}
									seenV[key] = true;
								}
								if (needSecondPort && fPort1.value === fPort2.value) {
									errBox.style.display = 'flex';
									errBox.textContent = _('Broadband port and dedicated IPTV port must be different.');
									return;
								}
								self.modalOpen = false;
								luciUi.hideModal();
								self.applyPresetConfig(kind, {
									uplink: def.uplink,
									primary: fPort1.value,
									secondary: needSecondPort ? fPort2.value : def.secondary,
									iptvDedicated: isMulti && !!cbIptvDedicated.checked,
									vid1: String(Number(v1)),
									vid2: vid2 ? String(Number(vid2)) : '',
									vid3: vid3 ? String(Number(vid3)) : '',
									vid4: vid4 ? String(Number(vid4)) : ''
								});
							}
						}, _('Load into Draft'))
					])
				]))
			])
		]);
	},

	refreshStatus: function(resetDraft) {
		var self = this;
		if (self._disposed || (self._mounted && (!self.rootEl || !self.rootEl.isConnected)))
			return Promise.resolve();
		if (self._refreshInFlight)
			return self._refreshInFlight;
		self._refreshInFlight = callStatus().then(function(res) {
			if (self._disposed || (self._mounted && (!self.rootEl || !self.rootEl.isConnected)))
				return;
			if (res && res.ok) {
				var prevCfgSig = self.data ? JSON.stringify(self.data.config || null) : null;
				var prevSnap = !!(self.data && self.data.has_snapshot);
				ui.cacheSet(PB_CACHE_KEY, res);
				self.data = res;
				var cfgChanged = prevCfgSig !== JSON.stringify(res.config || null);
				var snapChanged = prevSnap !== !!res.has_snapshot;
				if (resetDraft || (!self.dirty && cfgChanged)) {
					self.draft = cloneObj(res.config);
					self.dirty = false;
					self.selectedPreset = null;
					self.renderAll();
				} else {
					if (snapChanged)
						self.renderHeader();
					self.renderLive();
				}
			}
		}).catch(function() {}).finally(function() {
			self._refreshInFlight = null;
		});
		return self._refreshInFlight;
	},

	schedulePostApplyRefreshes: function() {
		var self = this;
		[3500, 7000].forEach(function(ms) {
			var tid = window.setTimeout(function() {
				if (self._disposed || !self.rootEl || !self.rootEl.isConnected)
					return;
				self.refreshStatus(false);
			}, ms);
			if (self._timers)
				self._timers.push(tid);
		});
	},

	doSaveAndApply: function() {
		var self = this;
		if (self.busy)
			return;
		self.busy = true;
		self.renderAll();

		callSaveConfig(self.draft).then(function(sres) {
			if (!sres || !sres.ok) {
				var msgs = (sres && sres.errors && sres.errors.length)
					? sres.errors.map(translateIssue)
					: [sres && sres.error ? sres.error : _('Failed to save configuration')];
				luciUi.addNotification(_('Validation Failed'), E('ul', {}, msgs.map(function(m) {
					return E('li', {}, m);
				})), 'error');
				self.busy = false;
				self.renderAll();
				return;
			}
			return callApply().then(function(ares) {
				self.busy = false;
				if (!ares || !ares.ok) {
					var emsgs = (ares && ares.errors && ares.errors.length)
						? ares.errors.map(translateIssue)
						: [_('Failed to apply bridge configuration')];
					luciUi.addNotification(_('Apply Failed'), E('ul', {}, emsgs.map(function(m) {
						return E('li', {}, m);
					})), 'error');
					self.refreshStatus(false);
					return;
				}
				self.dirty = false;
				self.selectedPreset = null;
				luciUi.addNotification(null, E('p', {},
					ares.enabled
						? _('PON L2 Bridge configuration applied. Network and firewall are reloading; Runner Core 4 HASH L2 FDB and flowtable status will refresh automatically.')
						: _('PON L2 Bridge disabled and managed network/firewall changes have been cleaned up.')), 'info');
				self.refreshStatus(true);
				self.schedulePostApplyRefreshes();
			});
		}).catch(function(err) {
			self.busy = false;
			luciUi.addNotification(_('Error'), E('p', {}, String(err)), 'error');
			self.renderAll();
		});
	},

	doRollback: function() {
		var self = this;
		if (self.busy)
			return;
		self.modalOpen = true;
		luciUi.showModal(_('Confirm Rollback'), [
			E('div', { 'class': 'bcm-pb' }, [
				E('p', { 'class': 'pb-subtitle', 'style': 'color:var(--pb-text);' },
					_('This will disable PON L2 Bridge, remove all pb_* managed bridges/interfaces, and restore br-lan ports, firewall settings, and disabled WAN interfaces from the saved snapshot.')),
				E('div', { 'class': 'pb-modal-footer' }, [
					E('button', {
						'type': 'button',
						'class': 'pb-btn pb-btn-ghost',
						'click': function() {
							self.modalOpen = false;
							luciUi.hideModal();
						}
					}, _('Cancel')),
					E('button', {
						'type': 'button',
						'class': 'pb-btn pb-btn-danger',
						'click': function() {
							self.modalOpen = false;
							luciUi.hideModal();
							self.busy = true;
							self.renderAll();
							callRollback().then(function() {
								self.busy = false;
								self.dirty = false;
								self.selectedPreset = null;
								luciUi.addNotification(null, E('p', {},
									_('Original network and firewall configuration restored. Reloading services...')), 'info');
								self.refreshStatus(true);
								self.schedulePostApplyRefreshes();
							}).catch(function(err) {
								self.busy = false;
								luciUi.addNotification(_('Error'), E('p', {}, String(err)), 'error');
								self.renderAll();
							});
						}
					}, _('Restore Original Config'))
				])
			])
		]);
	},

	openPreviewModal: function() {
		var self = this;
		self.modalOpen = true;
		luciUi.showModal(_('Preview Generated Configuration'), [
			E('div', { 'class': 'bcm-pb' }, [
				E('p', { 'class': 'spinning' }, _('Compiling UCI network and firewall plan...'))
			])
		]);

		callPreview(self.draft).then(function(res) {
			var body = [];
			if (res.errors && res.errors.length) {
				body.push(E('div', { 'class': 'pb-banner is-danger' }, [
					E('div', { 'class': 'pb-banner-body' }, [
						E('div', { 'class': 'pb-banner-title' }, _('Validation Errors')),
						E('ul', { 'style': 'margin:4px 0 0 18px;padding:0;' }, res.errors.map(function(e) {
							return E('li', {}, translateIssue(e));
						}))
					])
				]));
			}
			if (res.warnings && res.warnings.length) {
				body.push(E('div', { 'class': 'pb-banner is-warn' }, [
					E('div', { 'class': 'pb-banner-body' }, [
						E('div', { 'class': 'pb-banner-title' }, _('Warnings')),
						E('ul', { 'style': 'margin:4px 0 0 18px;padding:0;' }, res.warnings.map(function(w) {
							return E('li', {}, translateIssue(w));
						}))
					])
				]));
			}

			var plan = res.plan || {};
			var lines = [];
			lines.push('# /etc/config/network (managed devices)');
			(plan.devices || []).forEach(function(d) {
				lines.push('config device ' + d.id);
				lines.push('  option type ' + d.type);
				lines.push('  option name ' + d.name);
				if (d.ifname)
					lines.push('  option ifname ' + d.ifname);
				if (d.vid)
					lines.push('  option vid ' + d.vid);
				if (d.egress_qos_mapping && d.egress_qos_mapping.length)
					lines.push('  list egress_qos_mapping ' + d.egress_qos_mapping.join(', '));
				if (d.ports && d.ports.length)
					d.ports.forEach(function(p) { lines.push('  list ports ' + p); });
				if (d.vlan_filtering != null)
					lines.push('  option vlan_filtering ' + d.vlan_filtering);
				if (d.igmp_snooping != null)
					lines.push('  option igmp_snooping ' + d.igmp_snooping);
				lines.push('');
			});
			lines.push('# /etc/config/network (managed bridge interfaces)');
			(plan.interfaces || []).forEach(function(it) {
				lines.push('config interface ' + it.id);
				lines.push('  option proto ' + it.proto);
				lines.push('  option device ' + it.device);
				lines.push('  option auto ' + it.auto);
				lines.push('');
			});
			var rnrState = (self.data && self.data.runner && self.data.runner.state) || {};
			var fdbState = (self.data && self.data.runner && self.data.runner.fdb) || {};
			var fdbOn = !!(fdbState.active || rnrState.core4_active);
			lines.push('# Management br-lan physical ports kept: ' + ((plan.lan_ports || []).join(', ') || '(none)'));
			lines.push('# Firewall wan zone additions: ' + ((plan.wan_zone_ifaces || []).join(', ') || '(none)'));
			lines.push('# Firewall HW flow offloading: ' + (plan.ensure_hw_offload ? 'force flow_offloading=1 & flow_offloading_hw=1' : 'unchanged'));
			lines.push('# BCM6856 Runner Core 4 HASH L2 FDB: ' + (fdbOn ? 'active (/sys/kernel/bcm6856_rnr/fdb_table)' : 'standby (start Core 4 hash_l2_fdb for hardware MAC learning)'));
			lines.push('# Native WAN interfaces to disable: ' + ((plan.disable_ifaces || []).join(', ') || '(none)'));
			lines.push('# Isolated downstream bridge ports: ' + ((plan.isolated_ports || []).join(', ') || '(none)'));

			body.push(E('pre', { 'class': 'pb-code' }, lines.join('\n')));

			var footerBtns = [
				E('button', {
					'type': 'button',
					'class': 'pb-btn pb-btn-ghost',
					'click': function() {
						self.modalOpen = false;
						luciUi.hideModal();
					}
				}, _('Close'))
			];
			if (res.ok) {
				footerBtns.push(E('button', {
					'type': 'button',
					'class': 'pb-btn pb-btn-primary',
					'click': function() {
						self.modalOpen = false;
						luciUi.hideModal();
						self.doSaveAndApply();
					}
				}, _('Save & Apply Now')));
			}
			body.push(E('div', { 'class': 'pb-modal-footer' }, footerBtns));

			luciUi.showModal(_('Preview Generated Configuration'), [ E('div', { 'class': 'bcm-pb' }, body) ]);
		}).catch(function(err) {
			self.modalOpen = false;
			luciUi.hideModal();
			luciUi.addNotification(_('Error'), E('p', {}, String(err)), 'error');
		});
	},

	openBridgeModal: function(editIdx, prefill) {
		var self = this;
		var isEdit = (editIdx != null && editIdx >= 0);
		var defUplink = self.getDefaultUplink();
		var existingIds = (self.draft.bridges || []).map(function(b, idx) {
			return idx === editIdx ? '' : b.id;
		});
		var src = isEdit ? cloneObj(self.draft.bridges[editIdx]) : Object.assign({
			id: slugifyId((prefill && prefill.id) || 'br', existingIds),
			enabled: true,
			name: (prefill && prefill.name) || '',
			service_type: (prefill && prefill.service_type) || 'internet',
			uplink_dev: defUplink,
			vid: (prefill && prefill.vid != null) ? String(prefill.vid) : '',
			pcp: '',
			untagged_ports: [],
			tagged_ports: [],
			isolate: true,
			igmp_snooping: false
		}, prefill || {});

		var ports = (self.data && self.data.ports) || [
			{ name: 'eth0', speed: 2500, carrier: false, phy_hint: '2.5G HSGMII' },
			{ name: 'eth1', speed: 1000, carrier: false, phy_hint: '1G EGPHY' },
			{ name: 'eth2', speed: 1000, carrier: false, phy_hint: '1G EGPHY' },
			{ name: 'eth3', speed: 1000, carrier: false, phy_hint: '1G EGPHY' }
		];
		var detectedVlans = self.getDiscoveredVlanItems();
		var taggedList = (src.tagged_ports || []).slice();

		var idInput = E('input', { 'type': 'text', 'value': src.id || '', 'placeholder': 'internet' });
		var nameInput = E('input', { 'type': 'text', 'value': src.name || '', 'placeholder': _('e.g. Broadband Bridge') });
		var svcSel = E('select', {}, SERVICE_TYPES.map(function(s) {
			return E('option', { 'value': s.id, 'selected': (src.service_type || 'custom') === s.id ? 'selected' : null }, s.label);
		}));
		var uplinkInput = E('input', { 'type': 'text', 'value': src.uplink_dev || defUplink, 'placeholder': defUplink });
		var vidInput = E('input', { 'type': 'text', 'value': src.vid || '', 'placeholder': _('1-4094 (blank = transparent)') });
		var pcpInput = E('input', { 'type': 'text', 'value': src.pcp || '', 'placeholder': _('0-7 (optional)') });
		var enCheck = E('input', { 'type': 'checkbox', 'checked': src.enabled ? 'checked' : null });
		var isoCheck = E('input', { 'type': 'checkbox', 'checked': src.isolate ? 'checked' : null });
		var igmpCheck = E('input', { 'type': 'checkbox', 'checked': src.igmp_snooping ? 'checked' : null });

		var untaggedChecks = {};
		var untaggedWrap = E('div', { 'class': 'pb-port-checks' }, ports.map(function(p) {
			var cb = E('input', {
				'type': 'checkbox',
				'checked': (src.untagged_ports || []).indexOf(p.name) >= 0 ? 'checked' : null
			});
			untaggedChecks[p.name] = cb;
			return E('label', { 'class': 'pb-port-check' }, [
				cb,
				E('span', { 'class': 'pb-mono' }, p.name),
				p.phy_hint ? pill(p.phy_hint, 'accent', true) : null,
				pill(formatSpeed(p), p.carrier ? 'good' : '', true)
			]);
		}));

		var tagPortSel = E('select', { 'style': 'width:auto;min-width:96px;' },
			ports.map(function(p) { return E('option', { 'value': p.name }, p.name); })
		);
		var tagVidInput = E('input', {
			'type': 'text',
			'style': 'width:110px;',
			'value': src.vid || '',
			'placeholder': _('VLAN ID')
		});
		var tagChipsEl = E('div', { 'class': 'pb-chip-row', 'style': 'margin-top:4px;' });
		var errBox = E('div', { 'class': 'pb-banner is-danger', 'style': 'display:none;margin-bottom:0;' });

		function renderTagChips() {
			dom.content(tagChipsEl, taggedList.length ? taggedList.map(function(tok, idx) {
				return E('span', { 'class': 'pb-tag-pill' }, [
					tok,
					E('button', {
						'type': 'button',
						'title': _('Remove'),
						'click': function() {
							taggedList.splice(idx, 1);
							renderTagChips();
						}
					}, '×')
				]);
			}) : E('small', {}, _('No tagged LAN ports added.')));
		}
		renderTagChips();

		vidInput.addEventListener('input', function() {
			if (!tagVidInput.value.trim())
				tagVidInput.value = vidInput.value.trim();
		});

		var vidFieldChildren = [
			E('label', {}, _('Uplink VLAN ID')),
			vidInput
		];
		if (detectedVlans.length) {
			vidFieldChildren.push(E('div', { 'class': 'pb-chip-row', 'style': 'margin-top:2px;' }, [
				E('small', {}, _('Detected VLANs:'))
			].concat(detectedVlans.map(function(it) {
				return E('button', {
					'type': 'button',
					'class': 'pb-chip',
					'click': function() {
						vidInput.value = String(it.vid);
						if (!tagVidInput.value.trim())
							tagVidInput.value = String(it.vid);
						if (!nameInput.value.trim())
							nameInput.value = 'VLAN ' + it.vid;
					}
				}, 'VLAN ' + it.vid + ' · ' + self.vlanSourceLabel(it));
			}))));
		}
		vidFieldChildren.push(E('small', {}, _('Leave blank for full transparent pass-through (all VLANs).')));

		self.modalOpen = true;
		luciUi.showModal(isEdit ? _('Edit Bridge Rule') : _('Add Bridge Rule'), [
			E('div', { 'class': 'bcm-pb' }, [
				E('div', { 'class': 'pb-form' }, [
					errBox,
					E('div', { 'class': 'pb-form-grid' }, [
						E('div', { 'class': 'pb-field' }, [
							E('label', {}, _('Bridge ID')),
							idInput,
							E('small', {}, _('1-9 lowercase letters, digits or underscore (creates br-pb_<id>).'))
						]),
						E('div', { 'class': 'pb-field' }, [
							E('label', {}, _('Display Name')),
							nameInput,
							E('small', {}, _('Friendly label shown in the bridge table.'))
						]),
						E('div', { 'class': 'pb-field' }, [
							E('label', {}, _('Service Role')),
							svcSel,
							E('small', {}, _('Categorizes the carrier service (Internet, IPTV, VoIP, TR069).'))
						])
					]),
					E('div', { 'class': 'pb-form-grid' }, [
						E('div', { 'class': 'pb-field' }, [
							E('label', {}, _('Uplink Device')),
							uplinkInput,
							E('small', {}, _('Detected default uplink: %s (pon0 when PON netdev is present, otherwise eth0 2.5G).').format(defUplink))
						]),
						E('div', { 'class': 'pb-field' }, vidFieldChildren),
						E('div', { 'class': 'pb-field' }, [
							E('label', {}, _('802.1p Priority (PCP)')),
							pcpInput,
							E('small', {}, _('Optional egress QoS mapping (0-7), e.g. 0 (Internet), 4 (IPTV), 5 (VoIP).'))
						])
					]),
					E('div', { 'class': 'pb-field' }, [
						E('label', {}, _('Untagged Downstream LAN Ports (Stripped / Access)')),
						untaggedWrap,
						E('small', {}, _('Selected ports are detached from br-lan and connected directly to this bridge (e.g. main router WAN port).'))
					]),
					E('div', { 'class': 'pb-field' }, [
						E('label', {}, _('Tagged Downstream LAN Ports (Single-Line Multiplexing)')),
						E('div', { 'class': 'pb-tag-editor' }, [
							tagPortSel,
							E('span', { 'class': 'pb-mono' }, ':'),
							tagVidInput,
							E('button', {
								'type': 'button',
								'class': 'pb-btn pb-btn-ghost pb-btn-sm',
								'click': function() {
									var lp = tagPortSel.value;
									var lv = (tagVidInput.value || vidInput.value || '').trim();
									if (!/^[0-9]+$/.test(lv) || Number(lv) < 1 || Number(lv) > 4094) {
										errBox.style.display = 'flex';
										errBox.textContent = _('Enter a valid VLAN ID (1-4094) for the tagged LAN port.');
										return;
									}
									errBox.style.display = 'none';
									var tok = lp + ':' + Number(lv);
									if (taggedList.indexOf(tok) < 0) {
										taggedList.push(tok);
										renderTagChips();
									}
								}
							}, _('Add Tagged Port'))
						]),
						tagChipsEl,
						E('small', {}, _('Creates <port>.<vid> so one cable can carry Internet untagged + IPTV/VoIP/TR069 tagged.'))
					]),
					E('div', { 'class': 'pb-opt-grid' }, [
						E('label', { 'class': 'pb-opt-item' }, [
							enCheck,
							E('div', { 'class': 'pb-opt-body' }, [
								E('div', { 'class': 'pb-opt-title' }, _('Enable this bridge rule')),
								E('div', { 'class': 'pb-opt-desc' }, _('Uncheck to keep the rule saved without activating it.'))
							])
						]),
						E('label', { 'class': 'pb-opt-item' }, [
							igmpCheck,
							E('div', { 'class': 'pb-opt-body' }, [
								E('div', { 'class': 'pb-opt-title' }, _('IGMP Snooping & IPTV Multicast')),
								E('div', { 'class': 'pb-opt-desc' }, _('Recommended for IPTV bridges; sets igmp_snooping=1 and multicast_querier=1.'))
							])
						]),
						E('label', { 'class': 'pb-opt-item' }, [
							isoCheck,
							E('div', { 'class': 'pb-opt-body' }, [
								E('div', { 'class': 'pb-opt-title' }, _('Downstream Port Isolation')),
								E('div', { 'class': 'pb-opt-desc' }, _('Isolates multiple downstream LAN ports on the same bridge from each other.'))
							])
						])
					]),
					E('div', { 'class': 'pb-modal-footer' }, [
						E('button', {
							'type': 'button',
							'class': 'pb-btn pb-btn-ghost',
							'click': function() {
								self.modalOpen = false;
								luciUi.hideModal();
							}
						}, _('Cancel')),
						E('button', {
							'type': 'button',
							'class': 'pb-btn pb-btn-primary',
							'click': function() {
								var bid = idInput.value.trim();
								if (!/^[a-z][a-z0-9_]{0,8}$/.test(bid)) {
									errBox.style.display = 'flex';
									errBox.textContent = _('Invalid bridge ID. Use 1-9 lowercase letters, digits, or underscore starting with a letter.');
									return;
								}
								if (existingIds.indexOf(bid) >= 0) {
									errBox.style.display = 'flex';
									errBox.textContent = _('Duplicate bridge ID "%s".').format(bid);
									return;
								}
								var vidStr = vidInput.value.trim();
								if (vidStr !== '' && (!/^[0-9]+$/.test(vidStr) || Number(vidStr) < 1 || Number(vidStr) > 4094)) {
									errBox.style.display = 'flex';
									errBox.textContent = _('Bridge %s has an invalid VLAN ID (expected 1-4094 or blank).').format(bid);
									return;
								}
								var pcpStr = pcpInput.value.trim();
								if (pcpStr !== '' && !/^[0-7]$/.test(pcpStr)) {
									errBox.style.display = 'flex';
									errBox.textContent = _('Bridge %s has an invalid 802.1p PCP priority (expected 0-7 or blank).').format(bid);
									return;
								}
								var selUntagged = [];
								Object.keys(untaggedChecks).forEach(function(pk) {
									if (untaggedChecks[pk].checked)
										selUntagged.push(pk);
								});
								if (selUntagged.length === 0 && taggedList.length === 0) {
									errBox.style.display = 'flex';
									errBox.textContent = _('Bridge %s must have at least one downstream LAN port selected.').format(bid);
									return;
								}

								var entry = {
									id: bid,
									enabled: !!enCheck.checked,
									name: nameInput.value.trim() || bid,
									service_type: svcSel.value || (vidStr === '' ? 'transparent' : 'custom'),
									uplink_dev: uplinkInput.value.trim() || defUplink,
									vid: vidStr,
									pcp: pcpStr,
									untagged_ports: selUntagged,
									tagged_ports: taggedList.slice(),
									isolate: !!isoCheck.checked,
									igmp_snooping: !!igmpCheck.checked
								};
								if (isEdit)
									self.draft.bridges[editIdx] = entry;
								else
									self.draft.bridges.push(entry);
								self.dirty = true;
								self.selectedPreset = null;
								self.modalOpen = false;
								luciUi.hideModal();
								self.renderAll();
							}
						}, isEdit ? _('Update Rule') : _('Add Rule'))
					])
				])
			])
		]);
	},

	canOpenRunnerUi: function() {
		if (this._menuRoutes)
			return !!this._menuRoutes.rnr;
		var apps = this.data && this.data.apps;
		return !!(apps && apps.rnr_luci);
	},

	canOpenMultiwanUi: function() {
		if (this._menuRoutes)
			return !!this._menuRoutes.multiwan;
		var apps = this.data && this.data.apps;
		return !!(apps && apps.multiwan_luci);
	},

	renderAlerts: function() {
		var nodes = [];
		var d = this.data || {};
		if (d.multiwan && d.multiwan.enabled) {
			var mwMsg = [
				_('luci-app-bcm685xx-multiwan is currently enabled and manages br-lan / pon0. Use Multi-WAN for bridging or disable it before activating this plugin. ')
			];
			if (this.canOpenMultiwanUi())
				mwMsg.push(E('a', { 'href': L.url('admin/network/bcm685xx_multiwan/services') }, _('Open Multi-WAN')));
			nodes.push(E('div', { 'class': 'pb-banner is-danger' }, [
				E('div', { 'class': 'pb-banner-body' }, [
					E('div', { 'class': 'pb-banner-title' }, _('Multi-WAN Conflict Detected')),
					E('div', {}, mwMsg)
				])
			]));
		}
		if (this.dirty) {
			nodes.push(E('div', { 'class': 'pb-banner is-info' }, [
				E('div', { 'class': 'pb-banner-body' }, [
					E('div', { 'class': 'pb-banner-title' }, _('Unsaved Changes')),
					E('div', {}, _('Review your bridge rules below, then click "Preview Plan" or "Save & Apply" to activate.'))
				])
			]));
		}
		var val = d.validation || {};
		if (!this.dirty) {
			(val.errors || []).forEach(function(e) {
				if (e.code === 'MULTIWAN_ACTIVE')
					return;
				nodes.push(E('div', { 'class': 'pb-banner is-danger' }, [
					E('div', { 'class': 'pb-banner-body' }, [
						E('div', { 'class': 'pb-banner-title' }, _('Validation Error')),
						E('div', {}, translateIssue(e))
					])
				]));
			});
			(val.warnings || []).forEach(function(w) {
				nodes.push(E('div', { 'class': 'pb-banner is-warn' }, [
					E('div', { 'class': 'pb-banner-body' }, [
						E('div', { 'class': 'pb-banner-title' }, _('Notice & Warnings')),
						E('div', {}, translateIssue(w))
					])
				]));
			});
			var swFallbacks = (d.bridges || []).filter(function(b) { return b.accel === 'sw_bridge'; });
			if (swFallbacks.length > 0) {
				nodes.push(E('div', { 'class': 'pb-banner is-warn' }, [
					E('div', { 'class': 'pb-banner-body' }, [
						E('div', { 'class': 'pb-banner-title' }, _('Hardware Bridge Offload Incomplete')),
						E('div', {}, swFallbacks.map(function(b) {
							return b.name + ' (' + hwReasonText(b.hw) + ')';
						}).join('; '))
					])
				]));
			}
		}
		return nodes.length ? E('div', {}, nodes) : null;
	},

	renderKpiStrip: function() {
		var self = this;
		var d = this.data || {};
		var pon = d.pon || {};
		var ps = pon.pon_state || {};
		var dp = pon.data_path || {};
		var rnr = (d.runner && d.runner.state) || {};
		var fdb = (d.runner && d.runner.fdb) || {};
		var ft = d.flowtables || {};
		var ports = d.ports || [];

		var defUplink = this.getDefaultUplink();
		var isPon = (defUplink === 'pon0');
		var upPorts = ports.filter(function(p) { return p.carrier; });
		var uplinkUp = isPon ? !!(ps.link_up || pon.carrier) : !!pon.carrier;
		var uplinkPresent = isPon ? !!pon.exists : !!(pon.uplink_exists || pon.exists);
		var hwReady = !!(rnr.available ? (rnr.enabled && (ft.hw_offload || rnr.ft_bindings > 0)) : ft.hw_offload);
		var fdbActive = !!(fdb.active || rnr.core4_active);

		var uplinkStateBadge = (isPon && ps.driver_loaded)
			? ((ps.onu_state || 'O1') + (ps.active_mode && ps.active_mode !== 'none' ? (' · ' + ps.active_mode) : ''))
			: (uplinkPresent ? (uplinkUp ? _('Link UP') : _('Link DOWN')) : _('Not Detected'));

		var uplinkSub = (pon.in_flowtable ? _('In Flowtable') : _('Not in FT')) +
			(isPon && ps.rx_power_dbm != null ? (' · RX ' + Number(ps.rx_power_dbm).toFixed(2) + ' dBm') : '') +
			(isPon && dp.available && (dp.tcont_count > 0 || dp.gem_count > 0)
				? (' · ' + _('T-CONT %d / GEM %d').format(dp.tcont_count || 0, dp.gem_count || 0))
				: ((!isPon && pon.speed > 0 ? (' · ' + formatSpeed(pon)) : '') + ' · ' + formatBytes(pon.rx_bytes) + ' / ' + formatBytes(pon.tx_bytes)));

		var rnrSub = (ft.hw_offload || (rnr.ft_bindings || 0) > 0 ? _('HW Offload ON') : _('HW Offload OFF')) +
			' · ' + _('Bindings %d').format(rnr.ft_bindings || 0) +
			' · ' + _('Flows %d').format(rnr.active_flows || 0);

		var fdbBadge = fdbActive
			? _('Active')
			: (rnr.available ? (rnr.core4_powered ? _('Halted') : _('BPCM Off')) : _('Unavailable'));

		var fdbSub = fdbActive
			? (_('Hits %d · Learned %d · CAM %d/48').format(fdb.hits || 0, fdb.learned || 0, fdb.cam_used || 0))
			: _('Core 4 hash_l2_fdb halted');

		var portSub = upPorts.length
			? upPorts.map(function(p) { return p.name + ' (' + formatSpeed(p) + ' · ' + (p.master || _('Unassigned')) + ')'; }).join(', ')
			: _('No LAN link detected');

		return E('div', { 'class': 'pb-kpi-grid' }, [
			E('div', { 'class': 'pb-kpi ' + (uplinkUp ? 'is-good' : 'is-warn') }, [
				E('div', { 'class': 'pb-kpi-head' }, [
					E('span', { 'class': 'pb-kpi-label' }, isPon ? _('PON Optical Uplink') : _('WAN Uplink')),
					pill(uplinkStateBadge, uplinkUp ? 'good' : 'warn')
				]),
				E('div', { 'class': 'pb-kpi-value' }, defUplink),
				E('div', { 'class': 'pb-kpi-sub' }, uplinkSub)
			]),
			E('div', { 'class': 'pb-kpi ' + (hwReady ? 'is-good' : 'is-warn') }, [
				E('div', { 'class': 'pb-kpi-head' }, [
					E('span', { 'class': 'pb-kpi-label' }, _('Runner NATC & Flowtable')),
					pill(hwReady ? _('HW Ready') : _('Not Ready'), hwReady ? 'good' : 'warn')
				]),
				E('div', { 'class': 'pb-kpi-value' }, rnr.available ? (rnr.enabled ? _('NATC Active') : _('NATC Disabled')) : (ft.hw_offload ? _('HW Flowtable') : _('SW Bridge'))),
				E('div', { 'class': 'pb-kpi-sub' }, rnrSub)
			]),
			E('div', { 'class': 'pb-kpi ' + (fdbActive ? 'is-good' : (rnr.available ? 'is-warn' : '')) }, [
				E('div', { 'class': 'pb-kpi-head' }, [
					E('span', { 'class': 'pb-kpi-label' }, _('Core 4 HASH L2 FDB')),
					pill(fdbBadge, fdbActive ? 'good' : (rnr.available ? 'warn' : ''))
				]),
				E('div', { 'class': 'pb-kpi-value' }, fdbActive ? _('%d MACs').format((fdb.entries && fdb.entries.length) || 0) : _('Standby')),
				E('div', { 'class': 'pb-kpi-sub' }, [
					E('span', {}, fdbSub),
					(rnr.available && !fdbActive) ? E('button', {
						'type': 'button',
						'class': 'pb-btn pb-btn-ghost pb-btn-sm',
						'style': 'margin-left:8px;',
						'click': function() {
							callSetFdbCore(true).then(function(r) {
								if (r && r.ok === false)
									luciUi.addNotification(_('Error'), E('p', {}, r.error || _('Failed to start Core 4 HASH L2 FDB')), 'error');
								self.refreshStatus(false);
							}).catch(function(err) {
								luciUi.addNotification(_('Error'), E('p', {}, String((err && err.message) || err || _('Failed to start Core 4 HASH L2 FDB'))), 'error');
								self.refreshStatus(false);
							});
						}
					}, _('Start Core 4')) : null
				])
			]),
			E('div', { 'class': 'pb-kpi ' + (upPorts.length > 0 ? 'is-accent' : '') }, [
				E('div', { 'class': 'pb-kpi-head' }, [
					E('span', { 'class': 'pb-kpi-label' }, _('Physical LAN Ports')),
					pill(_('%d LAN ports').format(ports.length), 'accent', true)
				]),
				E('div', { 'class': 'pb-kpi-value' }, upPorts.length + ' / ' + ports.length + ' UP'),
				E('div', { 'class': 'pb-kpi-sub' }, portSub)
			])
		]);
	},

	buildVlanStripNodes: function() {
		var self = this;
		var detectedVlans = this.getDiscoveredVlanItems();
		return [
			E('span', { 'class': 'pb-strip-label' }, _('Detected PON VLANs (OLT OMCI / EPON OAM / Local Config):'))
		].concat(detectedVlans.length ? detectedVlans.map(function(it) {
			return E('button', {
				'type': 'button',
				'class': 'pb-chip',
				'title': _('Click to create a bridge rule for this VLAN'),
				'click': function() {
					self.openBridgeModal(-1, {
						id: 'v' + it.vid,
						name: 'VLAN ' + it.vid,
						service_type: it.source === 'omci_mcast' ? 'iptv' : 'internet',
						vid: String(it.vid),
						igmp_snooping: it.source === 'omci_mcast'
					});
				}
			}, '+ VLAN ' + it.vid + ' (' + self.vlanSourceLabel(it) + ')');
		}) : [ E('span', { 'class': 'pb-card-desc', 'style': 'margin:0;' }, _('No VLAN reported by OLT OMCI or local config (normal for EPON / TR-069); enter your ISP VLAN manually.')) ]);
	},

	buildPortStripNodes: function() {
		var d = this.data || {};
		var ports = d.ports || [];
		return ports.map(function(p) {
			var masterLabel = p.master || _('Unassigned');
			var isPb = masterLabel.indexOf('br-pb_') === 0;
			return E('div', { 'class': 'pb-port-box' + (p.carrier ? ' is-up' : '') }, [
				E('div', { 'class': 'pb-port-top' }, [
					E('span', { 'class': 'pb-port-name' }, [
						E('span', { 'class': 'pb-led' + (p.carrier ? ' is-up' : '') }),
						p.name
					]),
					pill(formatSpeed(p), p.carrier ? 'good' : '', true)
				]),
				E('div', { 'class': 'pb-port-bot' }, [
					E('span', { 'class': 'pb-port-master' + (isPb ? ' is-pb' : '') }, masterLabel + (p.phy_hint ? (' · ' + p.phy_hint) : '')),
					E('span', {
						'class': 'pb-pill no-dot' + (p.in_flowtable ? ' is-good' : ''),
						'title': p.in_flowtable ? _('Bound in HW flowtable') : _('Not in HW flowtable')
					}, 'FT')
				])
			]);
		});
	},

	renderPresetsAndPorts: function() {
		var self = this;
		var def = this.detectPresetDefaults();

		var presets = [
			{
				id: 'broadband',
				title: _('Broadband Pure Bridge'),
				badge: _('HW FDB'),
				tone: 'good',
				desc: _('Bridge your ISP broadband VLAN untagged to a LAN port (e.g. %s) for main router PPPoE/DHCP dialing while keeping remaining ports in br-lan.').format(def.primary)
			},
			{
				id: 'transparent',
				title: _('Full Transparent Bridge'),
				badge: _('Transparent'),
				tone: 'accent',
				desc: _('Pass raw %s (all VLANs intact) straight to %s so your main router handles all local ISP VLAN tags without configuring VLAN IDs here.').format(def.uplink, def.primary)
			},
			{
				id: 'singleline',
				title: _('Internet + IPTV Single-Line'),
				badge: _('Trunk'),
				tone: 'info',
				desc: _('Carry broadband VLAN untagged + IPTV VLAN tagged over one port (%s) with IGMP snooping.').format(def.primary)
			},
			{
				id: 'multiservice',
				title: _('Multi-Service Quad-Play'),
				badge: _('4-Service'),
				tone: 'accent',
				desc: _('Wizard for Internet + IPTV + VoIP + TR069 VLANs with 802.1p PCP markings over %s.').format(def.primary)
			}
		];
		if (def.secondary) {
			presets.push({
				id: 'dualport',
				title: _('Internet + Dedicated IPTV'),
				badge: _('HW FDB'),
				tone: 'good',
				desc: _('Bridge broadband VLAN to %s and IPTV VLAN to %s separately with IGMP snooping while keeping management ports safe.').format(def.primary, def.secondary)
			});
		}

		var presetCards = presets.map(function(p) {
			var sel = self.selectedPreset === p.id;
			return E('button', {
				'type': 'button',
				'class': 'pb-mode-card' + (sel ? ' is-selected' : ''),
				'click': function() { self.openPresetModal(p.id); }
			}, [
				E('div', { 'class': 'pb-mode-head' }, [
					E('span', { 'class': 'pb-mode-title' }, p.title),
					pill(p.badge, p.tone, true)
				]),
				E('span', { 'class': 'pb-mode-desc' }, p.desc)
			]);
		});

		this.vlanStripEl = E('div', { 'class': 'pb-strip-row' }, this.buildVlanStripNodes());
		this.portStripEl = E('div', { 'class': 'pb-port-grid' }, this.buildPortStripNodes());

		return E('div', { 'class': 'pb-card' }, [
			E('div', { 'class': 'pb-card-head' }, [
				E('div', {}, [
					E('h3', { 'class': 'pb-card-title' }, _('Quick Bridge Presets & Port Topology')),
					E('p', { 'class': 'pb-card-desc' }, _('Pick a one-click topology wizard or click a detected VLAN below, then inspect live BCM6856 physical port & flowtable bindings.'))
				])
			]),
			E('div', { 'class': 'pb-mode-grid' }, presetCards),
			this.vlanStripEl,
			this.portStripEl
		]);
	},

	buildAccelBadge: function(b, liveById, savedById, defUplink) {
		var live = liveById[b.id];
		var sameAsSaved = !this.dirty && savedById[b.id] && bridgesEqual(b, savedById[b.id], defUplink);
		if (!b.enabled)
			return pill(_('Disabled'), '');
		if (!sameAsSaved || !this.draft.global.enabled)
			return pill(this.draft.global.enabled ? _('Pending Apply') : _('Standby'), 'accent');
		if (live && live.accel === 'hw_bridge')
			return E('span', { 'title': hwReasonText(live.hw) }, [ pill(_('HW Bridge Ready'), 'good') ]);
		if (live && live.accel === 'sw_bridge')
			return E('div', {}, [
				pill(_('SW Fallback'), 'warn'),
				E('div', { 'class': 'pb-sub-mono' }, hwReasonText(live.hw))
			]);
		return pill(_('HW Inactive'), '');
	},

	renderBridgeTable: function() {
		var self = this;
		var defUplink = this.getDefaultUplink();
		var liveById = {};
		((this.data && this.data.bridges) || []).forEach(function(b) { liveById[b.id] = b; });
		var savedById = {};
		((this.data && this.data.config && this.data.config.bridges) || []).forEach(function(b) { savedById[b.id] = b; });
		this.accelCells = {};

		var rows = (this.draft.bridges || []).map(function(b, idx) {
			var accelBadge = self.buildAccelBadge(b, liveById, savedById, defUplink);
			var accelTd = E('td', {}, accelBadge);
			self.accelCells[b.id] = accelTd;

			var sm = serviceMeta(b.service_type || (b.vid ? 'custom' : 'transparent'));
			var uplinkLabel = b.vid ? ((b.uplink_dev || defUplink) + '.' + b.vid) : ((b.uplink_dev || defUplink) + ' (' + _('Transparent') + ')');
			var portBadges = [];
			(b.untagged_ports || []).forEach(function(p) {
				portBadges.push(pill(p + ' · ' + _('Untag'), 'accent', true));
			});
			(b.tagged_ports || []).forEach(function(t) {
				portBadges.push(pill(t + ' · ' + _('Tag'), 'info', true));
			});

			var optBadges = [pill(sm.label, sm.tone, true)];
			if (b.igmp_snooping)
				optBadges.push(pill(_('IGMP Snooping'), 'good', true));
			if (b.isolate)
				optBadges.push(pill(_('Isolate'), '', true));

			return E('tr', {}, [
				E('td', {}, [
					E('strong', {}, b.name || b.id),
					E('div', { 'class': 'pb-sub-mono' }, 'br-pb_' + String(b.id || '').slice(0, 9))
				]),
				E('td', {}, [
					E('span', { 'class': 'pb-mono' }, uplinkLabel),
					(b.pcp !== '' && b.pcp != null) ? E('div', { 'class': 'pb-sub-mono' }, 'PCP ' + b.pcp) : null
				]),
				E('td', {}, E('div', { 'class': 'pb-chip-row' }, portBadges.length ? portBadges : [ E('span', { 'class': 'pb-sub-mono' }, '—') ])),
				E('td', {}, E('div', { 'class': 'pb-chip-row' }, optBadges)),
				accelTd,
				E('td', { 'style': 'white-space:nowrap;' }, E('div', { 'class': 'pb-actions' }, [
					E('button', {
						'type': 'button',
						'class': 'pb-btn pb-btn-ghost pb-btn-sm',
						'click': function() {
							self.draft.bridges[idx].enabled = !self.draft.bridges[idx].enabled;
							self.dirty = true;
							self.renderAll();
						}
					}, b.enabled ? _('Disable') : _('Enable')),
					E('button', {
						'type': 'button',
						'class': 'pb-btn pb-btn-ghost pb-btn-sm',
						'click': function() { self.openBridgeModal(idx); }
					}, _('Edit')),
					E('button', {
						'type': 'button',
						'class': 'pb-btn pb-btn-danger pb-btn-sm',
						'click': function() {
							self.draft.bridges.splice(idx, 1);
							self.dirty = true;
							self.selectedPreset = null;
							self.renderAll();
						}
					}, _('Delete'))
				]))
			]);
		});

		return E('div', { 'class': 'pb-card' }, [
			E('div', { 'class': 'pb-card-head' }, [
				E('div', {}, [
					E('h3', { 'class': 'pb-card-title' }, _('Bridge Rules')),
					E('p', { 'class': 'pb-card-desc' }, _('Each rule compiles a vlan_filtering=0 hardware bridge, proto=none interface, and firewall4 wan-zone flowtable binding.'))
				]),
				E('button', {
					'type': 'button',
					'class': 'pb-btn pb-btn-primary pb-btn-sm',
					'click': function() { self.openBridgeModal(-1); }
				}, '+ ' + _('Add Bridge Rule'))
			]),
			rows.length ? E('div', { 'class': 'pb-table-wrap' }, [
				E('table', { 'class': 'pb-table' }, [
					E('thead', {}, E('tr', {}, [
						E('th', {}, _('Bridge Name')),
						E('th', {}, _('Uplink')),
						E('th', {}, _('Downstream LAN Ports')),
						E('th', {}, _('Service & Features')),
						E('th', {}, _('Offload Status')),
						E('th', {}, _('Actions'))
					])),
					E('tbody', {}, rows)
				])
			]) : E('div', { 'class': 'pb-empty' },
				_('No bridge rules configured yet. Pick a Quick Preset above or click "+ Add Bridge Rule" to get started.'))
		]);
	},

	renderGlobalOptions: function() {
		var self = this;
		var g = this.draft.global;

		function makeOpt(key, title, desc) {
			var cb = E('input', {
				'type': 'checkbox',
				'checked': g[key] ? 'checked' : null,
				'change': function() {
					g[key] = !!cb.checked;
					self.dirty = true;
					self.renderAll();
				}
			});
			return E('label', { 'class': 'pb-opt-item' }, [
				cb,
				E('div', { 'class': 'pb-opt-body' }, [
					E('div', { 'class': 'pb-opt-title' }, title),
					E('div', { 'class': 'pb-opt-desc' }, desc)
				])
			]);
		}

		return E('div', { 'class': 'pb-card' }, [
			E('div', { 'class': 'pb-card-head' }, [
				E('div', {}, [
					E('h3', { 'class': 'pb-card-title' }, _('Hardware Offload & Safety Options')),
					E('p', { 'class': 'pb-card-desc' }, _('Controls automatic firewall4 flowtable enrollment, native WAN conflict handling, and LAN lockout protection. Hardware L2 MAC learning is driven by Runner Core 4 HASH L2 FDB below.'))
				])
			]),
			E('div', { 'class': 'pb-opt-grid' }, [
				makeOpt('manage_firewall',
					_('Auto-bind bridges to firewall wan zone'),
					_('Required on Broadcom BCM685xx so firewall4 puts the uplink and bridged LAN ports into the hardware flowtable.')),
				makeOpt('ensure_hw_offload',
					_('Auto-enable Firewall HW Flow Offloading'),
					_('Automatically ensures flow_offloading=1 and flow_offloading_hw=1 in /etc/config/firewall.')),
				makeOpt('disable_native_wan',
					_('Auto-disable conflicting native WAN interfaces'),
					_('Safely disables default wan/wan6 sharing the bridged PON uplink (backed up for one-click Rollback).')),
				makeOpt('allow_lan_lockout',
					_('Allow removing all management ports from br-lan'),
					_('Dangerous: only enable if you manage this ONU via Wi-Fi, serial console, or a tagged management VLAN.'))
			])
		]);
	},

	renderLiveHardware: function() {
		var self = this;
		var d = this.data || {};
		var rnr = (d.runner && d.runner.state) || {};
		var fdb = (d.runner && d.runner.fdb) || {};
		var flows = (d.runner && d.runner.flows) || {};
		var fdbEntries = fdb.entries || [];
		var flowEntries = flows.entries || [];
		var fdbActive = !!(fdb.active || rnr.core4_active);

		var fdbCard = E('div', { 'class': 'pb-card', 'style': 'margin-bottom:0;' }, [
			E('div', { 'class': 'pb-card-head' }, [
				E('div', {}, [
					E('h3', { 'class': 'pb-card-title' }, _('Runner Core 4 HASH L2 FDB')),
					E('p', { 'class': 'pb-card-desc' }, _('Hardware MAC learning table on BCM6856 Runner Core 4 (hash_l2_fdb).'))
				]),
				E('div', { 'class': 'pb-actions' }, [
					pill(fdbActive ? _('%d entries').format(fdbEntries.length) : _('Core 4 Idle'), fdbActive ? 'good' : ''),
					rnr.available ? E('button', {
						'type': 'button',
						'class': 'pb-btn pb-btn-ghost pb-btn-sm',
						'click': function() {
							callSetFdbCore(!fdbActive).then(function(r) {
								if (r && r.ok === false)
									luciUi.addNotification(_('Error'), E('p', {}, r.error || _('Failed to toggle Core 4 HASH L2 FDB')), 'error');
								self.refreshStatus(false);
							}).catch(function(err) {
								luciUi.addNotification(_('Error'), E('p', {}, String((err && err.message) || err || _('Failed to toggle Core 4 HASH L2 FDB'))), 'error');
								self.refreshStatus(false);
							});
						}
					}, fdbActive ? _('Halt Core 4') : _('Start Core 4')) : null
				])
			]),
			fdbEntries.length ? E('div', { 'class': 'pb-table-wrap' }, [
				E('table', { 'class': 'pb-table' }, [
					E('thead', {}, E('tr', {}, [
						E('th', {}, _('MAC Address')),
						E('th', {}, _('VID')),
						E('th', {}, _('Port')),
						E('th', {}, _('Hits')),
						E('th', {}, _('Moves'))
					])),
					E('tbody', {}, fdbEntries.slice(0, 24).map(function(e) {
						return E('tr', {}, [
							E('td', { 'class': 'pb-mono' }, e.mac || '—'),
							E('td', { 'class': 'pb-mono' }, String(e.vid || 0)),
							E('td', { 'class': 'pb-mono' }, e.ifname || ('port' + (e.port || 0))),
							E('td', { 'class': 'pb-mono' }, String(e.hits || 0)),
							E('td', { 'class': 'pb-mono' }, String(e.moves || 0))
						]);
					}))
				])
			]) : E('div', { 'class': 'pb-empty' },
				fdbActive
					? _('No hardware FDB entries learned yet. Traffic across bridged ports will populate Core 4 HASH FDB automatically.')
					: _('Start Runner Core 4 (hash_l2_fdb) to monitor live hardware L2 MAC learning entries here.'))
		]);

		var flowCard = E('div', { 'class': 'pb-card', 'style': 'margin-bottom:0;' }, [
			E('div', { 'class': 'pb-card-head' }, [
				E('div', {}, [
					E('h3', { 'class': 'pb-card-title' }, _('Live NATC Hardware Flows')),
					E('p', { 'class': 'pb-card-desc' }, _('Active offloaded flows in BCM6856 NATC DDR/Cache (auto-refreshes every 5s).'))
				]),
				pill(_('%d flows').format(flows.total || flowEntries.length || 0), (flows.total || 0) > 0 ? 'good' : '')
			]),
			flowEntries.length ? E('div', { 'class': 'pb-table-wrap' }, [
				E('table', { 'class': 'pb-table' }, [
					E('thead', {}, E('tr', {}, [
						E('th', {}, _('Tuple')),
						E('th', {}, _('Egress Port')),
						E('th', {}, _('VLAN / PPPoE')),
						E('th', {}, _('Packets'))
					])),
					E('tbody', {}, flowEntries.slice(0, 24).map(function(f) {
						var tags = [];
						if (f.vlan && Number(f.vlan) > 0) tags.push('V' + f.vlan);
						if (f.pppoe && Number(f.pppoe) > 0) tags.push('PPPoE#' + f.pppoe);
						return E('tr', {}, [
							E('td', { 'class': 'pb-mono' }, f.tuple || '—'),
							E('td', { 'class': 'pb-mono' }, f.egress_iface || (f.port != null ? ('port' + f.port) : '—')),
							E('td', { 'class': 'pb-mono' }, tags.length ? tags.join(' ') : '—'),
							E('td', { 'class': 'pb-mono' }, String(f.pkts != null ? f.pkts : 0))
						]);
					}))
				])
			]) : E('div', { 'class': 'pb-empty' },
				_('No active NATC hardware flows yet. Offloaded flows will appear here once bridged/routed traffic passes through XRDP.'))
		]);

		return E('div', { 'class': 'pb-split-grid' }, [fdbCard, flowCard]);
	},

	renderHeader: function() {
		var self = this;
		if (!this.headerSlot)
			return;
		var d = this.data || {};
		var g = this.draft.global;

		var masterCb = E('input', {
			'type': 'checkbox',
			'checked': g.enabled ? 'checked' : null,
			'change': function() {
				g.enabled = !!masterCb.checked;
				self.dirty = true;
				self.renderAll();
			}
		});

		var showRollback = !!(d.has_snapshot || (d.config && d.config.global && d.config.global.enabled));

		var leftActions = [
			E('button', {
				'type': 'button',
				'class': 'pb-btn pb-btn-ghost',
				'disabled': this.busy ? 'disabled' : null,
				'click': function() { self.openBridgeModal(-1); }
			}, '+ ' + _('Add Bridge Rule')),
			E('button', {
				'type': 'button',
				'class': 'pb-btn pb-btn-ghost',
				'disabled': this.busy ? 'disabled' : null,
				'click': function() { self.openPreviewModal(); }
			}, _('Preview Plan'))
		];
		if (this.canOpenRunnerUi()) {
			leftActions.push(E('a', {
				'class': 'pb-btn pb-btn-ghost',
				'href': L.url('admin/network/bcm6856_accel/runner')
			}, _('Runner Offload ↗')));
		}

		var rightActions = [
			E('button', {
				'type': 'button',
				'class': 'pb-btn pb-btn-ghost',
				'disabled': this.busy ? 'disabled' : null,
				'click': function() { self.refreshStatus(false); }
			}, _('Refresh'))
		];
		if (this.dirty) {
			rightActions.push(E('button', {
				'type': 'button',
				'class': 'pb-btn pb-btn-ghost',
				'disabled': this.busy ? 'disabled' : null,
				'click': function() {
					self.draft = cloneObj(self.data.config);
					self.dirty = false;
					self.selectedPreset = null;
					self.renderAll();
				}
			}, _('Discard')));
		}
		if (showRollback) {
			rightActions.push(E('button', {
				'type': 'button',
				'class': 'pb-btn pb-btn-danger',
				'disabled': this.busy ? 'disabled' : null,
				'click': function() { self.doRollback(); }
			}, _('Rollback')));
		}
		rightActions.push(E('button', {
			'type': 'button',
			'class': 'pb-btn pb-btn-primary',
			'disabled': this.busy ? 'disabled' : null,
			'click': function() { self.doSaveAndApply(); }
		}, this.busy ? _('Applying...') : _('Save & Apply')));

		dom.content(this.headerSlot, E('div', { 'class': 'pb-header' }, [
			E('div', { 'class': 'pb-header-top' }, [
				E('div', { 'class': 'pb-header-title' }, [
					E('div', { 'class': 'pb-eyebrow' }, _('Broadcom BCM685xx · PON L2 Hardware Bridge')),
					E('h2', {}, _('PON L2 Hardware Bridge')),
					E('p', { 'class': 'pb-subtitle' },
						_('Hardware-accelerated PON to LAN L2 bridge configurator for Broadcom BCM685xx ONUs with Runner Core 4 HASH L2 FDB and NATC flowtable awareness.'))
				]),
				E('div', { 'class': 'pb-header-pin' }, [
					E('label', { 'class': 'pb-switch-pill' + (g.enabled ? ' is-on' : '') }, [
						masterCb,
						E('span', {}, g.enabled ? _('Bridge Enabled') : _('Bridge Disabled'))
					])
				])
			]),
			E('div', { 'class': 'pb-header-bar' }, [
				E('div', { 'class': 'pb-actions' }, leftActions),
				E('div', { 'class': 'pb-actions' }, rightActions)
			])
		]));
	},

	renderConfig: function() {
		if (!this.configSlot)
			return;
		dom.content(this.configSlot, [
			this.renderPresetsAndPorts(),
			this.renderBridgeTable(),
			this.renderGlobalOptions()
		]);
	},

	renderLive: function() {
		if (this.liveTopSlot) {
			dom.content(this.liveTopSlot, [
				this.renderAlerts(),
				this.renderKpiStrip()
			]);
		}
		if (this.vlanStripEl)
			dom.content(this.vlanStripEl, this.buildVlanStripNodes());
		if (this.portStripEl)
			dom.content(this.portStripEl, this.buildPortStripNodes());
		if (this.accelCells) {
			var defUplink = this.getDefaultUplink();
			var liveById = {};
			((this.data && this.data.bridges) || []).forEach(function(b) { liveById[b.id] = b; });
			var savedById = {};
			((this.data && this.data.config && this.data.config.bridges) || []).forEach(function(b) { savedById[b.id] = b; });
			for (var i = 0; i < (this.draft.bridges || []).length; i++) {
				var b = this.draft.bridges[i];
				var td = this.accelCells[b.id];
				if (td)
					dom.content(td, this.buildAccelBadge(b, liveById, savedById, defUplink));
			}
		}
		if (this.liveSlot)
			dom.content(this.liveSlot, this.renderLiveHardware());
	},

	renderAll: function() {
		if (!this.rootEl)
			return;
		this.renderHeader();
		this.renderConfig();
		this.renderLive();
	},

	render: function(initialLoaded) {
		var self = this;
		ensureCss();
		var fromCache = !!(initialLoaded && initialLoaded.fromCache);
		var initialData = (initialLoaded && initialLoaded.data !== undefined) ? initialLoaded.data : initialLoaded;
		this.data = initialData || { config: { global: {}, bridges: [] } };
		this.draft = cloneObj(this.data.config || {
			global: {
				enabled: false,
				manage_firewall: true,
				ensure_hw_offload: true,
				disable_native_wan: true,
				allow_lan_lockout: false
			},
			bridges: []
		});
		this.dirty = false;
		this.busy = false;
		this.modalOpen = false;
		this.selectedPreset = null;
		this._disposed = false;
		this._mounted = false;
		this._timers = [];
		this._menuRoutes = null;
		this.headerSlot = E('div', {});
		this.liveTopSlot = E('div', {});
		this.configSlot = E('div', {});
		this.liveSlot = E('div', {});
		this.rootEl = E('div', {}, [
			E('div', { 'class': 'bcm-pb' }, [
				this.headerSlot,
				this.liveTopSlot,
				this.configSlot,
				this.liveSlot
			])
		]);
		this.renderAll();

		if (luciUi.menu && typeof luciUi.menu.load === 'function') {
			luciUi.menu.load().then(function(tree) {
				if (self._disposed || (self._mounted && (!self.rootEl || !self.rootEl.isConnected)))
					return;
				var prevRnr = self.canOpenRunnerUi();
				var prevMwan = self.canOpenMultiwanUi();
				self._menuRoutes = {
					rnr: hasMenuRoute(tree, 'admin/network/bcm6856_accel/runner'),
					multiwan: hasMenuRoute(tree, 'admin/network/bcm685xx_multiwan/services')
				};
				if (self._menuRoutes.rnr !== prevRnr)
					self.renderHeader();
				if (self._menuRoutes.multiwan !== prevMwan && self.data && self.data.multiwan && self.data.multiwan.enabled)
					self.renderLive();
			}).catch(function() {});
		}

		if (fromCache)
			this.refreshStatus(false);

		var stopVisible = null;
		var onPageHide = null;
		var pollFn = null;

		function cleanup() {
			if (self._disposed)
				return;
			self._disposed = true;
			if (pollFn)
				poll.remove(pollFn);
			if (stopVisible)
				stopVisible();
			if (onPageHide && typeof window !== 'undefined')
				window.removeEventListener('pagehide', onPageHide);
			if (self._timers) {
				for (var i = 0; i < self._timers.length; i++)
					window.clearTimeout(self._timers[i]);
				self._timers = [];
			}
		}

		pollFn = function() {
			if (self._disposed) {
				poll.remove(pollFn);
				return;
			}
			if (self.rootEl && self.rootEl.isConnected) {
				self._mounted = true;
			}
			else if (self._mounted) {
				cleanup();
				return;
			}
			if ((typeof document !== 'undefined' && document.hidden) || self.modalOpen || self.busy)
				return;
			return self.refreshStatus(false);
		};

		onPageHide = function() { cleanup(); };
		if (typeof window !== 'undefined') {
			window.addEventListener('pagehide', onPageHide);
			self._timers.push(window.setTimeout(function() { self._mounted = true; }, 0));
		}

		poll.add(pollFn, 5);
		stopVisible = ui.onVisible(this.rootEl, function() {
			if (self._disposed || !self.rootEl || !self.rootEl.isConnected) {
				cleanup();
				return;
			}
			if (!self.modalOpen && !self.busy)
				self.refreshStatus(false);
		});

		return this.rootEl;
	}
});
