/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * bcm6856_oam.c - IEEE 802.3ah Passive Discovery + CTC 2.1/3.0 + Huawei 0xE7
 *                 EPON OAM Protocol Engine.
 */

#define _GNU_SOURCE
#include "bcm6856_oam.h"
#include "bcm6856_pon_crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const uint8_t OAM_DST_MAC[6] = { 0x01, 0x80, 0xC2, 0x00, 0x00, 0x02 };
static const uint8_t OUI_CTC_STD[3] = { 0x11, 0x11, 0x11 };
static const uint8_t OUI_HW_PRIV1[3] = { 0x00, 0x0F, 0x3E };
static const uint8_t OUI_HW_PRIV2[3] = { 0xBC, 0x61, 0x4E };

static void oam_emit_event(struct oam_state *st, const char *level,
			   const char *ev, const char *detail)
{
	if (st && st->event_cb)
		st->event_cb(st->event_ctx, level, ev, detail);
}

static bool oam_loid_configured(const struct pon_daemon_config *cfg)
{
	return cfg->auth_mode == PON_AUTH_LOID ||
	       (cfg->auth_mode == PON_AUTH_AUTO && cfg->loid[0] != '\0');
}

static bool is_huawei_oui(const uint8_t oui[3])
{
	return memcmp(oui, OUI_HW_PRIV1, 3) == 0 ||
	       memcmp(oui, OUI_HW_PRIV2, 3) == 0;
}

static bool is_ctc_oui(const struct oam_state *st, const uint8_t oui[3])
{
	return memcmp(oui, st->cfg.ctc_oui, 3) == 0 ||
	       memcmp(oui, OUI_CTC_STD, 3) == 0;
}

/* ==================== Huawei 0xE7 Key Derivation ==================== */

void oam_huawei_e7_derive_keys(const uint8_t mac[6], uint8_t up_key[16],
			       uint8_t down_key[16])
{
	char mac_hex[13];
	uint8_t buf[24];

	snprintf(mac_hex, sizeof(mac_hex), "%02X%02X%02X%02X%02X%02X",
		 mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);

	if (up_key) {
		/* MD5("HWOLT" || MAC_HEX_UPPER || "HWONT" || 0x55 0x66) */
		memcpy(&buf[0], "HWOLT", 5);
		memcpy(&buf[5], mac_hex, 12);
		memcpy(&buf[17], "HWONT", 5);
		buf[22] = 0x55u;
		buf[23] = 0x66u;
		pon_md5(buf, sizeof(buf), up_key);
	}
	if (down_key) {
		/* MD5("HWONT" || MAC_HEX_UPPER || "HWOLT" || 0x55 0x66) */
		memcpy(&buf[0], "HWONT", 5);
		memcpy(&buf[5], mac_hex, 12);
		memcpy(&buf[17], "HWOLT", 5);
		buf[22] = 0x55u;
		buf[23] = 0x66u;
		pon_md5(buf, sizeof(buf), down_key);
	}
}

/* ==================== Lifecycle ==================== */

void oam_reset_session(struct oam_state *st)
{
	st->disc_state = OAM_DISC_PASSIVE_WAIT;
	st->has_remote_tlv = false;
	memset(st->remote_info_tlv, 0, sizeof(st->remote_info_tlv));
	st->ctc_disc_done = false;
	st->ctc_version = 0;
	st->ctc_prov_mask = 0;
	st->send_any_since_ms = 0;
	st->saw_type5_auth = false;
	st->eligible_set_count = 0;
	st->auth_state = OAM_AUTH_NONE;
	st->e7_authed = false;
	st->service_ready = false;
	st->loid_challenge_since_ms = 0;
}

void oam_init(struct oam_state *st, const struct pon_daemon_config *cfg,
	      const struct omci_optical_ddm *ddm)
{
	memset(st, 0, sizeof(*st));
	if (cfg)
		st->cfg = *cfg;
	else
		omci_config_defaults(&st->cfg);
	st->ddm = ddm;
	st->encap_eth = true;
	st->local_revision = 1;
	st->dba_qsets = 2;
	st->dba_thresh = 0x0400u;
	oam_reset_session(st);
}

void oam_apply_config(struct oam_state *st, const struct pon_daemon_config *cfg)
{
	st->cfg = *cfg;
	st->loid_challenge_since_ms = 0;
	st->loid_recovery_retries = 0;
	st->last_auth_failure[0] = '\0';
	if (st->cfg.force_service_ready && st->disc_state == OAM_DISC_SEND_ANY)
		st->service_ready = true;
}

bool oam_consume_dereg_request(struct oam_state *st)
{
	if (!st || !st->dereg_requested)
		return false;
	st->dereg_requested = false;
	return true;
}

bool oam_consume_churn_key(struct oam_state *st, uint8_t *llid_idx,
			   uint8_t *key_idx, uint8_t key[3])
{
	if (!st || !st->churn_key_pending)
		return false;
	if (llid_idx)
		*llid_idx = st->churn_llid_idx;
	if (key_idx)
		*key_idx = st->last_churn_key_idx;
	if (key)
		memcpy(key, st->last_churn_key, 3);
	st->churn_key_pending = false;
	return true;
}

/* ==================== Frame Framing & Padding ==================== */

static uint16_t current_oam_flags(const struct oam_state *st)
{
	switch (st->disc_state) {
	case OAM_DISC_SEND_LOCAL_REMOTE_OK:
		return (uint16_t)(OAM_FLAG_LOCAL_STABLE | OAM_FLAG_REMOTE_EVAL); /* 0x0030 */
	case OAM_DISC_SEND_ANY:
		return (uint16_t)(OAM_FLAG_LOCAL_STABLE | OAM_FLAG_REMOTE_STABLE); /* 0x0050 */
	case OAM_DISC_PASSIVE_WAIT:
	default:
		return OAM_FLAG_LOCAL_EVAL; /* 0x0008 */
	}
}

static size_t finalize_oam_tx(struct oam_state *st, const uint8_t *pdu, size_t pdu_len,
			      size_t min_len, uint8_t *tx, size_t tx_cap)
{
	size_t hdr_len = st->encap_eth ? 14u : 0u;
	size_t total = hdr_len + pdu_len;

	if (min_len < OAM_MIN_FRAME_LEN)
		min_len = OAM_MIN_FRAME_LEN;
	if (total < min_len)
		total = min_len;
	if (total > tx_cap)
		return 0;

	memset(tx, 0, total);
	if (st->encap_eth) {
		memcpy(&tx[0], OAM_DST_MAC, 6);
		memcpy(&tx[6], st->cfg.onu_mac, 6);
		tx[12] = 0x88u;
		tx[13] = 0x09u;
	}
	memcpy(&tx[hdr_len], pdu, pdu_len);
	st->tx_frames++;
	return total;
}

/* ==================== IEEE 802.3ah Information OAMPDU ==================== */

static size_t append_local_info_tlv(const struct oam_state *st, uint8_t *out)
{
	/* Strict identity separation: local_oui = onu_mac[0..2] != ctc_oui! */
	out[0] = 0x01u; /* Local Info TLV */
	out[1] = 0x10u; /* Length 16 */
	out[2] = 0x01u; /* OAM version 1 */
	pon_put_be16(&out[3], st->local_revision);
	out[5] = 0x00u; /* State: parser FWD, mux FWD */
	out[6] = 0x00u; /* OAM config: Passive mode (bit 0 = 0) */
	pon_put_be16(&out[7], OAM_MAX_PDU_SIZE); /* MTU 1500 */
	memcpy(&out[9], st->cfg.onu_mac, 3); /* local_oui */
	out[12] = st->cfg.onu_mac[3];
	out[13] = st->cfg.onu_mac[4];
	out[14] = st->cfg.onu_mac[5];
	out[15] = 0x00u;
	return 16u;
}

static size_t append_ctc_fe_tlv(const struct oam_state *st, uint8_t *out, bool ver_selected)
{
	static const uint8_t base_vers[] = { 0x01u, 0x13u, 0x20u, 0x21u, 0x30u };
	size_t pos = 0, i;

	if (ver_selected && st->ctc_version != 0) {
		out[pos++] = 0xFEu;
		out[pos++] = 0x07u;
		memcpy(&out[pos], st->cfg.ctc_oui, 3); pos += 3;
		out[pos++] = 0x01u; /* ext_support = 1 */
		out[pos++] = st->ctc_version;
		return pos;
	}

	/* Advertise base {0x01, 0x13, 0x20, 0x21, 0x30} + any provincial 0xC1..0xC5 */
	out[pos++] = 0xFEu;
	out[pos++] = 0x00u; /* placeholder for len */
	memcpy(&out[pos], st->cfg.ctc_oui, 3); pos += 3;
	out[pos++] = 0x01u; /* ext_support */
	out[pos++] = 0x30u; /* highest standard version */

	for (i = 0; i < sizeof(base_vers); i++) {
		memcpy(&out[pos], st->cfg.ctc_oui, 3); pos += 3;
		out[pos++] = base_vers[i];
	}
	for (i = 0; i < 5; i++) {
		if (st->ctc_prov_mask & (1u << i)) {
			memcpy(&out[pos], st->cfg.ctc_oui, 3); pos += 3;
			out[pos++] = (uint8_t)(0xC1u + i);
		}
	}
	out[1] = (uint8_t)pos;
	return pos;
}

static size_t build_info_pdu(struct oam_state *st, uint8_t *pdu, bool include_ctc_fe,
			     bool ver_selected)
{
	size_t pos = 0;

	pdu[pos++] = 0x03u; /* Slow-protocol subtype = OAM */
	pon_put_be16(&pdu[pos], current_oam_flags(st));
	pos += 2;
	pdu[pos++] = OAM_CODE_INFO;
	pos += append_local_info_tlv(st, &pdu[pos]);
	if (st->has_remote_tlv) {
		memcpy(&pdu[pos], st->remote_info_tlv, 16);
		pos += 16;
	}
	if (include_ctc_fe)
		pos += append_ctc_fe_tlv(st, &pdu[pos], ver_selected);
	pdu[pos++] = 0x00u; /* End of TLV */
	return pos;
}

static size_t handle_info_pdu(struct oam_state *st, const uint8_t *pdu, size_t pdu_len,
			      uint64_t now_ms, uint8_t *tx, size_t tx_cap)
{
	uint16_t rx_flags = pon_get_be16(&pdu[1]);
	bool olt_local_eval = (rx_flags & OAM_FLAG_LOCAL_EVAL) != 0;
	bool olt_local_stable = (rx_flags & OAM_FLAG_LOCAL_STABLE) != 0;
	bool saw_ctc_fe = false;
	bool ctc_ver_select = false;
	size_t pos = 4;
	uint8_t resp[256];
	size_t resp_len;

	/* Parse TLVs (tolerant while LOCAL_STABLE: ignore revision/vendor/missing Remote TLV) */
	while (pos + 2u <= pdu_len) {
		uint8_t t = pdu[pos];
		uint8_t l = pdu[pos + 1u];

		if (t == 0x00u || l < 2u || pos + l > pdu_len)
			break;

		if (t == 0x01u && l == 0x10u) {
			/* Cache peer's Local Info TLV as our Remote Info TLV (type 0x02) */
			memcpy(st->remote_info_tlv, &pdu[pos], 16);
			st->remote_info_tlv[0] = 0x02u;
			st->has_remote_tlv = true;
		} else if (t == 0xFEu && l >= 7u) {
			const uint8_t *oui = &pdu[pos + 2u];
			if (is_ctc_oui(st, oui) || is_huawei_oui(oui)) {
				saw_ctc_fe = true;
				if (l == 7u) {
					/* 7-byte version selection: FE 07 <OUI> 01 <ver> */
					st->ctc_version = pdu[pos + 6u];
					st->ctc_disc_done = true;
					ctc_ver_select = true;
				} else {
					/* Scan OLT advertised list for provincial 0xC1..0xC5 */
					size_t p = pos + 7u;
					while (p + 4u <= pos + l) {
						uint8_t ver = pdu[p + 3u];
						if (ver >= 0xC1u && ver <= 0xC5u)
							st->ctc_prov_mask |= (uint8_t)(1u << (ver - 0xC1u));
						p += 4u;
					}
				}
			}
		}
		pos += l;
	}

	/* Passive Discovery state machine */
	if (!olt_local_eval && !olt_local_stable) {
		oam_reset_session(st);
		return 0;
	}

	if (st->disc_state == OAM_DISC_PASSIVE_WAIT) {
		if (st->has_remote_tlv) {
			if (olt_local_stable) {
				st->disc_state = OAM_DISC_SEND_ANY;
				st->send_any_since_ms = now_ms;
			} else {
				st->disc_state = OAM_DISC_SEND_LOCAL_REMOTE_OK;
			}
			st->last_ka_ms = now_ms;
			resp_len = build_info_pdu(st, resp, true, ctc_ver_select);
			return finalize_oam_tx(st, resp, resp_len, OAM_MIN_FRAME_LEN, tx, tx_cap);
		}
		return 0;
	}

	if (st->disc_state == OAM_DISC_SEND_LOCAL_REMOTE_OK) {
		if (olt_local_stable) {
			st->disc_state = OAM_DISC_SEND_ANY;
			st->send_any_since_ms = now_ms;
			if (st->cfg.force_service_ready)
				st->service_ready = true;
			oam_emit_event(st, "info", "oam_discovery_done", "IEEE 802.3ah SEND_ANY");
		}
		st->last_ka_ms = now_ms;
		resp_len = build_info_pdu(st, resp, saw_ctc_fe || !st->ctc_disc_done, ctc_ver_select);
		return finalize_oam_tx(st, resp, resp_len, OAM_MIN_FRAME_LEN, tx, tx_cap);
	}

	/* Already in OAM_DISC_SEND_ANY: stay tolerant, only answer immediately on CTC 0xFE */
	if (saw_ctc_fe) {
		st->last_ka_ms = now_ms;
		resp_len = build_info_pdu(st, resp, true, ctc_ver_select);
		return finalize_oam_tx(st, resp, resp_len, OAM_MIN_FRAME_LEN, tx, tx_cap);
	}
	return 0;
}

/* ==================== CTC 0x05 Authentication ==================== */

static void copy_padded_field(uint8_t *dst, size_t cap, const char *src, enum pon_loid_pad pad)
{
	size_t n = src ? strlen(src) : 0;

	memset(dst, 0, cap);
	if (n == 0)
		return;
	if (n > cap)
		n = cap;
	if (pad == PON_PAD_LEADING)
		memcpy(dst + (cap - n), src, n);
	else
		memcpy(dst, src, n);
}

static size_t handle_ctc_auth(struct oam_state *st, const uint8_t oui[3],
			      const uint8_t *body, size_t body_len,
			      uint64_t now_ms, uint8_t *tx, size_t tx_cap)
{
	uint8_t auth_code;
	uint8_t pdu[128];
	size_t pos = 0;

	if (body_len < 1u)
		return 0;

	st->saw_type5_auth = true;
	auth_code = body[0];

	/* Revoke quiet MAC fallback if late 05 01 or 05 04 arrives */
	if ((auth_code == 0x01u || auth_code == 0x04u) &&
	    st->auth_state == OAM_AUTH_MAC_QUIET) {
		st->auth_state = OAM_AUTH_NONE;
		st->service_ready = st->cfg.force_service_ready;
	}

	if (auth_code == 0x01u) {
		/* Auth Request (accept relaxed len >= 1B and malformed 0x0101) */
		pdu[pos++] = 0x03u;
		pon_put_be16(&pdu[pos], current_oam_flags(st));
		pos += 2;
		pdu[pos++] = OAM_CODE_ORG_SPEC;
		memcpy(&pdu[pos], oui, 3); pos += 3;
		pdu[pos++] = CTC_OP_AUTH;
		pdu[pos++] = 0x02u; /* Auth Response */

		if (oam_loid_configured(&st->cfg)) {
			size_t min_len = st->cfg.huawei_compat ? OAM_HUAWEI_LOID_LEN : OAM_MIN_FRAME_LEN;
			pon_put_be16(&pdu[pos], 37u); pos += 2; /* 1 + 24 + 12 */
			pdu[pos++] = 0x02u; /* Auth type = LOID */
			copy_padded_field(&pdu[pos], 24, st->cfg.loid, st->cfg.loid_pad_oam);
			pos += 24;
			copy_padded_field(&pdu[pos], 12, st->cfg.loid_pass, st->cfg.loid_pad_oam);
			pos += 12;
			if (st->auth_state == OAM_AUTH_NONE ||
			    st->auth_state == OAM_AUTH_LOID_PENDING) {
				st->auth_state = OAM_AUTH_LOID_PENDING;
				if (st->loid_challenge_since_ms == 0)
					st->loid_challenge_since_ms = now_ms;
			}
			return finalize_oam_tx(st, pdu, pos, min_len, tx, tx_cap);
		} else {
			/* Non-LOID / empty LOID: send 60B padded NAK [OUI 05 02 00 02 02 01] */
			pon_put_be16(&pdu[pos], 0x0002u); pos += 2;
			pdu[pos++] = 0x02u;
			pdu[pos++] = 0x01u; /* NAK / desire MAC */
			return finalize_oam_tx(st, pdu, pos, OAM_MIN_FRAME_LEN, tx, tx_cap);
		}
	} else if (auth_code == 0x03u) {
		/* Auth Success */
		st->auth_state = OAM_AUTH_LOID_OK;
		st->loid_challenge_since_ms = 0;
		st->loid_recovery_retries = 0;
		st->last_auth_failure[0] = '\0';
		st->service_ready = true;
		oam_emit_event(st, "info", "oam_auth_ok", "CTC LOID authentication succeeded");
		return 0;
	} else if (auth_code == 0x04u) {
		/* Auth Failure -> sticky last_auth_failure */
		uint8_t reason = (body_len >= 4u) ? body[3] : 0u;
		const char *rstr = (reason == 1u) ? "loid_not_exist" :
				   (reason == 2u) ? "password_wrong" :
				   (reason == 3u) ? "loid_conflict" : "auth_rejected";
		st->auth_state = OAM_AUTH_FAILED;
		st->loid_challenge_since_ms = 0;
		st->loid_recovery_retries = 0;
		st->service_ready = st->cfg.force_service_ready;
		snprintf(st->last_auth_failure, sizeof(st->last_auth_failure), "oam_%s", rstr);
		oam_emit_event(st, "warn", "oam_auth_fail", st->last_auth_failure);
		return 0;
	}
	return 0;
}

/* ==================== CTC 0xC7 & Huawei 0xE7 Variable Handlers ==================== */

static struct oam_port_vlan *find_or_alloc_vlan(struct oam_state *st, uint32_t obj_inst,
						bool create)
{
	size_t i;
	struct oam_port_vlan *free_slot = NULL;

	for (i = 0; i < OAM_MAX_VLAN_PORTS; i++) {
		if (st->vlans[i].used && st->vlans[i].obj_inst == obj_inst)
			return &st->vlans[i];
		if (!st->vlans[i].used && !free_slot)
			free_slot = &st->vlans[i];
	}
	if (create && free_slot) {
		memset(free_slot, 0, sizeof(*free_slot));
		free_slot->used = true;
		free_slot->obj_inst = obj_inst;
		return free_slot;
	}
	return NULL;
}

static struct oam_mcast_cfg *find_or_alloc_mcast(struct oam_state *st, uint32_t obj_inst,
						 bool create)
{
	size_t i;
	struct oam_mcast_cfg *free_slot = NULL;

	for (i = 0; i < OAM_MAX_VLAN_PORTS; i++) {
		if (st->mcast[i].used && st->mcast[i].obj_inst == obj_inst)
			return &st->mcast[i];
		if (!st->mcast[i].used && !free_slot)
			free_slot = &st->mcast[i];
	}
	if (create && free_slot) {
		memset(free_slot, 0, sizeof(*free_slot));
		free_slot->used = true;
		free_slot->obj_inst = obj_inst;
		free_slot->group_max = 16;
		return free_slot;
	}
	return NULL;
}

static void append_var(uint8_t *out, size_t *pos, size_t cap,
		       uint8_t branch, uint16_t leaf,
		       const uint8_t *val, uint8_t width)
{
	size_t need = 4u + ((width < 0x80u) ? (size_t)width : 0u);

	if (*pos + need > cap)
		return;
	out[(*pos)++] = branch;
	pon_put_be16(&out[*pos], leaf);
	*pos += 2;
	out[(*pos)++] = width;
	if (width < 0x80u && width > 0 && val) {
		memcpy(&out[*pos], val, width);
		*pos += width;
	}
}

static uint8_t build_c7_0001_sn(const struct oam_state *st, uint8_t out[64])
{
	enum pon_oam_sn_fmt fmt = st->cfg.oam_sn_format;
	uint8_t sn8[8];
	char eff_vendor[5];

	if (fmt == PON_OAM_SN_AUTO)
		fmt = st->cfg.huawei_compat ? PON_OAM_SN_HUAWEI54 : PON_OAM_SN_CTC54;

	omci_encode_serial(st->cfg.vendor_id, st->cfg.serial_number, sn8);
	omci_effective_vendor(&st->cfg, eff_vendor);
	memset(out, 0, 64);

	if (fmt == PON_OAM_SN_SHORT8) {
		memcpy(out, sn8, 8);
		return 8u;
	}

	if (fmt == PON_OAM_SN_HUAWEI54) {
		/* Huawei 54B layout: SN(8) || MAC(6) || 00*2 || HW(6) || 00*3 || SW(13) || 00*2 || region(14) */
		size_t hwlen = strlen(st->cfg.hwver);
		size_t swlen = strlen(st->cfg.swver);
		size_t modlen = strlen(st->cfg.oam_model);
		memcpy(&out[0], sn8, 8);
		memcpy(&out[8], st->cfg.onu_mac, 6);
		/* bytes 14..15 = 0x00, 0x00 */
		memcpy(&out[16], st->cfg.hwver, hwlen < 6 ? hwlen : 6);
		/* bytes 22..24 = 0x00*3 */
		memcpy(&out[25], st->cfg.swver, swlen < 13 ? swlen : 13);
		/* bytes 38..39 = 0x00*2 */
		memcpy(&out[40], st->cfg.oam_model, modlen < 14 ? modlen : 14);
		return 54u;
	}

	/* Standard CTC: 38B for <0x30 (excluding 0xC4/0xC5), 54B for >=0x30 & 0xC4/0xC5 */
	{
		size_t modlen = strlen(st->cfg.oam_model);
		size_t hwlen = strlen(st->cfg.hwver);
		size_t swlen = strlen(st->cfg.swver);
		bool is54 = (st->ctc_version == 0 ||
			     (st->ctc_version >= 0x30u && st->ctc_version < 0xC0u) ||
			     st->ctc_version == 0xC4u || st->ctc_version == 0xC5u);
		memcpy(&out[0], eff_vendor, 4);
		memcpy(&out[4], st->cfg.oam_model, modlen < 4 ? modlen : 4);
		memcpy(&out[8], st->cfg.onu_mac, 6);
		memcpy(&out[14], st->cfg.hwver, hwlen < 8 ? hwlen : 8);
		memcpy(&out[22], st->cfg.swver, swlen < 16 ? swlen : 16);
		if (is54) {
			memcpy(&out[38], st->cfg.oam_model, modlen < 16 ? modlen : 16);
			return 54u;
		}
		return 38u;
	}
}

static uint8_t read_eth_link_up(uint32_t obj_inst)
{
	uint32_t port = obj_inst & 0xFFFFu;
	char path[64], buf[8];
	FILE *fp;

	if (port == 0 || port > 8)
		port = 1;
	snprintf(path, sizeof(path), "/sys/class/net/eth%u/carrier",
		 (unsigned int)(port - 1u));
	fp = fopen(path, "r");
	if (!fp)
		return 0x00u;
	if (fgets(buf, sizeof(buf), fp) && buf[0] == '1') {
		fclose(fp);
		return 0x01u;
	}
	fclose(fp);
	return 0x00u;
}

static void handle_get_leaf(struct oam_state *st, uint32_t obj_inst,
			    uint8_t branch, uint16_t leaf,
			    uint8_t *out, size_t *pos, size_t cap)
{
	uint8_t val[64];

	memset(val, 0, sizeof(val));

	if (branch == 0xC7u) {
		switch (leaf) {
		case 0x0001u: { /* ONU-SN */
			uint8_t n = build_c7_0001_sn(st, val);
			append_var(out, pos, cap, branch, leaf, val, n);
			return;
		}
		case 0x0002u: { /* Firmware Version */
			if (st->cfg.huawei_compat) {
				val[0] = 0x00u;
				val[1] = 0x01u;
				append_var(out, pos, cap, branch, leaf, val, 2u);
			} else {
				size_t n = strlen(st->cfg.swver);
				if (n > 16u) n = 16u;
				memcpy(val, st->cfg.swver, n);
				append_var(out, pos, cap, branch, leaf, val, (uint8_t)n);
			}
			return;
		}
		case 0x0003u: { /* Chipset ID (8B) */
			val[0] = 0x00u; val[1] = 0x10u; /* Broadcom */
			val[2] = 0x68u; val[3] = 0x56u; /* BCM6856 */
			val[4] = 0xB1u;
			val[5] = 0x26u; val[6] = 0x12u; val[7] = 0x25u;
			append_var(out, pos, cap, branch, leaf, val, 8u);
			return;
		}
		case 0x0004u: { /* ONU Capabilities-1 (26B) */
			uint8_t nlan = st->cfg.lan_ports ? st->cfg.lan_ports : 4u;
			if (nlan > 8u) nlan = 8u;
			val[0] = 0x01u; /* GE supported */
			val[1] = nlan;
			val[9] = (uint8_t)((1u << nlan) - 1u);
			val[21] = 8u; val[22] = 8u;
			val[23] = 8u; val[24] = 8u;
			append_var(out, pos, cap, branch, leaf, val, 26u);
			return;
		}
		case 0x0005u: { /* ONU Auth Info / Optical Diag (10B, NEVER 0x87!) */
			if (st->cfg.has_oam_auth_info) {
				append_var(out, pos, cap, branch, leaf,
					   st->cfg.oam_auth_info, 10u);
				return;
			}
			int32_t temp_mc = (st->ddm && st->ddm->valid) ? st->ddm->temp_mc : 40000;
			uint32_t vcc_uv = (st->ddm && st->ddm->valid) ? st->ddm->vcc_uv : 3300000u;
			uint32_t bias_ua = (st->ddm && st->ddm->valid) ? st->ddm->tx_bias_ua : 10000u;
			uint16_t tx_0p1uw = (st->ddm && st->ddm->valid) ? st->ddm->tx_power_0p1uw : 0x2710u;
			uint16_t rx_0p1uw = (st->ddm && st->ddm->valid) ? st->ddm->rx_power_0p1uw : 0x0064u;
			uint16_t temp_256 = (uint16_t)(int16_t)((temp_mc * 256) / 1000);
			uint16_t vcc_100uv = (uint16_t)(vcc_uv / 100u);
			uint16_t bias_2ua = (uint16_t)(bias_ua / 2u);
			pon_put_be16(&val[0], temp_256);
			pon_put_be16(&val[2], vcc_100uv);
			pon_put_be16(&val[4], bias_2ua);
			pon_put_be16(&val[6], tx_0p1uw);
			pon_put_be16(&val[8], rx_0p1uw);
			append_var(out, pos, cap, branch, leaf, val, 10u);
			return;
		}
		case 0x0006u: { /* ServiceSLA */
			val[0] = 0x01u;
			val[1] = 0x01u;
			append_var(out, pos, cap, branch, leaf, val, 8u);
			return;
		}
		case 0x0007u: { /* ONU Capabilities-2 (15B) */
			uint8_t nlan = st->cfg.lan_ports ? st->cfg.lan_ports : 4u;
			pon_put_be32(&val[0], (uint32_t)st->cfg.onu_type);
			val[4] = st->cfg.llid_count ? st->cfg.llid_count : 1u;
			val[5] = 0u; /* protection */
			val[6] = 1u; /* num PON IF */
			val[7] = 0u; /* num slots */
			val[8] = 1u; /* num IF types */
			pon_put_be32(&val[9], 0u); /* GE type */
			pon_put_be16(&val[13], nlan);
			append_var(out, pos, cap, branch, leaf, val, 15u);
			return;
		}
		case 0x000Cu: { /* ONU Capabilities-3: {0x01, 0x00, llid_count >= 1} */
			val[0] = 0x01u;
			val[1] = 0x00u;
			val[2] = st->cfg.llid_count >= 1u ? st->cfg.llid_count : 1u;
			append_var(out, pos, cap, branch, leaf, val, 3u);
			return;
		}
		case 0x0011u: /* EthLinkState */
			val[0] = read_eth_link_up(obj_inst);
			append_var(out, pos, cap, branch, leaf, val, 1u);
			return;
		case 0x0012u:
		case 0x0013u:
		case 0x0014u:
		case 0x0015u:
		case 0x0016u:
		case 0x0017u:
		case 0x0018u:
		case 0x0019u:
			val[0] = 0x00u;
			append_var(out, pos, cap, branch, leaf, val, 1u);
			return;
		case 0x0021u: { /* Multi-instance Port VLAN GET */
			struct oam_port_vlan *v = find_or_alloc_vlan(st, obj_inst, false);
			if (v && v->raw_len > 0)
				append_var(out, pos, cap, branch, leaf, v->raw, v->raw_len);
			else
				append_var(out, pos, cap, branch, leaf, val, 1u); /* transparent */
			return;
		}
		case 0x0031u:
		case 0x0032u:
		case 0x0033u:
			append_var(out, pos, cap, branch, leaf, val, 1u);
			return;
		case 0x0041u: { /* Multicast VLAN */
			struct oam_mcast_cfg *m = find_or_alloc_mcast(st, obj_inst, false);
			if (m && m->vlan_len > 0)
				append_var(out, pos, cap, branch, leaf, m->vlan_raw, m->vlan_len);
			else
				append_var(out, pos, cap, branch, leaf, val, 1u);
			return;
		}
		case 0x0042u: { /* Multicast Tag Stripe */
			struct oam_mcast_cfg *m = find_or_alloc_mcast(st, obj_inst, false);
			val[0] = m ? m->tag_stripe : 0u;
			append_var(out, pos, cap, branch, leaf, val, 1u);
			return;
		}
		case 0x0043u: { /* Multicast Switch */
			struct oam_mcast_cfg *m = find_or_alloc_mcast(st, obj_inst, false);
			val[0] = m ? m->mc_switch : 0u;
			append_var(out, pos, cap, branch, leaf, val, 1u);
			return;
		}
		case 0x0044u: /* Multicast Control */
			append_var(out, pos, cap, branch, leaf, val, 2u);
			return;
		case 0x0045u: { /* GroupNumMax */
			struct oam_mcast_cfg *m = find_or_alloc_mcast(st, obj_inst, false);
			val[0] = m ? m->group_max : 16u;
			append_var(out, pos, cap, branch, leaf, val, 1u);
			return;
		}
		default:
			append_var(out, pos, cap, branch, leaf, NULL, 0x86u);
			return;
		}
	}

	if (branch == 0xE7u) {
		uint8_t up_key[16];
		switch (leaf) {
		case 0x0041u: { /* 48B AES-128-ECB(up_key, challenge) */
			uint8_t ct[48];
			oam_huawei_e7_derive_keys(st->cfg.onu_mac, up_key, NULL);
			pon_aes128_ecb_encrypt(up_key, st->e7_challenge, ct, 48u);
			append_var(out, pos, cap, branch, leaf, ct, 48u);
			return;
		}
		case 0x0042u: { /* 16B AES-128-CMAC(up_key, challenge) */
			uint8_t mac[16];
			size_t clen = st->e7_challenge_len ? st->e7_challenge_len : 48u;
			oam_huawei_e7_derive_keys(st->cfg.onu_mac, up_key, NULL);
			pon_aes128_cmac(up_key, st->e7_challenge, clen, mac);
			append_var(out, pos, cap, branch, leaf, mac, 16u);
			return;
		}
		case 0x0001u:
		case 0x0009u:
		case 0x0013u:
		case 0x0014u:
			val[3] = 0x01u;
			append_var(out, pos, cap, branch, leaf, val, 4u);
			return;
		case 0x0044u:
			val[0] = 0x01u;
			append_var(out, pos, cap, branch, leaf, val, 1u);
			return;
		case 0x004Du:
		case 0x0050u:
			val[0] = 0x00u;
			val[1] = 0x01u;
			append_var(out, pos, cap, branch, leaf, val, 2u);
			return;
		default:
			val[0] = 0x00u;
			append_var(out, pos, cap, branch, leaf, val, 1u);
			return;
		}
	}

	if (branch == 0x07u) {
		/* IEEE 802.3 standard attributes (e.g. aPhyAdminState = 2 enabled) */
		pon_put_be32(val, 2u);
		append_var(out, pos, cap, branch, leaf, val, 4u);
		return;
	}

	append_var(out, pos, cap, branch, leaf, NULL, 0x86u);
}

static size_t handle_ctc_get(struct oam_state *st, const uint8_t oui[3],
			     const uint8_t *body, size_t body_len,
			     uint8_t *tx, size_t tx_cap)
{
	uint8_t pdu[OAM_MAX_PDU_SIZE];
	size_t out_pos = 0, in_pos = 0;
	uint32_t obj_inst = 0x0001u;

	pdu[out_pos++] = 0x03u;
	pon_put_be16(&pdu[out_pos], current_oam_flags(st));
	out_pos += 2;
	pdu[out_pos++] = OAM_CODE_ORG_SPEC;
	memcpy(&pdu[out_pos], oui, 3); out_pos += 3;
	pdu[out_pos++] = CTC_OP_GET_RESP;

	while (in_pos < body_len) {
		uint8_t branch = body[in_pos];
		uint16_t leaf;

		if (branch == 0x00u)
			break;
		if (in_pos + 3u > body_len)
			break;
		leaf = pon_get_be16(&body[in_pos + 1u]);

		/* Object instance selectors 0x36 (5B) and 0x37 (8B) */
		if (branch == 0x36u) {
			if (in_pos + 5u > body_len)
				break;
			obj_inst = body[in_pos + 4u];
			append_var(pdu, &out_pos, sizeof(pdu) - 1u,
				   0x36u, leaf, &body[in_pos + 4u], 1u);
			in_pos += 5u;
			continue;
		}
		if (branch == 0x37u) {
			if (in_pos + 8u > body_len)
				break;
			/* Accept BOTH 0x0100xxxx and ZTEG 0x0000xxxx with width 0x04 */
			obj_inst = pon_get_be32(&body[in_pos + 4u]) & 0xFFFFu;
			if (obj_inst == 0)
				obj_inst = 1u;
			append_var(pdu, &out_pos, sizeof(pdu) - 1u,
				   0x37u, leaf, &body[in_pos + 4u], 4u);
			in_pos += 8u;
			continue;
		}

		in_pos += 3u;
		handle_get_leaf(st, obj_inst, branch, leaf, pdu, &out_pos, sizeof(pdu) - 1u);
	}

	pdu[out_pos++] = 0x00u;
	return finalize_oam_tx(st, pdu, out_pos, OAM_MIN_FRAME_LEN, tx, tx_cap);
}

static size_t handle_ctc_set(struct oam_state *st, const uint8_t oui[3],
			     const uint8_t *body, size_t body_len,
			     uint64_t now_ms, uint8_t *tx, size_t tx_cap)
{
	uint8_t pdu[OAM_MAX_PDU_SIZE];
	size_t out_pos = 0, in_pos = 0;
	uint32_t obj_inst = 0x0001u;
	bool saw_eligible_set = false;

	pdu[out_pos++] = 0x03u;
	pon_put_be16(&pdu[out_pos], current_oam_flags(st));
	out_pos += 2;
	pdu[out_pos++] = OAM_CODE_ORG_SPEC;
	memcpy(&pdu[out_pos], oui, 3); out_pos += 3;
	pdu[out_pos++] = CTC_OP_SET_RESP;

	while (in_pos < body_len) {
		uint8_t branch = body[in_pos];
		uint16_t leaf;
		uint8_t width;
		const uint8_t *val;
		size_t vlen;

		if (branch == 0x00u)
			break;
		if (in_pos + 4u > body_len)
			break;
		leaf = pon_get_be16(&body[in_pos + 1u]);
		width = body[in_pos + 3u];
		in_pos += 4u;

		/* Special handling for truncated Huawei Hybrid SET probe (e7 00 06 02 at end) */
		if (width >= 0x80u) {
			vlen = 0;
			val = NULL;
		} else if (in_pos + width <= body_len) {
			vlen = width;
			val = &body[in_pos];
			in_pos += width;
		} else if (branch == 0xE7u && leaf == 0x0006u) {
			vlen = body_len - in_pos;
			val = (vlen > 0) ? &body[in_pos] : NULL;
			in_pos = body_len;
		} else {
			break;
		}

		/* Object selectors 0x36 / 0x37: NEVER counted as eligible SET! */
		if (branch == 0x36u) {
			if (val && vlen >= 1u)
				obj_inst = val[0];
			append_var(pdu, &out_pos, sizeof(pdu) - 1u, 0x36u, leaf, val, width);
			continue;
		}
		if (branch == 0x37u) {
			if (val && vlen >= 4u) {
				obj_inst = pon_get_be32(val) & 0xFFFFu;
				if (obj_inst == 0)
					obj_inst = 1u;
			}
			append_var(pdu, &out_pos, sizeof(pdu) - 1u, 0x37u, leaf, val, width);
			continue;
		}

		/* Branch 0xC9 Action (ResetONU): cooldown-protected, EXCLUDED from 3-SET auth! */
		if (branch == 0xC9u) {
			if (leaf == 0x0001u) {
				uint8_t recent = 0, i;
				for (i = 0; i < 3; i++) {
					if (st->reset_ts_ms[i] != 0 &&
					    now_ms - st->reset_ts_ms[i] < 600000ULL)
						recent++;
				}
				if (recent < 3) {
					st->reset_ts_ms[st->reset_events % 3u] = now_ms;
					st->reset_events++;
					st->reset_dereg_at_ms = now_ms + 100ULL;
					oam_emit_event(st, "warn", "oam_reset_onu",
						       "OLT sent CTC 0xC9/0x0001 ResetONU (scheduling 100ms soft re-registration)");
				} else {
					oam_emit_event(st, "warn", "oam_reset_rate_limited",
						       "CTC ResetONU cooldown active");
				}
			}
			/* Benign/unimplemented 0xC9 CTC actions -> fake 0x80 SETOK */
			append_var(pdu, &out_pos, sizeof(pdu) - 1u, branch, leaf, NULL, 0x80u);
			continue;
		}

		/* Eligible branches for 3-SET MAC auth: {0x07, 0x09, 0xC7} */
		if (branch == 0x07u || branch == 0x09u || branch == 0xC7u)
			saw_eligible_set = true;

		if (branch == 0xC7u) {
			if (leaf == 0x0021u) {
				if (!val || vlen < 1u) {
					append_var(pdu, &out_pos, sizeof(pdu) - 1u,
						   branch, leaf, NULL, 0x86u);
					continue;
				}
				/* Multi-instance Port VLAN SET (32-slot map!) */
				struct oam_port_vlan *v = find_or_alloc_vlan(st, obj_inst, true);
				if (v) {
					size_t cp = vlen > sizeof(v->raw) ? sizeof(v->raw) : vlen;
					v->mode = val[0];
					v->raw_len = (uint8_t)cp;
					memcpy(v->raw, val, cp);
					if (v->mode == 1u && vlen >= 5u)
						v->pvid = (uint16_t)(pon_get_be32(&val[1]) & 0x0FFFu);
					else if (v->mode == 2u && vlen >= 5u)
						v->pvid = (uint16_t)(pon_get_be32(&val[1]) & 0x0FFFu);
					else if (v->mode == 0u)
						v->pvid = 0;
				}
			} else if (leaf == 0x0041u && val && vlen >= 1u) {
				struct oam_mcast_cfg *m = find_or_alloc_mcast(st, obj_inst, true);
				if (m) {
					size_t cp = vlen > sizeof(m->vlan_raw) ? sizeof(m->vlan_raw) : vlen;
					m->vlan_len = (uint8_t)cp;
					memcpy(m->vlan_raw, val, cp);
				}
			} else if (leaf == 0x0042u && val && vlen >= 1u) {
				struct oam_mcast_cfg *m = find_or_alloc_mcast(st, obj_inst, true);
				if (m) m->tag_stripe = val[0];
			} else if (leaf == 0x0043u && val && vlen >= 1u) {
				struct oam_mcast_cfg *m = find_or_alloc_mcast(st, obj_inst, true);
				if (m) m->mc_switch = val[0];
			} else if (leaf == 0x0045u && val && vlen >= 1u) {
				struct oam_mcast_cfg *m = find_or_alloc_mcast(st, obj_inst, true);
				if (m) m->group_max = val[0];
			}
			/* All known & benign unimplemented CTC 0xC7 leaves -> fake 0x80 SETOK */
			append_var(pdu, &out_pos, sizeof(pdu) - 1u, branch, leaf, NULL, 0x80u);
			continue;
		}

		if (branch == 0xE7u) {
			if (leaf == 0x0040u && val && vlen > 0) {
				size_t cp = vlen > 48u ? 48u : vlen;
				memset(st->e7_challenge, 0, sizeof(st->e7_challenge));
				memcpy(st->e7_challenge, val, cp);
				st->e7_challenge_len = (uint8_t)cp;
			} else if (leaf == 0x0043u && val && vlen >= 1u) {
				st->e7_verdict = val[0];
				if (val[0] == 0x00u || val[0] == 0x01u) {
					st->e7_authed = true;
					st->auth_state = OAM_AUTH_HUAWEI_E7_OK;
					st->loid_challenge_since_ms = 0;
					st->loid_recovery_retries = 0;
					st->last_auth_failure[0] = '\0';
					st->service_ready = true;
					oam_emit_event(st, "info", "oam_e7_auth_ok",
						       "Huawei 0xE7 dynamic auth passed");
				} else {
					st->e7_authed = false;
					st->auth_state = OAM_AUTH_FAILED;
					snprintf(st->last_auth_failure,
						 sizeof(st->last_auth_failure),
						 "oam_e7_verdict_0x%02x",
						 (unsigned int)val[0]);
				}
			}
			append_var(pdu, &out_pos, sizeof(pdu) - 1u, branch, leaf, NULL, 0x80u);
			continue;
		}

		/* IEEE 802.3 standard CTC SET branches 0x07 / 0x09 -> fake 0x80 SETOK */
		if (branch == 0x07u || branch == 0x09u) {
			append_var(pdu, &out_pos, sizeof(pdu) - 1u, branch, leaf, NULL, 0x80u);
			continue;
		}

		/* Unknown non-CTC/non-Huawei branch -> 0x87 unsupported */
		append_var(pdu, &out_pos, sizeof(pdu) - 1u, branch, leaf, NULL, 0x87u);
	}

	/* Mode 2: Probing-challenge MAC OLT -> mac_3set after 3 eligible SETs */
	if (saw_eligible_set) {
		st->eligible_set_count++;
		if (st->eligible_set_count >= 3u &&
		    st->auth_state != OAM_AUTH_LOID_OK &&
		    st->auth_state != OAM_AUTH_HUAWEI_E7_OK &&
		    st->auth_state != OAM_AUTH_FAILED) {
			st->auth_state = OAM_AUTH_MAC_3SET;
			st->last_auth_failure[0] = '\0';
			st->service_ready = true;
			oam_emit_event(st, "info", "oam_auth_mac_3set",
				       "EPON MAC auth completed via 3 eligible CTC SETs");
		}
	}

	pdu[out_pos++] = 0x00u;
	return finalize_oam_tx(st, pdu, out_pos, OAM_MIN_FRAME_LEN, tx, tx_cap);
}

/* ==================== CTC 0x09 Churning & 0x0A DBA ==================== */

static size_t handle_ctc_churning(struct oam_state *st, const uint8_t oui[3],
				  const uint8_t *body, size_t body_len,
				  uint8_t *tx, size_t tx_cap)
{
	uint8_t pdu[64];
	size_t pos = 0, i;

	if (body_len < 2u || body[0] != 0x00u)
		return 0;

	st->last_churn_key_idx = body[1];
	pon_random_bytes(st->last_churn_key, 3);
	for (i = 0; i < 3; i++) {
		if (st->last_churn_key[i] == 0)
			st->last_churn_key[i] = (uint8_t)(0xA1u + i);
	}
	st->churn_llid_idx = st->last_rx_llid_idx;
	st->churn_key_pending = true;
	st->churning_count++;

	pdu[pos++] = 0x03u;
	pon_put_be16(&pdu[pos], current_oam_flags(st));
	pos += 2;
	pdu[pos++] = OAM_CODE_ORG_SPEC;
	memcpy(&pdu[pos], oui, 3); pos += 3;
	pdu[pos++] = CTC_OP_CHURNING;
	pdu[pos++] = 0x01u; /* New Churning Key Reply */
	pdu[pos++] = st->last_churn_key_idx;
	memcpy(&pdu[pos], st->last_churn_key, 3); pos += 3;
	return finalize_oam_tx(st, pdu, pos, OAM_MIN_FRAME_LEN, tx, tx_cap);
}

static size_t handle_ctc_dba(struct oam_state *st, const uint8_t oui[3],
			     const uint8_t *body, size_t body_len,
			     uint8_t *tx, size_t tx_cap)
{
	uint8_t pdu[128];
	size_t pos = 0;

	if (body_len < 1u)
		return 0;

	pdu[pos++] = 0x03u;
	pon_put_be16(&pdu[pos], current_oam_flags(st));
	pos += 2;
	pdu[pos++] = OAM_CODE_ORG_SPEC;
	memcpy(&pdu[pos], oui, 3); pos += 3;
	pdu[pos++] = CTC_OP_DBA;

	if (body[0] == 0x00u) {
		/* GET DBA -> 0x01 response */
		pdu[pos++] = 0x01u;
		pdu[pos++] = st->dba_qsets ? st->dba_qsets : 2u;
		pdu[pos++] = 0x01u; /* qset0 report bitmap */
		pon_put_be16(&pdu[pos], st->dba_thresh);
		pos += 2;
		return finalize_oam_tx(st, pdu, pos, OAM_MIN_FRAME_LEN, tx, tx_cap);
	}

	if (body[0] == 0x02u) {
		/* SET DBA -> 0x03 ACK=0x01 */
		if (body_len >= 2u && body[1] > 0)
			st->dba_qsets = body[1];
		if (body_len >= 5u)
			st->dba_thresh = pon_get_be16(&body[3]);
		st->dba_updates++;
		pdu[pos++] = 0x03u;
		pdu[pos++] = 0x01u; /* ACK */
		if (body_len > 1u) {
			size_t cp = body_len - 1u;
			if (cp > sizeof(pdu) - pos)
				cp = sizeof(pdu) - pos;
			memcpy(&pdu[pos], &body[1], cp);
			pos += cp;
		}
		return finalize_oam_tx(st, pdu, pos, OAM_MIN_FRAME_LEN, tx, tx_cap);
	}
	return 0;
}

/* ==================== Main OAM Frame & Tick Entry Points ==================== */

bool oam_process_frame(struct oam_state *st, const uint8_t *rx, size_t rx_len,
		       uint64_t now_ms, uint8_t *tx, size_t tx_cap, size_t *tx_len)
{
	const uint8_t *pdu;
	size_t pdu_len;
	uint8_t code;

	if (!st || !rx || !tx || !tx_len)
		return false;
	*tx_len = 0;

	/* Auto-detect full Ethernet OAM frame vs raw Slow-Protocol OAMPDU */
	if (rx_len >= 18u && rx[12] == 0x88u && rx[13] == 0x09u && rx[14] == 0x03u &&
	    !(rx[0] == 0x03u && (rx[3] == OAM_CODE_INFO || rx[3] == OAM_CODE_ORG_SPEC))) {
		st->encap_eth = true;
		memcpy(st->peer_mac, &rx[6], 6);
		pdu = rx + 14;
		pdu_len = rx_len - 14u;
	} else if (rx_len >= 4u && rx[0] == 0x03u) {
		st->encap_eth = false;
		pdu = rx;
		pdu_len = rx_len;
	} else {
		return false;
	}

	st->rx_frames++;
	st->last_rx_ms = now_ms;
	/* Kernel oam_ring_push() stamps llid_idx into OAMPDU flags[15:11] (pdu[1] bits [7:3]) */
	st->last_rx_llid_idx = (uint8_t)((pdu[1] >> 3) & 0x1Fu);
	code = pdu[3];

	if (code == OAM_CODE_INFO) {
		*tx_len = handle_info_pdu(st, pdu, pdu_len, now_ms, tx, tx_cap);
		return *tx_len > 0;
	}

	if (code == OAM_CODE_ORG_SPEC && pdu_len >= 8u) {
		const uint8_t *oui = &pdu[4];
		uint8_t ext_op = pdu[7];
		const uint8_t *body = &pdu[8];
		size_t body_len = pdu_len - 8u;

		if (!is_ctc_oui(st, oui) && !is_huawei_oui(oui))
			return false;

		switch (ext_op) {
		case CTC_OP_GET_REQ:
			*tx_len = handle_ctc_get(st, oui, body, body_len, tx, tx_cap);
			return *tx_len > 0;
		case CTC_OP_SET_REQ:
			*tx_len = handle_ctc_set(st, oui, body, body_len, now_ms, tx, tx_cap);
			return *tx_len > 0;
		case CTC_OP_AUTH:
			*tx_len = handle_ctc_auth(st, oui, body, body_len, now_ms, tx, tx_cap);
			return *tx_len > 0;
		case CTC_OP_CHURNING:
			*tx_len = handle_ctc_churning(st, oui, body, body_len, tx, tx_cap);
			return *tx_len > 0;
		case CTC_OP_DBA:
			*tx_len = handle_ctc_dba(st, oui, body, body_len, tx, tx_cap);
			return *tx_len > 0;
		default:
			return false;
		}
	}

	return false;
}

bool oam_tick(struct oam_state *st, uint64_t now_ms,
	      uint8_t *tx, size_t tx_cap, size_t *tx_len)
{
	if (!st || !tx || !tx_len)
		return false;
	*tx_len = 0;

	/* Delayed soft re-registration triggered by CTC 0xC9/0x0001 ResetONU */
	if (st->reset_dereg_at_ms != 0 && now_ms >= st->reset_dereg_at_ms) {
		st->reset_dereg_at_ms = 0;
		st->dereg_requested = true;
	}

	if (st->disc_state == OAM_DISC_PASSIVE_WAIT)
		return false;

	/* 5s lost_link_timer resets OAM session */
	if (st->last_rx_ms != 0 && now_ms - st->last_rx_ms >= OAM_LOST_LINK_MS) {
		oam_emit_event(st, "warn", "oam_lost_link", "5s lost_link_timer expired");
		oam_reset_session(st);
		return false;
	}

	/* Bounded LOID-stall recovery (10s -> 30s, max 2 retries) strictly in LOID CHALLENGE state */
	if (oam_loid_configured(&st->cfg) &&
	    st->disc_state == OAM_DISC_SEND_ANY &&
	    st->ctc_disc_done &&
	    st->auth_state == OAM_AUTH_LOID_PENDING &&
	    !st->service_ready &&
	    st->loid_challenge_since_ms != 0 &&
	    st->loid_recovery_retries < OAM_LOID_STALL_MAX_RETRY) {
		uint64_t wait_ms = (st->loid_recovery_retries == 0) ?
				   OAM_LOID_STALL_FIRST_MS : OAM_LOID_STALL_SECOND_MS;
		if (now_ms >= st->loid_challenge_since_ms &&
		    (now_ms - st->loid_challenge_since_ms) >= wait_ms) {
			st->loid_recovery_retries++;
			st->loid_recovery_triggers++;
			st->loid_challenge_since_ms = 0;
			st->dereg_requested = true;
			oam_emit_event(st, "warn", "oam_loid_stall_recover",
				       st->loid_recovery_retries == 1 ?
				       "LOID challenge stalled 10s; requesting EPON soft deregister (retry 1/2)" :
				       "LOID challenge stalled 30s; requesting EPON soft deregister (retry 2/2)");
		}
	}

	/* Mode 3: Quiet pure-MAC OLT 5s settled SEND_ANY fallback */
	if (st->disc_state == OAM_DISC_SEND_ANY &&
	    st->auth_state == OAM_AUTH_NONE &&
	    !oam_loid_configured(&st->cfg) &&
	    !st->saw_type5_auth &&
	    st->send_any_since_ms != 0 &&
	    now_ms - st->send_any_since_ms >= OAM_MAC_QUIET_MS) {
		st->auth_state = OAM_AUTH_MAC_QUIET;
		st->last_auth_failure[0] = '\0';
		st->service_ready = true;
		oam_emit_event(st, "info", "oam_auth_mac_quiet",
			       "Quiet pure-MAC EPON auth completed after 5s settled SEND_ANY");
	}

	/* Periodic 1s keepalive (always includes cached 16B Remote Info TLV) */
	if (now_ms - st->last_ka_ms >= OAM_KEEPALIVE_MS) {
		uint8_t pdu[128];
		size_t plen = build_info_pdu(st, pdu, false, false);
		st->last_ka_ms = now_ms;
		*tx_len = finalize_oam_tx(st, pdu, plen, OAM_MIN_FRAME_LEN, tx, tx_cap);
		return *tx_len > 0;
	}

	return false;
}

/* ==================== Status Helpers & Dump ==================== */

const char *oam_disc_state_name(enum oam_disc_state s)
{
	switch (s) {
	case OAM_DISC_PASSIVE_WAIT:         return "passive_wait";
	case OAM_DISC_SEND_LOCAL_REMOTE_OK: return "send_local_remote_ok";
	case OAM_DISC_SEND_ANY:             return "send_any";
	default:                            return "unknown";
	}
}

const char *oam_auth_state_name(enum oam_auth_state s)
{
	switch (s) {
	case OAM_AUTH_NONE:         return "idle";
	case OAM_AUTH_LOID_PENDING: return "loid_pending";
	case OAM_AUTH_LOID_OK:      return "authenticated";
	case OAM_AUTH_MAC_3SET:     return "authenticated";
	case OAM_AUTH_MAC_QUIET:    return "authenticated";
	case OAM_AUTH_HUAWEI_E7_OK: return "authenticated";
	case OAM_AUTH_FAILED:       return "failed";
	default:                    return "idle";
	}
}

const char *oam_auth_method_name(enum oam_auth_state s)
{
	switch (s) {
	case OAM_AUTH_LOID_OK:      return "loid";
	case OAM_AUTH_MAC_3SET:     return "mac_3set";
	case OAM_AUTH_MAC_QUIET:    return "mac_quiet";
	case OAM_AUTH_HUAWEI_E7_OK: return "huawei_e7";
	case OAM_AUTH_LOID_PENDING: return "loid_pending";
	case OAM_AUTH_FAILED:       return "failed";
	default:                    return "none";
	}
}

uint16_t oam_active_vlan_count(const struct oam_state *st)
{
	uint16_t cnt = 0;
	size_t i;

	for (i = 0; i < OAM_MAX_VLAN_PORTS; i++) {
		if (st->vlans[i].used)
			cnt++;
	}
	return cnt;
}

void oam_dump_json(const struct oam_state *st, FILE *fp)
{
	size_t i;
	bool first = true;

	fprintf(fp,
		"{\n"
		"    \"discovery_state\": \"%s\",\n"
		"    \"ctc_version\": \"0x%02x\",\n"
		"    \"auth_state\": \"%s\",\n"
		"    \"auth_method\": \"%s\",\n"
		"    \"eligible_sets\": %u,\n"
		"    \"churning_keys\": %u,\n"
		"    \"dba_updates\": %u,\n"
		"    \"e7_authed\": %s,\n"
		"    \"loid_recovery_triggers\": %u,\n"
		"    \"service_ready\": %s,\n"
		"    \"last_auth_failure\": \"%s\",\n"
		"    \"rx_frames\": %llu,\n"
		"    \"tx_frames\": %llu,\n"
		"    \"port_vlans\": [",
		oam_disc_state_name(st->disc_state),
		(unsigned int)st->ctc_version,
		oam_auth_state_name(st->auth_state),
		oam_auth_method_name(st->auth_state),
		(unsigned int)st->eligible_set_count,
		(unsigned int)st->churning_count,
		(unsigned int)st->dba_updates,
		st->e7_authed ? "true" : "false",
		(unsigned int)st->loid_recovery_triggers,
		st->service_ready ? "true" : "false",
		st->last_auth_failure,
		(unsigned long long)st->rx_frames,
		(unsigned long long)st->tx_frames);

	for (i = 0; i < OAM_MAX_VLAN_PORTS; i++) {
		if (!st->vlans[i].used)
			continue;
		fprintf(fp, "%s{\"port\":%u,\"mode\":%u,\"pvid\":%u}",
			first ? "" : ",",
			(unsigned int)st->vlans[i].obj_inst,
			(unsigned int)st->vlans[i].mode,
			(unsigned int)st->vlans[i].pvid);
		first = false;
	}
	fprintf(fp, "]\n  }");
}
