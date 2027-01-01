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

#define OAM_SYSFS_ACTIVE_MODE	"/sys/kernel/bcm6856_pon/active_mode"

static bool oam_detect_10g_mode(struct oam_state *st)
{
	FILE *fp;
	char buf[32];

	if (!st)
		return false;
	if (st->mode_override)
		return st->is_10g_epon;

	fp = fopen(OAM_SYSFS_ACTIVE_MODE, "r");
	if (!fp)
		return st->is_10g_epon;
	if (fgets(buf, sizeof(buf), fp))
		st->is_10g_epon = (strncmp(buf, "epon-d10g", 9) == 0);
	fclose(fp);
	return st->is_10g_epon;
}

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
	st->ctc_std_offered = false;
	st->ctc_prov_mask = 0;
	st->send_any_since_ms = 0;
	st->saw_type5_auth = false;
	st->eligible_set_count = 0;
	st->auth_state = OAM_AUTH_NONE;
	st->e7_authed = false;
	st->service_ready = false;
	st->loid_challenge_since_ms = 0;
	memset(st->vlans, 0, sizeof(st->vlans));
	memset(st->mcast, 0, sizeof(st->mcast));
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

void oam_set_10g_mode(struct oam_state *st, bool is_10g)
{
	if (!st)
		return;
	st->is_10g_epon = is_10g;
	st->mode_override = true;
}

bool oam_consume_dereg_request(struct oam_state *st)
{
	if (!st || !st->dereg_requested)
		return false;
	st->dereg_requested = false;
	return true;
}

bool oam_consume_enc_key(struct oam_state *st, uint8_t *llid_idx,
			 uint8_t *key_idx, uint8_t *mode,
			 uint8_t key[16], uint8_t *key_len)
{
	if (!st || !st->churn_key_pending)
		return false;
	if (llid_idx)
		*llid_idx = st->churn_llid_idx;
	if (key_idx)
		*key_idx = st->last_churn_key_idx;
	if (mode)
		*mode = st->enc_key_mode ? st->enc_key_mode : 3u;
	if (key_len)
		*key_len = st->enc_key_len ? st->enc_key_len : 3u;
	if (key) {
		memset(key, 0, 16);
		memcpy(key, st->last_enc_key,
		       (st->enc_key_len > 0 && st->enc_key_len <= 16u) ?
		       st->enc_key_len : 3u);
	}
	st->churn_key_pending = false;
	return true;
}

bool oam_consume_churn_key(struct oam_state *st, uint8_t *llid_idx,
			   uint8_t *key_idx, uint8_t key[3])
{
	uint8_t tmp[16], m = 0, klen = 0;

	if (!oam_consume_enc_key(st, llid_idx, key_idx, &m, tmp, &klen))
		return false;
	if (key)
		memcpy(key, tmp, 3);
	memset(tmp, 0, sizeof(tmp));
	return true;
}

bool oam_consume_fec_update(struct oam_state *st, uint8_t *llid_idx,
			    bool *enable)
{
	if (!st || !st->us_fec_pending)
		return false;
	if (llid_idx)
		*llid_idx = st->us_fec_llid_idx;
	if (enable)
		*enable = st->us_fec_enabled;
	st->us_fec_pending = false;
	return true;
}

bool oam_consume_dba_update(struct oam_state *st, uint8_t *llid_idx,
			    uint8_t *qsets, uint16_t *thresh)
{
	if (!st || !st->dba_sync_pending)
		return false;
	if (llid_idx)
		*llid_idx = st->dba_llid_idx;
	if (qsets)
		*qsets = st->dba_qsets;
	if (thresh)
		*thresh = st->dba_thresh;
	st->dba_sync_pending = false;
	return true;
}

bool oam_consume_vlan_sync(struct oam_state *st)
{
	if (!st || !st->vlan_sync_pending)
		return false;
	st->vlan_sync_pending = false;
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
	/* Pack target 5-bit LLID index into OAMPDU flags[15:11] for kernel multi-LLID routing */
	if (st->encap_eth && pdu_len >= 4u && st->last_rx_llid_idx > 0u)
		tx[15] = (uint8_t)((tx[15] & 0x07u) | ((st->last_rx_llid_idx & 0x1Fu) << 3));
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
	out[6] = 0x08u; /* OAM config: Passive mode (bit 0 = 0), link events (bit 3 = 1) */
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
	static const uint8_t base_vers[] = { 0x30u, 0x21u, 0x20u, 0x13u, 0x01u };
	size_t pos = 0, i;

	if (ver_selected && st->ctc_version != 0) {
		out[pos++] = 0xFEu;
		out[pos++] = 0x07u;
		memcpy(&out[pos], st->cfg.ctc_oui, 3); pos += 3;
		out[pos++] = 0x01u; /* ext_support = 1 */
		out[pos++] = st->ctc_version;
		return pos;
	}

	/*
	 * CTC 2.1/3.0 Extended OAM Discovery version list reply:
	 * Byte 5 = ext_support (0x01), Byte 6 = 0x00 (version list indicator!),
	 * followed by (OUI3, ver) pairs in descending order + any OLT-offered 0xC1..0xC5.
	 */
	out[pos++] = 0xFEu;
	out[pos++] = 0x00u; /* placeholder for len */
	memcpy(&out[pos], st->cfg.ctc_oui, 3); pos += 3;
	out[pos++] = 0x01u; /* ext_support */
	out[pos++] = 0x00u; /* version list indicator */

	for (i = 0; i < sizeof(base_vers); i++) {
		memcpy(&out[pos], st->cfg.ctc_oui, 3); pos += 3;
		out[pos++] = base_vers[i];
	}
	/* Append provincial 0xC1..0xC5 ONLY when OLT did not offer standard CTC (0x30/0x21/...) */
	if (!st->ctc_std_offered) {
		for (i = 5; i > 0; i--) {
			if (st->ctc_prov_mask & (1u << (i - 1u))) {
				memcpy(&out[pos], st->cfg.ctc_oui, 3); pos += 3;
				out[pos++] = (uint8_t)(0xC1u + (i - 1u));
			}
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
	bool ctc_is_list = false;
	size_t pos = 4;
	uint8_t resp[256];
	size_t resp_len;

	/* If OLT dropped LOCAL_STABLE after a link bounce / deregister, reset cleanly */
	if (st->disc_state == OAM_DISC_SEND_ANY && !olt_local_stable)
		oam_reset_session(st);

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
				if (l == 7u && pdu[pos + 6u] != 0x00u) {
					/* 7-byte version selection: FE 07 <OUI> 01 <ver> */
					bool was_done = st->ctc_disc_done &&
							st->ctc_version == pdu[pos + 6u];
					st->ctc_version = pdu[pos + 6u];
					st->ctc_disc_done = true;
					ctc_ver_select = true;
					if (!was_done) {
						char msg[64];
						snprintf(msg, sizeof(msg),
							 "CTC extended OAM discovery complete (ver=0x%02x)",
							 (unsigned int)st->ctc_version);
						oam_emit_event(st, "info", "oam_ctc_disc_done", msg);
					}
				} else {
					/* OLT offered a CTC version list; clear stale CTC session if renegotiating */
					size_t p = pos + 7u;
					ctc_is_list = true;
					if (st->ctc_disc_done) {
						st->ctc_disc_done = false;
						st->ctc_version = 0;
						st->ctc_std_offered = false;
						st->ctc_prov_mask = 0;
						st->saw_type5_auth = false;
						st->eligible_set_count = 0;
						st->auth_state = OAM_AUTH_NONE;
						st->service_ready = st->cfg.force_service_ready;
						st->loid_challenge_since_ms = 0;
						memset(st->vlans, 0, sizeof(st->vlans));
						memset(st->mcast, 0, sizeof(st->mcast));
					}
					st->ctc_std_offered = false;
					while (p + 4u <= pos + l) {
						uint8_t ver = pdu[p + 3u];
						if (ver == 0x30u || ver == 0x21u ||
						    ver == 0x20u || ver == 0x13u ||
						    ver == 0x01u)
							st->ctc_std_offered = true;
						else if (ver >= 0xC1u && ver <= 0xC5u)
							st->ctc_prov_mask |= (uint8_t)(1u << (ver - 0xC1u));
						p += 4u;
					}
				}
			}
		}
		pos += l;
	}
	(void)ctc_is_list;

	/* Passive Discovery state machine */
	if (!olt_local_eval && !olt_local_stable) {
		oam_reset_session(st);
		return 0;
	}

	/*
	 * Strict passive CTC rule (OAM-05 / P0-5): NEVER inject 0xFE TLV before
	 * the OLT sends 0xFE first; doing so causes Huawei/ZTE/Cortina OLTs to
	 * abort CTC extended discovery and deregister the ONU.
	 */
	if (st->disc_state == OAM_DISC_PASSIVE_WAIT) {
		if (st->has_remote_tlv) {
			if (olt_local_stable) {
				st->disc_state = OAM_DISC_SEND_ANY;
				st->send_any_since_ms = now_ms;
				oam_emit_event(st, "info", "oam_discovery_done", "IEEE 802.3ah SEND_ANY");
			} else {
				st->disc_state = OAM_DISC_SEND_LOCAL_REMOTE_OK;
			}
			st->last_ka_ms = now_ms;
			resp_len = build_info_pdu(st, resp, saw_ctc_fe, ctc_ver_select);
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
		resp_len = build_info_pdu(st, resp, saw_ctc_fe, ctc_ver_select);
		return finalize_oam_tx(st, resp, resp_len, OAM_MIN_FRAME_LEN, tx, tx_cap);
	}

	/* Already in OAM_DISC_SEND_ANY: reply immediately on CTC 0xFE or OLT Info PDU */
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
		uint16_t auth_len = (body_len >= 3u) ? pon_get_be16(&body[1]) : 0u;
		bool has_loid = oam_loid_configured(&st->cfg);
		bool explicit_loid_req = (auth_len == 0x0101u) ||
					 (auth_len >= 1u && body_len >= 4u && body[3] == 0x01u);

		pdu[pos++] = 0x03u;
		pon_put_be16(&pdu[pos], current_oam_flags(st));
		pos += 2;
		pdu[pos++] = OAM_CODE_ORG_SPEC;
		memcpy(&pdu[pos], oui, 3); pos += 3;
		pdu[pos++] = CTC_OP_AUTH;
		pdu[pos++] = 0x02u; /* Auth Response */

		if (has_loid || explicit_loid_req) {
			/*
			 * Reply Auth_Type 0x01 (LOID + Password) with zero-filled
			 * fields on pure-MAC OLTs (e.g. Beijing Unicom Cortina) that
			 * send 3 probing 05 01 00 01 01 challenges and deregister on
			 * NAK(0x01). Only enter LOID_PENDING when LOID is configured.
			 */
			size_t min_len = (has_loid && st->cfg.huawei_compat) ?
					 OAM_HUAWEI_LOID_LEN : OAM_MIN_FRAME_LEN;
			pon_put_be16(&pdu[pos], 37u); pos += 2; /* 1 + 24 + 12 */
			pdu[pos++] = 0x01u; /* Auth type = LOID + Password (CTC 2.1/3.0 = 0x01) */
			copy_padded_field(&pdu[pos], 24, has_loid ? st->cfg.loid : "",
					  st->cfg.loid_pad_oam);
			pos += 24;
			/* 12-byte CTC password is ALWAYS left-aligned (trailing-NUL padded) */
			copy_padded_field(&pdu[pos], 12, has_loid ? st->cfg.loid_pass : "",
					  PON_PAD_TRAILING);
			pos += 12;
			if (has_loid &&
			    (st->auth_state == OAM_AUTH_NONE ||
			     st->auth_state == OAM_AUTH_LOID_PENDING)) {
				st->auth_state = OAM_AUTH_LOID_PENDING;
				if (st->loid_challenge_since_ms == 0)
					st->loid_challenge_since_ms = now_ms;
			}
			return finalize_oam_tx(st, pdu, pos, min_len, tx, tx_cap);
		} else {
			/* Unsupported Auth_Type / bare non-LOID probe -> 60B NAK [OUI 05 02 00 02 02 01] */
			pon_put_be16(&pdu[pos], 0x0002u); pos += 2;
			pdu[pos++] = 0x02u;
			pdu[pos++] = 0x01u; /* NAK / desire LOID+Pass */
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
		case 0x0007u: { /* ONU Capabilities-2 (16B: incl. batteryBackup=0) */
			uint8_t nlan = st->cfg.lan_ports ? st->cfg.lan_ports : 4u;
			pon_put_be32(&val[0], (uint32_t)st->cfg.onu_type);
			val[4] = (st->cfg.llid_count > 1u) ? 1u : 0u; /* multiLLID: 0=single, 1=multi */
			val[5] = 0u; /* protection */
			val[6] = 1u; /* num PON IF */
			val[7] = 0u; /* num slots */
			val[8] = 1u; /* num IF types */
			pon_put_be32(&val[9], 0u); /* GE type */
			pon_put_be16(&val[13], nlan);
			val[15] = 0u; /* batteryBackup = unsupported */
			append_var(out, pos, cap, branch, leaf, val, 16u);
			return;
		}
		case 0x000Au: { /* CTC 3.0 Encryption Mode (1=Triple Churning, 2=AES-128) */
			val[0] = st->aes128_mode ? 0x02u : 0x01u;
			append_var(out, pos, cap, branch, leaf, val, 1u);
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
		case 0x0061u: { /* ONU Power Saving Capabilities (2B: sleep_mode=0, early_wakeup=0) */
			val[0] = 0x00u;
			val[1] = 0x00u;
			append_var(out, pos, cap, branch, leaf, val, 2u);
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
		/* IEEE 802.3 Clause 30 standard attributes */
		if (leaf == 0x0139u) { /* aFECAbility: 2 = supported */
			pon_put_be32(val, 2u);
		} else if (leaf == 0x013Au) { /* aFECmode: 2 = enabled, 3 = disabled */
			pon_put_be32(val, st->us_fec_enabled ? 2u : 3u);
		} else {
			/* e.g. aPhyAdminState = 2 (enabled) */
			pon_put_be32(val, 2u);
		}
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
			if (leaf == 0x000Au && val && vlen >= 1u) {
				/* CTC 3.0 Encryption Mode: 2=AES-128, 1=Triple Churning */
				st->aes128_mode = (val[0] == 0x02u);
			} else if (leaf == 0x0021u) {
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
					st->vlan_sync_pending = true;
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

		/* IEEE 802.3 standard CTC SET branches 0x07 / 0x09 */
		if (branch == 0x07u || branch == 0x09u) {
			if (branch == 0x07u && leaf == 0x013Au && val && vlen >= 1u) {
				/* aFECmode: 4B BE32 (2=enable, 3=disable) or 1B (1/2=enable, 0/3=disable) */
				uint32_t fv = (vlen >= 4u) ? pon_get_be32(val) : (uint32_t)val[0];
				bool en = (fv == 2u || fv == 1u);

				st->us_fec_enabled = en;
				st->us_fec_llid_idx = st->last_rx_llid_idx;
				st->us_fec_pending = true;
				st->fec_updates++;
				oam_emit_event(st, "info", "oam_us_fec",
					       en ? "OLT enabled EPON US FEC (0x07/0x013A)"
						  : "OLT disabled EPON US FEC (0x07/0x013A)");
			}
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
		    st->auth_state != OAM_AUTH_MAC_3SET &&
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

static bool tewa_1108v(void)
{
	char name[64] = "";
	FILE *file = fopen("/tmp/sysinfo/board_name", "r");

	if (!file)
		return false;
	if (!fgets(name, sizeof(name), file))
		name[0] = 0;
	fclose(file);
	name[strcspn(name, "\r\n")] = 0;
	return strcmp(name, "tianyi,tewa-1108v") == 0;
}

static size_t handle_ctc_churning(struct oam_state *st, const uint8_t oui[3],
				  const uint8_t *body, size_t body_len,
				  uint8_t *tx, size_t tx_cap)
{
	uint8_t pdu[80];
	size_t pos = 0, i;
	bool is_aes128, is_10g_churn;
	bool ctc_request;
	uint8_t reply_code, reply_slot;

	if (body_len < 2u || (body[0] != 0x00u && body[0] != 0x02u))
		return 0;

	/*
	 * Support all three CTC 2.1/3.0 key-exchange formats:
	 *   - 1G-EPON Triple Churning (0x00 -> 0x01, 3B key)
	 *   - 10G-EPON CTC 3.0 Triple Churning in epon-d10g (0x00 -> 0x01, 9B = 3x3B key)
	 *   - CTC 3.0 / 10G-EPON AES-128 (0x02 -> 0x03 or aes128_mode / explicit 16B -> 16B key)
	 */
	/* On TEWA, the stock CTC 3.0 0x00 request carries the active slot.
	 * Use its own wire format, not the generic C7/000a attribute. Explicit
	 * AES (0x02 or 16 bytes) retains the existing processing. */
	ctc_request = st->aes128_mode && body[0] == 0x00u && body[1] <= 1u &&
		(body_len == 2u || body[2] == 0u || body[2] == 9u) &&
		st->ctc_version == 0x30u && oam_detect_10g_mode(st) && tewa_1108v();
	is_aes128 = (body[0] == 0x02u) || (!ctc_request && st->aes128_mode) ||
		    (body_len >= 3u && body[2] == 16u);
	is_10g_churn = !is_aes128 &&
		       (oam_detect_10g_mode(st) ||
			(body_len >= 3u && body[2] == 9u));
	reply_code = (body[0] == 0x02u) ? 0x03u : 0x01u;

	reply_slot = ctc_request ? (body[1] ^ 1u) : body[1];
	st->last_churn_key_idx = reply_slot & 0x01u;
	memset(st->last_enc_key, 0, sizeof(st->last_enc_key));
	if (is_aes128) {
		pon_random_bytes(st->last_enc_key, 16u);
		memcpy(st->last_churn_key, st->last_enc_key, 3u);
		st->enc_key_mode = 1u; /* IEEE/CTC 10G-EPON AES-128 */
		st->enc_key_len = 16u;
	} else if (is_10g_churn) {
		pon_random_bytes(st->last_enc_key, 9u);
		for (i = 0; i < 9u; i++) {
			if (st->last_enc_key[i] == 0)
				st->last_enc_key[i] = (uint8_t)(0xA1u + i);
		}
		memcpy(st->last_churn_key, st->last_enc_key, 3u);
		st->enc_key_mode = 3u; /* CTC 3.0 10G-EPON 9-byte Triple Churning */
		st->enc_key_len = 9u;
	} else {
		pon_random_bytes(st->last_churn_key, 3u);
		for (i = 0; i < 3u; i++) {
			if (st->last_churn_key[i] == 0)
				st->last_churn_key[i] = (uint8_t)(0xA1u + i);
		}
		memcpy(st->last_enc_key, st->last_churn_key, 3u);
		st->enc_key_mode = 3u; /* CTC 1G-EPON 3-byte Triple Churning */
		st->enc_key_len = 3u;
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
	pdu[pos++] = reply_code;
	pdu[pos++] = reply_slot;
	memcpy(&pdu[pos], st->last_enc_key, st->enc_key_len);
	pos += st->enc_key_len;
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
		st->dba_llid_idx = st->last_rx_llid_idx;
		st->dba_sync_pending = true;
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
			break;
		case CTC_OP_SET_REQ:
			*tx_len = handle_ctc_set(st, oui, body, body_len, now_ms, tx, tx_cap);
			break;
		case CTC_OP_AUTH:
			*tx_len = handle_ctc_auth(st, oui, body, body_len, now_ms, tx, tx_cap);
			break;
		case CTC_OP_CHURNING:
			*tx_len = handle_ctc_churning(st, oui, body, body_len, tx, tx_cap);
			break;
		case CTC_OP_DBA:
			*tx_len = handle_ctc_dba(st, oui, body, body_len, tx, tx_cap);
			break;
		default:
			return false;
		}
		return *tx_len > 0;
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

bool oam_selftest_10g_churning(void)
{
	static const uint8_t req_churn_0[] = {
		0x01, 0x80, 0xC2, 0x00, 0x00, 0x02,
		0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
		0x88, 0x09,
		0x03, 0x00, 0x50, 0xFE, 0x11, 0x11, 0x11, 0x09,
		0x00, 0x01
	};
	static const uint8_t req_aes128[] = {
		0x01, 0x80, 0xC2, 0x00, 0x00, 0x02,
		0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
		0x88, 0x09,
		0x03, 0x00, 0x50, 0xFE, 0x11, 0x11, 0x11, 0x09,
		0x02, 0x00
	};
	struct oam_state oam;
	uint8_t tx[128], key[16];
	uint8_t llid = 0, kidx = 0, mode = 0, klen = 0;
	size_t tx_len = 0, i;

	/* 1. 1G-EPON: 3-byte churning (0x00 -> 0x01) */
	oam_init(&oam, NULL, NULL);
	oam.disc_state = OAM_DISC_SEND_ANY;
	oam_set_10g_mode(&oam, false);
	if (!oam_process_frame(&oam, req_churn_0, sizeof(req_churn_0), 1000ULL,
			       tx, sizeof(tx), &tx_len) ||
	    tx_len < OAM_MIN_FRAME_LEN ||
	    tx[21] != CTC_OP_CHURNING || tx[22] != 0x01u || tx[23] != 0x01u ||
	    !oam_consume_enc_key(&oam, &llid, &kidx, &mode, key, &klen) ||
	    kidx != 1u || mode != 3u || klen != 3u ||
	    memcmp(&tx[24], key, 3u) != 0 ||
	    tx[27] != 0x00u || tx[28] != 0x00u || tx[32] != 0x00u)
		return false;

	/* 2. 10G-EPON (epon-d10g): 9-byte CTC 3.0 churning (0x00 -> 0x01) */
	oam_set_10g_mode(&oam, true);
	if (!oam_process_frame(&oam, req_churn_0, sizeof(req_churn_0), 2000ULL,
			       tx, sizeof(tx), &tx_len) ||
	    tx_len < OAM_MIN_FRAME_LEN ||
	    tx[21] != CTC_OP_CHURNING || tx[22] != 0x01u || tx[23] != 0x01u ||
	    !oam_consume_enc_key(&oam, &llid, &kidx, &mode, key, &klen) ||
	    kidx != 1u || mode != 3u || klen != 9u ||
	    memcmp(&tx[24], key, 9u) != 0 ||
	    tx[33] != 0x00u)
		return false;
	for (i = 0; i < 9u; i++) {
		if (key[i] == 0x00u)
			return false;
	}

	/* 3. 10G-EPON AES-128 (0x02 -> 0x03, 16-byte key) still preserved */
	if (!oam_process_frame(&oam, req_aes128, sizeof(req_aes128), 3000ULL,
			       tx, sizeof(tx), &tx_len) ||
	    tx_len < OAM_MIN_FRAME_LEN ||
	    tx[21] != CTC_OP_CHURNING || tx[22] != 0x03u || tx[23] != 0x00u ||
	    !oam_consume_enc_key(&oam, &llid, &kidx, &mode, key, &klen) ||
	    kidx != 0u || mode != 1u || klen != 16u ||
	    memcmp(&tx[24], key, 16u) != 0)
		return false;

	if (tewa_1108v()) {
		oam.ctc_version = 0x30u;
		oam.aes128_mode = true;
		for (i = 0; i < 2; i++) {
			uint8_t req[sizeof(req_churn_0)];
			memcpy(req, req_churn_0, sizeof(req));
			req[23] = (uint8_t)i;
			if (!oam_process_frame(&oam, req, sizeof(req), 4000ULL + i,
					       tx, sizeof(tx), &tx_len) || tx_len < OAM_MIN_FRAME_LEN ||
			    tx[22] != 1u || tx[23] != (i ^ 1u) ||
			    !oam_consume_enc_key(&oam, &llid, &kidx, &mode, key, &klen) ||
			    kidx != tx[23] || mode != 3u || klen != 9u ||
			    memcmp(&tx[24], key, 9u))
				return false;
		}
		if (!oam_process_frame(&oam, req_aes128, sizeof(req_aes128), 5000ULL,
				       tx, sizeof(tx), &tx_len) || tx[22] != 3u ||
		    !oam_consume_enc_key(&oam, &llid, &kidx, &mode, key, &klen) ||
		    mode != 1u || klen != 16u || memcmp(&tx[24], key, 16u))
			return false;
	}

	return true;
}
