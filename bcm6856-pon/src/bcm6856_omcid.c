/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * bcm6856_omcid.c - Pure-source ITU-T G.988 (Baseline 0x0A + Extended 0x0B)
 *                   OMCI & IEEE 802.3ah / CTC 2.1/3.0 / Huawei 0xE7 EPON OAM
 *                   Daemon for Broadcom BCM68560_B1 (Tianyi TEWA-1108V).
 *
 * Features:
 *   - Factory NVMEM inheritance (/sys/kernel/bcm6856_pon/factory_identity)
 *   - Full UCI config loading + clean SIGHUP reset-and-reload
 *   - SIGUSR2 atomic redacted MIB + OAM JSON dump (mode 0600)
 *   - Dual-device poll() loop (/dev/bcm6856_omci + /dev/bcm6856_oam) with
 *     1s reopen backoff and safe POLLERR/ENETDOWN handling
 *   - Atomic runtime status JSON (/var/run/bcm6856-pon-omci.json)
 *   - Built-in --selftest verifying Crypto, OMCI 0x0A/0x0B, ME 332, Datapath,
 *     EPON CTC/Huawei OAM, and kernel loopback devices.
 */

#define _GNU_SOURCE
#include "bcm6856_oam.h"
#include "bcm6856_omci.h"
#include "bcm6856_pon_crypto.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define DEFAULT_OMCI_DEV	"/dev/bcm6856_omci"
#define DEFAULT_OAM_DEV		"/dev/bcm6856_oam"
#define DEFAULT_STATUS_JSON	"/var/run/bcm6856-pon-omci.json"
#define DEFAULT_MIB_DUMP_JSON	"/var/run/bcm6856-pon-mib-dump.json"
#define DEFAULT_EVENT_LOG	"/var/run/bcm6856-pon-events.log"
#define EVENT_LOG_LOCK_PATH	"/var/lock/bcm6856-pon-events.lock"
#define UCI_PON_CONFIG_PATH	"/etc/config/pon"
#define SYSFS_FACTORY_ID_PATH	"/sys/kernel/bcm6856_pon/factory_identity"
#define SYSFS_OMCI_LOOPBACK	"/sys/kernel/bcm6856_pon/omci_loopback"
#define SYSFS_OAM_LOOPBACK	"/sys/kernel/bcm6856_pon/oam_loopback"
#define SYSFS_SERVICE_READY	"/sys/kernel/bcm6856_pon/service_ready"
#define SYSFS_DATAPATH_CTL	"/sys/kernel/bcm6856_pon/datapath_ctl"
#define SYSFS_PON_ENABLED	"/sys/kernel/bcm6856_pon/enabled"
#define SYSFS_EPON_DEREGISTER	"/sys/kernel/bcm6856_pon/epon_deregister"
#define MAX_EVENT_LOG_BYTES	32768
#define STATUS_DEBOUNCE_MS	250ULL

struct daemon_ctx {
	struct omci_state omci;
	struct oam_state oam;
	const char *omci_dev_path;
	const char *oam_dev_path;
	const char *status_path;
	const char *mib_dump_path;
	const char *event_log_path;
	const char *uci_path;
	bool omci_ready;
	bool oam_ready;
};

static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_reload = 0;
static volatile sig_atomic_t g_dump = 0;

static void handle_signal(int sig)
{
	if (sig == SIGHUP)
		g_reload = 1;
	else if (sig == SIGUSR2)
		g_dump = 1;
	else
		g_stop = 1;
}

static uint64_t wall_time_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_REALTIME, &ts);
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static uint64_t mono_time_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void copy_str_safe(char *dst, size_t cap, const char *src)
{
	if (!dst || cap == 0 || !src)
		return;
	snprintf(dst, cap, "%s", src);
}

static void json_write_escaped(FILE *fp, const char *s)
{
	const unsigned char *p = (const unsigned char *)(s ? s : "");

	fputc('"', fp);
	for (; *p; p++) {
		switch (*p) {
		case '"':  fputs("\\\"", fp); break;
		case '\\': fputs("\\\\", fp); break;
		case '\b': fputs("\\b", fp);  break;
		case '\f': fputs("\\f", fp);  break;
		case '\n': fputs("\\n", fp);  break;
		case '\r': fputs("\\r", fp);  break;
		case '\t': fputs("\\t", fp);  break;
		default:
			if (*p < 0x20u)
				fprintf(fp, "\\u%04x", (unsigned int)*p);
			else
				fputc((int)*p, fp);
			break;
		}
	}
	fputc('"', fp);
}

static void log_event_cb(void *ctx, const char *level,
			 const char *event, const char *detail)
{
	const struct daemon_ctx *d = (const struct daemon_ctx *)ctx;
	struct stat sb;
	FILE *fp;
	int lock_fd;

	if (!d || !d->event_log_path || !d->event_log_path[0])
		return;

	(void)mkdir("/var/lock", 0755);
	lock_fd = open(EVENT_LOG_LOCK_PATH, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
	if (lock_fd >= 0)
		(void)flock(lock_fd, LOCK_EX);

	if (stat(d->event_log_path, &sb) == 0 && sb.st_size > MAX_EVENT_LOG_BYTES) {
		if (truncate(d->event_log_path, 0) < 0)
			goto out_unlock;
	}
	fp = fopen(d->event_log_path, "a");
	if (!fp)
		goto out_unlock;
	fprintf(fp, "{\"ts_ms\":%llu,\"level\":",
		(unsigned long long)wall_time_ms());
	json_write_escaped(fp, level ? level : "info");
	fputs(",\"source\":\"omcid\",\"event\":", fp);
	json_write_escaped(fp, event ? event : "event");
	fputs(",\"detail\":", fp);
	json_write_escaped(fp, detail ? detail : "");
	fputs("}\n", fp);
	fclose(fp);

out_unlock:
	if (lock_fd >= 0) {
		(void)flock(lock_fd, LOCK_UN);
		close(lock_fd);
	}
}

static bool parse_mac_str(const char *s, uint8_t out[6])
{
	unsigned int b[6];
	int i;

	if (!s || !s[0])
		return false;
	if (sscanf(s, "%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) == 6 ||
	    sscanf(s, "%x-%x-%x-%x-%x-%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) == 6) {
		for (i = 0; i < 6; i++) {
			if (b[i] > 0xFFu)
				return false;
			out[i] = (uint8_t)b[i];
		}
		return (out[0] | out[1] | out[2] | out[3] | out[4] | out[5]) != 0;
	}
	if (strlen(s) == 12 && pon_decode_hex(s, out, 6))
		return (out[0] | out[1] | out[2] | out[3] | out[4] | out[5]) != 0;
	return false;
}

static bool parse_oui_str(const char *s, uint8_t out[3])
{
	unsigned int b[3];

	if (!s || !s[0])
		return false;
	if (sscanf(s, "%x:%x:%x", &b[0], &b[1], &b[2]) == 3 ||
	    sscanf(s, "%x-%x-%x", &b[0], &b[1], &b[2]) == 3) {
		if (b[0] <= 0xFFu && b[1] <= 0xFFu && b[2] <= 0xFFu) {
			out[0] = (uint8_t)b[0];
			out[1] = (uint8_t)b[1];
			out[2] = (uint8_t)b[2];
			return true;
		}
	}
	return pon_decode_hex(s, out, 3);
}

static bool parse_omcc_version(const char *s, uint8_t *out)
{
	char *end = NULL;
	unsigned long v;

	if (!s || !s[0] || !out)
		return false;
	v = strtoul(s, &end, 0);
	if (!end || *end != '\0') {
		/* Fallback: allow bare 2-char hex such as "a0" or "b4" */
		end = NULL;
		v = strtoul(s, &end, 16);
		if (!end || *end != '\0')
			return false;
	}
	if (v < 0x80u || v > 0xB4u)
		return false;
	*out = (uint8_t)v;
	return true;
}

static bool parse_bool_val(const char *s)
{
	return strcmp(s, "1") == 0 || strcasecmp(s, "true") == 0 ||
	       strcasecmp(s, "yes") == 0 || strcasecmp(s, "on") == 0;
}

static void trim_quotes(char *s)
{
	size_t len = strlen(s);

	while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r' ||
			   s[len - 1] == ' ' || s[len - 1] == '\t'))
		s[--len] = '\0';
	if (len >= 2 && ((s[0] == '\'' && s[len - 1] == '\'') ||
			 (s[0] == '"' && s[len - 1] == '"'))) {
		memmove(s, s + 1, len - 2);
		s[len - 2] = '\0';
	}
}

/* ==================== Factory NVMEM & UCI Config Loading ==================== */

static void load_factory_identity(struct pon_daemon_config *cfg)
{
	FILE *fp;
	char line[128];

	fp = fopen(SYSFS_FACTORY_ID_PATH, "r");
	if (fp) {
		while (fgets(line, sizeof(line), fp)) {
			char *eq = strchr(line, '=');
			char *val;
			if (!eq)
				continue;
			*eq = '\0';
			val = eq + 1;
			trim_quotes(val);
			if (!val[0])
				continue;
			if (strcmp(line, "gpon_sn") == 0) {
				copy_str_safe(cfg->serial_number, sizeof(cfg->serial_number), val);
			} else if (strcmp(line, "epon_mac") == 0) {
				if (parse_mac_str(val, cfg->onu_mac))
					cfg->has_onu_mac = true;
			}
		}
		fclose(fp);
	}

	/* Fallback router MAC from netdev if factory epon_mac absent */
	if (!cfg->has_onu_mac) {
		static const char *const mac_paths[] = {
			"/sys/class/net/br-lan/address",
			"/sys/class/net/eth0/address"
		};
		size_t i;
		for (i = 0; i < 2; i++) {
			fp = fopen(mac_paths[i], "r");
			if (!fp)
				continue;
			if (fgets(line, sizeof(line), fp)) {
				trim_quotes(line);
				if (parse_mac_str(line, cfg->onu_mac)) {
					cfg->has_onu_mac = true;
					fclose(fp);
					break;
				}
			}
			fclose(fp);
		}
	}
}

static void load_uci_config(struct pon_daemon_config *cfg, const char *uci_path)
{
	FILE *fp;
	char line[256];
	bool in_pon = false;

	if (!uci_path)
		return;
	fp = fopen(uci_path, "r");
	if (!fp)
		return;

	while (fgets(line, sizeof(line), fp)) {
		char *p = line;
		char key[64], val[128];

		while (*p == ' ' || *p == '\t')
			p++;
		if (strncmp(p, "config ", 7) == 0) {
			char stype[64] = { 0 }, sname[64] = { 0 };
			int ntok = sscanf(p + 7, "%63s %63s", stype, sname);
			if (ntok >= 1) {
				trim_quotes(stype);
				if (ntok >= 2)
					trim_quotes(sname);
				in_pon = (strcmp(stype, "pon") == 0) &&
					 (ntok < 2 || strcmp(sname, "pon") == 0);
			} else {
				in_pon = false;
			}
			continue;
		}
		if (!in_pon || strncmp(p, "option ", 7) != 0)
			continue;
		p += 7;
		if (sscanf(p, "%63s %127[^\n]", key, val) != 2)
			continue;
		trim_quotes(val);
		if (!val[0])
			continue;

		if (strcmp(key, "vendor_id") == 0) {
			copy_str_safe(cfg->vendor_id, sizeof(cfg->vendor_id), val);
			cfg->vendor_id_explicit = true;
		} else if (strcmp(key, "serial_number") == 0) {
			copy_str_safe(cfg->serial_number, sizeof(cfg->serial_number), val);
		} else if (strcmp(key, "onu_mac") == 0 || strcmp(key, "epon_mac") == 0) {
			if (parse_mac_str(val, cfg->onu_mac))
				cfg->has_onu_mac = true;
		} else if (strcmp(key, "equipment_id") == 0) {
			copy_str_safe(cfg->equipment_id, sizeof(cfg->equipment_id), val);
		} else if (strcmp(key, "oam_model") == 0) {
			copy_str_safe(cfg->oam_model, sizeof(cfg->oam_model), val);
		} else if (strcmp(key, "hardware_version") == 0) {
			copy_str_safe(cfg->hwver, sizeof(cfg->hwver), val);
		} else if (strcmp(key, "software_version") == 0) {
			copy_str_safe(cfg->swver, sizeof(cfg->swver), val);
		} else if (strcmp(key, "software_version_1") == 0) {
			copy_str_safe(cfg->swver_1, sizeof(cfg->swver_1), val);
		} else if (strcmp(key, "loid") == 0) {
			copy_str_safe(cfg->loid, sizeof(cfg->loid), val);
		} else if (strcmp(key, "loid_password") == 0) {
			copy_str_safe(cfg->loid_pass, sizeof(cfg->loid_pass), val);
		} else if (strcmp(key, "operator_id") == 0) {
			copy_str_safe(cfg->operator_id, sizeof(cfg->operator_id), val);
		} else if (strcmp(key, "omci_psk") == 0) {
			copy_str_safe(cfg->omci_psk_str, sizeof(cfg->omci_psk_str), val);
		} else if (strcmp(key, "omcc_version") == 0) {
			uint8_t omcc = 0;
			if (parse_omcc_version(val, &omcc))
				cfg->omcc_version = omcc;
		} else if (strcmp(key, "omci_extended") == 0) {
			cfg->omci_extended = parse_bool_val(val);
		} else if (strcmp(key, "oam_auth_info") == 0) {
			size_t vlen = strlen(val);
			memset(cfg->oam_auth_info, 0, sizeof(cfg->oam_auth_info));
			if (vlen == 20u && pon_decode_hex(val, cfg->oam_auth_info, 10u)) {
				cfg->has_oam_auth_info = true;
			} else if (vlen > 0) {
				size_t cp = vlen > 10u ? 10u : vlen;
				memcpy(cfg->oam_auth_info, val, cp);
				cfg->has_oam_auth_info = true;
			}
		} else if (strcmp(key, "vendor_product_code") == 0) {
			cfg->vendor_product_code = (uint16_t)strtoul(val, NULL, 0);
		} else if (strcmp(key, "veip_entity_id") == 0) {
			unsigned long v = strtoul(val, NULL, 0);
			if (v > 0 && v <= 0xFFFFu)
				cfg->veip_entity_id = (uint16_t)v;
		} else if (strcmp(key, "disable_enhanced_security") == 0) {
			cfg->disable_enhanced_security = parse_bool_val(val);
		} else if (strcmp(key, "auth_mode") == 0) {
			if (strcasecmp(val, "loid") == 0) cfg->auth_mode = PON_AUTH_LOID;
			else if (strcasecmp(val, "sn") == 0) cfg->auth_mode = PON_AUTH_SN;
			else if (strcasecmp(val, "password") == 0) cfg->auth_mode = PON_AUTH_PASSWORD;
			else if (strcasecmp(val, "mac") == 0) cfg->auth_mode = PON_AUTH_MAC;
			else cfg->auth_mode = PON_AUTH_AUTO;
		} else if (strcmp(key, "carrier") == 0) {
			if (strcasecmp(val, "ctc") == 0) cfg->carrier = PON_CARRIER_CTC;
			else if (strcasecmp(val, "cuc") == 0) cfg->carrier = PON_CARRIER_CUC;
			else if (strcasecmp(val, "cmcc") == 0) cfg->carrier = PON_CARRIER_CMCC;
			else cfg->carrier = PON_CARRIER_AUTO;
		} else if (strcmp(key, "onu_type") == 0) {
			if (strcasecmp(val, "sfu") == 0 || strcmp(val, "0") == 0)
				cfg->onu_type = PON_ONU_SFU;
			else if (strcasecmp(val, "sbu") == 0 || strcmp(val, "2") == 0)
				cfg->onu_type = PON_ONU_SBU;
			else
				cfg->onu_type = PON_ONU_HGU;
		} else if (strcmp(key, "loid_pad_omci") == 0) {
			cfg->loid_pad_omci = (strcasecmp(val, "leading") == 0) ?
					     PON_PAD_LEADING : PON_PAD_TRAILING;
		} else if (strcmp(key, "loid_pad_oam") == 0) {
			cfg->loid_pad_oam = (strcasecmp(val, "trailing") == 0) ?
					    PON_PAD_TRAILING : PON_PAD_LEADING;
		} else if (strcmp(key, "zero_psk_mode") == 0) {
			if (strcasecmp(val, "sn_repeat") == 0) cfg->zero_psk_mode = PON_ZPSK_SN_REPEAT;
			else if (strcasecmp(val, "cmac_zero") == 0) cfg->zero_psk_mode = PON_ZPSK_CMAC_ZERO;
			else cfg->zero_psk_mode = PON_ZPSK_ZERO16;
		} else if (strcmp(key, "huawei_compat") == 0) {
			cfg->huawei_compat = parse_bool_val(val);
		} else if (strcmp(key, "oam_sn_format") == 0 || strcmp(key, "epon_sn_format") == 0) {
			if (strcasecmp(val, "short8") == 0) cfg->oam_sn_format = PON_OAM_SN_SHORT8;
			else if (strcasecmp(val, "ctc54") == 0) cfg->oam_sn_format = PON_OAM_SN_CTC54;
			else if (strcasecmp(val, "huawei54") == 0) cfg->oam_sn_format = PON_OAM_SN_HUAWEI54;
			else cfg->oam_sn_format = PON_OAM_SN_AUTO;
		} else if (strcmp(key, "ctc_oui") == 0 || strcmp(key, "oam_oui") == 0) {
			(void)parse_oui_str(val, cfg->ctc_oui);
		} else if (strcmp(key, "llid_count") == 0) {
			unsigned long v = strtoul(val, NULL, 0);
			if (v >= 1u && v <= 32u)
				cfg->llid_count = (uint8_t)v;
		} else if (strcmp(key, "lan_ports") == 0) {
			unsigned long v = strtoul(val, NULL, 0);
			if (v >= 1u && v <= 8u)
				cfg->lan_ports = (uint8_t)v;
		} else if (strcmp(key, "force_service_ready") == 0) {
			cfg->force_service_ready = parse_bool_val(val);
		}
	}
	fclose(fp);
	omci_parse_psk(cfg);
}

static void reload_full_config(struct pon_daemon_config *cfg, const char *uci_path)
{
	omci_config_defaults(cfg);
	load_factory_identity(cfg);
	load_uci_config(cfg, uci_path);
}

/* ==================== Atomic Status JSON & Redacted MIB Dump ==================== */

static bool write_sysfs_str(const char *path, const char *val)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	ssize_t n;

	if (fd < 0)
		return false;
	n = write(fd, val, strlen(val));
	close(fd);
	return n == (ssize_t)strlen(val);
}

static void write_status_json(const struct daemon_ctx *d, bool running)
{
	char tmp[256];
	int fd;
	FILE *fp;
	const struct omci_state *st = &d->omci;
	const struct oam_state *oam = &d->oam;
	bool svc_ready = st->dp.service_ready || oam->service_ready || st->cfg.force_service_ready;
	const char *last_fail = st->last_auth_failure[0] ? st->last_auth_failure :
				oam->last_auth_failure;
	uint16_t i;

	if (!d->status_path || !d->status_path[0])
		return;
	snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", d->status_path, (long)getpid());
	fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	if (fd < 0)
		return;
	fp = fdopen(fd, "w");
	if (!fp) {
		close(fd);
		unlink(tmp);
		return;
	}

	fprintf(fp,
		"{\n"
		"  \"running\": %s,\n"
		"  \"ready\": %s,\n"
		"  \"device\": ",
		running ? "true" : "false",
		(running && (d->omci_ready || d->oam_ready)) ? "true" : "false");
	json_write_escaped(fp, d->omci_dev_path ? d->omci_dev_path : DEFAULT_OMCI_DEV);
	fprintf(fp,
		",\n"
		"  \"mib_data_sync\": %u,\n"
		"  \"rx_frames\": %llu,\n"
		"  \"tx_frames\": %llu,\n"
		"  \"extended_rx_frames\": %llu,\n"
		"  \"extended_tx_frames\": %llu,\n"
		"  \"async_tx_frames\": %llu,\n"
		"  \"retransmit_hits\": %llu,\n"
		"  \"crc_errors\": %llu,\n"
		"  \"me_count\": %u,\n"
		"  \"loid_auth_state\": ",
		(unsigned int)st->mib_data_sync,
		(unsigned long long)st->rx_frames,
		(unsigned long long)st->tx_frames,
		(unsigned long long)st->ext_rx_frames,
		(unsigned long long)st->ext_tx_frames,
		(unsigned long long)st->async_tx_frames,
		(unsigned long long)st->retx_hits,
		(unsigned long long)st->crc_errors,
		(unsigned int)st->me_count);
	json_write_escaped(fp, omci_loid_state_name(st->loid_auth_code));
	fputs(",\n  \"last_auth_failure\": ", fp);
	json_write_escaped(fp, last_fail);
	fprintf(fp,
		",\n"
		"  \"gem_count\": %u,\n"
		"  \"alloc_count\": %u,\n"
		"  \"last_msg_type\": ",
		(unsigned int)st->gem_count,
		(unsigned int)st->alloc_count);
	json_write_escaped(fp, omci_mt_name(st->last_mt));
	fputs(",\n  \"framing\": ", fp);
	json_write_escaped(fp, (st->active_framing == OMCI_DEV_EXTENDED) ? "extended" : "baseline");
	fputs(",\n  \"omci_framing\": ", fp);
	json_write_escaped(fp, (st->active_framing == OMCI_DEV_EXTENDED) ? "extended_0x0b" : "baseline_0x0a");
	fprintf(fp,
		",\n"
		"  \"extended_supported\": %s,\n"
		"  \"ext_vlan_rules\": %u,\n"
		"  \"omcc_version\": \"0x%02x\",\n"
		"  \"olt_vendor\": ",
		st->cfg.omci_extended ? "true" : "false",
		(unsigned int)omci_ext_vlan_rule_count(st),
		(unsigned int)st->cfg.omcc_version);
	json_write_escaped(fp, st->olt_vendor);
	fprintf(fp,
		",\n"
		"  \"veip_entity_id\": \"0x%04x\",\n"
		"  \"service_ready\": %s,\n"
		"  \"pid\": %ld,\n",
		(unsigned int)st->cfg.veip_entity_id,
		svc_ready ? "true" : "false",
		(long)getpid());

	fprintf(fp,
		"  \"enhanced_security\": {\n"
		"    \"enabled\": %s,\n"
		"    \"state\": ",
		st->cfg.disable_enhanced_security ? "false" : "true");
	json_write_escaped(fp,
		st->cfg.disable_enhanced_security ? "disabled" :
			(st->me332.authenticated ? "authenticated" :
			 (st->me332.auth_status == 4u ? "failed" :
			  (st->me332.step1_done ? "step1" : "idle"))));
	fprintf(fp, ",\n    \"auth_status\": %u,\n    \"algo\": ",
		(unsigned int)st->me332.auth_status);
	json_write_escaped(fp, omci_me332_algo_name(st->me332.selected_algo));
	fputs(",\n    \"algorithm\": ", fp);
	json_write_escaped(fp, omci_me332_algo_name(st->me332.selected_algo));
	fputs(",\n    \"psk_source\": ", fp);
	json_write_escaped(fp,
		st->cfg.has_omci_psk ? "uci" :
			(st->cfg.zero_psk_mode == PON_ZPSK_SN_REPEAT ? "sn_repeat" :
			 (st->cfg.zero_psk_mode == PON_ZPSK_CMAC_ZERO ? "cmac_zero" : "zero16")));
	fprintf(fp,
		",\n"
		"    \"authenticated\": %s,\n"
		"    \"msk_ready\": %s,\n"
		"    \"ploam_ik_installed\": %s,\n"
		"    \"kek_installed\": %s,\n"
		"    \"broadcast_keys\": %u\n"
		"  },\n",
		st->me332.authenticated ? "true" : "false",
		st->me332.msk_ready ? "true" : "false",
		st->me332.ploam_ik_installed ? "true" : "false",
		st->me332.kek_installed ? "true" : "false",
		(unsigned int)omci_me332_bcast_key_count(st));

	fprintf(fp, "  \"mcast_vlans\": [");
	for (i = 0; i < st->dp.mcast_vlan_count; i++)
		fprintf(fp, "%s%u", i ? "," : "", (unsigned int)st->dp.mcast_vlans[i]);
	fprintf(fp, "],\n");

	fprintf(fp,
		"  \"datapath\": {\n"
		"    \"path_count\": %u,\n"
		"    \"tcont_count\": %u,\n"
		"    \"service_ready\": %s,\n"
		"    \"tconts\": [",
		(unsigned int)st->dp.path_count,
		(unsigned int)st->dp.tcont_count,
		st->dp.service_ready ? "true" : "false");
	for (i = 0; i < st->dp.tcont_count; i++)
		fprintf(fp, "%s%u", i ? "," : "", (unsigned int)st->dp.tcont_alloc_ids[i]);
	fprintf(fp, "],\n    \"vlans\": [");
	for (i = 0; i < st->dp.vlan_count; i++)
		fprintf(fp, "%s%u", i ? "," : "", (unsigned int)st->dp.vlans[i]);
	fprintf(fp, "],\n    \"multicast_vlans\": [");
	for (i = 0; i < st->dp.mcast_vlan_count; i++)
		fprintf(fp, "%s%u", i ? "," : "", (unsigned int)st->dp.mcast_vlans[i]);
	fprintf(fp, "]\n  },\n");

	fprintf(fp,
		"  \"oam\": {\n"
		"    \"ready\": %s,\n"
		"    \"device\": ",
		(running && d->oam_ready) ? "true" : "false");
	json_write_escaped(fp, d->oam_dev_path ? d->oam_dev_path : DEFAULT_OAM_DEV);
	fputs(",\n    \"discovery_state\": ", fp);
	json_write_escaped(fp, oam_disc_state_name(oam->disc_state));
	fprintf(fp, ",\n    \"ctc_version\": \"0x%02x\",\n    \"auth_state\": ",
		(unsigned int)oam->ctc_version);
	json_write_escaped(fp, oam_auth_state_name(oam->auth_state));
	fputs(",\n    \"auth_mode\": ", fp);
	json_write_escaped(fp, oam_auth_method_name(oam->auth_state));
	fputs(",\n    \"auth_method\": ", fp);
	json_write_escaped(fp, oam_auth_method_name(oam->auth_state));
	fputs(",\n    \"last_auth_failure\": ", fp);
	json_write_escaped(fp, oam->last_auth_failure);
	fprintf(fp,
		",\n"
		"    \"eligible_sets\": %u,\n"
		"    \"vlan_count\": %u,\n"
		"    \"vlan_ports\": %u,\n"
		"    \"churning_active\": %s,\n"
		"    \"churning_keys\": %u,\n"
		"    \"dba_sets\": %u,\n"
		"    \"dba_updates\": %u,\n"
		"    \"huawei_e7_state\": ",
		(unsigned int)oam->eligible_set_count,
		(unsigned int)oam_active_vlan_count(oam),
		(unsigned int)oam_active_vlan_count(oam),
		oam->churning_count > 0u ? "true" : "false",
		(unsigned int)oam->churning_count,
		(unsigned int)oam->dba_updates,
		(unsigned int)oam->dba_updates);
	json_write_escaped(fp, oam->e7_authed ? "authenticated" : "idle");
	fprintf(fp,
		",\n"
		"    \"e7_authed\": %s,\n"
		"    \"loid_recovery_triggers\": %u,\n"
		"    \"rx_frames\": %llu,\n"
		"    \"tx_frames\": %llu,\n"
		"    \"service_ready\": %s\n"
		"  }\n"
		"}\n",
		oam->e7_authed ? "true" : "false",
		(unsigned int)oam->loid_recovery_triggers,
		(unsigned long long)oam->rx_frames,
		(unsigned long long)oam->tx_frames,
		oam->service_ready ? "true" : "false");

	if (fclose(fp) == 0)
		(void)rename(tmp, d->status_path);
	else
		unlink(tmp);
}

static void write_mib_dump_json(const struct daemon_ctx *d)
{
	char tmp[256];
	int fd;
	FILE *fp;
	char eff_vendor[5];

	if (!d->mib_dump_path || !d->mib_dump_path[0])
		return;
	snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", d->mib_dump_path, (long)getpid());
	/* Mode 0600 strictly enforced for MIB dump */
	fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (fd < 0)
		return;
	fp = fdopen(fd, "w");
	if (!fp) {
		close(fd);
		unlink(tmp);
		return;
	}

	omci_effective_vendor(&d->omci.cfg, eff_vendor);
	fprintf(fp,
		"{\n"
		"  \"generated_ms\": %llu,\n"
		"  \"redacted\": true,\n"
		"  \"identity\": {\n"
		"    \"vendor_id\": ",
		(unsigned long long)wall_time_ms());
	json_write_escaped(fp, eff_vendor);
	fputs(",\n    \"serial_number\": ", fp);
	json_write_escaped(fp, d->omci.cfg.serial_number);
	fputs(",\n    \"equipment_id\": ", fp);
	json_write_escaped(fp, d->omci.cfg.equipment_id);
	fprintf(fp, ",\n    \"veip_entity_id\": \"0x%04x\",\n    \"loid\": ",
		(unsigned int)d->omci.cfg.veip_entity_id);
	json_write_escaped(fp, d->omci.cfg.loid);
	fputs(",\n    \"loid_password\": ", fp);
	json_write_escaped(fp, d->omci.cfg.loid_pass[0] ? "[REDACTED]" : "");
	fputs(",\n    \"omci_psk\": ", fp);
	json_write_escaped(fp, d->omci.cfg.omci_psk_str[0] ? "[REDACTED]" : "");
	fputs("\n  },\n  \"omci_mib\": ", fp);
	omci_dump_mib_json(&d->omci, fp);
	fprintf(fp, ",\n  \"oam\": ");
	oam_dump_json(&d->oam, fp);
	fprintf(fp, "\n}\n");

	if (fclose(fp) == 0) {
		(void)chmod(tmp, 0600);
		(void)rename(tmp, d->mib_dump_path);
	} else {
		unlink(tmp);
	}
}

/* ==================== Built-in Comprehensive --selftest ==================== */

static void build_base_req(uint8_t frame[OMCI_BASE_FRAME_LEN], uint16_t tci,
			   uint8_t mt, uint16_t cls, uint16_t inst,
			   const uint8_t *content, size_t clen)
{
	uint32_t crc;

	memset(frame, 0, OMCI_BASE_FRAME_LEN);
	pon_put_be16(&frame[0], tci);
	frame[2] = (uint8_t)((mt & 0x1Fu) | 0x40u); /* AR=1 */
	frame[3] = OMCI_DEV_BASELINE;
	pon_put_be16(&frame[4], cls);
	pon_put_be16(&frame[6], inst);
	if (content && clen > 0)
		memcpy(&frame[8], content, clen > 32u ? 32u : clen);
	pon_put_be16(&frame[42], OMCI_BASE_SDU_TRAILER);
	crc = pon_aal5_crc32(frame, OMCI_BASE_PDU_LEN);
	pon_put_be32(&frame[44], crc);
}

static size_t build_ext_req(uint8_t *frame, uint16_t tci, uint8_t mt,
			    uint16_t cls, uint16_t inst,
			    const uint8_t *content, size_t clen)
{
	pon_put_be16(&frame[0], tci);
	frame[2] = (uint8_t)((mt & 0x1Fu) | 0x40u);
	frame[3] = OMCI_DEV_EXTENDED;
	pon_put_be16(&frame[4], cls);
	pon_put_be16(&frame[6], inst);
	pon_put_be16(&frame[8], (uint16_t)clen);
	if (content && clen > 0)
		memcpy(&frame[10], content, clen);
	memset(&frame[10 + clen], 0, OMCI_EXT_MIC_LEN);
	return OMCI_EXT_HDR_LEN + clen + OMCI_EXT_MIC_LEN;
}

static bool verify_base_wire(const uint8_t *resp, size_t rlen, uint16_t tci,
			     uint8_t mt, uint16_t cls, uint16_t inst)
{
	return rlen == OMCI_BASE_FRAME_LEN &&
	       pon_get_be16(&resp[0]) == tci &&
	       resp[2] == (uint8_t)((mt & 0x1Fu) | 0x20u) &&
	       resp[3] == OMCI_DEV_BASELINE &&
	       pon_get_be16(&resp[4]) == cls &&
	       pon_get_be16(&resp[6]) == inst &&
	       pon_get_be16(&resp[42]) == OMCI_BASE_SDU_TRAILER &&
	       pon_get_be32(&resp[44]) == pon_aal5_crc32(resp, OMCI_BASE_PDU_LEN);
}

static bool verify_ext_wire(const uint8_t *resp, size_t rlen, uint16_t tci,
			    uint8_t mt, uint16_t cls, uint16_t inst)
{
	if (rlen < OMCI_EXT_HDR_LEN + OMCI_EXT_MIC_LEN)
		return false;
	return pon_get_be16(&resp[0]) == tci &&
	       resp[2] == (uint8_t)((mt & 0x1Fu) | 0x20u) &&
	       resp[3] == OMCI_DEV_EXTENDED &&
	       pon_get_be16(&resp[4]) == cls &&
	       pon_get_be16(&resp[6]) == inst &&
	       (size_t)OMCI_EXT_HDR_LEN + pon_get_be16(&resp[8]) + OMCI_EXT_MIC_LEN == rlen;
}

static size_t build_oam_eth(uint8_t *out, const uint8_t src_mac[6],
			    const uint8_t *pdu, size_t pdu_len)
{
	static const uint8_t dst[6] = { 0x01, 0x80, 0xC2, 0x00, 0x00, 0x02 };
	size_t total = 14u + pdu_len;

	if (total < 60u)
		total = 60u;
	memset(out, 0, total);
	memcpy(&out[0], dst, 6);
	memcpy(&out[6], src_mac, 6);
	out[12] = 0x88u;
	out[13] = 0x09u;
	memcpy(&out[14], pdu, pdu_len);
	return total;
}

static bool me287_contains_class(struct omci_state *st, uint16_t target_cls)
{
	uint8_t req[64], resp[OMCI_EXT_MAX_FRAME_LEN], p[4];
	size_t rlen = 0, req_len;
	static uint16_t t = 0x7000u;

	pon_put_be16(&p[0], 0x8000u); /* Attr 1 */
	req_len = build_ext_req(req, ++t, OMCI_MT_GET, ME_OMCI_CAP, 0, p, 2);
	if (!omci_process_frame(st, req, req_len, resp, sizeof(resp), &rlen) ||
	    resp[10] != OMCI_RES_SUCCESS)
		return false;

	pon_put_be16(&p[0], 0x8000u);
	pon_put_be16(&p[2], 0u);
	req_len = build_ext_req(req, ++t, OMCI_MT_GET_NEXT, ME_OMCI_CAP, 0, p, 4);
	if (!omci_process_frame(st, req, req_len, resp, sizeof(resp), &rlen) ||
	    resp[10] != OMCI_RES_SUCCESS)
		return false;

	{
		uint16_t clen = pon_get_be16(&resp[8]);
		size_t off;
		for (off = 3; off + 2u <= clen; off += 2u) {
			if (pon_get_be16(&resp[10 + off]) == target_cls)
				return true;
		}
	}
	return false;
}

static bool selftest_me332_suite(bool *t_cmac, bool *t_hmac, bool *t_msk_order,
				 bool *t_sn_psk, bool *t_zero_psk, bool *t_zte17,
				 bool *t_comb_set, bool *t_bcast, bool *t_avc_ord,
				 bool *t_disabled)
{
	static struct omci_state s;
	struct pon_daemon_config cfg;
	uint8_t req[256], resp[OMCI_EXT_MAX_FRAME_LEN], async[OMCI_EXT_MAX_FRAME_LEN];
	size_t rlen = 0, alen = 0, req_len;
	uint16_t tcid = 0xA001u; /* Bit 15 set! */
	uint8_t sn[8];
	static const uint8_t pi_const[16] = {
		0x31, 0x41, 0x59, 0x26, 0x53, 0x58, 0x97, 0x93,
		0x31, 0x41, 0x59, 0x26, 0x53, 0x58, 0x97, 0x93
	};
	static const uint8_t olt_chal[16] = {
		0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
		0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x12
	};

	/* 1. AES-CMAC-128 + combined Extended Set 0xE000 / 0x0300 + MSK_NAME order + AVC order */
	omci_config_defaults(&cfg);
	copy_str_safe(cfg.serial_number, sizeof(cfg.serial_number), "TYGC12345678");
	copy_str_safe(cfg.omci_psk_str, sizeof(cfg.omci_psk_str),
		      "2b7e151628aed2a6abf7158809cf4f3c");
	omci_init(&s, &cfg);
	s.skip_sysfs_sync = true;
	omci_encode_serial(cfg.vendor_id, cfg.serial_number, sn);

	{
		uint8_t p[2 + 16 + 17 + 1];
		uint8_t onu_chal[48], onu_res[16], exp_onu_res[16];
		uint8_t m1[1 + 16 + 48 + 8], m2[1 + 48 + 16 + 8], olt_res[16];
		uint8_t exp_msk_name[16], mn_in[48 + 16 + 16];
		uint16_t avc1_mask = 0, avc2_mask = 0;
		uint8_t avc1_val[16], avc2_val = 0;

		/* Combined Extended Set 0xE000: Attr 1 (AES-CMAC bit 0x01) + Attr 2 (17B row 1) + Attr 3 (1) */
		memset(p, 0, sizeof(p));
		pon_put_be16(&p[0], 0xE000u);
		p[2 + 15] = 0x01u; /* AES-CMAC-128 */
		p[18] = 0x01u;     /* row 1 */
		memcpy(&p[19], olt_chal, 16);
		p[35] = 0x01u;     /* Attr 3 = 1 */
		req_len = build_ext_req(req, tcid++, OMCI_MT_SET, ME_ENH_SEC_CTL, 0, p, sizeof(p));
		if (omci_process_frame(&s, req, req_len, resp, sizeof(resp), &rlen) &&
		    resp[10] == OMCI_RES_SUCCESS && s.me332.auth_status == 2 &&
		    s.async_count == 3) {
			/* Drain Step 1 AVCs (verify Bit 15 preserved!) */
			bool avc_prio_ok = true;
			while (omci_pop_async_tx(&s, async, sizeof(async), &alen)) {
				if ((pon_get_be16(&async[0]) & 0x8000u) == 0 ||
				    async[3] != OMCI_DEV_EXTENDED)
					avc_prio_ok = false;
			}
			/* Read Attr 5 (48B) & Attr 6 (16B) via Get + GetNext */
			pon_put_be16(&p[0], 0x0C00u); /* Attr 5 + Attr 6 */
			req_len = build_ext_req(req, tcid++, OMCI_MT_GET, ME_ENH_SEC_CTL, 0, p, 2);
			if (omci_process_frame(&s, req, req_len, resp, sizeof(resp), &rlen) &&
			    pon_get_be32(&resp[17]) == 48u && pon_get_be32(&resp[21]) == 16u) {
				pon_put_be16(&p[0], 0x0800u); pon_put_be16(&p[2], 0);
				req_len = build_ext_req(req, tcid++, OMCI_MT_GET_NEXT, ME_ENH_SEC_CTL, 0, p, 4);
				omci_process_frame(&s, req, req_len, resp, sizeof(resp), &rlen);
				memcpy(onu_chal, &resp[13], 48);

				pon_put_be16(&p[0], 0x0400u); pon_put_be16(&p[2], 0);
				req_len = build_ext_req(req, tcid++, OMCI_MT_GET_NEXT, ME_ENH_SEC_CTL, 0, p, 4);
				omci_process_frame(&s, req, req_len, resp, sizeof(resp), &rlen);
				memcpy(onu_res, &resp[13], 16);

				/* Verify Step 1 CMAC */
				m1[0] = 0x01u;
				memcpy(&m1[1], olt_chal, 16);
				memcpy(&m1[17], onu_chal, 48);
				memset(&m1[65], 0, 8);
				pon_aes128_cmac(s.cfg.omci_psk, m1, sizeof(m1), exp_onu_res);

				/* Compute OLT auth result & send combined Set 0x0300 */
				m2[0] = 0x01u;
				memcpy(&m2[1], onu_chal, 48);
				memcpy(&m2[49], olt_chal, 16);
				memcpy(&m2[65], sn, 8);
				pon_aes128_cmac(s.cfg.omci_psk, m2, sizeof(m2), olt_res);

				pon_put_be16(&p[0], 0x0300u); /* Attr 7 + Attr 8 */
				p[2] = 0x01u;
				memcpy(&p[3], olt_res, 16);
				p[19] = 0x01u; /* Attr 8 = 1 */
				req_len = build_ext_req(req, tcid++, OMCI_MT_SET, ME_ENH_SEC_CTL, 0, p, 20);
				if (omci_process_frame(&s, req, req_len, resp, sizeof(resp), &rlen) &&
				    resp[10] == OMCI_RES_SUCCESS && s.me332.authenticated &&
				    s.me332.auth_status == 3 &&
				    memcmp(onu_res, exp_onu_res, 16) == 0) {
					*t_cmac = true;
					*t_comb_set = true;

					/* Verify MSK_NAME = CMAC(PSK, ONU || OLT || pi) */
					memcpy(&mn_in[0], onu_chal, 48);
					memcpy(&mn_in[48], olt_chal, 16);
					memcpy(&mn_in[64], pi_const, 16);
					pon_aes128_cmac(s.cfg.omci_psk, mn_in, sizeof(mn_in), exp_msk_name);
					*t_msk_order = (memcmp(s.me332.msk_name, exp_msk_name, 16) == 0);

					/* Verify AVC order: Attr 10 (0x0040) BEFORE Attr 9 (0x0080=3) */
					if (omci_pop_async_tx(&s, async, sizeof(async), &alen)) {
						avc1_mask = pon_get_be16(&async[10]);
						memcpy(avc1_val, &async[12], 16);
					}
					if (omci_pop_async_tx(&s, async, sizeof(async), &alen)) {
						avc2_mask = pon_get_be16(&async[10]);
						avc2_val = async[12];
					}
					*t_avc_ord = avc_prio_ok &&
						     avc1_mask == 0x0040u &&
						     memcmp(avc1_val, exp_msk_name, 16) == 0 &&
						     avc2_mask == 0x0080u && avc2_val == 3u;
				}
			}
		}

		/* Attr 11 Broadcast key table: set key 1, set key 2, clear key 1, clear_all */
		{
			uint8_t bk[2 + 18];
			pon_put_be16(&bk[0], 0x0020u); /* Attr 11 */
			bk[2] = 0x00u; bk[3] = 0x01u; memset(&bk[4], 0xA5, 16);
			req_len = build_ext_req(req, tcid++, OMCI_MT_SET, ME_ENH_SEC_CTL, 0, bk, sizeof(bk));
			omci_process_frame(&s, req, req_len, resp, sizeof(resp), &rlen);
			bool b1 = (omci_me332_bcast_key_count(&s) == 1);
			bk[2] = 0x00u; bk[3] = 0x02u; memset(&bk[4], 0x5A, 16);
			req_len = build_ext_req(req, tcid++, OMCI_MT_SET, ME_ENH_SEC_CTL, 0, bk, sizeof(bk));
			omci_process_frame(&s, req, req_len, resp, sizeof(resp), &rlen);
			bool b2 = (omci_me332_bcast_key_count(&s) == 2);
			bk[2] = 0x01u; bk[3] = 0x01u; /* clear key 1 */
			req_len = build_ext_req(req, tcid++, OMCI_MT_SET, ME_ENH_SEC_CTL, 0, bk, sizeof(bk));
			omci_process_frame(&s, req, req_len, resp, sizeof(resp), &rlen);
			bool b3 = (omci_me332_bcast_key_count(&s) == 1);
			bk[2] = 0x02u; bk[3] = 0x00u; /* clear_all */
			req_len = build_ext_req(req, tcid++, OMCI_MT_SET, ME_ENH_SEC_CTL, 0, bk, sizeof(bk));
			omci_process_frame(&s, req, req_len, resp, sizeof(resp), &rlen);
			bool b4 = (omci_me332_bcast_key_count(&s) == 0);
			*t_bcast = b1 && b2 && b3 && b4;
		}
	}
	omci_destroy(&s);

	/* 2. HMAC-SHA-256 (HWTC OLT-G auto-selects algo=2, 32B result) */
	omci_config_defaults(&cfg);
	copy_str_safe(cfg.serial_number, sizeof(cfg.serial_number), "TYGC12345678");
	copy_str_safe(cfg.omci_psk_str, sizeof(cfg.omci_psk_str),
		      "00112233445566778899aabbccddeeff");
	omci_init(&s, &cfg);
	s.skip_sysfs_sync = true;
	{
		uint8_t p[2 + 34 + 1], m2[1 + 48 + 16 + 8], olt_res[32];
		/* Set OLT-G vendor = "HWTC" */
		pon_put_be16(&p[0], 0x8000u);
		memcpy(&p[2], "HWTC", 4);
		req_len = build_ext_req(req, tcid++, OMCI_MT_SET, ME_OLT_G, 0, p, 6);
		omci_process_frame(&s, req, req_len, resp, sizeof(resp), &rlen);

		/* Both 0x01 and 0x02 advertised -> HWTC picks HMAC-SHA-256 (2)! */
		memset(p, 0, sizeof(p));
		pon_put_be16(&p[0], 0xE000u);
		p[2 + 15] = 0x03u;
		p[18] = 0x01u;
		memcpy(&p[19], olt_chal, 16);
		p[35] = 0x01u;
		req_len = build_ext_req(req, tcid++, OMCI_MT_SET, ME_ENH_SEC_CTL, 0, p, 36);
		if (omci_process_frame(&s, req, req_len, resp, sizeof(resp), &rlen) &&
		    s.me332.selected_algo == 2 && s.me332.onu_auth_res_len == 32) {
			m2[0] = 0x02u;
			memcpy(&m2[1], s.me332.onu_chal, 48);
			memcpy(&m2[49], olt_chal, 16);
			memcpy(&m2[65], sn, 8);
			pon_hmac_sha256(s.cfg.omci_psk, 16, m2, sizeof(m2), olt_res);

			pon_put_be16(&p[0], 0x0300u);
			p[2] = 0x01u; memcpy(&p[3], &olt_res[0], 16);
			p[19] = 0x02u; memcpy(&p[20], &olt_res[16], 16);
			p[36] = 0x01u;
			req_len = build_ext_req(req, tcid++, OMCI_MT_SET, ME_ENH_SEC_CTL, 0, p, 37);
			if (omci_process_frame(&s, req, req_len, resp, sizeof(resp), &rlen) &&
			    resp[10] == OMCI_RES_SUCCESS && s.me332.authenticated)
				*t_hmac = true;
		}
	}
	omci_destroy(&s);

	/* 3. SN||SN candidate PSK + ZTEG 17-byte challenge row mode + zero16 mode */
	omci_config_defaults(&cfg);
	copy_str_safe(cfg.serial_number, sizeof(cfg.serial_number), "TYGC12345678");
	cfg.zero_psk_mode = PON_ZPSK_ZERO16;
	omci_init(&s, &cfg);
	s.skip_sysfs_sync = true;
	{
		uint8_t p[36], sn_psk[16], zte_m2[1 + 48 + 17 + 8], olt_res[16];
		uint8_t zeros16[16] = { 0 };
		memcpy(&sn_psk[0], sn, 8);
		memcpy(&sn_psk[8], sn, 8);

		/* Step 1 with unset PSK -> zero16 produces 16 zero bytes, NOT error 9 */
		memset(p, 0, sizeof(p));
		pon_put_be16(&p[0], 0xE000u);
		p[2 + 15] = 0x01u;
		p[18] = 0x01u;
		memcpy(&p[19], olt_chal, 16);
		p[35] = 0x01u;
		req_len = build_ext_req(req, tcid++, OMCI_MT_SET, ME_ENH_SEC_CTL, 0, p, 36);
		if (omci_process_frame(&s, req, req_len, resp, sizeof(resp), &rlen) &&
		    resp[10] == OMCI_RES_SUCCESS &&
		    memcmp(s.me332.onu_auth_res, zeros16, 16) == 0)
			*t_zero_psk = true;

		/* Step 2 using ZTEG 17-byte row (row_num=0x01 included!) + SN||SN PSK */
		zte_m2[0] = 0x01u;
		memcpy(&zte_m2[1], s.me332.onu_chal, 48);
		zte_m2[49] = 0x01u; /* ZTEG row byte! */
		memcpy(&zte_m2[50], olt_chal, 16);
		memcpy(&zte_m2[66], sn, 8);
		pon_aes128_cmac(sn_psk, zte_m2, sizeof(zte_m2), olt_res);

		pon_put_be16(&p[0], 0x0300u);
		p[2] = 0x01u; memcpy(&p[3], olt_res, 16);
		p[19] = 0x01u;
		req_len = build_ext_req(req, tcid++, OMCI_MT_SET, ME_ENH_SEC_CTL, 0, p, 20);
		if (omci_process_frame(&s, req, req_len, resp, sizeof(resp), &rlen) &&
		    resp[10] == OMCI_RES_SUCCESS && s.me332.authenticated &&
		    s.me332.ploam_ik_pending && omci_flush_pending_hw_keys(&s) &&
		    !s.me332.ploam_ik_pending && s.me332.ploam_ik_installed) {
			/* Verify MSK_NAME matches ZTEG 17B + SN||SN! */
			uint8_t mn_in[48 + 17 + 16], exp_mn[16];
			memcpy(&mn_in[0], s.me332.onu_chal, 48);
			mn_in[48] = 0x01u;
			memcpy(&mn_in[49], olt_chal, 16);
			memcpy(&mn_in[65], pi_const, 16);
			pon_aes128_cmac(sn_psk, mn_in, sizeof(mn_in), exp_mn);
			if (memcmp(s.me332.msk_name, exp_mn, 16) == 0) {
				*t_sn_psk = true;
				*t_zte17 = true;
			}
		}
	}
	omci_destroy(&s);

	/* 4. disable_enhanced_security=1 -> 0x04 UNKNOWN_ME & omitted from ME 287 */
	omci_config_defaults(&cfg);
	cfg.disable_enhanced_security = true;
	omci_init(&s, &cfg);
	s.skip_sysfs_sync = true;
	{
		uint8_t p[2];
		pon_put_be16(p, 0x0080u);
		req_len = build_ext_req(req, tcid++, OMCI_MT_GET, ME_ENH_SEC_CTL, 0, p, 2);
		if (omci_process_frame(&s, req, req_len, resp, sizeof(resp), &rlen) &&
		    resp[10] == OMCI_RES_UNKNOWN_ME && !me287_contains_class(&s, ME_ENH_SEC_CTL))
			*t_disabled = true;
	}
	omci_destroy(&s);

	return *t_cmac && *t_hmac && *t_msk_order && *t_sn_psk && *t_zero_psk &&
	       *t_zte17 && *t_comb_set && *t_bcast && *t_avc_ord && *t_disabled;
}

static bool selftest_oam_suite(bool *t_disc, bool *t_fe, bool *t_hw_loid,
			       bool *t_nak, bool *t_3set, bool *t_quiet,
			       bool *t_c7_01, bool *t_c7_05, bool *t_c7_0c,
			       bool *t_c7_21, bool *t_churn, bool *t_dba,
			       bool *t_e7, bool *t_hybrid, bool *t_setok_stall)
{
	static struct oam_state oam;
	struct pon_daemon_config cfg;
	uint8_t rx[256], tx[256], pdu[128];
	size_t rx_len, tx_len = 0;
	static const uint8_t olt_mac[6] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
	uint64_t now = 10000ULL;

	omci_config_defaults(&cfg);
	cfg.onu_mac[0] = 0xAA; cfg.onu_mac[1] = 0xBB; cfg.onu_mac[2] = 0xCC;
	cfg.onu_mac[3] = 0xDD; cfg.onu_mac[4] = 0xEE; cfg.onu_mac[5] = 0xFF;
	cfg.has_onu_mac = true;
	cfg.huawei_compat = true;
	cfg.llid_count = 2;
	copy_str_safe(cfg.loid, sizeof(cfg.loid), "CTC123456");
	copy_str_safe(cfg.loid_pass, sizeof(cfg.loid_pass), "PASS88");
	oam_init(&oam, &cfg, NULL);

	/* 1. Passive discovery 0x0008 -> 0x0030 -> 0x0050 + tolerant keepalive */
	{
		size_t p = 0;
		pdu[p++] = 0x03u; pon_put_be16(&pdu[p], 0x0008u); p += 2; pdu[p++] = 0x00u;
		pdu[p++] = 0x01u; pdu[p++] = 0x10u; pdu[p++] = 0x01u;
		pon_put_be16(&pdu[p], 1u); p += 2;
		pdu[p++] = 0x00u; pdu[p++] = 0x01u; pon_put_be16(&pdu[p], 1500u); p += 2;
		pdu[p++] = 0x00u; pdu[p++] = 0x11u; pdu[p++] = 0x22u;
		pdu[p++] = 0x01u; pdu[p++] = 0x02u; pdu[p++] = 0x03u; pdu[p++] = 0x04u;
		pdu[p++] = 0x00u;
		rx_len = build_oam_eth(rx, olt_mac, pdu, p);
		bool s1 = oam_process_frame(&oam, rx, rx_len, now, tx, sizeof(tx), &tx_len) &&
			  tx_len >= 60u && pon_get_be16(&tx[15]) == 0x0030u &&
			  tx[34] == 0x02u && tx[35] == 0x10u; /* echoed Remote TLV */

		/* OLT sets LOCAL_STABLE (0x0050) -> ONU replies 0x0050 */
		pon_put_be16(&pdu[1], 0x0050u);
		rx_len = build_oam_eth(rx, olt_mac, pdu, p);
		bool s2 = oam_process_frame(&oam, rx, rx_len, now + 100, tx, sizeof(tx), &tx_len) &&
			  pon_get_be16(&tx[15]) == 0x0050u && oam.disc_state == OAM_DISC_SEND_ANY;

		/* Tolerant keepalive: OLT increments revision & omits Remote TLV -> stays SEND_ANY */
		pon_put_be16(&pdu[7], 5u); /* revision bumped */
		rx_len = build_oam_eth(rx, olt_mac, pdu, p);
		oam_process_frame(&oam, rx, rx_len, now + 500, tx, sizeof(tx), &tx_len);
		bool s3 = (oam.disc_state == OAM_DISC_SEND_ANY);

		/* 1s keepalive includes cached 16B Remote Info TLV */
		bool s4 = oam_tick(&oam, now + 1500, tx, sizeof(tx), &tx_len) &&
			  pon_get_be16(&tx[15]) == 0x0050u && tx[34] == 0x02u && tx[35] == 0x10u;
		*t_disc = s1 && s2 && s3 && s4;
	}

	/* 2. CTC 0xFE version list with provincial 0xC4 auto-extend + 7B version select */
	{
		size_t p = 0;
		pdu[p++] = 0x03u; pon_put_be16(&pdu[p], 0x0050u); p += 2; pdu[p++] = 0x00u;
		pdu[p++] = 0xFEu; pdu[p++] = 0x0Bu;
		pdu[p++] = 0x11u; pdu[p++] = 0x11u; pdu[p++] = 0x11u;
		pdu[p++] = 0x01u; pdu[p++] = 0x30u;
		pdu[p++] = 0x11u; pdu[p++] = 0x11u; pdu[p++] = 0x11u; pdu[p++] = 0xC4u;
		pdu[p++] = 0x00u;
		rx_len = build_oam_eth(rx, olt_mac, pdu, p);
		bool f1 = oam_process_frame(&oam, rx, rx_len, now + 1600, tx, sizeof(tx), &tx_len) &&
			  (oam.ctc_prov_mask & (1u << 3)) != 0;

		/* 7B version select 0x30 */
		p = 0;
		pdu[p++] = 0x03u; pon_put_be16(&pdu[p], 0x0050u); p += 2; pdu[p++] = 0x00u;
		pdu[p++] = 0xFEu; pdu[p++] = 0x07u;
		pdu[p++] = 0x11u; pdu[p++] = 0x11u; pdu[p++] = 0x11u;
		pdu[p++] = 0x01u; pdu[p++] = 0x30u;
		pdu[p++] = 0x00u;
		rx_len = build_oam_eth(rx, olt_mac, pdu, p);
		bool f2 = oam_process_frame(&oam, rx, rx_len, now + 1700, tx, sizeof(tx), &tx_len) &&
			  oam.ctc_disc_done && oam.ctc_version == 0x30u;
		*t_fe = f1 && f2;
	}

	/* 3. Huawei 88B LOID reply (leading/right-aligned pad!) + 05 03 success */
	{
		static const uint8_t req_auth[] = {
			0x03, 0x00, 0x50, 0xFE, 0x11, 0x11, 0x11, 0x05, 0x01, 0x00, 0x01, 0x02
		};
		static const uint8_t ok_auth[] = {
			0x03, 0x00, 0x50, 0xFE, 0x11, 0x11, 0x11, 0x05, 0x03
		};
		rx_len = build_oam_eth(rx, olt_mac, req_auth, sizeof(req_auth));
		bool a1 = oam_process_frame(&oam, rx, rx_len, now + 1800, tx, sizeof(tx), &tx_len) &&
			  tx_len == 88u && tx[21] == 0x05u && tx[22] == 0x02u &&
			  /* right-aligned "CTC123456" at end of 24B field starting at tx[26] */
			  tx[26] == 0x00u && memcmp(&tx[26 + 24 - 9], "CTC123456", 9) == 0;
		rx_len = build_oam_eth(rx, olt_mac, ok_auth, sizeof(ok_auth));
		oam_process_frame(&oam, rx, rx_len, now + 1900, tx, sizeof(tx), &tx_len);
		*t_hw_loid = a1 && oam.auth_state == OAM_AUTH_LOID_OK && oam.service_ready;
	}

	/* 4. CTC Leaves: c7/0001 (huawei54 + short8 + ctc54), c7/0005 (10B), c7/000C (SLA) */
	{
		static const uint8_t get_01[] = { 0x03, 0x00, 0x50, 0xFE, 0x11, 0x11, 0x11, 0x01, 0xC7, 0x00, 0x01, 0x00 };
		static const uint8_t get_05[] = { 0x03, 0x00, 0x50, 0xFE, 0x11, 0x11, 0x11, 0x01, 0xC7, 0x00, 0x05, 0x00 };
		static const uint8_t get_0c[] = { 0x03, 0x00, 0x50, 0xFE, 0x11, 0x11, 0x11, 0x01, 0xC7, 0x00, 0x0C, 0x00 };

		rx_len = build_oam_eth(rx, olt_mac, get_01, sizeof(get_01));
		bool g1 = oam_process_frame(&oam, rx, rx_len, now + 2000, tx, sizeof(tx), &tx_len) &&
			  tx[22] == 0xC7u && tx[25] == 54u &&
			  memcmp(&tx[26 + 8], cfg.onu_mac, 6) == 0; /* huawei54 MAC @ +8 */
		oam.cfg.oam_sn_format = PON_OAM_SN_SHORT8;
		bool g2 = oam_process_frame(&oam, rx, rx_len, now + 2050, tx, sizeof(tx), &tx_len) &&
			  tx[25] == 8u;
		oam.cfg.oam_sn_format = PON_OAM_SN_CTC54;
		bool g3 = oam_process_frame(&oam, rx, rx_len, now + 2060, tx, sizeof(tx), &tx_len) &&
			  tx[25] == 54u;
		oam.ctc_version = 0x21u;
		bool g4 = oam_process_frame(&oam, rx, rx_len, now + 2070, tx, sizeof(tx), &tx_len) &&
			  tx[25] == 38u;
		oam.ctc_version = 0xC1u;
		bool g5 = oam_process_frame(&oam, rx, rx_len, now + 2080, tx, sizeof(tx), &tx_len) &&
			  tx[25] == 38u;
		oam.ctc_version = 0xC4u;
		bool g6 = oam_process_frame(&oam, rx, rx_len, now + 2090, tx, sizeof(tx), &tx_len) &&
			  tx[25] == 54u;
		oam.ctc_version = 0x30u;
		*t_c7_01 = g1 && g2 && g3 && g4 && g5 && g6;

		rx_len = build_oam_eth(rx, olt_mac, get_05, sizeof(get_05));
		*t_c7_05 = oam_process_frame(&oam, rx, rx_len, now + 2100, tx, sizeof(tx), &tx_len) &&
			   tx[22] == 0xC7u && tx[24] == 0x05u && tx[25] == 10u;

		rx_len = build_oam_eth(rx, olt_mac, get_0c, sizeof(get_0c));
		*t_c7_0c = oam_process_frame(&oam, rx, rx_len, now + 2150, tx, sizeof(tx), &tx_len) &&
			   tx[25] == 3u && tx[26] == 0x01u && tx[28] == 2u;
	}

	/* 5. Multi-instance c7/0021 Port VLAN (port 1 via 0x36, port 2 via ZTEG 0x37 0x00000002) */
	{
		static const uint8_t set_p1[] = {
			0x03, 0x00, 0x50, 0xFE, 0x11, 0x11, 0x11, 0x03,
			0x36, 0x00, 0x01, 0x01, 0x01,
			0xC7, 0x00, 0x21, 0x05, 0x01, 0x81, 0x00, 0x00, 0x64, /* tag VID 100 */
			0x00
		};
		static const uint8_t set_p2[] = {
			0x03, 0x00, 0x50, 0xFE, 0x11, 0x11, 0x11, 0x03,
			0x37, 0x00, 0x01, 0x04, 0x00, 0x00, 0x00, 0x02, /* ZTEG 0x00000002 */
			0xC7, 0x00, 0x21, 0x05, 0x01, 0x81, 0x00, 0x00, 0xC8, /* tag VID 200 */
			0x00
		};
		static const uint8_t get_p1[] = {
			0x03, 0x00, 0x50, 0xFE, 0x11, 0x11, 0x11, 0x01,
			0x36, 0x00, 0x01, 0x01, 0x01,
			0xC7, 0x00, 0x21, 0x00
		};
		rx_len = build_oam_eth(rx, olt_mac, set_p1, sizeof(set_p1));
		oam_process_frame(&oam, rx, rx_len, now + 2200, tx, sizeof(tx), &tx_len);
		rx_len = build_oam_eth(rx, olt_mac, set_p2, sizeof(set_p2));
		oam_process_frame(&oam, rx, rx_len, now + 2210, tx, sizeof(tx), &tx_len);
		rx_len = build_oam_eth(rx, olt_mac, get_p1, sizeof(get_p1));
		bool vget = oam_process_frame(&oam, rx, rx_len, now + 2220, tx, sizeof(tx), &tx_len) &&
			    tx[30] == 0x05u && tx[35] == 0x64u; /* Port 1 still VID 100! */
		*t_c7_21 = vget && oam_active_vlan_count(&oam) == 2u;
	}

	/* 6. CTC 0x09 Churning + 0x0A DBA */
	{
		static const uint8_t ch_req[] = { 0x03, 0x00, 0x50, 0xFE, 0x11, 0x11, 0x11, 0x09, 0x00, 0x01 };
		static const uint8_t dba_get[] = { 0x03, 0x00, 0x50, 0xFE, 0x11, 0x11, 0x11, 0x0A, 0x00 };
		static const uint8_t dba_set[] = { 0x03, 0x00, 0x50, 0xFE, 0x11, 0x11, 0x11, 0x0A, 0x02, 0x02, 0x01, 0x08, 0x00 };
		rx_len = build_oam_eth(rx, olt_mac, ch_req, sizeof(ch_req));
		*t_churn = oam_process_frame(&oam, rx, rx_len, now + 2300, tx, sizeof(tx), &tx_len) &&
			   tx[21] == 0x09u && tx[22] == 0x01u && tx[23] == 0x01u && oam.churning_count == 1u;

		rx_len = build_oam_eth(rx, olt_mac, dba_get, sizeof(dba_get));
		bool d1 = oam_process_frame(&oam, rx, rx_len, now + 2310, tx, sizeof(tx), &tx_len) &&
			  tx[21] == 0x0Au && tx[22] == 0x01u;
		rx_len = build_oam_eth(rx, olt_mac, dba_set, sizeof(dba_set));
		bool d2 = oam_process_frame(&oam, rx, rx_len, now + 2320, tx, sizeof(tx), &tx_len) &&
			  tx[21] == 0x0Au && tx[22] == 0x03u && tx[23] == 0x01u;
		*t_dba = d1 && d2;
	}

	/* 7. Huawei Private OUI bc:61:4e + 0xE7 Dynamic Auth + Hybrid SET */
	{
		uint8_t chal[48], up_key[16], exp_ct[48], exp_cmac[16];
		uint8_t set_40[8 + 4 + 48 + 1];
		static const uint8_t get_41[] = { 0x03, 0x00, 0x50, 0xFE, 0xBC, 0x61, 0x4E, 0x01, 0xE7, 0x00, 0x41, 0x00 };
		static const uint8_t get_42[] = { 0x03, 0x00, 0x50, 0xFE, 0xBC, 0x61, 0x4E, 0x01, 0xE7, 0x00, 0x42, 0x00 };
		static const uint8_t set_43[] = { 0x03, 0x00, 0x50, 0xFE, 0xBC, 0x61, 0x4E, 0x03, 0xE7, 0x00, 0x43, 0x01, 0x00, 0x00 };
		static const uint8_t hyb_set[] = {
			0x03, 0x00, 0x50, 0xFE, 0x00, 0x0F, 0x3E, 0x03,
			0x36, 0x00, 0x01, 0x01, 0x01,
			0xE7, 0x00, 0x06, 0x02, 0x00, 0x01, 0x00
		};
		size_t i;
		for (i = 0; i < 48; i++)
			chal[i] = (uint8_t)(i + 1u);
		oam_huawei_e7_derive_keys(cfg.onu_mac, up_key, NULL);
		pon_aes128_ecb_encrypt(up_key, chal, exp_ct, 48);
		pon_aes128_cmac(up_key, chal, 48, exp_cmac);

		set_40[0] = 0x03; set_40[1] = 0x00; set_40[2] = 0x50; set_40[3] = 0xFE;
		set_40[4] = 0xBC; set_40[5] = 0x61; set_40[6] = 0x4E; set_40[7] = 0x03;
		set_40[8] = 0xE7; set_40[9] = 0x00; set_40[10] = 0x40; set_40[11] = 48;
		memcpy(&set_40[12], chal, 48);
		set_40[60] = 0x00;
		rx_len = build_oam_eth(rx, olt_mac, set_40, sizeof(set_40));
		bool e1 = oam_process_frame(&oam, rx, rx_len, now + 2400, tx, sizeof(tx), &tx_len) &&
			  tx[25] == 0x80u;

		rx_len = build_oam_eth(rx, olt_mac, get_41, sizeof(get_41));
		bool e2 = oam_process_frame(&oam, rx, rx_len, now + 2410, tx, sizeof(tx), &tx_len) &&
			  tx[25] == 48u && memcmp(&tx[26], exp_ct, 48) == 0;

		rx_len = build_oam_eth(rx, olt_mac, get_42, sizeof(get_42));
		bool e3 = oam_process_frame(&oam, rx, rx_len, now + 2420, tx, sizeof(tx), &tx_len) &&
			  tx[25] == 16u && memcmp(&tx[26], exp_cmac, 16) == 0;

		rx_len = build_oam_eth(rx, olt_mac, set_43, sizeof(set_43));
		bool e4 = oam_process_frame(&oam, rx, rx_len, now + 2430, tx, sizeof(tx), &tx_len) &&
			  oam.e7_authed && oam.auth_state == OAM_AUTH_HUAWEI_E7_OK;
		*t_e7 = e1 && e2 && e3 && e4;

		rx_len = build_oam_eth(rx, olt_mac, hyb_set, sizeof(hyb_set));
		*t_hybrid = oam_process_frame(&oam, rx, rx_len, now + 2440, tx, sizeof(tx), &tx_len) &&
			    memcmp(&tx[22], "\x36\x00\x01\x01\x01\xE7\x00\x06\x80", 9) == 0;
	}

	/* 8. Non-LOID NAK 60B + Mode 2 mac_3set (0xC9 excluded!) + Mode 3 5s mac_quiet */
	omci_config_defaults(&cfg);
	cfg.auth_mode = PON_AUTH_MAC;
	oam_init(&oam, &cfg, NULL);
	oam.disc_state = OAM_DISC_SEND_ANY;
	oam.send_any_since_ms = 1000ULL;
	oam.last_rx_ms = 1000ULL;
	{
		static const uint8_t probe_05[] = { 0x03, 0x00, 0x50, 0xFE, 0x11, 0x11, 0x11, 0x05, 0x01 };
		static const uint8_t reset_c9[] = { 0x03, 0x00, 0x50, 0xFE, 0x11, 0x11, 0x11, 0x03, 0xC9, 0x00, 0x01, 0x00, 0x00 };
		static const uint8_t set_c7[] = { 0x03, 0x00, 0x50, 0xFE, 0x11, 0x11, 0x11, 0x03, 0xC7, 0x00, 0x12, 0x01, 0x00, 0x00 };

		/* Probing 05 01 -> 60B NAK [OUI 05 02 00 02 02 01] */
		rx_len = build_oam_eth(rx, olt_mac, probe_05, sizeof(probe_05));
		*t_nak = oam_process_frame(&oam, rx, rx_len, 1100, tx, sizeof(tx), &tx_len) &&
			 tx_len == 60u &&
			 memcmp(&tx[18], "\x11\x11\x11\x05\x02\x00\x02\x02\x01", 9) == 0;

		/* ResetONU 0xC9 MUST NOT count towards 3-SET */
		rx_len = build_oam_eth(rx, olt_mac, reset_c9, sizeof(reset_c9));
		oam_process_frame(&oam, rx, rx_len, 1200, tx, sizeof(tx), &tx_len);
		bool c9_excl = (oam.eligible_set_count == 0);

		/* 3 eligible CTC SETs complete mac_3set EVEN AFTER probing 05 01! */
		rx_len = build_oam_eth(rx, olt_mac, set_c7, sizeof(set_c7));
		oam_process_frame(&oam, rx, rx_len, 1300, tx, sizeof(tx), &tx_len);
		oam_process_frame(&oam, rx, rx_len, 1400, tx, sizeof(tx), &tx_len);
		oam_process_frame(&oam, rx, rx_len, 1500, tx, sizeof(tx), &tx_len);
		*t_3set = c9_excl && oam.auth_state == OAM_AUTH_MAC_3SET && oam.service_ready;
	}

	/* Mode 3: Quiet pure-MAC 5s fallback (revoked on late 05 01) */
	oam_init(&oam, &cfg, NULL);
	oam.disc_state = OAM_DISC_SEND_ANY;
	oam.send_any_since_ms = 1000ULL;
	oam.last_rx_ms = 5500ULL;
	oam.last_ka_ms = 5500ULL;
	oam_tick(&oam, 6100ULL, tx, sizeof(tx), &tx_len);
	{
		bool q1 = (oam.auth_state == OAM_AUTH_MAC_QUIET && oam.service_ready);
		static const uint8_t late_05[] = { 0x03, 0x00, 0x50, 0xFE, 0x11, 0x11, 0x11, 0x05, 0x01 };
		rx_len = build_oam_eth(rx, olt_mac, late_05, sizeof(late_05));
		oam_process_frame(&oam, rx, rx_len, 6200ULL, tx, sizeof(tx), &tx_len);
		bool q2 = (oam.auth_state == OAM_AUTH_NONE && !oam.service_ready);
		/* 5s lost_link_timer resets OAM session cleanly */
		oam_tick(&oam, 12000ULL, tx, sizeof(tx), &tx_len);
		bool q3 = (oam.disc_state == OAM_DISC_PASSIVE_WAIT && !oam.has_remote_tlv);
		*t_quiet = q1 && q2 && q3;
	}

	/* 9. Dec 25-26 EPON fixes: fake 0x80 SETOK on CTC vs 0x87 non-CTC,
	 *    0x86 on malformed c7/0021, and bounded LOID-stall recovery (10s -> 30s, max 2) */
	{
		static const uint8_t set_unimpl_ctc[] = {
			0x03, 0x00, 0x50, 0xFE, 0x11, 0x11, 0x11, 0x03,
			0xC7, 0x80, 0x24, 0x01, 0x01, /* benign unimplemented CTC leaf -> 0x80 */
			0x07, 0x00, 0x99, 0x01, 0x00, /* IEEE 0x07 leaf -> 0x80 */
			0x99, 0x00, 0x01, 0x01, 0x00, /* unknown non-CTC branch -> 0x87 */
			0x00
		};
		static const uint8_t set_bad_vlan[] = {
			0x03, 0x00, 0x50, 0xFE, 0x11, 0x11, 0x11, 0x03,
			0xC7, 0x00, 0x21, 0x00, /* empty value -> 0x86 */
			0x00
		};
		static const uint8_t req_loid[] = {
			0x03, 0x00, 0x50, 0xFE, 0x11, 0x11, 0x11, 0x05, 0x01, 0x00, 0x01, 0x02
		};

		omci_config_defaults(&cfg);
		cfg.auth_mode = PON_AUTH_LOID;
		copy_str_safe(cfg.loid, sizeof(cfg.loid), "STALL-LOID");
		oam_init(&oam, &cfg, NULL);
		oam.disc_state = OAM_DISC_SEND_ANY;
		oam.ctc_disc_done = true;
		oam.last_rx_ms = 100000ULL;
		oam.last_ka_ms = 100000ULL;

		rx_len = build_oam_eth(rx, olt_mac, set_unimpl_ctc, sizeof(set_unimpl_ctc));
		bool s_ok = oam_process_frame(&oam, rx, rx_len, 100100ULL, tx, sizeof(tx), &tx_len) &&
			    tx[22] == 0xC7u && tx[25] == 0x80u &&
			    tx[26] == 0x07u && tx[29] == 0x80u &&
			    tx[30] == 0x99u && tx[33] == 0x87u;

		rx_len = build_oam_eth(rx, olt_mac, set_bad_vlan, sizeof(set_bad_vlan));
		bool s_bad = oam_process_frame(&oam, rx, rx_len, 100200ULL, tx, sizeof(tx), &tx_len) &&
			     tx[22] == 0xC7u && tx[25] == 0x86u;

		/* Enter LOID CHALLENGE state at t=101000, keep link alive */
		rx_len = build_oam_eth(rx, olt_mac, req_loid, sizeof(req_loid));
		oam_process_frame(&oam, rx, rx_len, 101000ULL, tx, sizeof(tx), &tx_len);
		oam.last_rx_ms = 109000ULL;
		oam_tick(&oam, 110500ULL, tx, sizeof(tx), &tx_len);
		bool no_early = !oam_consume_dereg_request(&oam);

		/* At +10s (111000ms): first deregister triggers! */
		oam.last_rx_ms = 110500ULL;
		oam_tick(&oam, 111000ULL, tx, sizeof(tx), &tx_len);
		bool trig1 = oam_consume_dereg_request(&oam) && oam.loid_recovery_retries == 1u;

		/* Simulate re-registration into CHALLENGE at t=120000 -> must wait 30s (150000ms) */
		oam.disc_state = OAM_DISC_SEND_ANY;
		oam.ctc_disc_done = true;
		rx_len = build_oam_eth(rx, olt_mac, req_loid, sizeof(req_loid));
		oam_process_frame(&oam, rx, rx_len, 120000ULL, tx, sizeof(tx), &tx_len);
		oam.last_rx_ms = 148000ULL;
		oam_tick(&oam, 149000ULL, tx, sizeof(tx), &tx_len);
		bool no_early2 = !oam_consume_dereg_request(&oam);
		oam.last_rx_ms = 149000ULL;
		oam_tick(&oam, 150000ULL, tx, sizeof(tx), &tx_len);
		bool trig2 = oam_consume_dereg_request(&oam) && oam.loid_recovery_retries == 2u;

		/* 3rd stall MUST NOT trigger (max 2 retries!) */
		rx_len = build_oam_eth(rx, olt_mac, req_loid, sizeof(req_loid));
		oam_process_frame(&oam, rx, rx_len, 160000ULL, tx, sizeof(tx), &tx_len);
		oam.last_rx_ms = 199000ULL;
		oam_tick(&oam, 200000ULL, tx, sizeof(tx), &tx_len);
		bool bounded = !oam_consume_dereg_request(&oam) && oam.loid_recovery_triggers == 2u;

		*t_setok_stall = s_ok && s_bad && no_early && trig1 && no_early2 && trig2 && bounded;
	}

	return *t_disc && *t_fe && *t_hw_loid && *t_nak && *t_3set && *t_quiet &&
	       *t_c7_01 && *t_c7_05 && *t_c7_0c && *t_c7_21 && *t_churn &&
	       *t_dba && *t_e7 && *t_hybrid && *t_setok_stall;
}

static int run_selftest(struct daemon_ctx *d)
{
	struct pon_crypto_selftest_res cr = { 0 };
	static struct omci_state st;
	struct pon_daemon_config cfg;
	uint8_t req[OMCI_EXT_MAX_FRAME_LEN], resp[OMCI_EXT_MAX_FRAME_LEN], async[OMCI_EXT_MAX_FRAME_LEN];
	uint8_t payload[64];
	size_t rlen = 0, alen = 0, req_len;
	uint16_t tcid = 0x1001u, upload_cnt = 0, seq;
	uint8_t expected_sn[8];

	/* Baseline 0x0A results */
	bool t_reset = false, t_onug = false, t_onu2g = false, t_upload = false;
	bool t_gem = false, t_loid = false, t_crc = false;
	bool t_get_ovf = false, t_tbl_next = false, t_prio = false, t_retx = false;

	/* Extended 0x0B + ME + Datapath results */
	bool e_get_ord = false, e_up_eof = false, e_hw280 = false, e_hw268 = false;
	bool e_me47_79 = false, e_me272 = false, e_me171 = false;
	bool e_anig_1b = false, e_anig_3b = false, e_anig_ddm = false, e_onug_t = false;
	bool e_carrier = false, e_pm_mes = false, e_me287 = false, e_dp = false, e_reboot = false;

	/* ME 332 results */
	bool m_cmac = false, m_hmac = false, m_msk_ord = false, m_sn_psk = false;
	bool m_zpsk = false, m_zte17 = false, m_comb = false, m_bcast = false;
	bool m_avc = false, m_dis = false;

	/* EPON OAM results */
	bool o_disc = false, o_fe = false, o_hw_loid = false, o_nak = false;
	bool o_3set = false, o_quiet = false, o_c7_01 = false, o_c7_05 = false;
	bool o_c7_0c = false, o_c7_21 = false, o_churn = false, o_dba = false;
	bool o_e7 = false, o_hyb = false, o_setok_stall = false;

	/* Kernel loopback results */
	bool lb_exec = false, lb_pass = false;
	const char *lb_reason = "device or sysfs loopback absent";
	bool oam_lb_exec = false, oam_lb_pass = false;
	const char *oam_lb_reason = "device or sysfs loopback absent";

	/* 1. Crypto Vectors */
	(void)pon_crypto_selftest(&cr);

	/* 2. Baseline 0x0A Mock OLT Suite */
	cfg = d->omci.cfg;
	copy_str_safe(cfg.loid, sizeof(cfg.loid), "SELFTEST-LOID");
	cfg.auth_mode = PON_AUTH_LOID;
	omci_init(&st, &cfg);
	st.skip_sysfs_sync = true;
	omci_encode_serial(cfg.vendor_id, cfg.serial_number, expected_sn);

	/* 2.1 MIB Reset */
	build_base_req(req, tcid, OMCI_MT_MIB_RESET, ME_ONU_DATA, 0, NULL, 0);
	if (omci_process_frame(&st, req, OMCI_BASE_FRAME_LEN, resp, sizeof(resp), &rlen) &&
	    verify_base_wire(resp, rlen, tcid, OMCI_MT_MIB_RESET, ME_ONU_DATA, 0) &&
	    resp[8] == OMCI_RES_SUCCESS && st.mib_data_sync == 0)
		t_reset = true;
	tcid++;

	/* 2.2 Get ONU-G (including Attr 13 = 2B & TCI Bit 15 preservation!) */
	{
		uint16_t hi_tci = (uint16_t)(tcid | 0x8000u);
		char eff_v[5];
		omci_effective_vendor(&cfg, eff_v);
		pon_put_be16(&payload[0], 0xE008u); /* Attr 1(4B)+2(14B)+3(8B) -> overflow check below; first check 1+2+13 */
		pon_put_be16(&payload[0], 0xC008u); /* Attr 1(4B)+2(14B)+13(2B) = 20B */
		build_base_req(req, hi_tci, OMCI_MT_GET, ME_ONU_G, 0, payload, 2);
		if (omci_process_frame(&st, req, OMCI_BASE_FRAME_LEN, resp, sizeof(resp), &rlen) &&
		    verify_base_wire(resp, rlen, hi_tci, OMCI_MT_GET, ME_ONU_G, 0) &&
		    resp[8] == OMCI_RES_SUCCESS && pon_get_be16(&resp[9]) == 0xC008u &&
		    memcmp(&resp[11], eff_v, 4) == 0 &&
		    pon_get_be16(&resp[11 + 4 + 14]) == 0x0003u) {
			t_prio = true;
			tcid++;
			pon_put_be16(&payload[0], 0x2000u); /* SN */
			build_base_req(req, tcid, OMCI_MT_GET, ME_ONU_G, 0, payload, 2);
			if (omci_process_frame(&st, req, OMCI_BASE_FRAME_LEN, resp, sizeof(resp), &rlen) &&
			    resp[8] == OMCI_RES_SUCCESS && memcmp(&resp[11], expected_sn, 8) == 0)
				t_onug = true;
		}
		/* 25B Get overflow: Attr 1(4)+2(14)+3(8) = 26B > 25 -> res=9, exec_mask=0x2000 */
		tcid++;
		pon_put_be16(&payload[0], 0xE000u);
		build_base_req(req, tcid, OMCI_MT_GET, ME_ONU_G, 0, payload, 2);
		if (omci_process_frame(&st, req, OMCI_BASE_FRAME_LEN, resp, sizeof(resp), &rlen) &&
		    resp[8] == OMCI_RES_ATTR_FAILED && pon_get_be16(&resp[9]) == 0xC000u &&
		    pon_get_be16(&resp[38]) == 0x2000u)
			t_get_ovf = true;
	}
	tcid++;

	/* 2.3 Get ONU2-G (PQ=64, TS=8, GEM=256, conn_cap=0x007F) */
	pon_put_be16(&payload[0], 0x06A0u); /* Attr 6(2B)+7(1B)+9(2B)+11(2B) */
	build_base_req(req, tcid, OMCI_MT_GET, ME_ONU2_G, 0, payload, 2);
	if (omci_process_frame(&st, req, OMCI_BASE_FRAME_LEN, resp, sizeof(resp), &rlen) &&
	    verify_base_wire(resp, rlen, tcid, OMCI_MT_GET, ME_ONU2_G, 0) &&
	    resp[8] == OMCI_RES_SUCCESS &&
	    pon_get_be16(&resp[11]) == 64u && resp[13] == 8u &&
	    pon_get_be16(&resp[14]) == 256u && pon_get_be16(&resp[16]) == 0x007Fu)
		t_onu2g = true;
	tcid++;

	/* 2.4 Baseline 4B Table Get (ME 287 Attr 1) + intervening scalar GET + GetNext (29B) */
	{
		pon_put_be16(&payload[0], 0x8000u);
		build_base_req(req, tcid++, OMCI_MT_GET, ME_OMCI_CAP, 0, payload, 2);
		if (omci_process_frame(&st, req, OMCI_BASE_FRAME_LEN, resp, sizeof(resp), &rlen) &&
		    resp[8] == OMCI_RES_SUCCESS && pon_get_be32(&resp[11]) >= 40u) {
			uint32_t tbl_len = pon_get_be32(&resp[11]);
			/* Intervening scalar GET on ONU-G must NOT wipe table snapshot! */
			pon_put_be16(&payload[0], 0x8000u);
			build_base_req(req, tcid++, OMCI_MT_GET, ME_ONU_G, 0, payload, 2);
			omci_process_frame(&st, req, OMCI_BASE_FRAME_LEN, resp, sizeof(resp), &rlen);

			/* Now GetNext seq=0 (29B) + out-of-range seq -> PARAM_ERR(3) */
			pon_put_be16(&payload[0], 0x8000u);
			pon_put_be16(&payload[2], 0u);
			build_base_req(req, tcid++, OMCI_MT_GET_NEXT, ME_OMCI_CAP, 0, payload, 4);
			bool gn0 = omci_process_frame(&st, req, OMCI_BASE_FRAME_LEN, resp, sizeof(resp), &rlen) &&
				   resp[8] == OMCI_RES_SUCCESS && pon_get_be16(&resp[11]) == ME_ONU_DATA;
			pon_put_be16(&payload[2], (uint16_t)(tbl_len / 29u + 5u));
			build_base_req(req, tcid++, OMCI_MT_GET_NEXT, ME_OMCI_CAP, 0, payload, 4);
			bool gn_oob = omci_process_frame(&st, req, OMCI_BASE_FRAME_LEN, resp, sizeof(resp), &rlen) &&
				      resp[8] == OMCI_RES_PARAM_ERR;
			t_tbl_next = gn0 && gn_oob;
		}
	}

	/* 2.5 Baseline MIB Upload (strictly 2B count, NO result prefix) + Next */
	build_base_req(req, tcid, OMCI_MT_MIB_UPLOAD, ME_ONU_DATA, 0, NULL, 0);
	if (omci_process_frame(&st, req, OMCI_BASE_FRAME_LEN, resp, sizeof(resp), &rlen) &&
	    verify_base_wire(resp, rlen, tcid, OMCI_MT_MIB_UPLOAD, ME_ONU_DATA, 0)) {
		upload_cnt = pon_get_be16(&resp[8]);
		if (upload_cnt > 10u) {
			t_upload = true;
			for (seq = 0; seq < upload_cnt; seq++) {
				tcid++;
				pon_put_be16(&payload[0], seq);
				build_base_req(req, tcid, OMCI_MT_MIB_UPLOAD_NEXT,
					       ME_ONU_DATA, 0, payload, 2);
				if (!omci_process_frame(&st, req, OMCI_BASE_FRAME_LEN,
							resp, sizeof(resp), &rlen) ||
				    pon_get_be16(&resp[8]) == 0 ||
				    pon_get_be16(&resp[8]) == ME_CTC_LOID_ALT ||
				    pon_get_be16(&resp[8]) == ME_HW_ONT_IMG_MODE) {
					t_upload = false;
					break;
				}
			}
		}
	}
	tcid++;

	/* 2.6 Create GEM CTP + Idempotent repeat + Retransmission cache test */
	memset(payload, 0, sizeof(payload));
	pon_put_be16(&payload[0], 1024u);
	pon_put_be16(&payload[2], 0x8000u);
	payload[4] = 3u;
	pon_put_be16(&payload[5], 0x8000u);
	pon_put_be16(&payload[9], 0x8000u);
	build_base_req(req, tcid, OMCI_MT_CREATE, ME_GEM_CTP, 0x0100u, payload, 14);
	if (omci_process_frame(&st, req, OMCI_BASE_FRAME_LEN, resp, sizeof(resp), &rlen) &&
	    resp[8] == OMCI_RES_SUCCESS && st.gem_count == 1 && st.mib_data_sync == 1) {
		uint64_t hits_before = st.retx_hits;
		/* Exact retransmission (same TCI) hits retx cache */
		bool r_hit = omci_process_frame(&st, req, OMCI_BASE_FRAME_LEN, resp, sizeof(resp), &rlen) &&
			     resp[8] == OMCI_RES_SUCCESS && st.retx_hits == hits_before + 1 &&
			     st.mib_data_sync == 1;
		/* New TCI with identical payload -> idempotent SUCCESS without bumping sync */
		tcid++;
		build_base_req(req, tcid, OMCI_MT_CREATE, ME_GEM_CTP, 0x0100u, payload, 14);
		bool idem = omci_process_frame(&st, req, OMCI_BASE_FRAME_LEN, resp, sizeof(resp), &rlen) &&
			    resp[8] == OMCI_RES_SUCCESS && st.mib_data_sync == 1;
		/* New TCI with different payload -> INSTANCE_EXISTS (7) */
		tcid++;
		pon_put_be16(&payload[0], 1025u);
		build_base_req(req, tcid, OMCI_MT_CREATE, ME_GEM_CTP, 0x0100u, payload, 14);
		bool conflict = omci_process_frame(&st, req, OMCI_BASE_FRAME_LEN, resp, sizeof(resp), &rlen) &&
				resp[8] == OMCI_RES_INST_EXISTS;
		t_retx = r_hit;
		t_gem = idem && conflict;
	}
	tcid++;

	/* 2.7 Set CTC LOID auth_status=1 + verify survives MIB Reset! */
	pon_put_be16(&payload[0], 0x1000u);
	payload[2] = 0x01u;
	build_base_req(req, tcid++, OMCI_MT_SET, ME_CTC_LOID_ALT, 0, payload, 3);
	if (omci_process_frame(&st, req, OMCI_BASE_FRAME_LEN, resp, sizeof(resp), &rlen) &&
	    resp[8] == OMCI_RES_SUCCESS && st.loid_auth_code == 1)
		t_loid = true;

	/* 2.8 Corrupted AAL5 CRC-32 rejection */
	build_base_req(req, tcid++, OMCI_MT_MIB_RESET, ME_ONU_DATA, 0, NULL, 0);
	req[47] ^= 0x01u;
	{
		uint64_t before = st.crc_errors;
		if (!omci_process_frame(&st, req, OMCI_BASE_FRAME_LEN, resp, sizeof(resp), &rlen) &&
		    st.crc_errors == before + 1)
			t_crc = true;
	}

	/* 3. Extended 0x0B + Real-World OLT MEs + Datapath Suite */
	/* 3.1 Extended Get: opt_mask & exec_mask BEFORE values! */
	pon_put_be16(&payload[0], 0x8001u); /* Attr 1 (4B) + unknown Attr 16 -> opt=0x0001 */
	req_len = build_ext_req(req, tcid++, OMCI_MT_GET, ME_ONU_G, 0, payload, 2);
	if (omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen) &&
	    verify_ext_wire(resp, rlen, (uint16_t)(tcid - 1), OMCI_MT_GET, ME_ONU_G, 0) &&
	    resp[10] == OMCI_RES_ATTR_FAILED &&
	    pon_get_be16(&resp[11]) == 0x8000u && /* ret_mask */
	    pon_get_be16(&resp[13]) == 0x0001u && /* opt_mask BEFORE values! */
	    pon_get_be16(&resp[15]) == 0x0000u && /* exec_mask BEFORE values! */
	    pon_get_be16(&resp[8]) == 11u)        /* 7 + 4B vendor_id */
		e_get_ord = true;

	/* 3.2 Extended MIB Upload Next: 2B len header + empty (content_len=0) at EOF */
	req_len = build_ext_req(req, tcid++, OMCI_MT_MIB_UPLOAD, ME_ONU_DATA, 0, NULL, 0);
	if (omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen)) {
		uint16_t ext_cnt = pon_get_be16(&resp[10]);
		pon_put_be16(&payload[0], 0u);
		req_len = build_ext_req(req, tcid++, OMCI_MT_MIB_UPLOAD_NEXT, ME_ONU_DATA, 0, payload, 2);
		bool r0 = omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen) &&
			  pon_get_be16(&resp[8]) == (uint16_t)(8u + pon_get_be16(&resp[10]));
		pon_put_be16(&payload[0], ext_cnt); /* EOF */
		req_len = build_ext_req(req, tcid++, OMCI_MT_MIB_UPLOAD_NEXT, ME_ONU_DATA, 0, payload, 2);
		bool eof = omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen) &&
			   pon_get_be16(&resp[8]) == 0u && rlen == 14u;
		e_up_eof = r0 && eof;
	}

	/* 3.3 Huawei 8-byte ME 280 CREATE & 11-byte ME 268 CREATE */
	pon_put_be32(&payload[0], 100000000u);
	pon_put_be32(&payload[4], 200000000u);
	req_len = build_ext_req(req, tcid++, OMCI_MT_CREATE, ME_TRAF_DESC, 1u, payload, 8);
	if (omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen) &&
	    resp[10] == OMCI_RES_SUCCESS && pon_get_be16(&resp[8]) == 3u)
		e_hw280 = true;

	memset(payload, 0, 11);
	pon_put_be16(&payload[0], 2048u);
	pon_put_be16(&payload[2], 0x8000u);
	payload[4] = 3u;
	pon_put_be16(&payload[5], 0x8000u);
	req_len = build_ext_req(req, tcid++, OMCI_MT_CREATE, ME_GEM_CTP, 0x0200u, payload, 11);
	if (omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen) &&
	    resp[10] == OMCI_RES_SUCCESS)
		e_hw268 = true;

	/* 3.4 ME 47 auto-creates & auto-deletes companion ME 79 */
	memset(payload, 0, 6);
	pon_put_be16(&payload[0], 0x0001u); /* bridge ptr */
	payload[2] = 1u; payload[3] = 3u;   /* port 1, 802.1p mapper */
	pon_put_be16(&payload[4], 0x0001u);
	req_len = build_ext_req(req, tcid++, OMCI_MT_CREATE, ME_MAC_BRIDGE_PORT, 0x0010u, payload, 6);
	if (omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen) &&
	    resp[10] == OMCI_RES_SUCCESS) {
		pon_put_be16(&payload[0], 0x8000u);
		req_len = build_ext_req(req, tcid++, OMCI_MT_GET, ME_MAC_BP_PREASSIGN, 0x0010u, payload, 2);
		bool created79 = omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen) &&
				 resp[10] == OMCI_RES_SUCCESS;
		req_len = build_ext_req(req, tcid++, OMCI_MT_DELETE, ME_MAC_BRIDGE_PORT, 0x0010u, NULL, 0);
		omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen);
		req_len = build_ext_req(req, tcid++, OMCI_MT_GET, ME_MAC_BP_PREASSIGN, 0x0010u, payload, 2);
		bool deleted79 = omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen) &&
				 resp[10] == OMCI_RES_UNKNOWN_INST;
		e_me47_79 = created79 && deleted79;
	}

	/* 3.5 Real ME 272 GAL Ethernet Profile (default 1518 on empty create) */
	req_len = build_ext_req(req, tcid++, OMCI_MT_CREATE, ME_GAL_ETH_PROFILE, 1u, NULL, 0);
	if (omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen) &&
	    resp[10] == OMCI_RES_SUCCESS) {
		pon_put_be16(&payload[0], 0x8000u);
		req_len = build_ext_req(req, tcid++, OMCI_MT_GET, ME_GAL_ETH_PROFILE, 1u, payload, 2);
		if (omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen) &&
		    resp[10] == OMCI_RES_SUCCESS && pon_get_be16(&resp[17]) == 1518u)
			e_me272 = true;
	}

	/* 3.6 ME 171: 3 default rows + multi-row Set + 0xFF*8 delete + GetNext */
	payload[0] = 2u; /* assoc_type = MAC bridge port */
	pon_put_be16(&payload[1], 0x0020u);
	req_len = build_ext_req(req, tcid++, OMCI_MT_CREATE, ME_EXT_VLAN_TAG, 1u, payload, 3);
	if (omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen) &&
	    resp[10] == OMCI_RES_SUCCESS) {
		uint8_t set171[2 + 32];
		pon_put_be16(&payload[0], 0x0400u); /* Attr 6 */
		req_len = build_ext_req(req, tcid++, OMCI_MT_GET, ME_EXT_VLAN_TAG, 1u, payload, 2);
		bool def3 = omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen) &&
			    pon_get_be32(&resp[17]) == 48u; /* 3 * 16B default rows */

		/* Multi-row Set adding 2 rules (VID 100 & VID 200) -> 5 * 16 = 80B */
		pon_put_be16(&set171[0], 0x0400u);
		memset(&set171[2], 0, 32);
		pon_put_be32(&set171[2], 0xF8000000u);
		pon_put_be32(&set171[6], (100u << 15));
		pon_put_be32(&set171[10], 0x000F0000u);
		pon_put_be32(&set171[14], (100u << 3));
		pon_put_be32(&set171[18], 0xF8000000u);
		pon_put_be32(&set171[22], (200u << 15));
		pon_put_be32(&set171[26], 0x000F0000u);
		pon_put_be32(&set171[30], (200u << 3));
		req_len = build_ext_req(req, tcid++, OMCI_MT_SET, ME_EXT_VLAN_TAG, 1u, set171, sizeof(set171));
		omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen);

		pon_put_be16(&payload[0], 0x0400u);
		req_len = build_ext_req(req, tcid++, OMCI_MT_GET, ME_EXT_VLAN_TAG, 1u, payload, 2);
		bool add2 = omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen) &&
			    pon_get_be32(&resp[17]) == 80u;

		/* Delete VID 200 row with trailing 0xFF*8 -> 4 * 16 = 64B */
		pon_put_be16(&set171[0], 0x0400u);
		pon_put_be32(&set171[2], 0xF8000000u);
		pon_put_be32(&set171[6], (200u << 15));
		memset(&set171[10], 0xFF, 8);
		req_len = build_ext_req(req, tcid++, OMCI_MT_SET, ME_EXT_VLAN_TAG, 1u, set171, 18);
		omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen);

		pon_put_be16(&payload[0], 0x0400u);
		req_len = build_ext_req(req, tcid++, OMCI_MT_GET, ME_EXT_VLAN_TAG, 1u, payload, 2);
		bool del1 = omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen) &&
			    pon_get_be32(&resp[17]) == 64u;

		pon_put_be16(&payload[0], 0x0400u); pon_put_be16(&payload[2], 0u);
		req_len = build_ext_req(req, tcid++, OMCI_MT_GET_NEXT, ME_EXT_VLAN_TAG, 1u, payload, 4);
		bool gn = omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen) &&
			  resp[10] == OMCI_RES_SUCCESS && pon_get_be16(&resp[8]) == 67u;
		e_me171 = def3 && add2 && del1 && gn;
	}

	/* 3.7 ME 263 ANI-G MT=18 (1B & Huawei 3B) -> async MT=27 15B 5-TLV + ONU-G [0x55] */
	{
		uint16_t hi_tci = 0x8123u;
		st.ddm.valid = true;
		st.ddm.vcc_uv = 3300000u; /* 165 * 20mV */
		st.ddm.rx_mdbm = -20000;  /* (-20000+30000)/2 = 5000 */
		st.ddm.tx_mdbm = 2000;    /* (2000+30000)/2 = 16000 */
		st.ddm.tx_bias_ua = 12000u; /* 6000 * 2uA */
		st.ddm.temp_mc = 45000;   /* 11520 */

		/* Standard 1B test 0x07 */
		payload[0] = 0x07u;
		req_len = build_ext_req(req, hi_tci, OMCI_MT_TEST, ME_ANI_G, 0x8001u, payload, 1);
		if (omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen) &&
		    resp[10] == OMCI_RES_SUCCESS &&
		    omci_pop_async_tx(&st, async, sizeof(async), &alen) &&
		    pon_get_be16(&async[0]) == hi_tci && async[2] == OMCI_MT_TEST_RESULT &&
		    pon_get_be16(&async[8]) == 15u &&
		    async[10] == 0x01u && pon_get_be16(&async[11]) == 165u &&
		    async[13] == 0x03u && pon_get_be16(&async[14]) == 5000u &&
		    async[16] == 0x05u && pon_get_be16(&async[17]) == 16000u &&
		    async[19] == 0x09u && pon_get_be16(&async[20]) == 6000u &&
		    async[22] == 0x0Cu)
			e_anig_1b = true;

		/* Huawei 3-byte format (0x07 in payload[2]) on ANI-G inst=1 alias with SAME TCI (bypass retx!) */
		payload[0] = 0x00u; payload[1] = 0x00u; payload[2] = 0x07u;
		req_len = build_ext_req(req, hi_tci, OMCI_MT_TEST, ME_ANI_G, 1u, payload, 3);
		if (omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen) &&
		    resp[10] == OMCI_RES_SUCCESS &&
		    omci_pop_async_tx(&st, async, sizeof(async), &alen) &&
		    pon_get_be16(&async[8]) == 15u)
			e_anig_3b = true;

		/* ANI-G Attr 10/14 live DDM GET cache invalidation (same TCI after rx_mdbm changes!) */
		{
			uint16_t ddm_tci = tcid++;
			pon_put_be16(&payload[0], 0x0044u); /* Attr 10 (rx) + Attr 14 (tx) */
			req_len = build_ext_req(req, ddm_tci, OMCI_MT_GET, ME_ANI_G, 1u, payload, 2);
			bool d1 = omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen) &&
				  resp[10] == OMCI_RES_SUCCESS &&
				  (int16_t)pon_get_be16(&resp[17]) == -10000 &&
				  (int16_t)pon_get_be16(&resp[19]) == 1000;
			st.ddm.rx_mdbm = -18000; /* -> -9000 */
			bool d2 = omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen) &&
				  resp[10] == OMCI_RES_SUCCESS &&
				  (int16_t)pon_get_be16(&resp[17]) == -9000;
			e_anig_ddm = d1 && d2;
		}

		/* ONU-G self-test 0x07 -> [0x55] */
		payload[0] = 0x07u;
		req_len = build_ext_req(req, tcid++, OMCI_MT_TEST, ME_ONU_G, 0, payload, 1);
		if (omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen) &&
		    omci_pop_async_tx(&st, async, sizeof(async), &alen) &&
		    async[2] == OMCI_MT_TEST_RESULT && async[10] == 0x55u)
			e_onug_t = true;
	}

	/* 3.8 Carrier / Vendor MEs, Huawei MA5800 PM MEs & ME 287 hiding */
	{
		/* Verify 0xFFFA survived earlier Set(auth=1) across MIB Reset */
		req_len = build_ext_req(req, tcid++, OMCI_MT_MIB_RESET, ME_ONU_DATA, 0, NULL, 0);
		omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen);
		pon_put_be16(&payload[0], 0x1000u);
		req_len = build_ext_req(req, tcid++, OMCI_MT_GET, ME_CTC_LOID_ALT, 0, payload, 2);
		bool fffa_survived = omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen) &&
				     resp[10] == OMCI_RES_SUCCESS && resp[17] == 0x01u;

		/* Verify 0xFFF9, 0xFFB1, ZTE 247:0 Attr 3 (mask=0x2000!), 350, 373, 0xFF32 (+Set 0xf000), 0xFF42 */
		pon_put_be16(&payload[0], 0x8000u);
		req_len = build_ext_req(req, tcid++, OMCI_MT_GET, ME_CTC_EXT_CAP, 0, payload, 2);
		bool ok_fff9 = omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen) &&
			       resp[10] == OMCI_RES_SUCCESS;
		req_len = build_ext_req(req, tcid++, OMCI_MT_GET, ME_CUC_EXT_CAP, 0, payload, 2);
		bool ok_ffb1 = omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen) &&
			       resp[10] == OMCI_RES_SUCCESS;
		pon_put_be16(&payload[0], 0x2000u); /* ZTE XG-PON 10-14s deactivate check: ME 247:0 Attr 3! */
		req_len = build_ext_req(req, tcid++, OMCI_MT_GET, ME_ZTE_PRIV_247, 0, payload, 2);
		bool ok_247 = omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen) &&
			      resp[10] == OMCI_RES_SUCCESS && pon_get_be16(&resp[11]) == 0x2000u;
		pon_put_be16(&payload[0], 0x8000u);
		req_len = build_ext_req(req, tcid++, OMCI_MT_GET, ME_HW_ONT_IMG_MODE, 0, payload, 2);
		bool ok_350 = omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen) &&
			      resp[10] == OMCI_RES_SUCCESS;
		pon_put_be16(&payload[0], 0x0004u); /* Huawei ME 373 Attr 14 */
		req_len = build_ext_req(req, tcid++, OMCI_MT_GET, ME_HW_PRIV_373, 0, payload, 2);
		bool ok_373 = omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen) &&
			      resp[10] == OMCI_RES_SUCCESS;
		req_len = build_ext_req(req, tcid++, OMCI_MT_CREATE, ME_HW_PRIV_FF32, 0u, NULL, 0);
		bool ok_ff32_c = omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen) &&
				 resp[10] == OMCI_RES_SUCCESS;
		pon_put_be16(&payload[0], 0xF000u);
		payload[2] = 1; payload[3] = 1; payload[4] = 1; payload[5] = 1;
		req_len = build_ext_req(req, tcid++, OMCI_MT_SET, ME_HW_PRIV_FF32, 0u, payload, 6);
		bool ok_ff32 = ok_ff32_c &&
			       omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen) &&
			       resp[10] == OMCI_RES_SUCCESS;
		req_len = build_ext_req(req, tcid++, OMCI_MT_CREATE, ME_HW_PRIV_FF42, 1u, NULL, 0);
		bool ok_ff42 = omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen) &&
			       resp[10] == OMCI_RES_SUCCESS;

		/* Huawei MA5800 / OpenONU PM MEs: 341, 344, 345, 346, 425, 426, 453 */
		static const uint16_t pm_list[] = { 341u, 344u, 345u, 346u, 425u, 426u, 453u };
		size_t pi;
		e_pm_mes = true;
		for (pi = 0; pi < sizeof(pm_list) / sizeof(pm_list[0]); pi++) {
			req_len = build_ext_req(req, tcid++, OMCI_MT_CREATE, pm_list[pi], 1u, NULL, 0);
			if (!omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen) ||
			    resp[10] != OMCI_RES_SUCCESS)
				e_pm_mes = false;
			pon_put_be16(&payload[0], 0x2000u);
			req_len = build_ext_req(req, tcid++, OMCI_MT_GET_CURRENT_DATA, pm_list[pi], 1u, payload, 2);
			if (!omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen) ||
			    resp[10] != OMCI_RES_SUCCESS)
				e_pm_mes = false;
		}

		/* ME 287 MUST hide Huawei 350, 351 & 373 */
		bool hide_350_351 = !me287_contains_class(&st, ME_HW_ONT_IMG_MODE) &&
				    !me287_contains_class(&st, ME_HW_PM_351) &&
				    !me287_contains_class(&st, ME_HW_PRIV_373) &&
				    me287_contains_class(&st, ME_ONU_G);

		/* Non-LOID config MUST hide 0xFFFA (return 0x04 UNKNOWN_ME & omit from ME 287) */
		struct omci_state sn_only;
		omci_config_defaults(&cfg);
		cfg.auth_mode = PON_AUTH_SN;
		omci_init(&sn_only, &cfg);
		sn_only.skip_sysfs_sync = true;
		pon_put_be16(&payload[0], 0x8000u);
		req_len = build_ext_req(req, tcid++, OMCI_MT_GET, ME_CTC_LOID_ALT, 0, payload, 2);
		bool hide_fffa = omci_process_frame(&sn_only, req, req_len, resp, sizeof(resp), &rlen) &&
				 resp[10] == OMCI_RES_UNKNOWN_ME &&
				 !me287_contains_class(&sn_only, ME_CTC_LOID_ALT);
		omci_destroy(&sn_only);

		/* Verify omcc_version hex & decimal parsing + ONU-G Reboot rate limiter (3 per 10min) */
		uint8_t ov1 = 0, ov2 = 0, ov3 = 0;
		bool omcc_ok = parse_omcc_version("0xb4", &ov1) && ov1 == 0xB4u &&
			       parse_omcc_version("160", &ov2) && ov2 == 0xA0u &&
			       parse_omcc_version("180", &ov3) && ov3 == 0xB4u;
		req_len = build_ext_req(req, tcid++, OMCI_MT_REBOOT, ME_ONU_G, 0, NULL, 0);
		omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen);
		bool rb1 = (resp[10] == OMCI_RES_SUCCESS && st.pending_pon_bounce && st.reboot_events == 1u);
		st.pending_pon_bounce = false;
		omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen);
		st.pending_pon_bounce = false;
		omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen);
		st.pending_pon_bounce = false;
		/* 4th reboot within 10min must be rate-limited (no pending_pon_bounce!) */
		omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen);
		e_reboot = omcc_ok && rb1 && !st.pending_pon_bounce && st.reboot_events == 3u;

		e_carrier = fffa_survived && ok_fff9 && ok_ffb1 && ok_247 &&
			    ok_350 && ok_373 && ok_ff32 && ok_ff42 && hide_fffa;
		e_me287 = hide_350_351 && hide_fffa;
	}

	/* 3.9 Datapath Graph Solver + OMCC T-CONT 0 Protection */
	{
		/* Set T-CONT 0x8000 = Alloc-ID 0 (OMCC -> MUST BE REJECTED!), 0x8001 = Alloc-ID 1024 */
		pon_put_be16(&payload[0], 0x8000u);
		pon_put_be16(&payload[2], 0u);
		req_len = build_ext_req(req, tcid++, OMCI_MT_SET, ME_TCONT, 0x8000u, payload, 4);
		omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen);

		pon_put_be16(&payload[2], 1024u);
		req_len = build_ext_req(req, tcid++, OMCI_MT_SET, ME_TCONT, 0x8001u, payload, 4);
		omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen);

		/* Create GEM CTP 0x0001 on OMCC T-CONT 0x8000 (must NOT appear in datapath!) */
		memset(payload, 0, 14);
		pon_put_be16(&payload[0], 256u); pon_put_be16(&payload[2], 0x8000u); payload[4] = 3u;
		req_len = build_ext_req(req, tcid++, OMCI_MT_CREATE, ME_GEM_CTP, 1u, payload, 14);
		omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen);

		/* Create valid GEM CTP 0x0002 (GEM 1025) on T-CONT 0x8001 (Alloc 1024) */
		pon_put_be16(&payload[0], 1025u); pon_put_be16(&payload[2], 0x8001u); payload[4] = 3u;
		req_len = build_ext_req(req, tcid++, OMCI_MT_CREATE, ME_GEM_CTP, 2u, payload, 14);
		omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen);

		/* Create GEM IWTP 2 -> GEM CTP 2 */
		memset(payload, 0, 9);
		pon_put_be16(&payload[0], 2u); payload[2] = 5u; pon_put_be16(&payload[3], 1u);
		req_len = build_ext_req(req, tcid++, OMCI_MT_CREATE, ME_GEM_IWTP, 2u, payload, 9);
		omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen);

		/* Create 802.1p Mapper 1 -> IWTP 2 */
		memset(payload, 0, 21);
		pon_put_be16(&payload[2], 2u);
		req_len = build_ext_req(req, tcid++, OMCI_MT_CREATE, ME_DOT1P_MAPPER, 1u, payload, 21);
		omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen);

		/* Create Bridge Port 0x0101 -> Mapper 1 + ME 84 VID 41 (and ignore 4095!) */
		memset(payload, 0, 14);
		pon_put_be16(&payload[0], 1u); payload[2] = 1u; payload[3] = 3u; pon_put_be16(&payload[4], 1u);
		req_len = build_ext_req(req, tcid++, OMCI_MT_CREATE, ME_MAC_BRIDGE_PORT, 0x0101u, payload, 14);
		omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen);

		memset(payload, 0, 26);
		pon_put_be16(&payload[0], 41u);
		pon_put_be16(&payload[2], 4095u); /* must be ignored! */
		payload[24] = 0x10u; /* valid G.988 fwd_op */
		payload[25] = 2u;
		req_len = build_ext_req(req, tcid++, OMCI_MT_CREATE, ME_VLAN_FILTER, 0x0101u, payload, 26);
		omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen);

		/* ME 309 Multicast Operations Profile: row_part_id == 0 & Attr 16 tag_ctrl in {2,3,4} */
		memset(payload, 0, 26);
		payload[0] = 2u; payload[1] = 0u; payload[2] = 1u;
		payload[23] = 2u; /* Attr 16 tag_ctrl = 2 (valid!) */
		pon_put_be16(&payload[24], 50u); /* DS mcast VID 50 */
		req_len = build_ext_req(req, tcid++, OMCI_MT_CREATE, ME_MC_OPER_PROFILE, 1u, payload, 26);
		omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen);

		/* Add 2 ACL rows: part 0 (VID 51 -> extracted) and part 1 (VID 99 -> MUST NOT extract!) */
		{
			uint8_t acl[2 + 48];
			memset(acl, 0, sizeof(acl));
			pon_put_be16(&acl[0], 0x0200u); /* Attr 7 Dynamic ACL */
			/* Row 0: ctrl=1 (set), part=0, key=1 -> 0x4001; VID 51 @ bytes 4..5 */
			pon_put_be16(&acl[2], 0x4001u);
			pon_put_be16(&acl[2 + 4], 51u);
			/* Row 1: ctrl=1 (set), part=1, key=1 -> 0x4801; VID 99 @ bytes 4..5 */
			pon_put_be16(&acl[26], 0x4801u);
			pon_put_be16(&acl[26 + 4], 99u);
			req_len = build_ext_req(req, tcid++, OMCI_MT_SET, ME_MC_OPER_PROFILE, 1u, acl, sizeof(acl));
			omci_process_frame(&st, req, req_len, resp, sizeof(resp), &rlen);
		}

		/* Verify datapath: 1 T-CONT (1024, NOT 0!), 1 path (GEM 1025, VID 41), mcast VIDs {51,50} (NO 99!) */
		bool mc_ok = (st.dp.mcast_vlan_count == 2u &&
			      ((st.dp.mcast_vlans[0] == 51u && st.dp.mcast_vlans[1] == 50u) ||
			       (st.dp.mcast_vlans[0] == 50u && st.dp.mcast_vlans[1] == 51u)));
		e_dp = (st.dp.tcont_count == 1 && st.dp.tcont_alloc_ids[0] == 1024u &&
			st.dp.path_count == 1 && st.dp.paths[0].gem_port_id == 1025u &&
			st.dp.paths[0].alloc_id == 1024u && st.dp.paths[0].vlan_id == 41u &&
			mc_ok && st.dp.service_ready);
	}

	/* 4. ME 332 Enhanced Security Suite */
	bool me332_pass = selftest_me332_suite(&m_cmac, &m_hmac, &m_msk_ord, &m_sn_psk,
					       &m_zpsk, &m_zte17, &m_comb, &m_bcast,
					       &m_avc, &m_dis);

	/* 5. EPON CTC + Huawei 0xE7 OAM Suite */
	bool oam_pass = selftest_oam_suite(&o_disc, &o_fe, &o_hw_loid, &o_nak,
					   &o_3set, &o_quiet, &o_c7_01, &o_c7_05,
					   &o_c7_0c, &o_c7_21, &o_churn, &o_dba,
					   &o_e7, &o_hyb, &o_setok_stall);

	/* 6. Kernel /dev/bcm6856_omci loopback (48B + Extended 0x0B) if present */
	if (access(d->omci_dev_path, F_OK) == 0 && access(SYSFS_OMCI_LOOPBACK, F_OK) == 0) {
		lb_exec = true;
		if (!write_sysfs_str(SYSFS_OMCI_LOOPBACK, "1\n")) {
			lb_reason = "failed to enable omci_loopback";
		} else {
			int fd = open(d->omci_dev_path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
			if (fd < 0) {
				lb_reason = "failed to open omci device";
			} else {
				uint8_t drain[OMCI_EXT_MAX_FRAME_LEN], rx[OMCI_EXT_MAX_FRAME_LEN];
				struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
				ssize_t nw, nr;
				bool b48_ok = false, ext_ok = false;

				while (read(fd, drain, sizeof(drain)) > 0)
					;
				pon_put_be16(&payload[0], 0xC000u);
				build_base_req(req, 0x5A5Au, OMCI_MT_GET, ME_ONU_G, 0, payload, 2);
				nw = write(fd, req, OMCI_BASE_FRAME_LEN);
				if (nw == OMCI_BASE_FRAME_LEN && poll(&pfd, 1, 500) > 0) {
					nr = read(fd, rx, sizeof(rx));
					if (nr == OMCI_BASE_FRAME_LEN &&
					    memcmp(req, rx, OMCI_BASE_FRAME_LEN) == 0)
						b48_ok = true;
				}
				/* Test 16B Extended 0x0B loopback */
				req_len = build_ext_req(req, 0x5B5Bu, OMCI_MT_GET, ME_ONU_G, 0, payload, 2);
				nw = write(fd, req, req_len);
				if (nw == (ssize_t)req_len && poll(&pfd, 1, 500) > 0) {
					nr = read(fd, rx, sizeof(rx));
					if (nr == (ssize_t)req_len && memcmp(req, rx, req_len) == 0)
						ext_ok = true;
				}
				lb_pass = b48_ok && ext_ok;
				lb_reason = lb_pass ? "ok (48B + Extended 0x0B)" :
					    (!b48_ok ? "48B loopback failed" : "Extended 0x0B loopback failed");
				close(fd);
			}
			(void)write_sysfs_str(SYSFS_OMCI_LOOPBACK, "0\n");
		}
	}

	/* 7. Kernel /dev/bcm6856_oam loopback (60B) if present */
	if (access(d->oam_dev_path, F_OK) == 0 && access(SYSFS_OAM_LOOPBACK, F_OK) == 0) {
		oam_lb_exec = true;
		if (!write_sysfs_str(SYSFS_OAM_LOOPBACK, "1\n")) {
			oam_lb_reason = "failed to enable oam_loopback";
		} else {
			int fd = open(d->oam_dev_path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
			if (fd < 0) {
				oam_lb_reason = "failed to open oam device";
			} else {
				uint8_t tx60[60], rx60[128];
				struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
				ssize_t nw, nr;
				static const uint8_t pdu4[4] = { 0x03, 0x00, 0x50, 0x00 };
				while (read(fd, rx60, sizeof(rx60)) > 0)
					;
				(void)build_oam_eth(tx60, cfg.onu_mac, pdu4, sizeof(pdu4));
				nw = write(fd, tx60, sizeof(tx60));
				if (nw == (ssize_t)sizeof(tx60) && poll(&pfd, 1, 500) > 0) {
					nr = read(fd, rx60, sizeof(rx60));
					if (nr == (ssize_t)sizeof(tx60) &&
					    memcmp(tx60, rx60, sizeof(tx60)) == 0) {
						oam_lb_pass = true;
						oam_lb_reason = "ok (60B)";
					} else {
						oam_lb_reason = "oam loopback mismatch";
					}
				} else {
					oam_lb_reason = "oam loopback timeout";
				}
				close(fd);
			}
			(void)write_sysfs_str(SYSFS_OAM_LOOPBACK, "0\n");
		}
	}

	bool mock_pass = t_reset && t_onug && t_onu2g && t_upload && t_gem &&
			 t_loid && t_crc && t_get_ovf && t_tbl_next && t_prio && t_retx;
	bool ext_pass = e_get_ord && e_up_eof && e_hw280 && e_hw268 &&
			e_me47_79 && e_me272 && e_me171 && e_anig_1b &&
			e_anig_3b && e_anig_ddm && e_onug_t && e_carrier &&
			e_pm_mes && e_me287 && e_dp && e_reboot;
	bool overall = cr.passed && mock_pass && ext_pass && me332_pass && oam_pass &&
		       (!lb_exec || lb_pass) && (!oam_lb_exec || oam_lb_pass);

	printf("{\n"
	       "  \"ok\": %s,\n"
	       "  \"passed\": %s,\n"
	       "  \"crypto\": {\n"
	       "    \"passed\": %s,\n"
	       "    \"aal5_crc32\": %s,\n"
	       "    \"aes128_ecb\": %s,\n"
	       "    \"aes128_cmac\": %s,\n"
	       "    \"sha256\": %s,\n"
	       "    \"hmac_sha256\": %s,\n"
	       "    \"md5\": %s\n"
	       "  },\n"
	       "  \"mock_olt\": {\n"
	       "    \"passed\": %s,\n"
	       "    \"mib_reset\": %s,\n"
	       "    \"get_onu_g\": %s,\n"
	       "    \"get_onu2_g\": %s,\n"
	       "    \"get_25b_overflow\": %s,\n"
	       "    \"table_get_next\": %s,\n"
	       "    \"tci_priority_bit\": %s,\n"
	       "    \"retransmit_cache\": %s,\n"
	       "    \"mib_upload\": %s,\n"
	       "    \"mib_upload_records\": %u,\n"
	       "    \"create_gem_ctp\": %s,\n"
	       "    \"set_ctc_loid\": %s,\n"
	       "    \"crc32_reject\": %s,\n"
	       "    \"me_count\": %u,\n"
	       "    \"gem_count\": %u,\n"
	       "    \"mib_data_sync\": %u,\n"
	       "    \"loid_auth_state\": \"%s\"\n"
	       "  },\n"
	       "  \"extended_omci\": {\n"
	       "    \"passed\": %s,\n"
	       "    \"get_mask_order\": %s,\n"
	       "    \"mib_upload_next_eof\": %s,\n"
	       "    \"huawei_me280_short_create\": %s,\n"
	       "    \"huawei_me268_short_create\": %s,\n"
	       "    \"me47_auto_me79\": %s,\n"
	       "    \"me272_gal_eth\": %s,\n"
	       "    \"me171_table_ops\": %s,\n"
	       "    \"ani_g_test_1b\": %s,\n"
	       "    \"ani_g_test_huawei_3b\": %s,\n"
	       "    \"ani_g_live_ddm_get\": %s,\n"
	       "    \"onu_g_test\": %s,\n"
	       "    \"carrier_vendor_mes\": %s,\n"
	       "    \"huawei_pm_mes\": %s,\n"
	       "    \"me287_hiding\": %s,\n"
	       "    \"datapath_solver\": %s,\n"
	       "    \"onu_g_reboot_guard\": %s\n"
	       "  },\n"
	       "  \"me332_security\": {\n"
	       "    \"passed\": %s,\n"
	       "    \"aes_cmac_128\": %s,\n"
	       "    \"hmac_sha_256\": %s,\n"
	       "    \"msk_name_order\": %s,\n"
	       "    \"sn_repeat_psk\": %s,\n"
	       "    \"zero_psk_mode\": %s,\n"
	       "    \"zteg_17b_challenge\": %s,\n"
	       "    \"combined_set_e000_0300\": %s,\n"
	       "    \"broadcast_key_table\": %s,\n"
	       "    \"avc_order\": %s,\n"
	       "    \"disabled_unknown_me\": %s\n"
	       "  },\n"
	       "  \"epon_oam\": {\n"
	       "    \"passed\": %s,\n"
	       "    \"discovery_handshake\": %s,\n"
	       "    \"ctc_fe_versions\": %s,\n"
	       "    \"loid_huawei_88b\": %s,\n"
	       "    \"loid_nak_60b\": %s,\n"
	       "    \"mac_3set_auth\": %s,\n"
	       "    \"mac_quiet_5s_auth\": %s,\n"
	       "    \"c7_0001_formats\": %s,\n"
	       "    \"c7_0005_10b\": %s,\n"
	       "    \"c7_000c_sla\": %s,\n"
	       "    \"c7_0021_multi_vlan\": %s,\n"
	       "    \"churning_0x09\": %s,\n"
	       "    \"dba_0x0a\": %s,\n"
	       "    \"huawei_e7_auth\": %s,\n"
	       "    \"huawei_hybrid_set\": %s,\n"
	       "    \"ctc_setok_and_loid_stall\": %s\n"
	       "  },\n"
	       "  \"kernel_loopback\": {\n"
	       "    \"executed\": %s,\n"
	       "    \"passed\": %s,\n"
	       "    \"skipped\": %s,\n"
	       "    \"reason\": \"%s\"\n"
	       "  },\n"
	       "  \"oam_loopback\": {\n"
	       "    \"executed\": %s,\n"
	       "    \"passed\": %s,\n"
	       "    \"skipped\": %s,\n"
	       "    \"reason\": \"%s\"\n"
	       "  }\n"
	       "}\n",
	       overall ? "true" : "false",
	       overall ? "true" : "false",
	       cr.passed ? "true" : "false",
	       cr.aal5_crc32 ? "true" : "false",
	       cr.aes128_ecb ? "true" : "false",
	       cr.aes128_cmac ? "true" : "false",
	       cr.sha256 ? "true" : "false",
	       cr.hmac_sha256 ? "true" : "false",
	       cr.md5 ? "true" : "false",
	       mock_pass ? "true" : "false",
	       t_reset ? "true" : "false",
	       t_onug ? "true" : "false",
	       t_onu2g ? "true" : "false",
	       t_get_ovf ? "true" : "false",
	       t_tbl_next ? "true" : "false",
	       t_prio ? "true" : "false",
	       t_retx ? "true" : "false",
	       t_upload ? "true" : "false",
	       (unsigned int)upload_cnt,
	       t_gem ? "true" : "false",
	       t_loid ? "true" : "false",
	       t_crc ? "true" : "false",
	       (unsigned int)st.me_count,
	       (unsigned int)st.gem_count,
	       (unsigned int)st.mib_data_sync,
	       omci_loid_state_name(st.loid_auth_code),
	       ext_pass ? "true" : "false",
	       e_get_ord ? "true" : "false",
	       e_up_eof ? "true" : "false",
	       e_hw280 ? "true" : "false",
	       e_hw268 ? "true" : "false",
	       e_me47_79 ? "true" : "false",
	       e_me272 ? "true" : "false",
	       e_me171 ? "true" : "false",
	       e_anig_1b ? "true" : "false",
	       e_anig_3b ? "true" : "false",
	       e_anig_ddm ? "true" : "false",
	       e_onug_t ? "true" : "false",
	       e_carrier ? "true" : "false",
	       e_pm_mes ? "true" : "false",
	       e_me287 ? "true" : "false",
	       e_dp ? "true" : "false",
	       e_reboot ? "true" : "false",
	       me332_pass ? "true" : "false",
	       m_cmac ? "true" : "false",
	       m_hmac ? "true" : "false",
	       m_msk_ord ? "true" : "false",
	       m_sn_psk ? "true" : "false",
	       m_zpsk ? "true" : "false",
	       m_zte17 ? "true" : "false",
	       m_comb ? "true" : "false",
	       m_bcast ? "true" : "false",
	       m_avc ? "true" : "false",
	       m_dis ? "true" : "false",
	       oam_pass ? "true" : "false",
	       o_disc ? "true" : "false",
	       o_fe ? "true" : "false",
	       o_hw_loid ? "true" : "false",
	       o_nak ? "true" : "false",
	       o_3set ? "true" : "false",
	       o_quiet ? "true" : "false",
	       o_c7_01 ? "true" : "false",
	       o_c7_05 ? "true" : "false",
	       o_c7_0c ? "true" : "false",
	       o_c7_21 ? "true" : "false",
	       o_churn ? "true" : "false",
	       o_dba ? "true" : "false",
	       o_e7 ? "true" : "false",
	       o_hyb ? "true" : "false",
	       o_setok_stall ? "true" : "false",
	       lb_exec ? "true" : "false",
	       lb_pass ? "true" : "false",
	       lb_exec ? "false" : "true",
	       lb_reason,
	       oam_lb_exec ? "true" : "false",
	       oam_lb_pass ? "true" : "false",
	       oam_lb_exec ? "false" : "true",
	       oam_lb_reason);

	omci_destroy(&st);
	return overall ? 0 : 1;
}

/* ==================== Dual-Protocol Daemon Main Loop ==================== */

static void sync_service_ready_sysfs(const struct daemon_ctx *d, bool *last_ready)
{
	bool ready = d->omci.dp.service_ready || d->oam.service_ready ||
		     d->omci.cfg.force_service_ready;

	if (ready != *last_ready) {
		(void)write_sysfs_str(SYSFS_SERVICE_READY, ready ? "1\n" : "0\n");
		*last_ready = ready;
	}
}

struct status_sig {
	bool omci_ready;
	bool oam_ready;
	bool svc_ready;
	bool me332_auth;
	bool e7_authed;
	uint8_t loid_auth_code;
	uint8_t me332_status;
	uint8_t active_framing;
	int oam_disc_state;
	int oam_auth_state;
};

static struct status_sig capture_status_sig(const struct daemon_ctx *d)
{
	struct status_sig s;

	s.omci_ready = d->omci_ready;
	s.oam_ready = d->oam_ready;
	s.svc_ready = d->omci.dp.service_ready || d->oam.service_ready ||
		      d->omci.cfg.force_service_ready;
	s.me332_auth = d->omci.me332.authenticated;
	s.e7_authed = d->oam.e7_authed;
	s.loid_auth_code = d->omci.loid_auth_code;
	s.me332_status = d->omci.me332.auth_status;
	s.active_framing = d->omci.active_framing;
	s.oam_disc_state = (int)d->oam.disc_state;
	s.oam_auth_state = (int)d->oam.auth_state;
	return s;
}

static bool status_sig_changed(const struct daemon_ctx *d, struct status_sig *prev)
{
	struct status_sig cur = capture_status_sig(d);

	if (memcmp(&cur, prev, sizeof(cur)) != 0) {
		*prev = cur;
		return true;
	}
	return false;
}

static void maybe_flush_status(const struct daemon_ctx *d, uint64_t now,
			       uint64_t *last_write, bool *dirty,
			       struct status_sig *sig, bool force)
{
	bool changed = status_sig_changed(d, sig);

	if (force || changed || (now - *last_write >= STATUS_DEBOUNCE_MS)) {
		write_status_json(d, true);
		*last_write = now;
		*dirty = false;
	} else {
		*dirty = true;
	}
}

static int run_daemon(struct daemon_ctx *d)
{
	struct sigaction sa;
	int omci_fd = -1, oam_fd = -1;
	uint64_t omci_next_open = 0, oam_next_open = 0, last_flush = 0, last_status_write = 0;
	bool last_svc_ready = false, status_dirty = false;
	struct status_sig last_sig;
	uint8_t rx[2048] = { 0 }, tx[2048] = { 0 };
	size_t tx_len;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = handle_signal;
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);
	sigaction(SIGUSR2, &sa, NULL);

	log_event_cb(d, "info", "omcid_started",
		     "BCM6856 G.988 (0x0A+0x0B) OMCI + CTC/Huawei EPON OAM daemon started");
	last_sig = capture_status_sig(d);
	write_status_json(d, true);
	last_flush = mono_time_ms();
	last_status_write = last_flush;

	while (!g_stop) {
		uint64_t now = mono_time_ms();
		struct pollfd pfds[2];
		int nfds = 0, omci_idx = -1, oam_idx = -1;

		if (g_reload) {
			struct pon_daemon_config new_cfg;
			g_reload = 0;
			/* Clean reset to factory defaults before re-parsing UCI! */
			reload_full_config(&new_cfg, d->uci_path);
			omci_apply_config(&d->omci, &new_cfg);
			oam_apply_config(&d->oam, &new_cfg);
			omci_refresh_optical(&d->omci);
			omci_refresh_eth_carriers(&d->omci);
			sync_service_ready_sysfs(d, &last_svc_ready);
			maybe_flush_status(d, now, &last_status_write, &status_dirty, &last_sig, true);
			last_flush = now;
			log_event_cb(d, "info", "omcid_reloaded", "Reloaded PON config from factory + UCI");
		}

		if (g_dump) {
			g_dump = 0;
			omci_refresh_optical(&d->omci);
			omci_refresh_eth_carriers(&d->omci);
			write_mib_dump_json(d);
			log_event_cb(d, "info", "omcid_mib_dump", d->mib_dump_path);
		}

		/* Open /dev/bcm6856_omci with 1s reopen backoff */
		if (omci_fd < 0 && now >= omci_next_open) {
			omci_fd = open(d->omci_dev_path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
			if (omci_fd >= 0) {
				d->omci_ready = true;
				maybe_flush_status(d, now, &last_status_write, &status_dirty, &last_sig, true);
				log_event_cb(d, "info", "omci_dev_open", d->omci_dev_path);
			} else {
				d->omci_ready = false;
				omci_next_open = now + 1000ULL;
			}
		}

		/* Open /dev/bcm6856_oam with 1s reopen backoff */
		if (oam_fd < 0 && now >= oam_next_open) {
			oam_fd = open(d->oam_dev_path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
			if (oam_fd >= 0) {
				d->oam_ready = true;
				maybe_flush_status(d, now, &last_status_write, &status_dirty, &last_sig, true);
				log_event_cb(d, "info", "oam_dev_open", d->oam_dev_path);
			} else {
				d->oam_ready = false;
				oam_next_open = now + 1000ULL;
			}
		}

		if (omci_fd >= 0) {
			omci_idx = nfds++;
			pfds[omci_idx].fd = omci_fd;
			pfds[omci_idx].events = POLLIN;
			pfds[omci_idx].revents = 0;
		}
		if (oam_fd >= 0) {
			oam_idx = nfds++;
			pfds[oam_idx].fd = oam_fd;
			pfds[oam_idx].events = POLLIN;
			pfds[oam_idx].revents = 0;
		}

		if (nfds > 0) {
			int rc = poll(pfds, (nfds_t)nfds, 250);
			now = mono_time_ms();

			if (rc > 0 && omci_idx >= 0) {
				if (pfds[omci_idx].revents & (POLLERR | POLLHUP | POLLNVAL)) {
					/* Preserve MIB across transient link drops! */
					close(omci_fd);
					omci_fd = -1;
					d->omci_ready = false;
					omci_next_open = now + 1000ULL;
					maybe_flush_status(d, now, &last_status_write, &status_dirty, &last_sig, true);
				} else if (pfds[omci_idx].revents & POLLIN) {
					ssize_t n = read(omci_fd, rx, sizeof(rx));
					if (n >= (ssize_t)OMCI_EXT_MIN_LEN) {
						if (omci_process_frame(&d->omci, rx, (size_t)n,
								       tx, sizeof(tx), &tx_len) &&
						    tx_len > 0) {
							ssize_t nw = write(omci_fd, tx, tx_len);
							if (nw < 0 && errno != EAGAIN &&
							    errno != EINTR && errno != ENETDOWN) {
								close(omci_fd);
								omci_fd = -1;
								d->omci_ready = false;
								omci_next_open = now + 1000ULL;
							}
						}
						/* Install derived ME 332 PLOAM_IK strictly AFTER sending Set Response! */
						(void)omci_flush_pending_hw_keys(&d->omci);
						/* Drain queued async AVCs / Alarms / TestResults */
						while (omci_fd >= 0 &&
						       omci_pop_async_tx(&d->omci, tx, sizeof(tx), &tx_len)) {
							ssize_t nw = write(omci_fd, tx, tx_len);
							if (nw < 0 && errno != EAGAIN &&
							    errno != EINTR && errno != ENETDOWN) {
								close(omci_fd);
								omci_fd = -1;
								d->omci_ready = false;
								omci_next_open = now + 1000ULL;
							}
						}
						sync_service_ready_sysfs(d, &last_svc_ready);
						maybe_flush_status(d, now, &last_status_write, &status_dirty, &last_sig, false);
					} else if (n < 0 && errno != EAGAIN &&
						   errno != EINTR && errno != ENETDOWN) {
						close(omci_fd);
						omci_fd = -1;
						d->omci_ready = false;
						omci_next_open = now + 1000ULL;
						maybe_flush_status(d, now, &last_status_write, &status_dirty, &last_sig, true);
					}
				}
			}

			if (rc > 0 && oam_idx >= 0) {
				if (pfds[oam_idx].revents & (POLLERR | POLLHUP | POLLNVAL)) {
					close(oam_fd);
					oam_fd = -1;
					d->oam_ready = false;
					oam_next_open = now + 1000ULL;
					maybe_flush_status(d, now, &last_status_write, &status_dirty, &last_sig, true);
				} else if (pfds[oam_idx].revents & POLLIN) {
					ssize_t n = read(oam_fd, rx, sizeof(rx));
					if (n >= 4) {
						if (oam_process_frame(&d->oam, rx, (size_t)n, now,
								      tx, sizeof(tx), &tx_len) &&
						    tx_len > 0) {
							/* Program EPON Triple Churning key into HW MAC BEFORE sending 0x01 reply */
							uint8_t c_llid = 0, c_kidx = 0, c_key[3];
							if (oam_consume_churn_key(&d->oam, &c_llid, &c_kidx, c_key)) {
								char kcmd[64];
								snprintf(kcmd, sizeof(kcmd),
									 "epon_key %u %u 3 %02x%02x%02x\n",
									 (unsigned int)c_llid,
									 (unsigned int)c_kidx,
									 (unsigned int)c_key[0],
									 (unsigned int)c_key[1],
									 (unsigned int)c_key[2]);
								(void)write_sysfs_str(SYSFS_DATAPATH_CTL, kcmd);
								memset(kcmd, 0, sizeof(kcmd));
								memset(c_key, 0, sizeof(c_key));
							}
							ssize_t nw = write(oam_fd, tx, tx_len);
							if (nw < 0 && errno != EAGAIN &&
							    errno != EINTR && errno != ENETDOWN) {
								close(oam_fd);
								oam_fd = -1;
								d->oam_ready = false;
								oam_next_open = now + 1000ULL;
							}
						}
						sync_service_ready_sysfs(d, &last_svc_ready);
						maybe_flush_status(d, now, &last_status_write, &status_dirty, &last_sig, false);
					} else if (n < 0 && errno != EAGAIN &&
						   errno != EINTR && errno != ENETDOWN) {
						close(oam_fd);
						oam_fd = -1;
						d->oam_ready = false;
						oam_next_open = now + 1000ULL;
						maybe_flush_status(d, now, &last_status_write, &status_dirty, &last_sig, true);
					}
				}
			}
		} else {
			struct timespec ts = { .tv_sec = 0, .tv_nsec = 250000000L };
			nanosleep(&ts, NULL);
			now = mono_time_ms();
		}

		/* OAM periodic 1s keepalive / 5s lost_link / 5s mac_quiet / LOID-stall recovery */
		if (oam_tick(&d->oam, now, tx, sizeof(tx), &tx_len) && tx_len > 0 && oam_fd >= 0) {
			ssize_t nw = write(oam_fd, tx, tx_len);
			if (nw < 0 && errno != EAGAIN && errno != EINTR && errno != ENETDOWN) {
				close(oam_fd);
				oam_fd = -1;
				d->oam_ready = false;
				oam_next_open = now + 1000ULL;
			}
		}

		/* Safe rate-limited PON-link-only bounce after OLT ONU-G Reboot (never hard-reboots Linux!) */
		if (d->omci.pending_pon_bounce && now >= d->omci.pon_bounce_at_ms) {
			struct timespec bts = { .tv_sec = 0, .tv_nsec = 200000000L };
			d->omci.pending_pon_bounce = false;
			omci_flush_retx_cache(&d->omci);
			(void)write_sysfs_str(SYSFS_PON_ENABLED, "0\n");
			nanosleep(&bts, NULL);
			(void)write_sysfs_str(SYSFS_PON_ENABLED, "1\n");
			log_event_cb(d, "info", "omci_pon_bounce",
				     "Completed safe PON-link-only re-registration after OLT Reboot");
		}

		/* EPON soft deregister from CTC 0xC9/0x0001 ResetONU or bounded LOID-stall recovery */
		if (oam_consume_dereg_request(&d->oam)) {
			(void)write_sysfs_str(SYSFS_EPON_DEREGISTER, "0\n");
			log_event_cb(d, "info", "oam_epon_deregister",
				     "Issued EPON soft deregister via /sys/kernel/bcm6856_pon/epon_deregister");
		}

		sync_service_ready_sysfs(d, &last_svc_ready);

		if (status_dirty && (now - last_status_write >= STATUS_DEBOUNCE_MS)) {
			maybe_flush_status(d, now, &last_status_write, &status_dirty, &last_sig, true);
		}

		if (now - last_flush >= 2000ULL) {
			omci_refresh_optical(&d->omci);
			omci_refresh_eth_carriers(&d->omci);
			maybe_flush_status(d, now, &last_status_write, &status_dirty, &last_sig, true);
			last_flush = now;
		}
	}

	if (omci_fd >= 0)
		close(omci_fd);
	if (oam_fd >= 0)
		close(oam_fd);
	d->omci_ready = false;
	d->oam_ready = false;
	write_status_json(d, false);
	log_event_cb(d, "info", "omcid_stopped", "BCM6856 OMCI/OAM daemon stopped");
	return 0;
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [options]\n"
		"  -d <dev>          OMCI char device (default %s)\n"
		"  -o, --oam-dev <dev> EPON OAM char device (default %s)\n"
		"  -s <status_json>  Atomic status JSON (default %s)\n"
		"  --mib-dump <path> SIGUSR2 redacted MIB dump (default %s)\n"
		"  -e <event_log>    Event log file (default %s)\n"
		"  --uci <path>      UCI pon config (default %s)\n"
		"  --vendor <str>    ONU-G Vendor ID (4B)\n"
		"  --serial <str>    ONU-G Serial Number\n"
		"  --equipment <str> ONU2-G Equipment ID (default TEWA-1108V)\n"
		"  --hwver <str>     ONU-G Hardware Version (default V1.0)\n"
		"  --swver <str>     Software Image Version (default ImmortalWrt618)\n"
		"  --omcc <hex>      ONU2-G OMCC Version (0x80..0xb4, default 0xa0)\n"
		"  --loid <str>      LOID\n"
		"  --loid-pass <str> LOID Password\n"
		"  --operator <str>  CTC Operator ID (default CTC)\n"
		"  --selftest        Run full Crypto + OMCI + ME332 + OAM self-test\n",
		prog, DEFAULT_OMCI_DEV, DEFAULT_OAM_DEV, DEFAULT_STATUS_JSON,
		DEFAULT_MIB_DUMP_JSON, DEFAULT_EVENT_LOG, UCI_PON_CONFIG_PATH);
}

int main(int argc, char **argv)
{
	static struct daemon_ctx d;
	struct pon_daemon_config cfg;
	bool selftest = false;
	int i, rc;

	memset(&d, 0, sizeof(d));
	d.omci_dev_path = DEFAULT_OMCI_DEV;
	d.oam_dev_path = DEFAULT_OAM_DEV;
	d.status_path = DEFAULT_STATUS_JSON;
	d.mib_dump_path = DEFAULT_MIB_DUMP_JSON;
	d.event_log_path = DEFAULT_EVENT_LOG;
	d.uci_path = UCI_PON_CONFIG_PATH;

	/* Pass 1: resolve --uci path and --help before loading defaults + UCI so
	 * CLI flags ALWAYS override UCI regardless of argument order. */
	for (i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--uci") == 0 && i + 1 < argc) {
			d.uci_path = argv[++i];
		} else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
			usage(argv[0]);
			return 0;
		} else if ((strcmp(argv[i], "-d") == 0 || strcmp(argv[i], "-o") == 0 ||
			    strcmp(argv[i], "--oam-dev") == 0 || strcmp(argv[i], "-s") == 0 ||
			    strcmp(argv[i], "--mib-dump") == 0 || strcmp(argv[i], "-e") == 0 ||
			    strcmp(argv[i], "--vendor") == 0 || strcmp(argv[i], "--serial") == 0 ||
			    strcmp(argv[i], "--equipment") == 0 || strcmp(argv[i], "--hwver") == 0 ||
			    strcmp(argv[i], "--swver") == 0 || strcmp(argv[i], "--omcc") == 0 ||
			    strcmp(argv[i], "--loid") == 0 || strcmp(argv[i], "--loid-pass") == 0 ||
			    strcmp(argv[i], "--operator") == 0) && i + 1 < argc) {
			i++;
		}
	}

	/* Load factory NVMEM defaults BEFORE UCI config */
	reload_full_config(&cfg, d.uci_path);

	/* Pass 2: apply all CLI flags on top of UCI */
	for (i = 1; i < argc; i++) {
		if (strcmp(argv[i], "-d") == 0 && i + 1 < argc) {
			d.omci_dev_path = argv[++i];
		} else if ((strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--oam-dev") == 0) && i + 1 < argc) {
			d.oam_dev_path = argv[++i];
		} else if (strcmp(argv[i], "-s") == 0 && i + 1 < argc) {
			d.status_path = argv[++i];
		} else if (strcmp(argv[i], "--mib-dump") == 0 && i + 1 < argc) {
			d.mib_dump_path = argv[++i];
		} else if (strcmp(argv[i], "-e") == 0 && i + 1 < argc) {
			d.event_log_path = argv[++i];
		} else if (strcmp(argv[i], "--uci") == 0 && i + 1 < argc) {
			i++;
		} else if (strcmp(argv[i], "--vendor") == 0 && i + 1 < argc) {
			copy_str_safe(cfg.vendor_id, sizeof(cfg.vendor_id), argv[++i]);
			cfg.vendor_id_explicit = true;
		} else if (strcmp(argv[i], "--serial") == 0 && i + 1 < argc) {
			copy_str_safe(cfg.serial_number, sizeof(cfg.serial_number), argv[++i]);
		} else if (strcmp(argv[i], "--equipment") == 0 && i + 1 < argc) {
			copy_str_safe(cfg.equipment_id, sizeof(cfg.equipment_id), argv[++i]);
		} else if (strcmp(argv[i], "--hwver") == 0 && i + 1 < argc) {
			copy_str_safe(cfg.hwver, sizeof(cfg.hwver), argv[++i]);
		} else if (strcmp(argv[i], "--swver") == 0 && i + 1 < argc) {
			copy_str_safe(cfg.swver, sizeof(cfg.swver), argv[++i]);
		} else if (strcmp(argv[i], "--omcc") == 0 && i + 1 < argc) {
			uint8_t omcc = 0;
			if (parse_omcc_version(argv[++i], &omcc))
				cfg.omcc_version = omcc;
		} else if (strcmp(argv[i], "--loid") == 0 && i + 1 < argc) {
			copy_str_safe(cfg.loid, sizeof(cfg.loid), argv[++i]);
		} else if (strcmp(argv[i], "--loid-pass") == 0 && i + 1 < argc) {
			copy_str_safe(cfg.loid_pass, sizeof(cfg.loid_pass), argv[++i]);
		} else if (strcmp(argv[i], "--operator") == 0 && i + 1 < argc) {
			copy_str_safe(cfg.operator_id, sizeof(cfg.operator_id), argv[++i]);
		} else if (strcmp(argv[i], "--selftest") == 0) {
			selftest = true;
		} else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
			usage(argv[0]);
			return 0;
		} else {
			fprintf(stderr, "Unknown option: %s\n", argv[i]);
			usage(argv[0]);
			return 1;
		}
	}

	omci_init(&d.omci, &cfg);
	oam_init(&d.oam, &cfg, &d.omci.ddm);
	if (!selftest) {
		d.omci.event_cb = log_event_cb;
		d.omci.event_ctx = &d;
		d.oam.event_cb = log_event_cb;
		d.oam.event_ctx = &d;
	}

	rc = selftest ? run_selftest(&d) : run_daemon(&d);
	omci_destroy(&d.omci);
	return rc;
}
