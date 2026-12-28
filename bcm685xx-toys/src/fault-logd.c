/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * bcm685xx-fault-logd — Zero-dependency persistent hardware/PON anomaly blackbox
 * for Broadcom BCM685xx (`bcmbca`) targets.
 *
 * Watches /dev/kmsg (event-driven poll), /sys/kernel/bcm6856_pon/ (optical LOS,
 * TX fault, rogue ONU alarm, O7 stop, ONU state drops), /sys/kernel/bcm6856_rnr/
 * & /sys/kernel/bcm6856_xrdp/ (Runner core faults, NATC errors, FPM/SBPM buffer
 * pool errors, TX full), /sys/kernel/bcm6856_sys/ & thermal/hwmon (PVT thermal
 * trips, Dying Gasp power-loss events), and /sys/fs/pstore crash dumps.
 * Persists bounded, crash-safe JSONL incident snapshots to flash
 * (/etc/bcm685xx/fault-history.jsonl) with burst coalescing, per-category
 * cooldowns, and a hard daily write budget to protect NAND wear.
 */

#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <inttypes.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#define DEFAULT_LOG_PATH        "/etc/bcm685xx/fault-history.jsonl"
#define DEFAULT_STATUS_PATH     "/var/run/bcm685xx-fault-logd.status"
#define DEFAULT_CURSOR_PATH     "/var/run/bcm685xx-fault-logd.cursor"
#define DEFAULT_LOCK_PATH       "/var/lock/bcm685xx-fault-logd.lock"
#define DEFAULT_POLL_SEC        5
#define DEFAULT_COOLDOWN_SEC    30
#define DEFAULT_MAX_ENTRIES     100
#define DEFAULT_MAX_BYTES       262144
#define DEFAULT_MAX_DAILY       100
#define DEFAULT_THERMAL_WARN_MC 95000
#define DEFAULT_COALESCE_MS     2000

#define SYS_PON_DIR             "/sys/kernel/bcm6856_pon"
#define SYS_RNR_DIR             "/sys/kernel/bcm6856_rnr"
#define SYS_XRDP_DIR            "/sys/kernel/bcm6856_xrdp"
#define SYS_PLAT_DIR            "/sys/kernel/bcm6856_sys"
#define DBG_RNR_DIR             "/sys/kernel/debug/bcm6856_rnr"
#define DBG_XRDP_DIR            "/sys/kernel/debug/xrdp"

#define KMSG_RING_CAP           48
#define KMSG_SNAP_LINES         20
#define KMSG_LINE_MAX           320
#define MAX_RNR_CORES           8

enum fault_cat {
	CAT_NONE = 0,
	CAT_PON_OPTICAL,
	CAT_PON_LINK_DROP,
	CAT_RUNNER_FAULT,
	CAT_POOL_ERROR,
	CAT_FXS_FAULT,
	CAT_DYING_GASP,
	CAT_THERMAL,
	CAT_FLASH_UBI,
	CAT_KERNEL_FAULT,
	CAT_PSTORE_CRASH,
	CAT_MANUAL,
	CAT_MAX
};

enum fault_sev {
	SEV_INFO = 0,
	SEV_WARN = 1,
	SEV_ERR  = 2,
	SEV_CRIT = 3
};

static const char *cat_name(enum fault_cat c)
{
	switch (c) {
	case CAT_PON_OPTICAL:   return "pon_optical";
	case CAT_PON_LINK_DROP: return "pon_link_drop";
	case CAT_RUNNER_FAULT:  return "runner_fault";
	case CAT_POOL_ERROR:    return "pool_error";
	case CAT_FXS_FAULT:     return "fxs_fault";
	case CAT_DYING_GASP:    return "dying_gasp";
	case CAT_THERMAL:       return "thermal";
	case CAT_FLASH_UBI:     return "flash_ubi";
	case CAT_KERNEL_FAULT:  return "kernel_fault";
	case CAT_PSTORE_CRASH:  return "pstore_crash";
	case CAT_MANUAL:        return "manual";
	default:                return "unknown";
	}
}

static const char *sev_name(enum fault_sev s)
{
	switch (s) {
	case SEV_CRIT: return "crit";
	case SEV_ERR:  return "err";
	case SEV_WARN: return "warn";
	default:       return "info";
	}
}

struct pon_sysfs_snap {
	bool status_present;
	bool optical_present;
	bool enabled;
	char mode[24];
	char active_mode[24];
	char onu_state[16];
	char tx_block_reason[48];
	bool link_up;
	bool los;
	bool lof;
	bool lcdg;
	bool tx_fault;
	bool rogue_alarm;
	bool o7_emergency_stop;
	bool critical_alarm;
	bool laser_tx_enabled;
	bool serdes_pll_lock;
	uint64_t safety_trips;
	bool has_bosa_temp;
	int bosa_temp_mc;
	int rx_power_mdbm;
	int tx_power_mdbm;
	char alarm_flags[16];
};

struct xrdp_rnr_snap {
	bool natc_present;
	bool natc_enabled;
	uint64_t active_flows;
	uint64_t natc_errors;

	bool cores_present;
	uint32_t cores_online_mask;
	uint32_t cores_powered_mask;
	uint64_t core_faults[MAX_RNR_CORES];

	bool fp_present;
	bool fp_enabled;
	uint64_t fp_hits;
	uint64_t fp_v6_hits;
	uint64_t fp_txfull;

	bool fpm_present;
	uint64_t fpm_tokens_avail;
	uint64_t fpm_low_wtmk;
	uint64_t fpm_ovrfl;
	uint64_t fpm_undrfl;
	uint64_t fpm_invalid_free;
	uint64_t fpm_invalid_multi;
	bool fpm_free_empty;
	bool fpm_alloc_empty;

	bool sbpm_present;
	uint64_t sbpm_alloc_fail;
	uint64_t sbpm_link_fail;
	char sbpm_gl_bac[24];
	char sbpm_isr[24];
};

struct sys_plat_snap {
	bool present;
	bool dg_armed;
	int dg_irq;
	uint64_t dg_count;
	char reset_cause[24];
	char reset_status[24];
	bool has_pvt_die;
	int pvt_die_mc;
};

struct net_snap {
	bool present;
	char ifname[16];
	char operstate[32];
	uint64_t carrier_changes;
	uint64_t rx_packets;
	uint64_t tx_packets;
	uint64_t rx_errors;
	uint64_t tx_errors;
	uint64_t rx_dropped;
	uint64_t tx_dropped;
};

struct thermal_snap {
	bool present;
	int peak_mc;
	char peak_zone[64];
	bool has_soc_mc;
	int soc_mc;
	bool has_bosa_mc;
	int bosa_mc;
};

struct delta_entry {
	char key[40];
	uint64_t delta;
	char note[32];
};

struct kmsg_entry {
	uint64_t seq;
	uint64_t ts_us;
	int level;
	char text[KMSG_LINE_MAX];
};

struct pending_incident {
	bool active;
	uint64_t first_mono_ms;
	enum fault_cat cat;
	enum fault_sev sev;
	char trigger[512];
	char message[KMSG_LINE_MAX];
	int ndeltas;
	struct delta_entry deltas[24];
};

struct config {
	const char *log_path;
	const char *status_path;
	const char *cursor_path;
	int poll_sec;
	int cooldown_sec;
	int max_entries;
	size_t max_bytes;
	int max_daily;
	int thermal_warn_mc;
	int coalesce_ms;
	bool quiet;
};

struct daemon_state {
	struct config cfg;
	char boot_id_full[64];
	char boot_id_short[16];
	char kernel_rel[96];
	time_t started_epoch;
	uint64_t last_kmsg_seq;
	uint64_t cursor_kmsg_seq;

	struct kmsg_entry ring[KMSG_RING_CAP];
	int ring_head;
	int ring_count;

	struct pon_sysfs_snap prev_pon;
	struct xrdp_rnr_snap prev_xrdp;
	struct sys_plat_snap prev_sys;
	bool thermal_latched;

	struct pending_incident pend;

	uint64_t last_write_mono_ms[CAT_MAX];
	uint32_t cat_suppressed[CAT_MAX];
	uint64_t suppressed_total;

	int writes_day_index;
	int writes_today;
	time_t last_event_epoch;
	enum fault_cat last_event_cat;
	uint64_t total_entries;
	size_t file_bytes;
};

static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_snap_req = 0;
static volatile sig_atomic_t g_reload_req = 0;

static void handle_sigterm(int sig)
{
	(void)sig;
	g_stop = 1;
}

static void handle_sigusr1(int sig)
{
	(void)sig;
	g_snap_req = 1;
}

static void handle_sighup(int sig)
{
	(void)sig;
	g_reload_req = 1;
}

static uint64_t mono_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static uint64_t read_uptime_sec(void)
{
	FILE *fp = fopen("/proc/uptime", "r");
	double up = 0.0;

	if (!fp)
		return 0;
	if (fscanf(fp, "%lf", &up) != 1 || up < 0.0)
		up = 0.0;
	fclose(fp);
	return (uint64_t)up;
}

static uint64_t read_mem_avail_kb(void)
{
	FILE *fp = fopen("/proc/meminfo", "r");
	char line[128];
	uint64_t avail = 0, memfree = 0;

	if (!fp)
		return 0;
	while (fgets(line, sizeof(line), fp)) {
		unsigned long long v = 0;

		if (sscanf(line, "MemAvailable: %llu kB", &v) == 1) {
			avail = (uint64_t)v;
			break;
		}
		if (sscanf(line, "MemFree: %llu kB", &v) == 1)
			memfree = (uint64_t)v;
	}
	fclose(fp);
	return avail ? avail : memfree;
}

static void read_loadavg_str(char *buf, size_t sz)
{
	FILE *fp = fopen("/proc/loadavg", "r");
	char a[24] = "", b[24] = "", c[24] = "";

	buf[0] = '\0';
	if (!fp)
		return;
	if (fscanf(fp, "%23s %23s %23s", a, b, c) == 3)
		snprintf(buf, sz, "%s %s %s", a, b, c);
	fclose(fp);
}

static bool read_file_trimmed(const char *path, char *buf, size_t sz)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	ssize_t n;

	if (fd < 0)
		return false;
	n = read(fd, buf, sz - 1);
	close(fd);
	if (n < 0)
		return false;
	buf[n] = '\0';
	while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' ||
			 buf[n - 1] == ' ' || buf[n - 1] == '\t'))
		buf[--n] = '\0';
	return true;
}

static bool read_u64_file(const char *path, uint64_t *out)
{
	char buf[64];
	char *end = NULL;
	unsigned long long v;

	if (!read_file_trimmed(path, buf, sizeof(buf)) || buf[0] == '\0')
		return false;
	errno = 0;
	v = strtoull(buf, &end, 10);
	if (errno != 0 || end == buf || *end != '\0')
		return false;
	*out = (uint64_t)v;
	return true;
}

static bool parse_u64_str(const char *s, uint64_t *out)
{
	char *end = NULL;
	unsigned long long v;

	if (!s || !s[0])
		return false;
	errno = 0;
	v = strtoull(s, &end, 0);
	if (errno != 0 || end == s || *end != '\0')
		return false;
	*out = (uint64_t)v;
	return true;
}

static bool parse_i32_str(const char *s, int *out)
{
	char *end = NULL;
	long v;

	if (!s || !s[0])
		return false;
	errno = 0;
	v = strtol(s, &end, 10);
	if (errno != 0 || end == s || *end != '\0' || v < INT_MIN || v > INT_MAX)
		return false;
	*out = (int)v;
	return true;
}

static int ensure_parent_dir(const char *filepath)
{
	char tmp[PATH_MAX];
	char *slash;
	int n;

	n = snprintf(tmp, sizeof(tmp), "%s", filepath);
	if (n <= 0 || (size_t)n >= sizeof(tmp))
		return -1;
	slash = strrchr(tmp, '/');
	if (!slash || slash == tmp)
		return 0;
	*slash = '\0';

	for (char *p = tmp + 1; *p; p++) {
		if (*p == '/') {
			*p = '\0';
			if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
				return -1;
			*p = '/';
		}
	}
	if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
		return -1;
	return 0;
}

static void fsync_parent_dir(const char *filepath)
{
	char dir[PATH_MAX];
	char *slash;
	int dfd, n;

	n = snprintf(dir, sizeof(dir), "%s", filepath);
	if (n <= 0 || (size_t)n >= sizeof(dir))
		return;
	slash = strrchr(dir, '/');
	if (!slash)
		return;
	if (slash == dir)
		dir[1] = '\0';
	else
		*slash = '\0';
	dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (dfd >= 0) {
		(void)fsync(dfd);
		close(dfd);
	}
}

static int open_unique_tmp(const char *target_path, char *tmp_out,
			   size_t tmp_sz, mode_t mode)
{
	static uint32_t seq = 0;

	for (int attempt = 0; attempt < 16; attempt++) {
		int n = snprintf(tmp_out, tmp_sz, "%s.tmp.%ld.%u",
				 target_path, (long)getpid(), ++seq);
		if (n <= 0 || (size_t)n >= tmp_sz)
			return -1;
		int fd = open(tmp_out,
			      O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC,
			      mode);
		if (fd >= 0)
			return fd;
		if (errno != EEXIST)
			return -1;
	}
	return -1;
}

static int acquire_lock(void)
{
	int fd;

	if (ensure_parent_dir(DEFAULT_LOCK_PATH) != 0)
		return -1;
	fd = open(DEFAULT_LOCK_PATH, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (fd < 0)
		return -1;
	while (flock(fd, LOCK_EX) != 0) {
		if (errno != EINTR) {
			close(fd);
			return -1;
		}
	}
	return fd;
}

static void release_lock(int fd)
{
	if (fd >= 0) {
		(void)flock(fd, LOCK_UN);
		close(fd);
	}
}

static void json_write_escaped(FILE *fp, const char *s)
{
	fputc('"', fp);
	if (s) {
		for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
			unsigned char c = *p;

			switch (c) {
			case '"':  fputs("\\\"", fp); break;
			case '\\': fputs("\\\\", fp); break;
			case '\b': fputs("\\b", fp);  break;
			case '\f': fputs("\\f", fp);  break;
			case '\n': fputs("\\n", fp);  break;
			case '\r': fputs("\\r", fp);  break;
			case '\t': fputs("\\t", fp);  break;
			default:
				if (c < 0x20 || c == 0x7f)
					fprintf(fp, "\\u%04x", c);
				else
					fputc((int)c, fp);
				break;
			}
		}
	}
	fputc('"', fp);
}

static void format_iso8601(time_t t, char *buf, size_t sz)
{
	struct tm tm_utc;

	if (!gmtime_r(&t, &tm_utc)) {
		snprintf(buf, sz, "1970-01-01T00:00:00Z");
		return;
	}
	strftime(buf, sz, "%Y-%m-%dT%H:%M:%SZ", &tm_utc);
}

static void init_system_identity(struct daemon_state *st)
{
	struct utsname u;
	char buf[64];

	if (read_file_trimmed("/proc/sys/kernel/random/boot_id", buf, sizeof(buf))) {
		snprintf(st->boot_id_full, sizeof(st->boot_id_full), "%s", buf);
		snprintf(st->boot_id_short, sizeof(st->boot_id_short), "%.8s", buf);
	} else {
		snprintf(st->boot_id_full, sizeof(st->boot_id_full), "unknown");
		snprintf(st->boot_id_short, sizeof(st->boot_id_short), "unknown");
	}
	if (uname(&u) == 0)
		snprintf(st->kernel_rel, sizeof(st->kernel_rel), "%s", u.release);
	else
		snprintf(st->kernel_rel, sizeof(st->kernel_rel), "unknown");
	st->started_epoch = time(NULL);
	st->writes_day_index = (int)(st->started_epoch / 86400);
}

static void load_cursor(struct daemon_state *st)
{
	FILE *fp = fopen(st->cfg.cursor_path, "r");
	char bid[64] = "";
	unsigned long long seq = 0;

	st->cursor_kmsg_seq = 0;
	if (!fp)
		return;
	if (fscanf(fp, "%63s %llu", bid, &seq) == 2 &&
	    strcmp(bid, st->boot_id_full) == 0)
		st->cursor_kmsg_seq = (uint64_t)seq;
	fclose(fp);
}

static void save_cursor(const struct daemon_state *st)
{
	char tmp[PATH_MAX];
	int fd;
	FILE *fp;

	if (ensure_parent_dir(st->cfg.cursor_path) != 0)
		return;
	fd = open_unique_tmp(st->cfg.cursor_path, tmp, sizeof(tmp), 0640);
	if (fd < 0)
		return;
	fp = fdopen(fd, "w");
	if (!fp) {
		close(fd);
		unlink(tmp);
		return;
	}
	fprintf(fp, "%s %" PRIu64 "\n", st->boot_id_full, st->last_kmsg_seq);
	bool ok = !ferror(fp);
	if (fclose(fp) != 0 || !ok || rename(tmp, st->cfg.cursor_path) != 0)
		unlink(tmp);
}

/* -------------------------------------------------------------------------
 * BCM685xx Sysfs / Debugfs Telemetry Readers
 * ------------------------------------------------------------------------- */

static bool is_pon_online_state(const char *st)
{
	return strcmp(st, "O5") == 0 || strcmp(st, "E3") == 0;
}

static void read_pon_sysfs_snap(struct pon_sysfs_snap *out)
{
	char buf[4096];

	memset(out, 0, sizeof(*out));
	out->rx_power_mdbm = -99999;
	out->tx_power_mdbm = -99999;

	if (read_file_trimmed(SYS_PON_DIR "/status", buf, sizeof(buf)) && buf[0]) {
		out->status_present = true;
		char *save = NULL;
		for (char *tok = strtok_r(buf, " \t\r\n", &save);
		     tok != NULL;
		     tok = strtok_r(NULL, " \t\r\n", &save)) {
			char *eq = strchr(tok, '=');
			uint64_t uv = 0;

			if (!eq || eq == tok)
				continue;
			*eq++ = '\0';

			if (strcmp(tok, "enabled") == 0)
				out->enabled = (strcmp(eq, "1") == 0);
			else if (strcmp(tok, "mode") == 0)
				snprintf(out->mode, sizeof(out->mode), "%s", eq);
			else if (strcmp(tok, "active_mode") == 0)
				snprintf(out->active_mode, sizeof(out->active_mode), "%s", eq);
			else if (strcmp(tok, "onu_state") == 0)
				snprintf(out->onu_state, sizeof(out->onu_state), "%s", eq);
			else if (strcmp(tok, "link_up") == 0)
				out->link_up = (strcmp(eq, "1") == 0);
			else if (strcmp(tok, "los") == 0)
				out->los = (strcmp(eq, "1") == 0);
			else if (strcmp(tok, "lof") == 0)
				out->lof = (strcmp(eq, "1") == 0);
			else if (strcmp(tok, "lcdg") == 0)
				out->lcdg = (strcmp(eq, "1") == 0);
			else if (strcmp(tok, "tx_fault") == 0)
				out->tx_fault = (strcmp(eq, "1") == 0);
			else if (strcmp(tok, "rogue_alarm") == 0)
				out->rogue_alarm = (strcmp(eq, "1") == 0);
			else if (strcmp(tok, "o7_emergency_stop") == 0)
				out->o7_emergency_stop = (strcmp(eq, "1") == 0);
			else if (strcmp(tok, "laser_tx_enabled") == 0)
				out->laser_tx_enabled = (strcmp(eq, "1") == 0);
			else if (strcmp(tok, "serdes_pll_lock") == 0)
				out->serdes_pll_lock = (strcmp(eq, "1") == 0);
			else if (strcmp(tok, "tx_block_reason") == 0)
				snprintf(out->tx_block_reason, sizeof(out->tx_block_reason), "%s", eq);
			else if (strcmp(tok, "safety_trips") == 0 && parse_u64_str(eq, &uv))
				out->safety_trips = uv;
		}
	}

	if (read_file_trimmed(SYS_PON_DIR "/optical", buf, sizeof(buf)) && buf[0]) {
		bool present_flag = false;
		bool got_temp = false;
		int temp_mc = 0, rx_mdbm = -99999, tx_mdbm = -99999;
		char *save = NULL;

		for (char *tok = strtok_r(buf, " \t\r\n", &save);
		     tok != NULL;
		     tok = strtok_r(NULL, " \t\r\n", &save)) {
			char *eq = strchr(tok, '=');

			if (!eq || eq == tok)
				continue;
			*eq++ = '\0';

			if (strcmp(tok, "present") == 0)
				present_flag = (strcmp(eq, "1") == 0);
			else if (strcmp(tok, "temperature_mc") == 0 && parse_i32_str(eq, &temp_mc))
				got_temp = true;
			else if (strcmp(tok, "rx_power_mdbm") == 0)
				(void)parse_i32_str(eq, &rx_mdbm);
			else if (strcmp(tok, "tx_power_mdbm") == 0)
				(void)parse_i32_str(eq, &tx_mdbm);
			else if (strcmp(tok, "los") == 0 && strcmp(eq, "1") == 0)
				out->los = true;
			else if (strcmp(tok, "tx_fault") == 0 && strcmp(eq, "1") == 0)
				out->tx_fault = true;
			else if (strcmp(tok, "rogue_onu") == 0 && strcmp(eq, "1") == 0)
				out->rogue_alarm = true;
			else if (strcmp(tok, "critical_alarm") == 0 && strcmp(eq, "1") == 0)
				out->critical_alarm = true;
			else if (strcmp(tok, "alarm_flags") == 0)
				snprintf(out->alarm_flags, sizeof(out->alarm_flags), "%s", eq);
		}

		out->optical_present = present_flag;
		if (present_flag) {
			out->rx_power_mdbm = rx_mdbm;
			out->tx_power_mdbm = tx_mdbm;
			if (got_temp && temp_mc > -50000 && temp_mc < 150000) {
				out->has_bosa_temp = true;
				out->bosa_temp_mc = temp_mc;
			}
		}
	}
}

static void read_xrdp_rnr_snap(struct xrdp_rnr_snap *out)
{
	char buf[4096];

	memset(out, 0, sizeof(*out));

	/* 1. /sys/kernel/bcm6856_rnr/natc_status */
	if (read_file_trimmed(SYS_RNR_DIR "/natc_status", buf, sizeof(buf)) && buf[0]) {
		out->natc_present = true;
		char *save = NULL;
		for (char *tok = strtok_r(buf, " \t\r\n", &save);
		     tok != NULL;
		     tok = strtok_r(NULL, " \t\r\n", &save)) {
			char *eq = strchr(tok, '=');
			uint64_t uv = 0;

			if (!eq || eq == tok)
				continue;
			*eq++ = '\0';

			if (strcmp(tok, "enabled") == 0)
				out->natc_enabled = (strcmp(eq, "1") == 0);
			else if (strcmp(tok, "active_flows") == 0 && parse_u64_str(eq, &uv))
				out->active_flows = uv;
			else if (strcmp(tok, "errors") == 0 && parse_u64_str(eq, &uv))
				out->natc_errors = uv;
		}
	}

	/* 2. /sys/kernel/bcm6856_rnr/cores_detail */
	{
		FILE *fp = fopen(SYS_RNR_DIR "/cores_detail", "r");
		char line[1024];

		if (fp) {
			while (fgets(line, sizeof(line), fp)) {
				if (strncmp(line, "core", 4) != 0 ||
				    line[4] < '0' || line[4] > '7')
					continue;
				int cid = line[4] - '0';
				char *save = NULL;

				out->cores_present = true;
				for (char *tok = strtok_r(line, " \t\r\n", &save);
				     tok != NULL;
				     tok = strtok_r(NULL, " \t\r\n", &save)) {
					char *eq = strchr(tok, '=');
					uint64_t uv = 0;

					if (!eq || eq == tok)
						continue;
					*eq++ = '\0';

					if (strcmp(tok, "powered") == 0 && strcmp(eq, "1") == 0)
						out->cores_powered_mask |= (1U << cid);
					else if (strcmp(tok, "en") == 0 && strcmp(eq, "1") == 0)
						out->cores_online_mask |= (1U << cid);
					else if (strcmp(tok, "faults") == 0 && parse_u64_str(eq, &uv))
						out->core_faults[cid] = uv;
				}
			}
			fclose(fp);
		}
	}

	/* 3. /sys/kernel/bcm6856_xrdp/fastpath_stats */
	if (read_file_trimmed(SYS_XRDP_DIR "/fastpath_stats", buf, sizeof(buf)) && buf[0]) {
		out->fp_present = true;
		char *save = NULL;
		for (char *tok = strtok_r(buf, " \t\r\n", &save);
		     tok != NULL;
		     tok = strtok_r(NULL, " \t\r\n", &save)) {
			char *eq = strchr(tok, '=');
			uint64_t uv = 0;

			if (!eq || eq == tok)
				continue;
			*eq++ = '\0';

			if (strcmp(tok, "enable") == 0)
				out->fp_enabled = (strcmp(eq, "1") == 0);
			else if (strcmp(tok, "hits") == 0 && parse_u64_str(eq, &uv))
				out->fp_hits = uv;
			else if (strcmp(tok, "v6_hits") == 0 && parse_u64_str(eq, &uv))
				out->fp_v6_hits = uv;
			else if (strcmp(tok, "txfull") == 0 && parse_u64_str(eq, &uv))
				out->fp_txfull = uv;
		}
	}

	/* 4. /sys/kernel/debug/bcm6856_rnr/fpm_status (optional debugfs) */
	if (read_file_trimmed(DBG_RNR_DIR "/fpm_status", buf, sizeof(buf)) &&
	    buf[0] && strstr(buf, "FPM not mapped") == NULL) {
		out->fpm_present = true;
		char *save = NULL;
		for (char *tok = strtok_r(buf, " \t\r\n", &save);
		     tok != NULL;
		     tok = strtok_r(NULL, " \t\r\n", &save)) {
			char *eq = strchr(tok, '=');
			uint64_t uv = 0;

			if (!eq || eq == tok)
				continue;
			*eq++ = '\0';

			if (strcmp(tok, "pool1_tokens_avail") == 0 && parse_u64_str(eq, &uv))
				out->fpm_tokens_avail = uv;
			else if (strcmp(tok, "low_wtmk") == 0 && parse_u64_str(eq, &uv))
				out->fpm_low_wtmk = uv;
			else if (strcmp(tok, "ovrfl") == 0 && parse_u64_str(eq, &uv))
				out->fpm_ovrfl = uv;
			else if (strcmp(tok, "undrfl") == 0 && parse_u64_str(eq, &uv))
				out->fpm_undrfl = uv;
			else if (strcmp(tok, "invalid_free") == 0 && parse_u64_str(eq, &uv))
				out->fpm_invalid_free = uv;
			else if (strcmp(tok, "invalid_multi") == 0 && parse_u64_str(eq, &uv))
				out->fpm_invalid_multi = uv;
			else if (strcmp(tok, "free_empty") == 0)
				out->fpm_free_empty = (strcmp(eq, "1") == 0);
			else if (strcmp(tok, "alloc_empty") == 0)
				out->fpm_alloc_empty = (strcmp(eq, "1") == 0);
		}
	}

	/* 5. /sys/kernel/debug/xrdp/sbpm_status (and fallback bcm6856_rnr/sbpm_status) */
	{
		FILE *fp = fopen(DBG_XRDP_DIR "/sbpm_status", "r");
		char line[128];

		if (fp) {
			out->sbpm_present = true;
			while (fgets(line, sizeof(line), fp)) {
				char *colon = strchr(line, ':');
				char *val;
				uint64_t uv = 0;

				if (!colon)
					continue;
				*colon = '\0';
				val = colon + 1;
				while (*val == ' ' || *val == '\t')
					val++;
				size_t len = strlen(val);
				while (len > 0 && (val[len - 1] == '\n' || val[len - 1] == '\r' ||
						   val[len - 1] == ' '))
					val[--len] = '\0';

				if (strcmp(line, "alloc_fail") == 0 && parse_u64_str(val, &uv))
					out->sbpm_alloc_fail = uv;
				else if (strcmp(line, "link_fail") == 0 && parse_u64_str(val, &uv))
					out->sbpm_link_fail = uv;
				else if (strcmp(line, "GL_BAC") == 0)
					snprintf(out->sbpm_gl_bac, sizeof(out->sbpm_gl_bac), "%s", val);
				else if (strcmp(line, "ISR") == 0)
					snprintf(out->sbpm_isr, sizeof(out->sbpm_isr), "%s", val);
			}
			fclose(fp);
		} else if (read_file_trimmed(DBG_RNR_DIR "/sbpm_status", buf, sizeof(buf)) && buf[0]) {
			out->sbpm_present = true;
			char *save = NULL;
			for (char *tok = strtok_r(buf, " \t\r\n", &save);
			     tok != NULL;
			     tok = strtok_r(NULL, " \t\r\n", &save)) {
				char *eq = strchr(tok, '=');

				if (!eq || eq == tok)
					continue;
				*eq++ = '\0';
				if (strcmp(tok, "gl_bac") == 0)
					snprintf(out->sbpm_gl_bac, sizeof(out->sbpm_gl_bac), "%s", eq);
				else if (strcmp(tok, "isr") == 0)
					snprintf(out->sbpm_isr, sizeof(out->sbpm_isr), "%s", eq);
			}
		}
	}
}

static void read_sys_plat_snap(struct sys_plat_snap *out)
{
	char buf[1024];

	memset(out, 0, sizeof(*out));

	if (read_file_trimmed(SYS_PLAT_DIR "/dying_gasp", buf, sizeof(buf)) && buf[0]) {
		out->present = true;
		char *save = NULL;
		for (char *tok = strtok_r(buf, " \t\r\n", &save);
		     tok != NULL;
		     tok = strtok_r(NULL, " \t\r\n", &save)) {
			char *eq = strchr(tok, '=');
			uint64_t uv = 0;
			int iv = 0;

			if (!eq || eq == tok)
				continue;
			*eq++ = '\0';
			if (strcmp(tok, "armed") == 0)
				out->dg_armed = (strcmp(eq, "1") == 0);
			else if (strcmp(tok, "irq") == 0 && parse_i32_str(eq, &iv))
				out->dg_irq = iv;
			else if (strcmp(tok, "count") == 0 && parse_u64_str(eq, &uv))
				out->dg_count = uv;
		}
	}

	if (read_file_trimmed(SYS_PLAT_DIR "/reset_reason", buf, sizeof(buf)) && buf[0]) {
		out->present = true;
		char *save = NULL;
		for (char *tok = strtok_r(buf, " \t\r\n", &save);
		     tok != NULL;
		     tok = strtok_r(NULL, " \t\r\n", &save)) {
			char *eq = strchr(tok, '=');

			if (!eq || eq == tok)
				continue;
			*eq++ = '\0';
			if (strcmp(tok, "cause") == 0)
				snprintf(out->reset_cause, sizeof(out->reset_cause), "%s", eq);
			else if (strcmp(tok, "reset_status") == 0)
				snprintf(out->reset_status, sizeof(out->reset_status), "%s", eq);
		}
	}

	if (read_file_trimmed(SYS_PLAT_DIR "/pvt_status", buf, sizeof(buf)) && buf[0]) {
		out->present = true;
		const char *p = strstr(buf, "DieTemp:");
		if (p) {
			double tc = 0.0;

			if (sscanf(p, "DieTemp: %lf C", &tc) == 1 &&
			    tc > -50.0 && tc < 150.0) {
				out->has_pvt_die = true;
				out->pvt_die_mc = (int)(tc * 1000.0 + (tc >= 0.0 ? 0.5 : -0.5));
			}
		}
	}
}

static void read_net_snap(struct net_snap *out)
{
	static const char *const candidates[] = { "pon0", "eth0" };
	char p[PATH_MAX];

	memset(out, 0, sizeof(*out));
	for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
		snprintf(p, sizeof(p), "/sys/class/net/%s/operstate", candidates[i]);
		if (read_file_trimmed(p, out->operstate, sizeof(out->operstate))) {
			out->present = true;
			snprintf(out->ifname, sizeof(out->ifname), "%s", candidates[i]);
			snprintf(p, sizeof(p), "/sys/class/net/%s/carrier_changes", candidates[i]);
			(void)read_u64_file(p, &out->carrier_changes);
			snprintf(p, sizeof(p), "/sys/class/net/%s/statistics/rx_packets", candidates[i]);
			(void)read_u64_file(p, &out->rx_packets);
			snprintf(p, sizeof(p), "/sys/class/net/%s/statistics/tx_packets", candidates[i]);
			(void)read_u64_file(p, &out->tx_packets);
			snprintf(p, sizeof(p), "/sys/class/net/%s/statistics/rx_errors", candidates[i]);
			(void)read_u64_file(p, &out->rx_errors);
			snprintf(p, sizeof(p), "/sys/class/net/%s/statistics/tx_errors", candidates[i]);
			(void)read_u64_file(p, &out->tx_errors);
			snprintf(p, sizeof(p), "/sys/class/net/%s/statistics/rx_dropped", candidates[i]);
			(void)read_u64_file(p, &out->rx_dropped);
			snprintf(p, sizeof(p), "/sys/class/net/%s/statistics/tx_dropped", candidates[i]);
			(void)read_u64_file(p, &out->tx_dropped);
			return;
		}
	}
}

static void thermal_consider(struct thermal_snap *out, int mc, const char *zone)
{
	if (mc <= -50000 || mc >= 150000)
		return;
	if (!out->present || mc > out->peak_mc) {
		out->present = true;
		out->peak_mc = mc;
		snprintf(out->peak_zone, sizeof(out->peak_zone), "%s",
			 (zone && zone[0]) ? zone : "sensor");
	}
}

static void read_thermal_snap(struct thermal_snap *out,
			      const struct sys_plat_snap *sys_in,
			      const struct pon_sysfs_snap *pon_in)
{
	glob_t gl;

	memset(out, 0, sizeof(*out));
	out->peak_mc = INT_MIN;

	/* 1. Linux thermal zones (/sys/class/thermal/thermal_zone*) */
	memset(&gl, 0, sizeof(gl));
	if (glob("/sys/class/thermal/thermal_zone*", 0, NULL, &gl) == 0) {
		for (size_t i = 0; i < gl.gl_pathc; i++) {
			char tpath[PATH_MAX], zpath[PATH_MAX], tbuf[32], zbuf[64];
			int mc = 0;

			snprintf(tpath, sizeof(tpath), "%s/temp", gl.gl_pathv[i]);
			if (!read_file_trimmed(tpath, tbuf, sizeof(tbuf)) ||
			    !parse_i32_str(tbuf, &mc))
				continue;
			snprintf(zpath, sizeof(zpath), "%s/type", gl.gl_pathv[i]);
			if (!read_file_trimmed(zpath, zbuf, sizeof(zbuf))) {
				const char *base = strrchr(gl.gl_pathv[i], '/');
				snprintf(zbuf, sizeof(zbuf), "%s",
					 base ? base + 1 : gl.gl_pathv[i]);
			}
			if (!out->has_soc_mc && mc > -50000 && mc < 150000) {
				out->has_soc_mc = true;
				out->soc_mc = mc;
			}
			thermal_consider(out, mc, zbuf);
		}
		globfree(&gl);
	}

	/* 2. Hwmon sensors (/sys/class/hwmon/hwmon* / temp*_input) */
	memset(&gl, 0, sizeof(gl));
	if (glob("/sys/class/hwmon/hwmon*/temp*_input", 0, NULL, &gl) == 0) {
		for (size_t i = 0; i < gl.gl_pathc; i++) {
			char tbuf[32], npath[PATH_MAX], nbuf[64];
			int mc = 0;

			if (!read_file_trimmed(gl.gl_pathv[i], tbuf, sizeof(tbuf)) ||
			    !parse_i32_str(tbuf, &mc))
				continue;
			if (mc > 0 && mc < 200)
				mc *= 1000;

			snprintf(npath, sizeof(npath), "%s", gl.gl_pathv[i]);
			char *slash = strrchr(npath, '/');
			if (slash) {
				snprintf(slash + 1, sizeof(npath) - (size_t)(slash + 1 - npath), "name");
				if (!read_file_trimmed(npath, nbuf, sizeof(nbuf)))
					snprintf(nbuf, sizeof(nbuf), "hwmon");
			} else {
				snprintf(nbuf, sizeof(nbuf), "hwmon");
			}
			if (!out->has_soc_mc && strstr(nbuf, "bcm6856") != NULL &&
			    mc > -50000 && mc < 150000) {
				out->has_soc_mc = true;
				out->soc_mc = mc;
			}
			thermal_consider(out, mc, nbuf);
		}
		globfree(&gl);
	}

	/* 3. Fallback: /sys/kernel/bcm6856_sys/pvt_status DieTemp */
	if (!out->has_soc_mc && sys_in && sys_in->has_pvt_die) {
		out->has_soc_mc = true;
		out->soc_mc = sys_in->pvt_die_mc;
		thermal_consider(out, sys_in->pvt_die_mc, "bcm6856_pvt");
	}

	/* 4. Optical BOSA transceiver (GN28L97B) temperature */
	if (pon_in && pon_in->has_bosa_temp) {
		out->has_bosa_mc = true;
		out->bosa_mc = pon_in->bosa_temp_mc;
		thermal_consider(out, pon_in->bosa_temp_mc, "GN28L97B");
	}
}

static void kmsg_ring_push(struct daemon_state *st, uint64_t seq, uint64_t ts_us,
			   int level, const char *msg)
{
	struct kmsg_entry *e = &st->ring[st->ring_head];

	e->seq = seq;
	e->ts_us = ts_us;
	e->level = level;
	snprintf(e->text, sizeof(e->text), "%s", msg);
	st->ring_head = (st->ring_head + 1) % KMSG_RING_CAP;
	if (st->ring_count < KMSG_RING_CAP)
		st->ring_count++;
	if (seq > st->last_kmsg_seq)
		st->last_kmsg_seq = seq;
}

static void unescape_kmsg(const char *src, char *dst, size_t dst_sz)
{
	size_t o = 0;

	for (size_t i = 0; src[i] != '\0' && o + 1 < dst_sz; ) {
		if (src[i] == '\\' && src[i + 1] == 'x' &&
		    isxdigit((unsigned char)src[i + 2]) &&
		    isxdigit((unsigned char)src[i + 3])) {
			char hx[3] = { src[i + 2], src[i + 3], '\0' };
			unsigned int ch = (unsigned int)strtoul(hx, NULL, 16);

			dst[o++] = (ch >= 0x20 && ch < 0x7f) ? (char)ch : ' ';
			i += 4;
		} else {
			unsigned char c = (unsigned char)src[i++];

			if (c == '\n' || c == '\r')
				break;
			dst[o++] = (c >= 0x20 && c != 0x7f) ? (char)c : ' ';
		}
	}
	dst[o] = '\0';
}

static bool has_ci(const char *hay, const char *needle)
{
	return strcasestr(hay, needle) != NULL;
}

static bool classify_kmsg(int level, const char *msg,
			  enum fault_cat *out_cat, enum fault_sev *out_sev)
{
	/* Ignore benign informational chatter from normal boot / link-up. */
	if (has_ci(msg, "entered promiscuous mode") ||
	    has_ci(msg, "left promiscuous mode") ||
	    has_ci(msg, "entered allmulticast mode") ||
	    has_ci(msg, "left allmulticast mode") ||
	    has_ci(msg, "configuring for ") ||
	    has_ci(msg, "Link is Up") ||
	    has_ci(msg, "PMC/PVT online") ||
	    has_ci(msg, "CCI-400 hardware cache coherency active") ||
	    has_ci(msg, "HW LAN LED offload active") ||
	    has_ci(msg, "Dying Gasp armed") ||
	    has_ci(msg, "BPCM domain ") ||
	    has_ci(msg, "verified GN28L97B NVMEM calibration"))
		return false;

	/* Hard kernel faults (any subsystem). */
	if (has_ci(msg, "Kernel panic") ||
	    has_ci(msg, "Oops:") ||
	    has_ci(msg, "BUG:") ||
	    has_ci(msg, "Internal error:") ||
	    has_ci(msg, "Unable to handle kernel") ||
	    has_ci(msg, "SError Interrupt") ||
	    has_ci(msg, "soft lockup") ||
	    has_ci(msg, "hard LOCKUP") ||
	    has_ci(msg, "self-detected stall") ||
	    has_ci(msg, "blocked for more than") ||
	    has_ci(msg, "Out of memory") ||
	    has_ci(msg, "oom-killer") ||
	    has_ci(msg, "NETDEV WATCHDOG")) {
		*out_cat = CAT_KERNEL_FAULT;
		*out_sev = SEV_CRIT;
		return true;
	}

	/* Dying Gasp power-loss interrupt. */
	if (has_ci(msg, "DYING GASP")) {
		*out_cat = CAT_DYING_GASP;
		*out_sev = SEV_CRIT;
		return true;
	}

	/* BCM6856 PON / BOSA / SerDes anomalies. */
	if (has_ci(msg, "bcm6856_pon") || has_ci(msg, "bcm6856-pon") ||
	    has_ci(msg, "gn28l97b") || has_ci(msg, "bosa_calibration") ||
	    has_ci(msg, "laser_tx_allow") || has_ci(msg, "pon0:")) {
		if (has_ci(msg, "rogue") || has_ci(msg, "tx_fault") ||
		    has_ci(msg, "o7") || has_ci(msg, "emergency") ||
		    has_ci(msg, "permanently blocked")) {
			*out_cat = CAT_PON_OPTICAL;
			*out_sev = SEV_CRIT;
			return true;
		}
		if (has_ci(msg, "rejected") || has_ci(msg, "interlock") ||
		    has_ci(msg, "fail") || has_ci(msg, "err") ||
		    has_ci(msg, "timeout") || has_ci(msg, "crc") ||
		    has_ci(msg, "los") || level <= 3) {
			*out_cat = CAT_PON_OPTICAL;
			*out_sev = (level <= 3) ? SEV_ERR : SEV_WARN;
			return true;
		}
	}

	/* BCM6856 XRDP / Runner / NATC / FPM / SBPM anomalies. */
	if (has_ci(msg, "bcm6856_xrdp") || has_ci(msg, "bcm6856_natc") ||
	    has_ci(msg, "bcm6856_rnr") || has_ci(msg, "xrdp")) {
		if (has_ci(msg, "sbpm") || has_ci(msg, "fpm")) {
			if (has_ci(msg, "fail") || has_ci(msg, "err") ||
			    has_ci(msg, "empty") || has_ci(msg, "ovrfl") ||
			    has_ci(msg, "undrfl") || has_ci(msg, "timeout") ||
			    level <= 3) {
				*out_cat = CAT_POOL_ERROR;
				*out_sev = SEV_ERR;
				return true;
			}
		}
		if (has_ci(msg, "fail") || has_ci(msg, "err") ||
		    has_ci(msg, "timeout") || has_ci(msg, "fault") ||
		    has_ci(msg, "stall") || has_ci(msg, "txfull") ||
		    has_ci(msg, "hang") || has_ci(msg, "reset") ||
		    level <= 3) {
			*out_cat = CAT_RUNNER_FAULT;
			*out_sev = (level <= 3) ? SEV_ERR : SEV_WARN;
			return true;
		}
	}

	/* BCM6856 Platform / PVT Thermal / CCI-400 / BPCM anomalies. */
	if (has_ci(msg, "bcm6856_sys") || has_ci(msg, "bcm6856-soc") ||
	    has_ci(msg, "bcm6856_pvt") || has_ci(msg, "thermal_zone")) {
		if (has_ci(msg, "critical temperature") || has_ci(msg, "shutting down") ||
		    has_ci(msg, "overheat") || has_ci(msg, "thermal trip")) {
			*out_cat = CAT_THERMAL;
			*out_sev = SEV_CRIT;
			return true;
		}
		if (has_ci(msg, "timeout") || has_ci(msg, "fail") ||
		    has_ci(msg, "err") || has_ci(msg, "refusing") || level <= 3) {
			*out_cat = CAT_RUNNER_FAULT;
			*out_sev = (level <= 3) ? SEV_ERR : SEV_WARN;
			return true;
		}
	}

	/* BCM6856 FXS / Si32192 ProSLIC anomalies. */
	if (has_ci(msg, "bcm6856-fxs") || has_ci(msg, "bcm6856_fxs") ||
	    has_ci(msg, "si32192") || has_ci(msg, "fxs0")) {
		if (has_ci(msg, "fail") || has_ci(msg, "err") ||
		    has_ci(msg, "timeout") || has_ci(msg, "fault") ||
		    has_ci(msg, "overcurrent") || level <= 3) {
			*out_cat = CAT_FXS_FAULT;
			*out_sev = (level <= 3) ? SEV_ERR : SEV_WARN;
			return true;
		}
	}

	/* NAND / UBI / UBIFS / ECC storage anomalies. */
	if (has_ci(msg, "ubi") || has_ci(msg, "ubifs") ||
	    has_ci(msg, "brcmnand") || has_ci(msg, "mtd")) {
		if (has_ci(msg, "uncorrectable") || has_ci(msg, "ecc error") ||
		    has_ci(msg, "ecc fail") || has_ci(msg, "corrupt") ||
		    has_ci(msg, "read-only") || has_ci(msg, "i/o error") ||
		    has_ci(msg, "bad block") || has_ci(msg, "scrub fail") ||
		    (has_ci(msg, "error") && level <= 3)) {
			*out_cat = CAT_FLASH_UBI;
			*out_sev = (has_ci(msg, "uncorrectable") || has_ci(msg, "corrupt") ||
				    has_ci(msg, "read-only") || level <= 3) ? SEV_ERR : SEV_WARN;
			return true;
		}
	}

	return false;
}

static void pending_append_trigger(struct pending_incident *p, const char *trig)
{
	if (!trig || trig[0] == '\0')
		return;
	if (p->trigger[0] == '\0') {
		snprintf(p->trigger, sizeof(p->trigger), "%s", trig);
		return;
	}
	if (strstr(p->trigger, trig) != NULL)
		return;
	size_t cur = strlen(p->trigger);
	if (cur + strlen(trig) + 3 < sizeof(p->trigger))
		snprintf(p->trigger + cur, sizeof(p->trigger) - cur, "; %s", trig);
}

static void pending_add_delta(struct pending_incident *p, const char *key,
			      uint64_t delta, const char *note)
{
	for (int i = 0; i < p->ndeltas; i++) {
		if (strcmp(p->deltas[i].key, key) == 0) {
			p->deltas[i].delta += delta;
			if (note && note[0])
				snprintf(p->deltas[i].note, sizeof(p->deltas[i].note), "%s", note);
			return;
		}
	}
	if (p->ndeltas >= 24)
		return;
	struct delta_entry *d = &p->deltas[p->ndeltas++];
	snprintf(d->key, sizeof(d->key), "%s", key);
	d->delta = delta;
	snprintf(d->note, sizeof(d->note), "%s", note ? note : "");
}

static void pending_raise(struct daemon_state *st, enum fault_cat cat,
			  enum fault_sev sev, const char *trig, const char *msg)
{
	struct pending_incident *p = &st->pend;

	if (!p->active) {
		memset(p, 0, sizeof(*p));
		p->active = true;
		p->first_mono_ms = mono_ms();
		p->cat = cat;
		p->sev = sev;
		if (msg && msg[0])
			snprintf(p->message, sizeof(p->message), "%s", msg);
	} else {
		if (sev > p->sev) {
			p->sev = sev;
			p->cat = cat;
		}
		if (p->message[0] == '\0' && msg && msg[0])
			snprintf(p->message, sizeof(p->message), "%s", msg);
	}
	pending_append_trigger(p, trig);
}

static void scan_existing_file_stats(const char *log_path, uint64_t *out_entries,
				     size_t *out_bytes, uint64_t *out_max_id)
{
	struct stat sb;
	FILE *fp;
	char line[8192];
	uint64_t count = 0, max_id = 0;

	if (stat(log_path, &sb) == 0 && sb.st_size > 0)
		*out_bytes = (size_t)sb.st_size;
	else
		*out_bytes = 0;

	fp = fopen(log_path, "r");
	if (!fp) {
		*out_entries = 0;
		if (out_max_id)
			*out_max_id = 0;
		return;
	}
	while (fgets(line, sizeof(line), fp)) {
		if (line[0] != '{')
			continue;
		count++;
		const char *idp = strstr(line, "\"id\":");
		if (idp) {
			unsigned long long idv = strtoull(idp + 5, NULL, 10);
			if ((uint64_t)idv > max_id)
				max_id = (uint64_t)idv;
		}
	}
	fclose(fp);
	*out_entries = count;
	if (out_max_id)
		*out_max_id = max_id;
}

static void write_status_file(struct daemon_state *st, bool running)
{
	char tmp[PATH_MAX];
	char started_iso[32], last_iso[32];
	int fd;
	FILE *fp;

	if (ensure_parent_dir(st->cfg.status_path) != 0)
		return;
	fd = open_unique_tmp(st->cfg.status_path, tmp, sizeof(tmp), 0644);
	if (fd < 0)
		return;
	fp = fdopen(fd, "w");
	if (!fp) {
		close(fd);
		unlink(tmp);
		return;
	}

	format_iso8601(st->started_epoch, started_iso, sizeof(started_iso));
	if (st->last_event_epoch > 0)
		format_iso8601(st->last_event_epoch, last_iso, sizeof(last_iso));
	else
		last_iso[0] = '\0';

	fprintf(fp, "{");
	fprintf(fp, "\"running\":%s,", running ? "true" : "false");
	fprintf(fp, "\"pid\":%ld,", (long)getpid());
	fprintf(fp, "\"boot_id\":"); json_write_escaped(fp, st->boot_id_short);
	fprintf(fp, ",\"kernel\":"); json_write_escaped(fp, st->kernel_rel);
	fprintf(fp, ",\"started_ts\":"); json_write_escaped(fp, started_iso);
	fprintf(fp, ",\"log_path\":"); json_write_escaped(fp, st->cfg.log_path);
	fprintf(fp, ",\"entries\":%" PRIu64 ",", st->total_entries);
	fprintf(fp, "\"file_bytes\":%zu,", st->file_bytes);
	fprintf(fp, "\"max_entries\":%d,", st->cfg.max_entries);
	fprintf(fp, "\"max_bytes\":%zu,", st->cfg.max_bytes);
	fprintf(fp, "\"cooldown_sec\":%d,", st->cfg.cooldown_sec);
	fprintf(fp, "\"poll_sec\":%d,", st->cfg.poll_sec);
	fprintf(fp, "\"thermal_warn_mc\":%d,", st->cfg.thermal_warn_mc);
	fprintf(fp, "\"writes_today\":%d,", st->writes_today);
	fprintf(fp, "\"max_writes_per_day\":%d,", st->cfg.max_daily);
	fprintf(fp, "\"suppressed_total\":%" PRIu64 ",", st->suppressed_total);
	fprintf(fp, "\"last_event_epoch\":%lld,", (long long)st->last_event_epoch);
	fprintf(fp, "\"last_event_ts\":");
	if (last_iso[0])
		json_write_escaped(fp, last_iso);
	else
		fputs("null", fp);
	fprintf(fp, ",\"last_event_category\":");
	if (st->last_event_cat != CAT_NONE)
		json_write_escaped(fp, cat_name(st->last_event_cat));
	else
		fputs("null", fp);
	fprintf(fp, "}\n");
	bool ok = !ferror(fp);
	if (fclose(fp) != 0 || !ok || rename(tmp, st->cfg.status_path) != 0)
		unlink(tmp);
}

static char *build_incident_json(struct daemon_state *st, uint64_t id,
				 enum fault_cat cat, enum fault_sev sev,
				 const char *trigger, const char *message,
				 const struct delta_entry *deltas, int ndeltas,
				 uint32_t suppressed_since_last,
				 const char *extra_lines[], int n_extra_lines)
{
	struct pon_sysfs_snap pon;
	struct xrdp_rnr_snap xrdp;
	struct sys_plat_snap sysp;
	struct net_snap net;
	struct thermal_snap th;
	char iso[32], loadavg[80];
	time_t now = time(NULL);
	uint64_t up = read_uptime_sec();
	uint64_t mem_kb = read_mem_avail_kb();
	char *mem = NULL;
	size_t mem_sz = 0;
	FILE *fp;

	read_pon_sysfs_snap(&pon);
	read_xrdp_rnr_snap(&xrdp);
	read_sys_plat_snap(&sysp);
	read_net_snap(&net);
	read_thermal_snap(&th, &sysp, &pon);
	read_loadavg_str(loadavg, sizeof(loadavg));
	format_iso8601(now, iso, sizeof(iso));

	fp = open_memstream(&mem, &mem_sz);
	if (!fp)
		return NULL;

	fprintf(fp, "{\"id\":%" PRIu64 ",", id);
	fprintf(fp, "\"ts\":"); json_write_escaped(fp, iso);
	fprintf(fp, ",\"epoch\":%lld,", (long long)now);
	fprintf(fp, "\"uptime_s\":%" PRIu64 ",", up);
	fprintf(fp, "\"boot_id\":"); json_write_escaped(fp, st->boot_id_short);
	fprintf(fp, ",\"kernel\":"); json_write_escaped(fp, st->kernel_rel);
	fprintf(fp, ",\"severity\":"); json_write_escaped(fp, sev_name(sev));
	fprintf(fp, ",\"category\":"); json_write_escaped(fp, cat_name(cat));
	fprintf(fp, ",\"trigger\":"); json_write_escaped(fp, trigger ? trigger : "");
	fprintf(fp, ",\"message\":"); json_write_escaped(fp, message ? message : "");
	if (suppressed_since_last > 0)
		fprintf(fp, ",\"suppressed\":%" PRIu32, suppressed_since_last);

	/* Deltas */
	fprintf(fp, ",\"deltas\":{");
	for (int i = 0; i < ndeltas; i++) {
		if (i > 0)
			fputc(',', fp);
		json_write_escaped(fp, deltas[i].key);
		fputc(':', fp);
		if (deltas[i].note[0] != '\0')
			json_write_escaped(fp, deltas[i].note);
		else
			fprintf(fp, "%" PRIu64, deltas[i].delta);
	}
	fputc('}', fp);

	/* PON / Optical / Net summary */
	fprintf(fp, ",\"pon\":{");
	int first = 1;
	if (pon.status_present) {
		first = 0;
		fprintf(fp, "\"enabled\":%d,\"mode\":", pon.enabled ? 1 : 0);
		json_write_escaped(fp, pon.mode);
		fprintf(fp, ",\"active_mode\":");
		json_write_escaped(fp, pon.active_mode);
		fprintf(fp, ",\"onu_state\":");
		json_write_escaped(fp, pon.onu_state);
		fprintf(fp, ",\"link_up\":%d,\"los\":%d,\"lof\":%d,\"lcdg\":%d,"
			"\"tx_fault\":%d,\"rogue_alarm\":%d,\"o7_stop\":%d,"
			"\"laser_tx_enabled\":%d,\"serdes_pll_lock\":%d,"
			"\"safety_trips\":%" PRIu64,
			pon.link_up ? 1 : 0, pon.los ? 1 : 0, pon.lof ? 1 : 0,
			pon.lcdg ? 1 : 0, pon.tx_fault ? 1 : 0,
			pon.rogue_alarm ? 1 : 0, pon.o7_emergency_stop ? 1 : 0,
			pon.laser_tx_enabled ? 1 : 0, pon.serdes_pll_lock ? 1 : 0,
			pon.safety_trips);
		if (pon.tx_block_reason[0]) {
			fprintf(fp, ",\"tx_block_reason\":");
			json_write_escaped(fp, pon.tx_block_reason);
		}
	}
	if (pon.optical_present) {
		if (!first) fputc(',', fp);
		first = 0;
		fprintf(fp, "\"optical_present\":1,\"critical_alarm\":%d",
			pon.critical_alarm ? 1 : 0);
		if (pon.has_bosa_temp)
			fprintf(fp, ",\"bosa_temp_c\":%.1f", (double)pon.bosa_temp_mc / 1000.0);
		if (pon.rx_power_mdbm > -90000)
			fprintf(fp, ",\"rx_power_dbm\":%.2f", (double)pon.rx_power_mdbm / 1000.0);
		if (pon.tx_power_mdbm > -90000)
			fprintf(fp, ",\"tx_power_dbm\":%.2f", (double)pon.tx_power_mdbm / 1000.0);
		if (pon.alarm_flags[0]) {
			fprintf(fp, ",\"alarm_flags\":");
			json_write_escaped(fp, pon.alarm_flags);
		}
	}
	if (net.present) {
		if (!first) fputc(',', fp);
		fprintf(fp, "\"netdev\":"); json_write_escaped(fp, net.ifname);
		fprintf(fp, ",\"operstate\":"); json_write_escaped(fp, net.operstate);
		fprintf(fp, ",\"carrier_changes\":%" PRIu64, net.carrier_changes);
		fprintf(fp, ",\"rx_packets\":%" PRIu64 ",\"tx_packets\":%" PRIu64,
			net.rx_packets, net.tx_packets);
		fprintf(fp, ",\"rx_errors\":%" PRIu64 ",\"tx_errors\":%" PRIu64,
			net.rx_errors, net.tx_errors);
		fprintf(fp, ",\"rx_dropped\":%" PRIu64 ",\"tx_dropped\":%" PRIu64,
			net.rx_dropped, net.tx_dropped);
	}
	fputc('}', fp);

	/* XRDP / Runner / NATC / FPM / SBPM telemetry */
	fprintf(fp, ",\"xrdp\":{");
	first = 1;
	if (xrdp.natc_present) {
		first = 0;
		fprintf(fp, "\"natc_enabled\":%d,\"active_flows\":%" PRIu64
			",\"natc_errors\":%" PRIu64,
			xrdp.natc_enabled ? 1 : 0, xrdp.active_flows, xrdp.natc_errors);
	}
	if (xrdp.cores_present) {
		uint64_t fsum = 0;
		for (int i = 0; i < MAX_RNR_CORES; i++)
			fsum += xrdp.core_faults[i];
		if (!first) fputc(',', fp);
		first = 0;
		fprintf(fp, "\"cores_online_mask\":\"0x%02x\",\"cores_powered_mask\":\"0x%02x\","
			"\"rnr_faults_total\":%" PRIu64,
			xrdp.cores_online_mask, xrdp.cores_powered_mask, fsum);
	}
	if (xrdp.fp_present) {
		if (!first) fputc(',', fp);
		first = 0;
		fprintf(fp, "\"fp_enabled\":%d,\"fp_hits\":%" PRIu64
			",\"fp_v6_hits\":%" PRIu64 ",\"fp_txfull\":%" PRIu64,
			xrdp.fp_enabled ? 1 : 0, xrdp.fp_hits,
			xrdp.fp_v6_hits, xrdp.fp_txfull);
	}
	if (xrdp.fpm_present) {
		uint64_t fpm_errs = xrdp.fpm_ovrfl + xrdp.fpm_undrfl +
			xrdp.fpm_invalid_free + xrdp.fpm_invalid_multi;
		if (!first) fputc(',', fp);
		first = 0;
		fprintf(fp, "\"fpm_tokens_avail\":%" PRIu64 ",\"fpm_low_wtmk\":%" PRIu64
			",\"fpm_errors\":%" PRIu64 ",\"fpm_free_empty\":%d,\"fpm_alloc_empty\":%d",
			xrdp.fpm_tokens_avail, xrdp.fpm_low_wtmk, fpm_errs,
			xrdp.fpm_free_empty ? 1 : 0, xrdp.fpm_alloc_empty ? 1 : 0);
	}
	if (xrdp.sbpm_present) {
		if (!first) fputc(',', fp);
		fprintf(fp, "\"sbpm_alloc_fail\":%" PRIu64 ",\"sbpm_link_fail\":%" PRIu64,
			xrdp.sbpm_alloc_fail, xrdp.sbpm_link_fail);
		if (xrdp.sbpm_gl_bac[0]) {
			fprintf(fp, ",\"sbpm_gl_bac\":");
			json_write_escaped(fp, xrdp.sbpm_gl_bac);
		}
		if (xrdp.sbpm_isr[0]) {
			fprintf(fp, ",\"sbpm_isr\":");
			json_write_escaped(fp, xrdp.sbpm_isr);
		}
	}
	fputc('}', fp);

	/* Platform / Dying Gasp / Reset Reason */
	fprintf(fp, ",\"sys\":{");
	if (sysp.present) {
		fprintf(fp, "\"dg_armed\":%d,\"dg_count\":%" PRIu64,
			sysp.dg_armed ? 1 : 0, sysp.dg_count);
		if (sysp.reset_cause[0]) {
			fprintf(fp, ",\"reset_cause\":");
			json_write_escaped(fp, sysp.reset_cause);
		}
		if (sysp.reset_status[0]) {
			fprintf(fp, ",\"reset_status\":");
			json_write_escaped(fp, sysp.reset_status);
		}
	}
	fputc('}', fp);

	/* Thermal / memory / load */
	if (th.present) {
		fprintf(fp, ",\"peak_temp_c\":%.1f,\"peak_zone\":", (double)th.peak_mc / 1000.0);
		json_write_escaped(fp, th.peak_zone);
	}
	if (th.has_soc_mc)
		fprintf(fp, ",\"soc_temp_c\":%.1f", (double)th.soc_mc / 1000.0);
	if (th.has_bosa_mc)
		fprintf(fp, ",\"bosa_temp_c\":%.1f", (double)th.bosa_mc / 1000.0);
	fprintf(fp, ",\"mem_avail_kb\":%" PRIu64, mem_kb);
	if (loadavg[0]) {
		fprintf(fp, ",\"loadavg\":");
		json_write_escaped(fp, loadavg);
	}

	/* Kernel ring snippet or pstore lines */
	fprintf(fp, ",\"kmsg\":[");
	if (st->ring_count > 0 && !(extra_lines && n_extra_lines > 0)) {
		int take = st->ring_count < KMSG_SNAP_LINES ? st->ring_count : KMSG_SNAP_LINES;
		int start = (st->ring_head - take + KMSG_RING_CAP) % KMSG_RING_CAP;

		for (int i = 0; i < take; i++) {
			const struct kmsg_entry *e = &st->ring[(start + i) % KMSG_RING_CAP];
			char fmt[KMSG_LINE_MAX + 64];

			if (i > 0)
				fputc(',', fp);
			snprintf(fmt, sizeof(fmt), "[%" PRIu64 ".%06" PRIu64 "] <%d> %s",
				 (uint64_t)(e->ts_us / UINT64_C(1000000)),
				 (uint64_t)(e->ts_us % UINT64_C(1000000)),
				 e->level, e->text);
			json_write_escaped(fp, fmt);
		}
	} else if (extra_lines && n_extra_lines > 0) {
		for (int i = 0; i < n_extra_lines; i++) {
			if (i > 0)
				fputc(',', fp);
			json_write_escaped(fp, extra_lines[i]);
		}
	}
	fputs("]}", fp);
	fclose(fp);
	return mem;
}

static int append_record_to_flash(struct daemon_state *st,
				  enum fault_cat cat, enum fault_sev sev,
				  const char *trigger, const char *message,
				  const struct delta_entry *deltas, int ndeltas,
				  uint32_t suppressed_since_last,
				  const char *extra_lines[], int n_extra_lines,
				  char **out_json_line)
{
	int lock_fd = acquire_lock();
	char **lines = NULL;
	size_t cap = 0, cnt = 0, total_bytes = 0;
	uint64_t max_id = 0;
	FILE *fp = NULL;
	char *new_json = NULL;
	char tmp_path[PATH_MAX];
	int ret = -1;

	if (lock_fd < 0)
		return -1;
	if (ensure_parent_dir(st->cfg.log_path) != 0)
		goto out_unlock;

	fp = fopen(st->cfg.log_path, "r");
	if (fp) {
		char *lbuf = NULL;
		size_t lcap = 0;
		ssize_t llen;

		while ((llen = getline(&lbuf, &lcap, fp)) > 0) {
			while (llen > 0 && (lbuf[llen - 1] == '\n' || lbuf[llen - 1] == '\r'))
				lbuf[--llen] = '\0';
			if (llen == 0 || lbuf[0] != '{')
				continue;
			if (cnt == cap) {
				size_t ncap = cap ? cap * 2 : 64;
				char **nl = realloc(lines, ncap * sizeof(*nl));
				if (!nl) {
					free(lbuf);
					fclose(fp);
					goto out_free;
				}
				lines = nl;
				cap = ncap;
			}
			lines[cnt] = strdup(lbuf);
			if (!lines[cnt]) {
				free(lbuf);
				fclose(fp);
				goto out_free;
			}
			const char *idp = strstr(lines[cnt], "\"id\":");
			if (idp) {
				unsigned long long idv = strtoull(idp + 5, NULL, 10);
				if ((uint64_t)idv > max_id)
					max_id = (uint64_t)idv;
			}
			total_bytes += (size_t)llen + 1;
			cnt++;
		}
		free(lbuf);
		fclose(fp);
		fp = NULL;
	}

	new_json = build_incident_json(st, max_id + 1, cat, sev, trigger, message,
				       deltas, ndeltas, suppressed_since_last,
				       extra_lines, n_extra_lines);
	if (!new_json)
		goto out_free;

	if (cnt == cap) {
		size_t ncap = cap ? cap * 2 : 64;
		char **nl = realloc(lines, ncap * sizeof(*nl));
		if (!nl)
			goto out_free;
		lines = nl;
		cap = ncap;
	}
	lines[cnt++] = new_json;
	total_bytes += strlen(new_json) + 1;
	new_json = NULL;

	/* Trim oldest entries to stay within both entry count and flash byte cap. */
	size_t start_idx = 0;
	while (cnt - start_idx > 1 &&
	       ((int)(cnt - start_idx) > st->cfg.max_entries ||
		total_bytes > st->cfg.max_bytes)) {
		total_bytes -= strlen(lines[start_idx]) + 1;
		start_idx++;
	}

	int tfd = open_unique_tmp(st->cfg.log_path, tmp_path, sizeof(tmp_path), 0640);
	if (tfd < 0)
		goto out_free;
	fp = fdopen(tfd, "w");
	if (!fp) {
		close(tfd);
		unlink(tmp_path);
		goto out_free;
	}

	size_t written_bytes = 0;
	for (size_t i = start_idx; i < cnt; i++) {
		size_t l = strlen(lines[i]);
		if (fwrite(lines[i], 1, l, fp) != l || fputc('\n', fp) == EOF) {
			fclose(fp);
			unlink(tmp_path);
			goto out_free;
		}
		written_bytes += l + 1;
	}
	if (ferror(fp) || fflush(fp) != 0 || fsync(fileno(fp)) != 0) {
		fclose(fp);
		unlink(tmp_path);
		goto out_free;
	}
	if (fclose(fp) != 0) {
		fp = NULL;
		unlink(tmp_path);
		goto out_free;
	}
	fp = NULL;

	if (rename(tmp_path, st->cfg.log_path) != 0) {
		unlink(tmp_path);
		goto out_free;
	}
	fsync_parent_dir(st->cfg.log_path);

	st->total_entries = (uint64_t)(cnt - start_idx);
	st->file_bytes = written_bytes;
	st->last_event_epoch = time(NULL);
	st->last_event_cat = cat;
	if (out_json_line)
		*out_json_line = strdup(lines[cnt - 1]);
	ret = 0;

out_free:
	free(new_json);
	for (size_t i = 0; i < cnt; i++)
		free(lines[i]);
	free(lines);
out_unlock:
	release_lock(lock_fd);
	return ret;
}

static void flush_pending_incident(struct daemon_state *st, bool force_write)
{
	struct pending_incident *p = &st->pend;
	uint64_t now_ms;
	int cur_day;

	if (!p->active)
		return;

	now_ms = mono_ms();
	cur_day = (int)(time(NULL) / 86400);
	if (cur_day != st->writes_day_index) {
		st->writes_day_index = cur_day;
		st->writes_today = 0;
	}

	bool bypass = force_write || (p->cat == CAT_MANUAL) ||
		      (p->cat == CAT_PSTORE_CRASH) || (p->cat == CAT_DYING_GASP);
	if (!bypass) {
		uint64_t last_ms = st->last_write_mono_ms[p->cat];
		if (last_ms != 0 &&
		    now_ms >= last_ms &&
		    (now_ms - last_ms) < (uint64_t)st->cfg.cooldown_sec * 1000ULL) {
			st->cat_suppressed[p->cat]++;
			st->suppressed_total++;
			p->active = false;
			write_status_file(st, true);
			return;
		}
		if (st->writes_today >= st->cfg.max_daily) {
			st->cat_suppressed[p->cat]++;
			st->suppressed_total++;
			p->active = false;
			write_status_file(st, true);
			return;
		}
	}

	uint32_t sup = st->cat_suppressed[p->cat];
	if (append_record_to_flash(st, p->cat, p->sev, p->trigger, p->message,
				   p->deltas, p->ndeltas, sup, NULL, 0, NULL) == 0) {
		st->cat_suppressed[p->cat] = 0;
		st->last_write_mono_ms[p->cat] = now_ms;
		if (p->cat != CAT_MANUAL && p->cat != CAT_PSTORE_CRASH &&
		    p->cat != CAT_DYING_GASP)
			st->writes_today++;
		save_cursor(st);
		if (!st->cfg.quiet) {
			fprintf(stderr, "bcm685xx-fault-logd: persisted [%s/%s] %s\n",
				sev_name(p->sev), cat_name(p->cat), p->trigger);
		}
	}

	p->active = false;
	write_status_file(st, true);
}

static int drain_kmsg(struct daemon_state *st, int kfd, bool initial_replay)
{
	char raw[1024];

	for (;;) {
		ssize_t n = read(kfd, raw, sizeof(raw) - 1);
		if (n < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				return 0;
			if (errno == EPIPE || errno == EINTR)
				continue; /* ring wrapped or signal; keep draining */
			return -1;
		}
		if (n == 0)
			return 0;
		raw[n] = '\0';

		char *semi = strchr(raw, ';');
		if (!semi)
			continue;
		*semi = '\0';

		unsigned int prio = 6;
		unsigned long long seq = 0, ts_us = 0;
		if (sscanf(raw, "%u,%llu,%llu", &prio, &seq, &ts_us) < 3)
			continue;

		char clean[KMSG_LINE_MAX];
		unescape_kmsg(semi + 1, clean, sizeof(clean));
		if (clean[0] == '\0')
			continue;

		int level = (int)(prio & 7U);
		kmsg_ring_push(st, (uint64_t)seq, (uint64_t)ts_us, level, clean);

		/* Skip already-processed boot lines if daemon restarted in same boot. */
		if (initial_replay && st->cursor_kmsg_seq > 0 && (uint64_t)seq <= st->cursor_kmsg_seq)
			continue;

		enum fault_cat cat = CAT_NONE;
		enum fault_sev sev = SEV_INFO;
		if (classify_kmsg(level, clean, &cat, &sev)) {
			char trig[96];
			snprintf(trig, sizeof(trig), "kmsg:%s", cat_name(cat));
			pending_raise(st, cat, sev, trig, clean);
		}
	}
	return 0;
}

static void poll_sysfs_anomalies(struct daemon_state *st, bool baseline_only)
{
	struct pon_sysfs_snap pon;
	struct xrdp_rnr_snap xrdp;
	struct sys_plat_snap sysp;
	struct thermal_snap th;

	/* 1. /sys/kernel/bcm6856_pon/ optical & ONU state anomalies */
	read_pon_sysfs_snap(&pon);
	if (pon.status_present || pon.optical_present) {
		if (!baseline_only && (st->prev_pon.status_present || st->prev_pon.optical_present)) {
			if (pon.safety_trips > st->prev_pon.safety_trips) {
				uint64_t d = pon.safety_trips - st->prev_pon.safety_trips;
				char trig[96], msg[160];
				snprintf(trig, sizeof(trig), "pon_safety_trips +%" PRIu64, d);
				snprintf(msg, sizeof(msg),
					 "PON eye-safety trip +%" PRIu64 " (reason=%.40s)",
					 d, pon.tx_block_reason[0] ? pon.tx_block_reason : "unknown");
				pending_raise(st, CAT_PON_OPTICAL, SEV_ERR, trig, msg);
				pending_add_delta(&st->pend, "pon_safety_trips", d, NULL);
			}
			if (pon.tx_fault && !st->prev_pon.tx_fault) {
				pending_raise(st, CAT_PON_OPTICAL, SEV_CRIT, "pon_tx_fault",
					      "GN28L97B optical TX fault asserted");
				pending_add_delta(&st->pend, "pon_tx_fault", 1, NULL);
			}
			if (pon.rogue_alarm && !st->prev_pon.rogue_alarm) {
				pending_raise(st, CAT_PON_OPTICAL, SEV_CRIT, "pon_rogue_alarm",
					      "PON rogue ONU laser alarm detected");
				pending_add_delta(&st->pend, "pon_rogue_alarm", 1, NULL);
			}
			if (pon.o7_emergency_stop && !st->prev_pon.o7_emergency_stop) {
				pending_raise(st, CAT_PON_OPTICAL, SEV_CRIT, "pon_o7_emergency_stop",
					      "PON ONU entered O7 Emergency Stop (Disable_SN)");
				pending_add_delta(&st->pend, "pon_o7_stop", 1, NULL);
			}
			if (pon.critical_alarm && !st->prev_pon.critical_alarm) {
				char msg[160];
				snprintf(msg, sizeof(msg),
					 "GN28L97B SFF-8472 critical alarm (flags=%.15s)",
					 pon.alarm_flags[0] ? pon.alarm_flags : "n/a");
				pending_raise(st, CAT_PON_OPTICAL, SEV_ERR, "pon_critical_alarm", msg);
				pending_add_delta(&st->pend, "pon_critical_alarm", 1, NULL);
			}
			if (pon.enabled && pon.los && !st->prev_pon.los) {
				pending_raise(st, CAT_PON_OPTICAL, SEV_WARN, "pon_los",
					      "PON optical Loss of Signal (LOS) detected");
				pending_add_delta(&st->pend, "pon_los", 1, NULL);
			}
			if (pon.enabled && ((pon.lof && !st->prev_pon.lof) ||
					    (pon.lcdg && !st->prev_pon.lcdg))) {
				pending_raise(st, CAT_PON_OPTICAL, SEV_WARN, "pon_lof_lcdg",
					      "PON framing loss (LOF/LCDG) detected");
				pending_add_delta(&st->pend, "pon_lof_lcdg", 1, NULL);
			}
			if (pon.enabled && st->prev_pon.enabled &&
			    ((st->prev_pon.link_up && !pon.link_up) ||
			     (is_pon_online_state(st->prev_pon.onu_state) &&
			      pon.onu_state[0] && !is_pon_online_state(pon.onu_state)))) {
				char trig[96], msg[160];
				snprintf(trig, sizeof(trig), "pon_state %.12s->%.12s",
					 st->prev_pon.onu_state[0] ? st->prev_pon.onu_state : "UP",
					 pon.onu_state[0] ? pon.onu_state : "DOWN");
				snprintf(msg, sizeof(msg),
					 "Active PON ONU dropped (mode=%.16s state %.12s->%.12s los=%d)",
					 pon.active_mode[0] ? pon.active_mode : pon.mode,
					 st->prev_pon.onu_state, pon.onu_state, pon.los ? 1 : 0);
				pending_raise(st, CAT_PON_LINK_DROP, SEV_ERR, trig, msg);
				pending_add_delta(&st->pend, "pon_state_drop", 1, NULL);
			}
		}
		st->prev_pon = pon;
	}

	/* 2. /sys/kernel/bcm6856_rnr/ & /sys/kernel/bcm6856_xrdp/ Runner/NATC/FPM/SBPM */
	read_xrdp_rnr_snap(&xrdp);
	if (!baseline_only) {
		if (xrdp.cores_present && st->prev_xrdp.cores_present) {
			for (int i = 0; i < MAX_RNR_CORES; i++) {
				if (xrdp.core_faults[i] > st->prev_xrdp.core_faults[i]) {
					uint64_t d = xrdp.core_faults[i] - st->prev_xrdp.core_faults[i];
					char key[32], trig[64], msg[128];
					snprintf(key, sizeof(key), "rnr_core%d_faults", i);
					snprintf(trig, sizeof(trig), "%s +%" PRIu64, key, d);
					snprintf(msg, sizeof(msg),
						 "XRDP Runner core %d reported +%" PRIu64 " faults", i, d);
					pending_raise(st, CAT_RUNNER_FAULT, SEV_ERR, trig, msg);
					pending_add_delta(&st->pend, key, d, NULL);
				}
			}
		}
		if (xrdp.natc_present && st->prev_xrdp.natc_present &&
		    xrdp.natc_errors > st->prev_xrdp.natc_errors) {
			uint64_t d = xrdp.natc_errors - st->prev_xrdp.natc_errors;
			char trig[64], msg[128];
			snprintf(trig, sizeof(trig), "natc_errors +%" PRIu64, d);
			snprintf(msg, sizeof(msg), "NATC hardware flow offload errors +%" PRIu64, d);
			pending_raise(st, CAT_RUNNER_FAULT, SEV_ERR, trig, msg);
			pending_add_delta(&st->pend, "natc_errors", d, NULL);
		}
		if (xrdp.fp_present && st->prev_xrdp.fp_present &&
		    xrdp.fp_txfull > st->prev_xrdp.fp_txfull) {
			uint64_t d = xrdp.fp_txfull - st->prev_xrdp.fp_txfull;
			char trig[64], msg[128];
			snprintf(trig, sizeof(trig), "xrdp_txfull +%" PRIu64, d);
			snprintf(msg, sizeof(msg), "XRDP fastpath TX ring full events +%" PRIu64, d);
			pending_raise(st, CAT_RUNNER_FAULT, SEV_WARN, trig, msg);
			pending_add_delta(&st->pend, "xrdp_txfull", d, NULL);
		}
		if (xrdp.fpm_present && st->prev_xrdp.fpm_present) {
			uint64_t cur_err = xrdp.fpm_ovrfl + xrdp.fpm_undrfl +
				xrdp.fpm_invalid_free + xrdp.fpm_invalid_multi;
			uint64_t prv_err = st->prev_xrdp.fpm_ovrfl + st->prev_xrdp.fpm_undrfl +
				st->prev_xrdp.fpm_invalid_free + st->prev_xrdp.fpm_invalid_multi;
			if (cur_err > prv_err) {
				uint64_t d = cur_err - prv_err;
				char trig[64], msg[160];
				snprintf(trig, sizeof(trig), "fpm_errors +%" PRIu64, d);
				snprintf(msg, sizeof(msg),
					 "FPM DDR pool errors +%" PRIu64 " (tokens=%" PRIu64 " low_wtmk=%" PRIu64 ")",
					 d, xrdp.fpm_tokens_avail, xrdp.fpm_low_wtmk);
				pending_raise(st, CAT_POOL_ERROR, SEV_ERR, trig, msg);
				pending_add_delta(&st->pend, "fpm_errors", d, NULL);
			}
			if ((xrdp.fpm_free_empty && !st->prev_xrdp.fpm_free_empty) ||
			    (xrdp.fpm_alloc_empty && !st->prev_xrdp.fpm_alloc_empty)) {
				pending_raise(st, CAT_POOL_ERROR, SEV_CRIT, "fpm_pool_empty",
					      "FPM DDR buffer pool exhaustion detected");
				pending_add_delta(&st->pend, "fpm_pool_empty", 1, NULL);
			}
		}
		if (xrdp.sbpm_present && st->prev_xrdp.sbpm_present) {
			if (xrdp.sbpm_alloc_fail > st->prev_xrdp.sbpm_alloc_fail) {
				uint64_t d = xrdp.sbpm_alloc_fail - st->prev_xrdp.sbpm_alloc_fail;
				char trig[64], msg[128];
				snprintf(trig, sizeof(trig), "sbpm_alloc_fail +%" PRIu64, d);
				snprintf(msg, sizeof(msg), "SBPM SRAM buffer alloc failures +%" PRIu64, d);
				pending_raise(st, CAT_POOL_ERROR, SEV_ERR, trig, msg);
				pending_add_delta(&st->pend, "sbpm_alloc_fail", d, NULL);
			}
			if (xrdp.sbpm_link_fail > st->prev_xrdp.sbpm_link_fail) {
				uint64_t d = xrdp.sbpm_link_fail - st->prev_xrdp.sbpm_link_fail;
				char trig[64], msg[128];
				snprintf(trig, sizeof(trig), "sbpm_link_fail +%" PRIu64, d);
				snprintf(msg, sizeof(msg), "SBPM SRAM buffer link failures +%" PRIu64, d);
				pending_raise(st, CAT_POOL_ERROR, SEV_ERR, trig, msg);
				pending_add_delta(&st->pend, "sbpm_link_fail", d, NULL);
			}
		}
	}
	st->prev_xrdp = xrdp;

	/* 3. /sys/kernel/bcm6856_sys/ Dying Gasp power-loss counter */
	read_sys_plat_snap(&sysp);
	if (sysp.present) {
		if (!baseline_only && st->prev_sys.present &&
		    sysp.dg_count > st->prev_sys.dg_count) {
			uint64_t d = sysp.dg_count - st->prev_sys.dg_count;
			char trig[64], msg[128];
			snprintf(trig, sizeof(trig), "dying_gasp +%" PRIu64, d);
			snprintf(msg, sizeof(msg), "Dying Gasp power-loss event +%" PRIu64, d);
			pending_raise(st, CAT_DYING_GASP, SEV_CRIT, trig, msg);
			pending_add_delta(&st->pend, "dying_gasp", d, NULL);
		}
		st->prev_sys = sysp;
	}

	/* 4. Thermal trip guard (PVT SoC Die + GN28L97B BOSA, 5 C hysteresis) */
	if (st->cfg.thermal_warn_mc > 0) {
		read_thermal_snap(&th, &sysp, &pon);
		if (th.present) {
			if (!st->thermal_latched && th.peak_mc >= st->cfg.thermal_warn_mc) {
				st->thermal_latched = true;
				if (!baseline_only) {
					char trig[96], msg[160];
					enum fault_sev sev = (th.peak_mc >= 105000) ? SEV_CRIT : SEV_WARN;
					snprintf(trig, sizeof(trig), "thermal %.48s %.1fC",
						 th.peak_zone, (double)th.peak_mc / 1000.0);
					snprintf(msg, sizeof(msg),
						 "Thermal threshold exceeded on %.48s: %.1f C (limit %.1f C)",
						 th.peak_zone,
						 (double)th.peak_mc / 1000.0,
						 (double)st->cfg.thermal_warn_mc / 1000.0);
					pending_raise(st, CAT_THERMAL, sev, trig, msg);
				}
			} else if (st->thermal_latched &&
				   th.peak_mc < st->cfg.thermal_warn_mc - 5000) {
				st->thermal_latched = false;
			}
		}
	}
}

static bool log_contains_substring(const char *log_path, const char *needle)
{
	FILE *fp = fopen(log_path, "r");
	char buf[4096];
	bool found = false;

	if (!fp)
		return false;
	while (fgets(buf, sizeof(buf), fp)) {
		if (strstr(buf, needle)) {
			found = true;
			break;
		}
	}
	fclose(fp);
	return found;
}

static void harvest_pstore(struct daemon_state *st)
{
	DIR *dir = opendir("/sys/fs/pstore");
	struct dirent *de;

	if (!dir)
		return;
	while ((de = readdir(dir)) != NULL) {
		if (de->d_name[0] == '.')
			continue;
		if (strncmp(de->d_name, "dmesg-", 6) != 0 &&
		    strncmp(de->d_name, "console-", 8) != 0)
			continue;

		char marker[300];
		snprintf(marker, sizeof(marker), "pstore:%s", de->d_name);
		if (log_contains_substring(st->cfg.log_path, marker))
			continue;

		char full[PATH_MAX];
		snprintf(full, sizeof(full), "/sys/fs/pstore/%s", de->d_name);
		FILE *fp = fopen(full, "r");
		if (!fp)
			continue;

		char ring[20][KMSG_LINE_MAX];
		int head = 0, cnt = 0;
		char line[512];
		while (fgets(line, sizeof(line), fp)) {
			unescape_kmsg(line, ring[head], KMSG_LINE_MAX);
			if (ring[head][0] == '\0')
				continue;
			head = (head + 1) % 20;
			if (cnt < 20)
				cnt++;
		}
		fclose(fp);

		if (cnt > 0) {
			const char *ordered[20];
			int start = (head - cnt + 20) % 20;
			for (int i = 0; i < cnt; i++)
				ordered[i] = ring[(start + i) % 20];
			char msg[200];
			snprintf(msg, sizeof(msg),
				 "Harvested crash dump from /sys/fs/pstore/%.120s", de->d_name);
			(void)append_record_to_flash(st, CAT_PSTORE_CRASH, SEV_CRIT,
						     marker, msg, NULL, 0, 0,
						     ordered, cnt, NULL);
		}
	}
	closedir(dir);
}

static bool pid_is_fault_logd(pid_t pid)
{
	char cpath[64], comm[64];

	if (pid <= 1)
		return false;
	snprintf(cpath, sizeof(cpath), "/proc/%ld/comm", (long)pid);
	if (!read_file_trimmed(cpath, comm, sizeof(comm)) || !comm[0])
		return false;
	/* Linux truncates /proc/<pid>/comm to TASK_COMM_LEN - 1 (15 chars). */
	return strncmp(comm, "bcm685xx-fault-", 15) == 0 ||
	       strcmp(comm, "fault-logd") == 0;
}

static void notify_daemon_sighup(const char *status_path)
{
	char buf[1024];
	const char *p;
	char *end = NULL;
	long pid;

	if (!read_file_trimmed(status_path, buf, sizeof(buf)))
		return;
	if (!strstr(buf, "\"running\":true"))
		return;
	p = strstr(buf, "\"pid\":");
	if (!p)
		return;
	errno = 0;
	pid = strtol(p + 6, &end, 10);
	if (errno != 0 || end == p + 6 || pid <= 1 || pid > INT_MAX ||
	    pid == (long)getpid())
		return;
	if (!pid_is_fault_logd((pid_t)pid))
		return;
	(void)kill((pid_t)pid, SIGHUP);
}

static int cmd_snapshot(struct daemon_state *st, const char *note)
{
	int kfd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
	if (kfd >= 0) {
		char raw[1024];
		for (;;) {
			ssize_t n = read(kfd, raw, sizeof(raw) - 1);
			if (n <= 0) {
				if (n < 0 && errno == EPIPE)
					continue;
				break;
			}
			raw[n] = '\0';
			char *semi = strchr(raw, ';');
			if (!semi)
				continue;
			*semi = '\0';
			unsigned int prio = 6;
			unsigned long long seq = 0, ts_us = 0;
			if (sscanf(raw, "%u,%llu,%llu", &prio, &seq, &ts_us) < 3)
				continue;
			char clean[KMSG_LINE_MAX];
			unescape_kmsg(semi + 1, clean, sizeof(clean));
			if (clean[0])
				kmsg_ring_push(st, (uint64_t)seq, (uint64_t)ts_us,
					       (int)(prio & 7U), clean);
		}
		close(kfd);
	}

	const char *msg = (note && note[0]) ? note : "Manual diagnostic snapshot";
	char *json_line = NULL;
	if (append_record_to_flash(st, CAT_MANUAL, SEV_INFO, "manual_snapshot",
				   msg, NULL, 0, 0, NULL, 0, &json_line) != 0) {
		fprintf(stderr, "bcm685xx-fault-logd: failed to persist snapshot to %s: %s\n",
			st->cfg.log_path, strerror(errno));
		return 1;
	}
	if (json_line) {
		puts(json_line);
		free(json_line);
	}
	notify_daemon_sighup(st->cfg.status_path);
	return 0;
}

static int cmd_clear(struct daemon_state *st)
{
	int lock_fd = acquire_lock();
	char tmp_path[PATH_MAX];
	int ret = 1;

	if (lock_fd < 0)
		return 1;

	if (ensure_parent_dir(st->cfg.log_path) == 0) {
		int tfd = open_unique_tmp(st->cfg.log_path, tmp_path, sizeof(tmp_path), 0640);
		if (tfd >= 0) {
			bool synced = (fsync(tfd) == 0);
			int cl = close(tfd);
			if (synced && cl == 0 && rename(tmp_path, st->cfg.log_path) == 0) {
				fsync_parent_dir(st->cfg.log_path);
				ret = 0;
			} else {
				unlink(tmp_path);
			}
		}
	}
	release_lock(lock_fd);
	if (ret == 0)
		notify_daemon_sighup(st->cfg.status_path);
	return ret;
}

static int cmd_dump(struct daemon_state *st)
{
	FILE *fp = fopen(st->cfg.log_path, "r");
	char buf[4096];

	if (!fp)
		return 0;
	while (fgets(buf, sizeof(buf), fp))
		fputs(buf, stdout);
	fclose(fp);
	return 0;
}

static int run_daemon(struct daemon_state *st)
{
	struct sigaction sa;
	int kfd;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = handle_sigterm;
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);
	sa.sa_handler = handle_sigusr1;
	sigaction(SIGUSR1, &sa, NULL);
	sa.sa_handler = handle_sighup;
	sigaction(SIGHUP, &sa, NULL);

	load_cursor(st);
	scan_existing_file_stats(st->cfg.log_path, &st->total_entries,
				 &st->file_bytes, NULL);
	harvest_pstore(st);
	poll_sysfs_anomalies(st, true);

	kfd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
	if (kfd >= 0) {
		drain_kmsg(st, kfd, true);
		save_cursor(st);
	}
	write_status_file(st, true);

	uint64_t last_poll_ms = mono_ms();

	while (!g_stop) {
		int timeout_ms = st->cfg.poll_sec * 1000;
		uint64_t now = mono_ms();

		if (st->pend.active) {
			uint64_t elapsed = (now >= st->pend.first_mono_ms)
				? (now - st->pend.first_mono_ms) : 0;
			if (elapsed >= (uint64_t)st->cfg.coalesce_ms) {
				flush_pending_incident(st, false);
				continue;
			}
			int rem = (int)((uint64_t)st->cfg.coalesce_ms - elapsed);
			if (rem < timeout_ms)
				timeout_ms = rem;
		} else {
			uint64_t since_poll = (now >= last_poll_ms) ? (now - last_poll_ms) : 0;
			uint64_t poll_ms = (uint64_t)st->cfg.poll_sec * 1000ULL;
			if (since_poll < poll_ms) {
				int rem = (int)(poll_ms - since_poll);
				if (rem < timeout_ms)
					timeout_ms = rem;
			} else {
				timeout_ms = 50;
			}
		}

		if (kfd >= 0) {
			struct pollfd pfd = { .fd = kfd, .events = POLLIN };
			int prc = poll(&pfd, 1, timeout_ms);
			if (prc > 0) {
				bool kfd_bad = (pfd.revents & (POLLHUP | POLLNVAL)) != 0;
				if (pfd.revents & POLLIN) {
					if (drain_kmsg(st, kfd, false) < 0)
						kfd_bad = true;
				} else if (pfd.revents & POLLERR) {
					kfd_bad = true;
				}
				if (kfd_bad) {
					close(kfd);
					kfd = -1;
				}
			}
		} else {
			struct timespec ts = {
				.tv_sec = timeout_ms / 1000,
				.tv_nsec = (timeout_ms % 1000) * 1000000L
			};
			nanosleep(&ts, NULL);
		}

		if (g_snap_req) {
			g_snap_req = 0;
			(void)append_record_to_flash(st, CAT_MANUAL, SEV_INFO,
						     "sigusr1_snapshot",
						     "On-demand snapshot (SIGUSR1)",
						     NULL, 0, 0, NULL, 0, NULL);
			write_status_file(st, true);
		}

		if (g_reload_req) {
			g_reload_req = 0;
			scan_existing_file_stats(st->cfg.log_path, &st->total_entries,
						 &st->file_bytes, NULL);
			write_status_file(st, true);
		}

		now = mono_ms();
		if (now >= last_poll_ms &&
		    (now - last_poll_ms) >= (uint64_t)st->cfg.poll_sec * 1000ULL) {
			last_poll_ms = now;
			if (kfd < 0) {
				kfd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
				if (kfd >= 0) {
					st->cursor_kmsg_seq = st->last_kmsg_seq;
					if (drain_kmsg(st, kfd, true) < 0) {
						close(kfd);
						kfd = -1;
					} else {
						save_cursor(st);
					}
				}
			}
			poll_sysfs_anomalies(st, false);
		}

		if (st->pend.active &&
		    now >= st->pend.first_mono_ms &&
		    (now - st->pend.first_mono_ms) >= (uint64_t)st->cfg.coalesce_ms) {
			flush_pending_incident(st, false);
		}
	}

	if (st->pend.active)
		flush_pending_incident(st, true);
	if (kfd >= 0) {
		save_cursor(st);
		close(kfd);
	}
	write_status_file(st, false);
	return 0;
}

static int clamp_int(int v, int lo, int hi)
{
	if (v < lo) return lo;
	if (v > hi) return hi;
	return v;
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [-d | -s [note] | -p | -c] [options]\n"
		"  -d               Run persistent anomaly blackbox daemon\n"
		"  -s [note]        Capture one manual snapshot to flash now\n"
		"  -p               Dump stored JSONL entries to stdout\n"
		"  -c               Clear stored JSONL history atomically\n"
		"  -f <path>        Flash log path (default %s)\n"
		"  -r <path>        Runtime status path (default %s)\n"
		"  -i <sec>         Sysfs poll interval (2..60, default %d)\n"
		"  -C <sec>         Per-category cooldown (5..3600, default %d)\n"
		"  -N <entries>     Max ring entries (10..500, default %d)\n"
		"  -B <bytes>       Max flash bytes (16384..1048576, default %d)\n"
		"  -D <writes>      Max auto flash writes/day (5..1000, default %d)\n"
		"  -T <mc>          Thermal warn threshold mC (0=off, default %d)\n"
		"  -W <ms>          Burst coalescing window ms (0..10000, default %d)\n"
		"  -q               Quiet stderr output\n",
		prog, DEFAULT_LOG_PATH, DEFAULT_STATUS_PATH,
		DEFAULT_POLL_SEC, DEFAULT_COOLDOWN_SEC, DEFAULT_MAX_ENTRIES,
		DEFAULT_MAX_BYTES, DEFAULT_MAX_DAILY, DEFAULT_THERMAL_WARN_MC,
		DEFAULT_COALESCE_MS);
}

int main(int argc, char **argv)
{
	struct daemon_state st;
	int mode = 0; /* 1=daemon, 2=snapshot, 3=dump, 4=clear */
	const char *snap_note = NULL;
	int opt;

	memset(&st, 0, sizeof(st));
	st.cfg.log_path = DEFAULT_LOG_PATH;
	st.cfg.status_path = DEFAULT_STATUS_PATH;
	st.cfg.cursor_path = DEFAULT_CURSOR_PATH;
	st.cfg.poll_sec = DEFAULT_POLL_SEC;
	st.cfg.cooldown_sec = DEFAULT_COOLDOWN_SEC;
	st.cfg.max_entries = DEFAULT_MAX_ENTRIES;
	st.cfg.max_bytes = DEFAULT_MAX_BYTES;
	st.cfg.max_daily = DEFAULT_MAX_DAILY;
	st.cfg.thermal_warn_mc = DEFAULT_THERMAL_WARN_MC;
	st.cfg.coalesce_ms = DEFAULT_COALESCE_MS;

	while ((opt = getopt(argc, argv, "ds::pcf:r:i:C:N:B:D:T:W:qh")) != -1) {
		switch (opt) {
		case 'd': mode = 1; break;
		case 's': mode = 2; snap_note = optarg; break;
		case 'p': mode = 3; break;
		case 'c': mode = 4; break;
		case 'f': st.cfg.log_path = optarg; break;
		case 'r': st.cfg.status_path = optarg; break;
		case 'i': st.cfg.poll_sec = clamp_int(atoi(optarg), 2, 60); break;
		case 'C': st.cfg.cooldown_sec = clamp_int(atoi(optarg), 5, 3600); break;
		case 'N': st.cfg.max_entries = clamp_int(atoi(optarg), 10, 500); break;
		case 'B': st.cfg.max_bytes = (size_t)clamp_int(atoi(optarg), 16384, 1048576); break;
		case 'D': st.cfg.max_daily = clamp_int(atoi(optarg), 5, 1000); break;
		case 'T': st.cfg.thermal_warn_mc = (atoi(optarg) <= 0) ? 0 : clamp_int(atoi(optarg), 60000, 125000); break;
		case 'W': st.cfg.coalesce_ms = clamp_int(atoi(optarg), 0, 10000); break;
		case 'q': st.cfg.quiet = true; break;
		case 'h':
			usage(argv[0]);
			return 0;
		default:
			usage(argv[0]);
			return 2;
		}
	}

	if (mode == 2 && !snap_note && optind < argc)
		snap_note = argv[optind];
	if (mode == 0)
		mode = 1;

	init_system_identity(&st);

	switch (mode) {
	case 1: return run_daemon(&st);
	case 2: return cmd_snapshot(&st, snap_note);
	case 3: return cmd_dump(&st);
	case 4: return cmd_clear(&st);
	default:
		usage(argv[0]);
		return 2;
	}
}
