// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * BCM6856 XRDP Runner & NATC transparent hardware flow offload driver.
 *
 * Pure-source Linux 6.18 platform driver modeled on rtl9617c-pe-offload and
 * upstream airoha_ppe.c / airoha_ppe_debugfs.c. Provides:
 *   - Hardware NATC (0x82e50000) flow engine operations (NATC_ENG 0..3) with
 *     28-bit packet / 36-bit byte counter readback via CACHE_FLUSH.
 *   - Read-only telemetry for QM, FPM, CNPL, TCAM, SBPM, and Runner Core 0..7.
 *   - Sysfs (/sys/kernel/bcm6856_rnr/) and debugfs (/sys/kernel/debug/bcm6856_rnr/).
 *   - TC_SETUP_FT offload hook (bcm6856_rnr_setup_tc_ft) for bcm6856_xrdp.
 *
 * Zero proprietary binary blobs. Safe on stock DTBs (read-only telemetry mode
 * until explicitly enabled via sysfs / UCI).
 */

#include <linux/bcm6856_xrdp_offload.h>
#include <linux/bitops.h>
#include <linux/ctype.h>
#include <linux/debugfs.h>
#include <linux/delay.h>
#include <linux/dma-mapping.h>
#include <linux/errno.h>
#include <linux/gfp.h>
#include <linux/hex.h>
#include <linux/if_arp.h>
#include <linux/if_ether.h>
#include <linux/if_vlan.h>
#include <linux/in.h>
#include <linux/inet.h>
#include <linux/inetdevice.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/jiffies.h>
#include <linux/kobject.h>
#include <linux/ktime.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/netdevice.h>
#include <linux/of.h>
#include <linux/platform_device.h>
#include <linux/ppp_defs.h>
#include <linux/rhashtable.h>
#include <linux/seq_file.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/sysfs.h>
#include <linux/unaligned.h>
#include <net/checksum.h>
#include <net/flow_offload.h>
#include <net/pkt_cls.h>

#include "bcm6856_natc.h"
#include "rnr_worker_fw.h"

static bool alloc_tables;
module_param(alloc_tables, bool, 0444);
MODULE_PARM_DESC(alloc_tables,
		 "Allocate coherent DDR tables for NATC tbl0 on probe (default: false)");

static bool safe_fallback_ioremap;
module_param(safe_fallback_ioremap, bool, 0444);
MODULE_PARM_DESC(safe_fallback_ioremap,
		 "Allow fixed BCM6856 physical MMIO fallback when DT regs absent (default: false)");

static struct bcm6856_rnr_dev *g_bcm6856_rnr;
static DEFINE_MUTEX(g_rnr_global_lock);

static const struct rhashtable_params bcm6856_flow_ht_params = {
	.head_offset = offsetof(struct bcm6856_flow_entry, node),
	.key_offset = offsetof(struct bcm6856_flow_entry, cookie),
	.key_len = sizeof(unsigned long),
	.automatic_shrinking = true,
};

/* -------------------------------------------------------------------------
 * NATC low-level engine helpers (mirroring GPL rdp_drv_natc.c)
 * ------------------------------------------------------------------------- */

static u32 bcm6856_natc_hash_key(const struct bcm6856_natc_key *key,
				 u32 num_entries)
{
	u32 h = swab32(NATC_HASH_INIT_VAL);
	u32 i;

	for (i = 0; i < key->key_len; i += 4)
		h ^= swab32(get_unaligned_le32(&key->data[i]));

	/* Exact GPL PON_6846/rdp_drv_natc.c reduction (silicon-proven on BCM68560_B1) */
	switch (num_entries) {
	case 8192U:
		return (h & 0x1fffU) ^ ((h >> 13) & 0x1fffU) ^ ((h >> 26) & 0x3fU);
	case 16384U:
		return (h & 0x3fffU) ^ ((h >> 14) & 0x3fffU) ^ ((h >> 28) & 0xfU);
	case 32768U:
		return (h & 0x7fffU) ^ ((h >> 15) & 0x7fffU) ^ ((h >> 30) & 0x3U);
	case 65536U:
		return (h & 0xffffU) ^ ((h >> 16) & 0xffffU);
	default:
		h = (h >> 16) ^ (h & 0xffffU);
		return num_entries ? (h & (num_entries - 1)) : h;
	}
}

static void bcm6856_natc_write_key_result(struct bcm6856_rnr_dev *rnr,
					  u8 eng, const u8 *key, u8 key_len,
					  const u8 *res, u8 res_len)
{
	u32 raw[NATC_KEY_RESULT_WORDS] = {};
	u32 swapped[NATC_KEY_RESULT_WORDS] = {};
	u32 words = key_len / 4U;
	u32 i;

	memcpy(raw, key, min_t(size_t, key_len, NATC_KEY_LEN_32B));
	if (res && res_len)
		memcpy(&raw[words], res,
		       min_t(size_t, res_len,
			     (NATC_KEY_RESULT_WORDS - words) * 4U));

	/*
	 * Hardware NATC_ENG_KEY_RESULT[0..17] layout (silicon-proven on BCM68560_B1):
	 *   32B key + 32B res (64B total): key[0..7] -> reg[7..0], res[0..7] -> reg[15..8]
	 *   16B key + 32B res (48B total): key[0..3] -> reg[3..0], res -> reg[17..4]
	 */
	if (words == 8U) {
		for (i = 0; i < 8U; i++)
			swapped[7U - i] = raw[i];
		for (i = 0; i < 8U; i++)
			swapped[15U - i] = raw[8U + i];
	} else {
		swapped[3] = raw[0];
		swapped[2] = raw[1];
		swapped[1] = raw[2];
		swapped[0] = raw[3];
		for (i = 0; i < NATC_KEY_RESULT_WORDS - 4U; i++)
			swapped[4U + i] = raw[NATC_KEY_RESULT_WORDS - 1U - i];
	}

	for (i = 0; i < NATC_KEY_RESULT_WORDS; i++)
		writel(swab32(swapped[i]),
		       rnr->natc + NATC_ENG_KEY_RESULT(eng, i));
}

static int bcm6856_natc_submit_cmd(struct bcm6856_rnr_dev *rnr, u8 eng,
				   u8 tbl_idx, u8 cmd, bool cache_flush,
				   u32 *status_out)
{
	u32 val = (cmd & NATC_ENG_CMD_MASK) |
		  (((u32)tbl_idx << NATC_ENG_NAT_TBL_SHIFT) &
		   NATC_ENG_NAT_TBL_MASK);
	u32 st = 0;
	int ret;

	if (eng >= NATC_NUM_ENGINES || tbl_idx >= NATC_NUM_TABLES)
		return -EINVAL;
	if (cache_flush)
		val |= NATC_ENG_CACHE_FLUSH;

	writel(val, rnr->natc + NATC_ENG_CMD_STATUS(eng));
	ret = readl_poll_timeout_atomic(rnr->natc + NATC_ENG_CMD_STATUS(eng),
					st, !(st & NATC_ENG_BUSY),
					1, NATC_POLL_TIMEOUT_US);
	if (ret)
		return -ETIMEDOUT;
	if (status_out)
		*status_out = st;
	if (st & NATC_ENG_ERROR)
		return -ENOSPC;
	if (cmd == NATC_ENG_CMD_LOOKUP && (st & NATC_ENG_MISS))
		return -ENOENT;
	return 0;
}

static void bcm6856_natc_read_ddr_counters(const struct bcm6856_natc_tbl *tbl,
					   u32 entry_idx,
					   struct bcm6856_natc_stats *stats)
{
	const u8 *res;
	u32 w0, w1;

	if (!tbl->res_va || entry_idx >= tbl->alloc_entries)
		return;

	dma_rmb();
	res = (const u8 *)tbl->res_va + (size_t)entry_idx * tbl->res_len;
	/*
	 * Per GPL rdp_drv_natc.c: first 64 bits carry 28-bit packet hit count
	 * in word0[27:0] and 36-bit byte count split across word1[31:0] (upper
	 * 32 bits) and word0[31:28] (low 4 bits).
	 */
	w0 = get_unaligned_be32(res);
	w1 = get_unaligned_be32(res + 4);

	stats->packets = (u64)(w0 & NATC_HIT_COUNT_MASK);
	stats->bytes = ((u64)w1 << (NATC_BYTE_COUNT_BITS - 32U)) |
		       ((u64)w0 >> NATC_HIT_COUNT_BITS);
	stats->last_jiffies = jiffies;
}

static void bcm6856_natc_clear_cache_slot(struct bcm6856_rnr_dev *rnr, u32 slot)
{
	u32 w;

	for (w = 0; w < NATC_INDIR_DATA_WORDS; w++)
		writel(0, rnr->natc + NATC_INDIR_DATA(w));
	writel(NATC_INDIR_ADDR_WR | (slot & (NATC_INDIR_CACHE_ENTRIES - 1U)),
	       rnr->natc + NATC_INDIR_ADDR);
}

static void bcm6856_natc_clear_all_cache(struct bcm6856_rnr_dev *rnr)
{
	u32 i;

	for (i = 0; i < NATC_INDIR_CACHE_ENTRIES; i++)
		bcm6856_natc_clear_cache_slot(rnr, i);
}

static void bcm6856_natc_free_tables(struct bcm6856_rnr_dev *rnr);

static int bcm6856_natc_init_table0(struct bcm6856_rnr_dev *rnr)
{
	struct bcm6856_natc_tbl *tbl0 = &rnr->tbls[0];
	struct bcm6856_natc_tbl *tbl1 = &rnr->tbls[1];
	size_t key0_sz, res0_sz, key1_sz, res1_sz;
	unsigned long flags;

	if (!rnr->natc || rnr->tables_ready)
		return 0;

	/* Table 0: IPv4 16B key + 32B res (48B total, 8 bins/bucket, 8K entries) */
	tbl0->idx = 0;
	tbl0->key_len = NATC_KEY_LEN_16B;
	tbl0->res_len = NATC_RES_LEN_32B;
	tbl0->num_entries = NATC_DEFAULT_TBL_ENTRIES;
	tbl0->ddr_bins = NATC_DDR_DEFAULT_BINS;
	tbl0->alloc_entries = tbl0->num_entries + tbl0->ddr_bins; /* 8192 + 8 = 8200 */
	key0_sz = (size_t)tbl0->alloc_entries * tbl0->key_len;
	res0_sz = (size_t)tbl0->alloc_entries * tbl0->res_len;

	/* Table 1: IPv6 32B key + 32B res (64B total, 4 bins/bucket, 8K entries) */
	tbl1->idx = 1;
	tbl1->key_len = NATC_KEY_LEN_32B;
	tbl1->res_len = NATC_RES_LEN_32B;
	tbl1->num_entries = NATC_DEFAULT_TBL_ENTRIES;
	tbl1->ddr_bins = NATC_DDR_V6_BINS;
	tbl1->alloc_entries = tbl1->num_entries + tbl1->ddr_bins; /* 8192 + 4 = 8196 */
	key1_sz = (size_t)tbl1->alloc_entries * tbl1->key_len;
	res1_sz = (size_t)tbl1->alloc_entries * tbl1->res_len;

	tbl0->key_va = dma_alloc_coherent(rnr->dev, key0_sz, &tbl0->key_dma, GFP_KERNEL);
	if (!tbl0->key_va)
		return -ENOMEM;
	tbl0->res_va = dma_alloc_coherent(rnr->dev, res0_sz, &tbl0->res_dma, GFP_KERNEL);
	if (!tbl0->res_va)
		goto err_free;

	tbl1->key_va = dma_alloc_coherent(rnr->dev, key1_sz, &tbl1->key_dma, GFP_KERNEL);
	if (!tbl1->key_va)
		goto err_free;
	tbl1->res_va = dma_alloc_coherent(rnr->dev, res1_sz, &tbl1->res_dma, GFP_KERNEL);
	if (!tbl1->res_va)
		goto err_free;

	tbl0->slot_cookie = kcalloc(tbl0->alloc_entries, sizeof(*tbl0->slot_cookie),
				    GFP_KERNEL);
	if (!tbl0->slot_cookie)
		goto err_free;
	tbl1->slot_cookie = kcalloc(tbl1->alloc_entries, sizeof(*tbl1->slot_cookie),
				    GFP_KERNEL);
	if (!tbl1->slot_cookie)
		goto err_free;

	memset(tbl0->key_va, 0, key0_sz);
	memset(tbl0->res_va, 0, res0_sz);
	memset(tbl1->key_va, 0, key1_sz);
	memset(tbl1->res_va, 0, res1_sz);
	dma_wmb();

	spin_lock_irqsave(&rnr->eng_lock, flags);

	/* Halt NATC and zero all 1024 internal cache entries before enabling */
	writel(0, rnr->natc + NATC_CONTROL_STATUS);
	bcm6856_natc_clear_all_cache(rnr);

	/* Table 0 (IPv4 16B key) */
	writel(lower_32_bits(tbl0->key_dma), rnr->natc + NATC_CFG_KEY_ADDR_LO(0));
	writel(upper_32_bits(tbl0->key_dma) & 0xffU, rnr->natc + NATC_CFG_KEY_ADDR_HI(0));
	writel(lower_32_bits(tbl0->res_dma), rnr->natc + NATC_CFG_RES_ADDR_LO(0));
	writel(upper_32_bits(tbl0->res_dma) & 0xffU, rnr->natc + NATC_CFG_RES_ADDR_HI(0));
	writel(0, rnr->natc + NATC_KEY_MASK(0));

	/* Table 1 (IPv6 32B key) */
	writel(lower_32_bits(tbl1->key_dma), rnr->natc + NATC_CFG_KEY_ADDR_LO(1));
	writel(upper_32_bits(tbl1->key_dma) & 0xffU, rnr->natc + NATC_CFG_KEY_ADDR_HI(1));
	writel(lower_32_bits(tbl1->res_dma), rnr->natc + NATC_CFG_RES_ADDR_LO(1));
	writel(upper_32_bits(tbl1->res_dma) & 0xffU, rnr->natc + NATC_CFG_RES_ADDR_HI(1));
	writel(0, rnr->natc + NATC_KEY_MASK(1));

	/*
	 * Dual-stack NATC silicon config (verified against XRDP_NATC_DDR_CFG_AG.c):
	 *   TABLE_CONTROL    : tbl0=16B (0), tbl1=32B (NATC_TBL_CTRL_KEY_32B(1))
	 *   DDR_CFG_SIZE     : tbl0=8K (0<<0), tbl1=8K (0<<3)
	 *   DDR_CFG_BINS0    : tbl0=8 bins (7<<0), tbl1=4 bins (3<<8)
	 *   DDR_CFG_TOTAL_LEN: tbl0=48B (0<<0), tbl1=64B (1<<3)
	 */
	writel(NATC_TBL_CTRL_KEY_32B(1), rnr->natc + NATC_TABLE_CONTROL);
	writel(0, rnr->natc + NATC_DDR_CFG_SIZE);
	writel(((tbl1->ddr_bins - 1U) << 8) | (tbl0->ddr_bins - 1U),
	       rnr->natc + NATC_DDR_CFG_BINS0);
	writel((1U << 3) | 0U, rnr->natc + NATC_DDR_CFG_TOTAL_LEN);

	/* ALL_OFF DDR swap configuration (silicon-proven on LE ARM64 BCM68560_B1) */
	writel(NATC_CS2_ALL_OFF_RUN, rnr->natc + NATC_CONTROL_STATUS2);
	writel(NATC_CS_ALL_OFF_RUN, rnr->natc + NATC_CONTROL_STATUS);

	spin_unlock_irqrestore(&rnr->eng_lock, flags);

	rnr->tables_ready = true;
	dev_info(rnr->dev,
		 "NATC dual-stack ready: tbl0(IPv4 16B %u+%u key=%pad) tbl1(IPv6 32B %u+%u key=%pad)\n",
		 tbl0->num_entries, tbl0->ddr_bins, &tbl0->key_dma,
		 tbl1->num_entries, tbl1->ddr_bins, &tbl1->key_dma);
	return 0;

err_free:
	bcm6856_natc_free_tables(rnr);
	return -ENOMEM;
}

static void bcm6856_natc_free_tables(struct bcm6856_rnr_dev *rnr)
{
	int i;

	for (i = 0; i < NATC_NUM_TABLES; i++) {
		struct bcm6856_natc_tbl *t = &rnr->tbls[i];
		u32 entries = t->alloc_entries ? t->alloc_entries : t->num_entries;

		if (t->key_va) {
			dma_free_coherent(rnr->dev,
					  (size_t)entries * t->key_len,
					  t->key_va, t->key_dma);
			t->key_va = NULL;
		}
		if (t->res_va) {
			dma_free_coherent(rnr->dev,
					  (size_t)entries * t->res_len,
					  t->res_va, t->res_dma);
			t->res_va = NULL;
		}
		kfree(t->slot_cookie);
		t->slot_cookie = NULL;
	}
	rnr->tables_ready = false;
}

/*
 * Pause / restore Core 0 hardware NATC/TCAM fastpath around NATC_EN=0 and
 * table/cache flushes. Clearing FP_ENABLE causes Core 0 to jump to
 * rx_fp_disabled (bypassing NATC/TCAM while preserving Core 3 RX DMA!).
 */
static bool bcm6856_core0_fp_pause(struct bcm6856_rnr_dev *rnr)
{
	u32 init_done, prev_en;

	if (!rnr || !rnr->core0_fp_ctrl)
		return false;

	init_done = be32_to_cpu((__force __be32)readl(rnr->core0_fp_ctrl +
						      CORE0_FP_INIT_DONE_OFF));
	prev_en = be32_to_cpu((__force __be32)readl(rnr->core0_fp_ctrl +
						    CORE0_FP_ENABLE_OFF));
	if (!init_done || !prev_en)
		return false;

	writel(0U, rnr->core0_fp_ctrl + CORE0_FP_ENABLE_OFF);
	wmb();
	udelay(200);
	return true;
}

static void bcm6856_core0_fp_restore(struct bcm6856_rnr_dev *rnr, bool was_en)
{
	u32 init_done;

	if (!was_en || !rnr || !rnr->core0_fp_ctrl)
		return;

	init_done = be32_to_cpu((__force __be32)readl(rnr->core0_fp_ctrl +
						      CORE0_FP_INIT_DONE_OFF));
	if (!init_done)
		return;

	writel((__force u32)cpu_to_be32(1U),
	       rnr->core0_fp_ctrl + CORE0_FP_ENABLE_OFF);
	wmb();
}

static void bcm6856_flow_release_hw_refs(struct bcm6856_flow_entry *e)
{
	if (e->has_encap_idx) {
		bcm6856_xrdp_free_encap_idx(e->encap_idx);
		e->has_encap_idx = false;
	}
	if (e->has_smac_idx) {
		bcm6856_xrdp_free_smac_idx(e->smac_idx);
		e->has_smac_idx = false;
	}
}

/* -------------------------------------------------------------------------
 * Exported NATC engine operations
 * ------------------------------------------------------------------------- */

int bcm6856_natc_lookup_stats(struct bcm6856_rnr_dev *rnr, u8 tbl_idx,
			      const struct bcm6856_natc_key *key, u32 ddr_idx,
			      struct bcm6856_natc_stats *stats)
{
	struct bcm6856_natc_tbl *tbl;
	unsigned long flags;
	u32 st = 0, cache_hash, flush_word;
	int ret;

	if (!rnr || !rnr->natc || tbl_idx >= NATC_NUM_TABLES || !key)
		return -ENODEV;

	tbl = &rnr->tbls[tbl_idx];
	spin_lock_irqsave(&rnr->eng_lock, flags);

	bcm6856_natc_write_key_result(rnr, NATC_ENG_CMD_LOOKUP,
				      key->data, key->key_len, NULL, 0);
	ret = bcm6856_natc_submit_cmd(rnr, NATC_ENG_CMD_LOOKUP, tbl_idx,
				      NATC_ENG_CMD_LOOKUP, false, &st);
	if (ret) {
		spin_unlock_irqrestore(&rnr->eng_lock, flags);
		return ret;
	}

	if (stats && tbl->res_va && ddr_idx < tbl->alloc_entries) {
		if (st & NATC_ENG_CACHE_HIT) {
			/*
			 * On cache hit, NATC_ENG_HASH holds the 10-bit cache slot
			 * (0..1023), NOT the DDR index. Flush cached counters back
			 * to caller's known ddr_idx before reading DDR result RAM.
			 */
			cache_hash = readl(rnr->natc + NATC_ENG_HASH(NATC_ENG_CMD_LOOKUP));
			flush_word = (cache_hash & 0x3ffU) << 22;
			writel(flush_word,
			       rnr->natc + NATC_ENG_KEY_RESULT(NATC_ENG_CMD_LOOKUP,
							       (key->key_len == NATC_KEY_LEN_16B) ? 3 : 7));
			ret = bcm6856_natc_submit_cmd(rnr, NATC_ENG_CMD_LOOKUP, tbl_idx,
						      NATC_ENG_CMD_LOOKUP, true, NULL);
			/* Entry may have been evicted to DDR between lookup and flush */
			if (ret == -ENOENT)
				ret = 0;
		}
		if (!ret)
			bcm6856_natc_read_ddr_counters(tbl, ddr_idx, stats);
	}

	spin_unlock_irqrestore(&rnr->eng_lock, flags);
	return ret;
}
EXPORT_SYMBOL_GPL(bcm6856_natc_lookup_stats);

static bool bcm6856_natc_find_ddr_idx_locked(const struct bcm6856_natc_tbl *tbl,
					     const struct bcm6856_natc_key *key,
					     u32 *ddr_idx_out)
{
	u32 hash_base, bin;
	size_t klen;

	if (!tbl->key_va || !tbl->num_entries)
		return false;

	hash_base = bcm6856_natc_hash_key(key, tbl->num_entries);
	klen = min_t(size_t, key->key_len, tbl->key_len);
	for (bin = 0; bin < tbl->ddr_bins; bin++) {
		u32 idx = hash_base + bin;
		const u8 *slot_key;

		if (idx >= tbl->alloc_entries)
			break;
		slot_key = (const u8 *)tbl->key_va + (size_t)idx * tbl->key_len;
		if ((slot_key[0] & 0x80U) && !memcmp(slot_key, key->data, klen)) {
			*ddr_idx_out = idx;
			return true;
		}
	}
	return false;
}

int bcm6856_natc_lookup(struct bcm6856_rnr_dev *rnr, u8 tbl_idx,
			const struct bcm6856_natc_key *key,
			u32 *hash_idx_out, struct bcm6856_natc_stats *stats)
{
	struct bcm6856_natc_tbl *tbl;
	unsigned long flags;
	u32 hash_idx, ddr_idx = 0, st = 0, flush_word;
	int ret;

	if (!rnr || !rnr->natc || tbl_idx >= NATC_NUM_TABLES || !key)
		return -ENODEV;

	tbl = &rnr->tbls[tbl_idx];
	spin_lock_irqsave(&rnr->eng_lock, flags);

	bcm6856_natc_write_key_result(rnr, NATC_ENG_CMD_LOOKUP,
				      key->data, key->key_len, NULL, 0);
	ret = bcm6856_natc_submit_cmd(rnr, NATC_ENG_CMD_LOOKUP, tbl_idx,
				      NATC_ENG_CMD_LOOKUP, false, &st);
	if (ret) {
		spin_unlock_irqrestore(&rnr->eng_lock, flags);
		return ret;
	}

	hash_idx = readl(rnr->natc + NATC_ENG_HASH(NATC_ENG_CMD_LOOKUP));
	if (hash_idx_out)
		*hash_idx_out = hash_idx;

	if (stats && tbl->res_va) {
		if (st & NATC_ENG_CACHE_HIT) {
			if (bcm6856_natc_find_ddr_idx_locked(tbl, key, &ddr_idx)) {
				flush_word = (hash_idx & 0x3ffU) << 22;
				writel(flush_word,
				       rnr->natc + NATC_ENG_KEY_RESULT(NATC_ENG_CMD_LOOKUP,
								       (key->key_len == NATC_KEY_LEN_16B) ? 3 : 7));
				ret = bcm6856_natc_submit_cmd(rnr, NATC_ENG_CMD_LOOKUP, tbl_idx,
							      NATC_ENG_CMD_LOOKUP, true, NULL);
				if (ret == -ENOENT)
					ret = 0;
				if (!ret)
					bcm6856_natc_read_ddr_counters(tbl, ddr_idx, stats);
			} else {
				ret = -ENOENT;
			}
		} else {
			bcm6856_natc_read_ddr_counters(tbl, hash_idx, stats);
		}
	}

	spin_unlock_irqrestore(&rnr->eng_lock, flags);
	return ret;
}
EXPORT_SYMBOL_GPL(bcm6856_natc_lookup);

static int bcm6856_natc_add_cookie(struct bcm6856_rnr_dev *rnr, u8 tbl_idx,
				   const struct bcm6856_natc_key *key,
				   const struct bcm6856_natc_result *res,
				   u64 cookie, u32 *hash_idx_out,
				   u32 *ddr_idx_out)
{
	struct bcm6856_natc_tbl *tbl;
	unsigned long flags;
	u32 hash_idx, ddr_idx = 0, first_free = 0, bin;
	bool has_free = false, existed = false;
	size_t klen;

	if (!rnr || !rnr->natc || tbl_idx >= NATC_NUM_TABLES || !key || !res)
		return -ENODEV;

	tbl = &rnr->tbls[tbl_idx];
	if (!tbl->key_va || !tbl->res_va)
		return -EAGAIN;

	hash_idx = bcm6856_natc_hash_key(key, tbl->num_entries);
	klen = min_t(size_t, key->key_len, tbl->key_len);

	spin_lock_irqsave(&rnr->eng_lock, flags);

	/*
	 * Scan ALL bucket bins: record first_free while checking every valid
	 * bin for an identical key so linear-probe holes never create duplicate
	 * keys in the same bucket.
	 */
	for (bin = 0; bin < tbl->ddr_bins; bin++) {
		u32 idx = hash_idx + bin;
		const u8 *slot_key;

		if (idx >= tbl->alloc_entries)
			break;
		slot_key = (const u8 *)tbl->key_va + (size_t)idx * tbl->key_len;
		if (!(slot_key[0] & 0x80U)) {
			if (!has_free) {
				first_free = idx;
				has_free = true;
			}
			continue;
		}
		if (!memcmp(slot_key, key->data, klen)) {
			ddr_idx = idx;
			existed = true;
			break;
		}
	}

	if (existed) {
		if (cookie && tbl->slot_cookie && tbl->slot_cookie[ddr_idx] &&
		    tbl->slot_cookie[ddr_idx] != cookie) {
			spin_unlock_irqrestore(&rnr->eng_lock, flags);
			return -EEXIST;
		}
	} else if (has_free) {
		ddr_idx = first_free;
	} else {
		spin_unlock_irqrestore(&rnr->eng_lock, flags);
		return -ENOSPC;
	}

	/*
	 * Atomic DDR + HW cache publish sequence:
	 *   1. If replacing an existing slot, clear valid byte [0] + dma_wmb()
	 *      and evict any stale on-chip cache entry via ENG 3 DEL FIRST so
	 *      Runner Core 0 cannot re-cache stale bytes while we update DDR.
	 *   2. Write result + key[1..klen-1] + dma_wmb().
	 *   3. Publish valid byte key[0] (bit 7 = 1) + dma_wmb() LAST!
	 */
	{
		u8 *slot_key = (u8 *)tbl->key_va + (size_t)ddr_idx * tbl->key_len;
		u8 *slot_res = (u8 *)tbl->res_va + (size_t)ddr_idx * tbl->res_len;

		if (existed) {
			WRITE_ONCE(slot_key[0], 0U);
			dma_wmb();
			bcm6856_natc_write_key_result(rnr, NATC_ENG_CMD_DEL,
						      key->data, key->key_len,
						      NULL, 0);
			(void)bcm6856_natc_submit_cmd(rnr, NATC_ENG_CMD_DEL,
						      tbl_idx, NATC_ENG_CMD_DEL,
						      false, NULL);
		}
		memcpy(slot_res, res->data, tbl->res_len);
		if (klen > 1U)
			memcpy(slot_key + 1, key->data + 1, klen - 1U);
		dma_wmb();
		WRITE_ONCE(slot_key[0], key->data[0]);
		dma_wmb();
		if (tbl->slot_cookie)
			tbl->slot_cookie[ddr_idx] = cookie;
	}
	spin_unlock_irqrestore(&rnr->eng_lock, flags);

	if (hash_idx_out)
		*hash_idx_out = hash_idx;
	if (ddr_idx_out)
		*ddr_idx_out = ddr_idx;
	return 0;
}

int bcm6856_natc_add(struct bcm6856_rnr_dev *rnr, u8 tbl_idx,
		     const struct bcm6856_natc_key *key,
		     const struct bcm6856_natc_result *res,
		     u32 *hash_idx_out, u32 *ddr_idx_out)
{
	return bcm6856_natc_add_cookie(rnr, tbl_idx, key, res, 0ULL,
				       hash_idx_out, ddr_idx_out);
}
EXPORT_SYMBOL_GPL(bcm6856_natc_add);

static int bcm6856_natc_del_cookie(struct bcm6856_rnr_dev *rnr, u8 tbl_idx,
				   const struct bcm6856_natc_key *key,
				   u32 ddr_idx, u64 cookie)
{
	struct bcm6856_natc_tbl *tbl;
	unsigned long flags;
	int ret;

	if (!rnr || !rnr->natc || tbl_idx >= NATC_NUM_TABLES || !key)
		return -ENODEV;

	tbl = &rnr->tbls[tbl_idx];
	spin_lock_irqsave(&rnr->eng_lock, flags);

	if (cookie && tbl->slot_cookie && ddr_idx < tbl->alloc_entries &&
	    tbl->slot_cookie[ddr_idx] != cookie) {
		spin_unlock_irqrestore(&rnr->eng_lock, flags);
		return -ENOENT;
	}

	/*
	 * Clear DDR valid byte [0] and zero backing DDR entry BEFORE issuing
	 * NATC_ENG_CMD_DEL so Runner cannot re-fetch and re-cache the deleted
	 * entry during cache eviction.
	 */
	if (tbl->key_va && ddr_idx < tbl->alloc_entries) {
		u8 *slot_key = (u8 *)tbl->key_va + (size_t)ddr_idx * tbl->key_len;

		WRITE_ONCE(slot_key[0], 0U);
		dma_wmb();
		memset(slot_key, 0, tbl->key_len);
		if (tbl->res_va)
			memset((u8 *)tbl->res_va + (size_t)ddr_idx * tbl->res_len,
			       0, tbl->res_len);
		if (tbl->slot_cookie)
			tbl->slot_cookie[ddr_idx] = 0ULL;
		dma_wmb();
	}

	bcm6856_natc_write_key_result(rnr, NATC_ENG_CMD_DEL,
				      key->data, key->key_len, NULL, 0);
	ret = bcm6856_natc_submit_cmd(rnr, NATC_ENG_CMD_DEL, tbl_idx,
				      NATC_ENG_CMD_DEL, false, NULL);
	/* -ENOENT / -ENOSPC on DEL means entry was already evicted from cache */
	if (ret == -ENOSPC || ret == -ENOENT)
		ret = 0;

	spin_unlock_irqrestore(&rnr->eng_lock, flags);
	return ret;
}

int bcm6856_natc_del(struct bcm6856_rnr_dev *rnr, u8 tbl_idx,
		     const struct bcm6856_natc_key *key, u32 ddr_idx)
{
	return bcm6856_natc_del_cookie(rnr, tbl_idx, key, ddr_idx, 0ULL);
}
EXPORT_SYMBOL_GPL(bcm6856_natc_del);

int bcm6856_natc_flush(struct bcm6856_rnr_dev *rnr, u8 tbl_idx)
{
	struct bcm6856_natc_tbl *tbl;
	struct rhashtable_iter iter;
	struct bcm6856_flow_entry *e;
	unsigned long flags;
	bool fp_was_en;
	u32 entries, cs;

	if (!rnr || !rnr->natc || tbl_idx >= NATC_NUM_TABLES)
		return -ENODEV;

	/* Pause Core 0 fastpath lookups before clearing NATC_EN / internal cache */
	fp_was_en = bcm6856_core0_fp_pause(rnr);

	tbl = &rnr->tbls[tbl_idx];
	entries = tbl->alloc_entries ? tbl->alloc_entries : tbl->num_entries;
	rhashtable_walk_enter(&rnr->flow_ht, &iter);
	rhashtable_walk_start(&iter);
	while ((e = rhashtable_walk_next(&iter)) != NULL) {
		if (IS_ERR(e))
			continue;
		if (e->tbl_idx != tbl_idx)
			continue;
		rhashtable_remove_fast(&rnr->flow_ht, &e->node,
				       bcm6856_flow_ht_params);
		bcm6856_natc_del_cookie(rnr, tbl_idx, &e->key, e->ddr_idx,
					(u64)e->cookie);
		bcm6856_flow_release_hw_refs(e);
		if (rnr->active_flows > 0)
			rnr->active_flows--;
		if (e->is_ipv6) {
			if (rnr->active_flows_v6 > 0)
				rnr->active_flows_v6--;
		} else if (rnr->active_flows_v4 > 0) {
			rnr->active_flows_v4--;
		}
		kfree_rcu(e, rcu);
	}
	rhashtable_walk_stop(&iter);
	rhashtable_walk_exit(&iter);

	spin_lock_irqsave(&rnr->eng_lock, flags);
	if (tbl->key_va)
		memset(tbl->key_va, 0, (size_t)entries * tbl->key_len);
	if (tbl->res_va)
		memset(tbl->res_va, 0, (size_t)entries * tbl->res_len);
	if (tbl->slot_cookie)
		memset(tbl->slot_cookie, 0,
		       (size_t)entries * sizeof(*tbl->slot_cookie));
	dma_wmb();

	cs = readl(rnr->natc + NATC_CONTROL_STATUS);
	writel(0, rnr->natc + NATC_CONTROL_STATUS);
	bcm6856_natc_clear_all_cache(rnr);
	writel((cs & ~NATC_CS_REGFILE_FIFO_RST) | NATC_CS_REGFILE_FIFO_RST,
	       rnr->natc + NATC_CONTROL_STATUS);
	writel(cs & ~NATC_CS_REGFILE_FIFO_RST, rnr->natc + NATC_CONTROL_STATUS);
	spin_unlock_irqrestore(&rnr->eng_lock, flags);

	if (rnr->enabled)
		bcm6856_core0_fp_restore(rnr, fp_was_en);
	return 0;
}
EXPORT_SYMBOL_GPL(bcm6856_natc_flush);

/* -------------------------------------------------------------------------
 * TC_SETUP_FT flow offload binding (ready for bcm6856_xrdp)
 * ------------------------------------------------------------------------- */

static inline bool bcm6856_is_fakeip_v4(__be32 addr)
{
	/* RFC 2544 / mihomo Fake-IP range: 198.18.0.0/15 (0xc6120000..0xc613ffff) */
	return (ntohl(addr) & 0xfffe0000U) == 0xc6120000U;
}

static inline bool bcm6856_is_fakeip_v6(const struct in6_addr *addr)
{
	/* mihomo IPv6 Fake-IP range: fc00::/18 (top 18 bits == 0x3f000) */
	return (be32_to_cpu(addr->s6_addr32[0]) & 0xffffc000U) == 0xfc000000U;
}

static void bcm6856_pack_ipv6_key(struct bcm6856_natc_key *k, u8 proto,
				  const struct in6_addr *saddr,
				  const struct in6_addr *daddr,
				  __be16 sport, __be16 dport,
				  u8 src_port, u16 in_vlan_id)
{
	u32 s0 = be32_to_cpu(saddr->s6_addr32[0]);
	u32 s1 = be32_to_cpu(saddr->s6_addr32[1]);
	u32 d0 = be32_to_cpu(daddr->s6_addr32[0]);
	u32 d1 = be32_to_cpu(daddr->s6_addr32[1]);
	u32 s_pfx = s0 ^ ror32(s1, 13);
	u32 d_pfx = d0 ^ ror32(d1, 13);
	u32 xtmp = s1 ^ ror32(d1, 7);
	u16 ingress_tag = (u16)((((u32)src_port & 0xfU) << 12) | (in_vlan_id & 0xfffU));
	u16 x_chk = (u16)(((xtmp >> 16) ^ (xtmp & 0xffffU)) ^ ingress_tag);

	/* Bit-for-bit match with rnr_natc_fastpath.S fp_v6_build_key */
	k->key_len = NATC_KEY_LEN_32B;
	memset(k->data, 0, sizeof(k->data));
	k->data[0] = 0x80U | (src_port & 0xfU);
	k->data[1] = proto;
	memcpy(&k->data[2], &sport, 2);
	memcpy(&k->data[4], &dport, 2);
	put_unaligned_be16(x_chk, &k->data[6]);
	put_unaligned_be32(s_pfx, &k->data[8]);
	memcpy(&k->data[12], &saddr->s6_addr[8], 8);
	put_unaligned_be32(d_pfx, &k->data[20]);
	memcpy(&k->data[24], &daddr->s6_addr[8], 8);
}

static int bcm6856_resolve_egress_port(struct bcm6856_rnr_dev *rnr,
				       struct net_device *dev, u8 *port_out)
{
	struct net_device *cur = dev;
	int depth, ret = -ENODEV;

	/* Hold a single RCU read lock across the entire lower-dev walk (no UAF!) */
	rcu_read_lock();
	for (depth = 0; depth < 4 && cur; depth++) {
		struct list_head *iter;
		struct net_device *ldev, *only = NULL;
		int count = 0;

		if (!bcm6856_xrdp_netdev_port_id(cur, port_out)) {
			ret = 0;
			break;
		}

		if (is_vlan_dev(cur)) {
			cur = vlan_dev_real_dev(cur);
			continue;
		}

		/* Only descend into a lower device if it is unambiguous (single lower) */
		iter = &cur->adj_list.lower;
		while ((ldev = netdev_next_lower_dev_rcu(cur, &iter)) != NULL) {
			only = ldev;
			if (++count > 1)
				break;
		}

		if (count == 1 && only) {
			cur = only;
			continue;
		}
		break;
	}
	rcu_read_unlock();

	return ret;
}

static bool bcm6856_dev_resolves_to_rcu(struct net_device *cand,
					const struct net_device *target)
{
	struct net_device *cur = cand;
	int depth;

	for (depth = 0; depth < 4 && cur; depth++) {
		struct list_head *iter;
		struct net_device *ldev, *only = NULL;
		int count = 0;

		if (cur == target)
			return true;

		if (is_vlan_dev(cur)) {
			cur = vlan_dev_real_dev(cur);
			continue;
		}

		iter = &cur->adj_list.lower;
		while ((ldev = netdev_next_lower_dev_rcu(cur, &iter)) != NULL) {
			only = ldev;
			if (++count > 1)
				break;
		}
		if (count == 1 && only) {
			cur = only;
			continue;
		}
		break;
	}
	return false;
}

#define BCM6856_SUPPORTED_DISSECTOR_KEYS \
	(BIT_ULL(FLOW_DISSECTOR_KEY_CONTROL) | \
	 BIT_ULL(FLOW_DISSECTOR_KEY_BASIC) | \
	 BIT_ULL(FLOW_DISSECTOR_KEY_IPV4_ADDRS) | \
	 BIT_ULL(FLOW_DISSECTOR_KEY_IPV6_ADDRS) | \
	 BIT_ULL(FLOW_DISSECTOR_KEY_PORTS) | \
	 BIT_ULL(FLOW_DISSECTOR_KEY_TCP) | \
	 BIT_ULL(FLOW_DISSECTOR_KEY_VLAN) | \
	 BIT_ULL(FLOW_DISSECTOR_KEY_PPPOE) | \
	 BIT_ULL(FLOW_DISSECTOR_KEY_META))

static int bcm6856_flow_build_key(struct bcm6856_rnr_dev *rnr,
				  struct net_device *dev,
				  struct flow_rule *rule,
				  struct bcm6856_flow_entry *e)
{
	struct bcm6856_natc_key *k = &e->key;
	bool guard = !!(rnr->features & BCM6856_FEAT_FAKEIP_GUARD);
	u16 addr_type = 0, ingress_tag;
	u8 src_port = 0xff;

	if (!dev)
		return -EOPNOTSUPP;
	if (rule->match.dissector->used_keys & ~BCM6856_SUPPORTED_DISSECTOR_KEYS)
		return -EOPNOTSUPP;
	if (!flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_BASIC))
		return -EOPNOTSUPP;

	/* Verify ingress_ifindex matches this block_cb's netdev (eliminates 5x broadcast!) */
	if (flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_META)) {
		struct flow_match_meta match;
		struct net_device *in_dev;
		bool matched = false;

		flow_rule_match_meta(rule, &match);
		if (match.mask->l2_miss)
			return -EOPNOTSUPP;
		if (match.mask->ingress_ifindex) {
			if (match.mask->ingress_ifindex != ~0U)
				return -EOPNOTSUPP;
			rcu_read_lock();
			in_dev = dev_get_by_index_rcu(dev_net(dev),
						      match.key->ingress_ifindex);
			if (in_dev)
				matched = bcm6856_dev_resolves_to_rcu(in_dev, dev);
			rcu_read_unlock();
			if (!matched)
				return -EOPNOTSUPP;
		}
	}

	if (bcm6856_resolve_egress_port(rnr, dev, &src_port) || src_port >= 7U)
		return -EOPNOTSUPP;
	e->in_ifindex = dev->ifindex;
	e->ingress_port = src_port;

	if (flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_TCP)) {
		struct flow_match_tcp match;

		flow_rule_match_tcp(rule, &match);
		/* Runner fastpath rejects FIN(1)/SYN(2)/RST(4) to slowpath */
		if (match.key->flags != 0 ||
		    (ntohs(match.mask->flags) & ~0x0007U) != 0)
			return -EOPNOTSUPP;
	}

	if (flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_VLAN)) {
		struct flow_match_vlan match;

		flow_rule_match_vlan(rule, &match);
		if (match.mask->vlan_priority)
			return -EOPNOTSUPP;
		if (match.mask->vlan_tpid &&
		    match.key->vlan_tpid != htons(ETH_P_8021Q))
			return -EOPNOTSUPP;
		if (match.mask->vlan_id) {
			if (match.mask->vlan_id != 0x0fffU)
				return -EOPNOTSUPP;
			e->in_vlan_id = match.key->vlan_id & 0x0fffU;
			e->in_vlan_proto = match.mask->vlan_tpid ?
					   match.key->vlan_tpid : htons(ETH_P_8021Q);
		}
	} else if (is_vlan_dev(dev)) {
		if (vlan_dev_vlan_proto(dev) != htons(ETH_P_8021Q))
			return -EOPNOTSUPP;
		e->in_vlan_id = vlan_dev_vlan_id(dev) & 0x0fffU;
		e->in_vlan_proto = htons(ETH_P_8021Q);
	}

	if (flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_PPPOE)) {
		struct flow_match_pppoe match;

		flow_rule_match_pppoe(rule, &match);
		if (match.mask->type && match.key->type != htons(ETH_P_PPP_SES))
			return -EOPNOTSUPP;
		if (match.mask->ppp_proto &&
		    match.key->ppp_proto != htons(PPP_IP) &&
		    match.key->ppp_proto != htons(PPP_IPV6))
			return -EOPNOTSUPP;
		if (match.mask->session_id) {
			if (match.mask->session_id != htons(0xffff))
				return -EOPNOTSUPP;
			e->in_pppoe_sid = ntohs(match.key->session_id);
		}
	}

	if (flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_CONTROL)) {
		struct flow_match_control match;

		flow_rule_match_control(rule, &match);
		if (match.mask->flags & ~FLOW_DIS_IS_FRAGMENT)
			return -EOPNOTSUPP;
		if ((match.mask->flags & FLOW_DIS_IS_FRAGMENT) &&
		    (match.key->flags & FLOW_DIS_IS_FRAGMENT))
			return -EOPNOTSUPP;
		addr_type = match.key->addr_type;
	}

	{
		struct flow_match_basic match;

		flow_rule_match_basic(rule, &match);
		if (match.mask->ip_proto != 0xffU)
			return -EOPNOTSUPP;
		e->ip_proto = match.key->ip_proto;
	}

	if (e->ip_proto != IPPROTO_TCP && e->ip_proto != IPPROTO_UDP)
		return -EOPNOTSUPP;

	if (!flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_PORTS))
		return -EOPNOTSUPP;
	{
		struct flow_match_ports match;

		flow_rule_match_ports(rule, &match);
		if (match.mask->src != htons(0xffff) ||
		    match.mask->dst != htons(0xffff))
			return -EOPNOTSUPP;
		e->sport = match.key->src;
		e->dport = match.key->dst;
	}

	/* Protect DNS (:53) from NATC offload so mihomo/dnsmasq fake-ip DNS stays intact */
	if (guard && (e->sport == htons(53) || e->dport == htons(53))) {
		rnr->flows_bypassed_proxy++;
		return -EOPNOTSUPP;
	}

	ingress_tag = (u16)((((u32)src_port & 0xfU) << 12) | (e->in_vlan_id & 0xfffU));

	if (addr_type == FLOW_DISSECTOR_KEY_IPV4_ADDRS &&
	    flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_IPV4_ADDRS)) {
		struct flow_match_ipv4_addrs match;

		flow_rule_match_ipv4_addrs(rule, &match);
		if (match.mask->src != htonl(0xffffffffU) ||
		    match.mask->dst != htonl(0xffffffffU))
			return -EOPNOTSUPP;
		e->is_ipv6 = 0;
		e->tbl_idx = 0;
		e->saddr4 = match.key->src;
		e->daddr4 = match.key->dst;

		if (guard && (bcm6856_is_fakeip_v4(e->saddr4) ||
			      bcm6856_is_fakeip_v4(e->daddr4))) {
			rnr->flows_bypassed_proxy++;
			return -EOPNOTSUPP;
		}

		k->key_len = NATC_KEY_LEN_16B;
		memset(k->data, 0, sizeof(k->data));
		k->data[0] = 0x80;
		k->data[1] = e->ip_proto;
		put_unaligned_be16(ingress_tag, &k->data[2]);
		memcpy(&k->data[4], &e->saddr4, 4);
		memcpy(&k->data[8], &e->daddr4, 4);
		memcpy(&k->data[12], &e->sport, 2);
		memcpy(&k->data[14], &e->dport, 2);
		return 0;
	}

	if (addr_type == FLOW_DISSECTOR_KEY_IPV6_ADDRS &&
	    flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_IPV6_ADDRS)) {
		struct flow_match_ipv6_addrs match;

		if (!(rnr->features & BCM6856_FEAT_IPV6_OFFLOAD))
			return -EOPNOTSUPP;

		flow_rule_match_ipv6_addrs(rule, &match);
		if (memchr_inv(&match.mask->src, 0xff, sizeof(match.mask->src)) ||
		    memchr_inv(&match.mask->dst, 0xff, sizeof(match.mask->dst)))
			return -EOPNOTSUPP;
		e->is_ipv6 = 1;
		e->tbl_idx = 1;
		e->saddr6 = match.key->src;
		e->daddr6 = match.key->dst;

		if (guard && (bcm6856_is_fakeip_v6(&e->saddr6) ||
			      bcm6856_is_fakeip_v6(&e->daddr6))) {
			rnr->flows_bypassed_proxy++;
			return -EOPNOTSUPP;
		}

		bcm6856_pack_ipv6_key(k, e->ip_proto, &e->saddr6, &e->daddr6,
				      e->sport, e->dport, src_port, e->in_vlan_id);
		return 0;
	}

	return -EOPNOTSUPP;
}

static void bcm6856_mangle_bytes(u8 *dst, size_t dst_len, u32 offset,
				 u32 val, u32 mask, bool *touched)
{
	const u8 *vb = (const u8 *)&val;
	const u8 *mb = (const u8 *)&mask;
	size_t i;

	for (i = 0; i < 4; i++) {
		size_t pos = (size_t)offset + i;

		if (pos >= dst_len)
			break;
		if (mb[i] == 0xff)
			continue;
		dst[pos] = (dst[pos] & mb[i]) | (vb[i] & ~mb[i]);
		if (touched)
			*touched = true;
	}
}

static void bcm6856_acct_push_ifindex(int *arr, u8 *cnt, int max_cnt, int ifidx)
{
	u8 i;

	if (ifidx <= 0 || *cnt >= max_cnt)
		return;
	for (i = 0; i < *cnt; i++) {
		if (arr[i] == ifidx)
			return;
	}
	arr[(*cnt)++] = ifidx;
}

static int bcm6856_find_ppp_ifindex_rcu(bool is_ipv6, __be32 match_ip4)
{
	struct net_device *d;
	int single_ppp = 0, ppp_cnt = 0;

	for_each_netdev_rcu(&init_net, d) {
		if (d->type != ARPHRD_PPP || !(d->flags & IFF_UP))
			continue;
		ppp_cnt++;
		single_ppp = d->ifindex;
		if (!is_ipv6 && match_ip4) {
			struct in_device *in_dev = __in_dev_get_rcu(d);
			const struct in_ifaddr *ifa;

			if (in_dev) {
				in_dev_for_each_ifa_rcu(ifa, in_dev) {
					if (ifa->ifa_local == match_ip4)
						return d->ifindex;
				}
			}
		}
	}
	return (ppp_cnt == 1) ? single_ppp : 0;
}

static void bcm6856_flow_resolve_acct_devs(struct bcm6856_flow_entry *e,
					   struct net_device *in_dev,
					   struct net_device *out_dev)
{
	bool is_l3 = e->has_dmac_mangle && e->has_smac_mangle;
	struct net_device *cur;

	e->in_ifindex = in_dev ? in_dev->ifindex : e->in_ifindex;
	if (in_dev && e->ingress_port == 0xff)
		(void)bcm6856_xrdp_netdev_port_id(in_dev, &e->ingress_port);

	rcu_read_lock();

	/* Ingress logical upper interfaces (VLAN / bridge L3 master / PPPoE) */
	cur = in_dev;
	if (cur) {
#if IS_ENABLED(CONFIG_VLAN_8021Q)
		if (is_vlan_dev(cur)) {
			bcm6856_acct_push_ifindex(e->rx_acct_ifindices,
						  &e->rx_acct_count,
						  ARRAY_SIZE(e->rx_acct_ifindices),
						  cur->ifindex);
		} else if (e->in_vlan_id) {
			__be16 proto = e->in_vlan_proto ? e->in_vlan_proto :
				       htons(ETH_P_8021Q);
			struct net_device *vdev =
				__vlan_find_dev_deep_rcu(cur, proto, e->in_vlan_id);

			if (vdev) {
				bcm6856_acct_push_ifindex(e->rx_acct_ifindices,
							  &e->rx_acct_count,
							  ARRAY_SIZE(e->rx_acct_ifindices),
							  vdev->ifindex);
				cur = vdev;
			}
		}
#endif
		if (is_l3 && netif_is_bridge_port(cur)) {
			struct net_device *br = netdev_master_upper_dev_get_rcu(cur);

			if (br)
				bcm6856_acct_push_ifindex(e->rx_acct_ifindices,
							  &e->rx_acct_count,
							  ARRAY_SIZE(e->rx_acct_ifindices),
							  br->ifindex);
		}
		if (e->in_pppoe_sid) {
			int ppp_idx = bcm6856_find_ppp_ifindex_rcu(e->is_ipv6,
								   e->daddr4);

			if (ppp_idx)
				bcm6856_acct_push_ifindex(e->rx_acct_ifindices,
							  &e->rx_acct_count,
							  ARRAY_SIZE(e->rx_acct_ifindices),
							  ppp_idx);
		}
	}

	/* Egress logical upper interfaces (VLAN / bridge L3 master / PPPoE) */
	cur = out_dev;
	if (cur) {
#if IS_ENABLED(CONFIG_VLAN_8021Q)
		if (is_vlan_dev(cur)) {
			bcm6856_acct_push_ifindex(e->tx_acct_ifindices,
						  &e->tx_acct_count,
						  ARRAY_SIZE(e->tx_acct_ifindices),
						  cur->ifindex);
		} else if ((e->res_flags & BCM6856_RES_VLAN_PUSH) && e->vlan_id) {
			struct net_device *vdev =
				__vlan_find_dev_deep_rcu(cur, htons(ETH_P_8021Q),
							 e->vlan_id);

			if (vdev) {
				bcm6856_acct_push_ifindex(e->tx_acct_ifindices,
							  &e->tx_acct_count,
							  ARRAY_SIZE(e->tx_acct_ifindices),
							  vdev->ifindex);
				cur = vdev;
			}
		}
#endif
		if (is_l3 && netif_is_bridge_port(cur)) {
			struct net_device *br = netdev_master_upper_dev_get_rcu(cur);

			if (br)
				bcm6856_acct_push_ifindex(e->tx_acct_ifindices,
							  &e->tx_acct_count,
							  ARRAY_SIZE(e->tx_acct_ifindices),
							  br->ifindex);
		}
		if (e->res_flags & BCM6856_RES_PPPOE_PUSH) {
			int ppp_idx = bcm6856_find_ppp_ifindex_rcu(e->is_ipv6,
								   e->new_saddr4);

			if (ppp_idx)
				bcm6856_acct_push_ifindex(e->tx_acct_ifindices,
							  &e->tx_acct_count,
							  ARRAY_SIZE(e->tx_acct_ifindices),
							  ppp_idx);
		}
	}

	rcu_read_unlock();
}

static void bcm6856_add_logical_netdev_stats(struct net_device *d, u64 pkts,
					     u64 bytes, bool is_rx)
{
	if (!d || (!pkts && !bytes))
		return;

#if IS_ENABLED(CONFIG_VLAN_8021Q)
	if (is_vlan_dev(d)) {
		struct vlan_pcpu_stats __percpu *vstats =
			vlan_dev_priv(d)->vlan_pcpu_stats;

		if (vstats) {
			struct vlan_pcpu_stats *s;

			local_bh_disable();
			s = this_cpu_ptr(vstats);
			u64_stats_update_begin(&s->syncp);
			if (is_rx) {
				u64_stats_add(&s->rx_packets, pkts);
				u64_stats_add(&s->rx_bytes, bytes);
			} else {
				u64_stats_add(&s->tx_packets, pkts);
				u64_stats_add(&s->tx_bytes, bytes);
			}
			u64_stats_update_end(&s->syncp);
			local_bh_enable();
		}
		return;
	}
#endif

	if (d->pcpu_stat_type == NETDEV_PCPU_STAT_TSTATS && d->tstats) {
		struct pcpu_sw_netstats *tstats;

		local_bh_disable();
		tstats = this_cpu_ptr(d->tstats);
		u64_stats_update_begin(&tstats->syncp);
		if (is_rx) {
			u64_stats_add(&tstats->rx_packets, pkts);
			u64_stats_add(&tstats->rx_bytes, bytes);
		} else {
			u64_stats_add(&tstats->tx_packets, pkts);
			u64_stats_add(&tstats->tx_bytes, bytes);
		}
		u64_stats_update_end(&tstats->syncp);
		local_bh_enable();
	}
}

static void bcm6856_flow_account_netdevs(const struct bcm6856_flow_entry *e,
					 u64 d_pkts, u64 d_bytes)
{
	u8 i;

	if (!d_pkts && !d_bytes)
		return;

	/* Feed offloaded PON downstream bytes into pon0 ndo_get_stats64() */
	if (e->ingress_port == 6U)
		bcm6856_xrdp_pon_add_offload_rx(d_pkts, d_bytes);

	rcu_read_lock();
	for (i = 0; i < e->rx_acct_count; i++) {
		struct net_device *d =
			dev_get_by_index_rcu(&init_net, e->rx_acct_ifindices[i]);

		bcm6856_add_logical_netdev_stats(d, d_pkts, d_bytes, true);
	}
	for (i = 0; i < e->tx_acct_count; i++) {
		struct net_device *d =
			dev_get_by_index_rcu(&init_net, e->tx_acct_ifindices[i]);

		bcm6856_add_logical_netdev_stats(d, d_pkts, d_bytes, false);
	}
	rcu_read_unlock();
}

static int bcm6856_flow_replace(struct bcm6856_rnr_dev *rnr,
				struct net_device *dev,
				struct flow_cls_offload *f)
{
	struct flow_rule *rule = flow_cls_offload_flow_rule(f);
	struct bcm6856_natc_result res = {};
	struct bcm6856_flow_entry *e;
	struct flow_action_entry *act;
	struct net_device *out_dev = NULL;
	u8 eth_hdr[12] = {};
	u8 ports[4] = {};
	u8 dmac_mask = 0, smac_mask = 0;
	u8 smac_idx = 0;
	bool is_l3;
	int i, ret;

	if (!rnr->enabled || !rnr->natc)
		return -EOPNOTSUPP;
	if (!rnr->tables_ready) {
		ret = bcm6856_natc_init_table0(rnr);
		if (ret)
			return ret;
	}

	if (rhashtable_lookup_fast(&rnr->flow_ht, &f->cookie,
				   bcm6856_flow_ht_params))
		return -EEXIST;

	e = kzalloc(sizeof(*e), GFP_KERNEL);
	if (!e)
		return -ENOMEM;

	e->cookie = f->cookie;
	e->tbl_idx = 0;
	e->egress_port = 0xff;
	e->ingress_port = 0xff;
	ret = bcm6856_flow_build_key(rnr, dev, rule, e);
	if (ret)
		goto err_free;

	e->new_saddr4 = e->saddr4;
	e->new_daddr4 = e->daddr4;
	e->new_sport = e->sport;
	e->new_dport = e->dport;
	memcpy(&ports[0], &e->sport, 2);
	memcpy(&ports[2], &e->dport, 2);

	flow_action_for_each(i, act, &rule->action) {
		bool touched = false;

		switch (act->id) {
		case FLOW_ACTION_REDIRECT:
			if (!act->dev) {
				ret = -EINVAL;
				goto err_free;
			}
			out_dev = act->dev;
			e->out_ifindex = act->dev->ifindex;
			ret = bcm6856_resolve_egress_port(rnr, act->dev,
							  &e->egress_port);
			if (ret) {
				ret = -EOPNOTSUPP;
				goto err_free;
			}
			/*
			 * Bridge VLAN sub-interface redirect (e.g. pon0.xx / ethX.yy):
			 * reject non-802.1Q, stacked QinQ, or VLAN_REWRITE disabled.
			 */
			if (is_vlan_dev(act->dev)) {
				u16 vvid = vlan_dev_vlan_id(act->dev) & 0x0fffU;

				if (vlan_dev_vlan_proto(act->dev) != htons(ETH_P_8021Q) ||
				    is_vlan_dev(vlan_dev_real_dev(act->dev))) {
					ret = -EOPNOTSUPP;
					goto err_free;
				}
				if (!(e->res_flags & BCM6856_RES_VLAN_PUSH)) {
					if (!(rnr->features & BCM6856_FEAT_VLAN_REWRITE)) {
						ret = -EOPNOTSUPP;
						goto err_free;
					}
					if (e->in_vlan_id && !(e->res_flags & BCM6856_RES_VLAN_POP)) {
						ret = -EOPNOTSUPP;
						goto err_free;
					}
					e->vlan_id = vvid;
					e->res_flags |= BCM6856_RES_VLAN_PUSH;
				} else if (e->vlan_id != vvid) {
					ret = -EOPNOTSUPP;
					goto err_free;
				}
			}
			break;
		case FLOW_ACTION_VLAN_PUSH:
			if (!(rnr->features & BCM6856_FEAT_VLAN_REWRITE) ||
			    act->vlan.proto != htons(ETH_P_8021Q) ||
			    (e->res_flags & BCM6856_RES_VLAN_PUSH) ||
			    (e->in_vlan_id && !(e->res_flags & BCM6856_RES_VLAN_POP))) {
				ret = -EOPNOTSUPP;
				goto err_free;
			}
			e->vlan_id = act->vlan.vid & 0x0fffU;
			e->res_flags |= BCM6856_RES_VLAN_PUSH;
			break;
		case FLOW_ACTION_VLAN_POP:
			if (!(rnr->features & BCM6856_FEAT_VLAN_REWRITE)) {
				ret = -EOPNOTSUPP;
				goto err_free;
			}
			e->vlan_pop = true;
			e->res_flags |= BCM6856_RES_VLAN_POP;
			break;
		case FLOW_ACTION_PPPOE_PUSH:
			if (!(rnr->features & BCM6856_FEAT_PPPOE_OFFLOAD) ||
			    (e->res_flags & BCM6856_RES_PPPOE_PUSH)) {
				ret = -EOPNOTSUPP;
				goto err_free;
			}
			e->pppoe_sid = act->pppoe.sid;
			e->res_flags |= BCM6856_RES_PPPOE_PUSH;
			break;
		case FLOW_ACTION_MANGLE:
			switch (act->mangle.htype) {
			case FLOW_ACT_MANGLE_HDR_TYPE_ETH: {
				u32 off = act->mangle.offset;
				const u8 *mb = (const u8 *)&act->mangle.mask;
				size_t b;

				if (off > 8U) {
					ret = -EOPNOTSUPP;
					goto err_free;
				}
				for (b = 0; b < 4U; b++) {
					if (mb[b] == 0xffU)
						continue;
					if (mb[b] != 0x00U || off + b >= sizeof(eth_hdr)) {
						ret = -EOPNOTSUPP;
						goto err_free;
					}
					if (off + b < ETH_ALEN) {
						dmac_mask |= BIT(off + b);
						e->has_dmac_mangle = true;
					} else {
						smac_mask |= BIT((off + b) - ETH_ALEN);
						e->has_smac_mangle = true;
					}
				}
				bcm6856_mangle_bytes(eth_hdr, sizeof(eth_hdr), off,
						     act->mangle.val,
						     act->mangle.mask, &touched);
				break;
			}
			case FLOW_ACT_MANGLE_HDR_TYPE_IP4:
				if (e->is_ipv6) {
					ret = -EOPNOTSUPP;
					goto err_free;
				}
				if (act->mangle.offset == offsetof(struct iphdr, saddr)) {
					bcm6856_mangle_bytes((u8 *)&e->new_saddr4, 4, 0,
							     act->mangle.val,
							     act->mangle.mask, &touched);
					if (touched)
						e->nat_flags |= BCM6856_NAT_SNAT_IP;
				} else if (act->mangle.offset == offsetof(struct iphdr, daddr)) {
					bcm6856_mangle_bytes((u8 *)&e->new_daddr4, 4, 0,
							     act->mangle.val,
							     act->mangle.mask, &touched);
					if (touched)
						e->nat_flags |= BCM6856_NAT_DNAT_IP;
				} else if (act->mangle.offset == offsetof(struct iphdr, ttl)) {
					const u8 *mb = (const u8 *)&act->mangle.mask;
					u8 ttl_tmp = 0;

					if (mb[1] != 0xffU || mb[2] != 0xffU || mb[3] != 0xffU) {
						ret = -EOPNOTSUPP;
						goto err_free;
					}
					bcm6856_mangle_bytes(&ttl_tmp, 1, 0,
							     act->mangle.val,
							     act->mangle.mask, &touched);
					if (touched) {
						e->new_ttl = ttl_tmp;
						e->nat_flags |= BCM6856_NAT_TTL_SET;
						e->res_flags |= BCM6856_RES_TTL_DEC;
					}
				} else {
					ret = -EOPNOTSUPP;
					goto err_free;
				}
				break;
			case FLOW_ACT_MANGLE_HDR_TYPE_TCP:
			case FLOW_ACT_MANGLE_HDR_TYPE_UDP:
				if (e->is_ipv6) {
					ret = -EOPNOTSUPP;
					goto err_free;
				}
				if (act->mangle.offset == 0) {
					const u8 *mb = (const u8 *)&act->mangle.mask;

					bcm6856_mangle_bytes(ports, sizeof(ports), 0,
							     act->mangle.val,
							     act->mangle.mask, &touched);
					if (mb[0] != 0xff || mb[1] != 0xff) {
						memcpy(&e->new_sport, &ports[0], 2);
						e->nat_flags |= BCM6856_NAT_SNAT_PORT;
					}
					if (mb[2] != 0xff || mb[3] != 0xff) {
						memcpy(&e->new_dport, &ports[2], 2);
						e->nat_flags |= BCM6856_NAT_DNAT_PORT;
					}
				} else if (act->mangle.offset == 2) {
					const u8 *mb = (const u8 *)&act->mangle.mask;

					if (mb[2] != 0xffU || mb[3] != 0xffU) {
						ret = -EOPNOTSUPP;
						goto err_free;
					}
					bcm6856_mangle_bytes(&ports[2], 2, 0,
							     act->mangle.val,
							     act->mangle.mask, &touched);
					if (touched) {
						memcpy(&e->new_dport, &ports[2], 2);
						e->nat_flags |= BCM6856_NAT_DNAT_PORT;
					}
				} else {
					ret = -EOPNOTSUPP;
					goto err_free;
				}
				break;
			case FLOW_ACT_MANGLE_HDR_TYPE_IP6:
				/* Reject NAT66 address rewriting; pure IPv6 L3 routing uses hop_limit only */
				if (!e->is_ipv6 ||
				    act->mangle.offset != offsetof(struct ipv6hdr, hop_limit)) {
					ret = -EOPNOTSUPP;
					goto err_free;
				}
				e->nat_flags |= BCM6856_NAT_TTL_DEC;
				e->res_flags |= BCM6856_RES_TTL_DEC;
				break;
			default:
				ret = -EOPNOTSUPP;
				goto err_free;
			}
			break;
		case FLOW_ACTION_ADD:
			if (act->mangle.htype == FLOW_ACT_MANGLE_HDR_TYPE_IP4 &&
			    act->mangle.offset == offsetof(struct iphdr, ttl)) {
				e->nat_flags |= BCM6856_NAT_TTL_DEC;
				e->res_flags |= BCM6856_RES_TTL_DEC;
			} else if (e->is_ipv6 &&
				   act->mangle.htype == FLOW_ACT_MANGLE_HDR_TYPE_IP6 &&
				   act->mangle.offset == offsetof(struct ipv6hdr, hop_limit)) {
				e->nat_flags |= BCM6856_NAT_TTL_DEC;
				e->res_flags |= BCM6856_RES_TTL_DEC;
			} else {
				ret = -EOPNOTSUPP;
				goto err_free;
			}
			break;
		case FLOW_ACTION_PRIORITY:
		case FLOW_ACTION_CSUM:
			break;
		default:
			ret = -EOPNOTSUPP;
			goto err_free;
		}
	}

	if (e->egress_port >= 7U) {
		ret = -EOPNOTSUPP;
		goto err_free;
	}

	/* Require full 6-byte MAC rewrites when ETH pedit is present */
	if ((dmac_mask && dmac_mask != 0x3fU) ||
	    (smac_mask && smac_mask != 0x3fU)) {
		ret = -EOPNOTSUPP;
		goto err_free;
	}

	/* Enforce NATC_L3 / NATC_L2B feature flags */
	is_l3 = (e->has_dmac_mangle && e->has_smac_mangle) ||
		e->nat_flags || (e->res_flags & BCM6856_RES_TTL_DEC);
	if (is_l3 && !(rnr->features & BCM6856_FEAT_NATC_L3)) {
		ret = -EOPNOTSUPP;
		goto err_free;
	}
	if (!is_l3 && !(rnr->features & BCM6856_FEAT_NATC_L2B)) {
		ret = -EOPNOTSUPP;
		goto err_free;
	}

	if (e->has_dmac_mangle) {
		memcpy(e->new_dmac, &eth_hdr[0], ETH_ALEN);
		e->res_flags |= BCM6856_RES_MANGLE_DMAC;
	}
	smac_idx = e->egress_port;
	if (e->has_smac_mangle) {
		memcpy(e->new_smac, &eth_hdr[6], ETH_ALEN);
		e->res_flags |= BCM6856_RES_MANGLE_SMAC;
		ret = bcm6856_xrdp_alloc_smac_idx(e->new_smac, &smac_idx);
		if (ret)
			goto err_free;
		e->smac_idx = smac_idx;
		e->has_smac_idx = true;
	}
	/* Allocate Core 0 ENCAP_TBL slot (0..15) for 802.1Q VLAN / PPPoE push */
	{
		u8 encap_idx = 0;

		if (e->res_flags & (BCM6856_RES_VLAN_PUSH | BCM6856_RES_PPPOE_PUSH)) {
			if (bcm6856_xrdp_alloc_encap_idx(e->vlan_id, e->pppoe_sid,
							 &encap_idx)) {
				ret = -ENOSPC;
				goto err_free;
			}
			e->encap_idx = encap_idx;
			e->has_encap_idx = true;
		}
		res.data[31] = encap_idx;
	}
	/* Linux nf_flow_table_offload implies IPv4 TTL decrement on L3-routed flows */
	if (e->has_dmac_mangle && e->has_smac_mangle &&
	    !(e->nat_flags & BCM6856_NAT_TTL_SET)) {
		e->nat_flags |= BCM6856_NAT_TTL_DEC;
		e->res_flags |= BCM6856_RES_TTL_DEC;
	}

	/*
	 * Pack 24-byte rewrite result into res.data[8..31] (bytes 0..7 reserved
	 * for hardware 28b pkt / 36b byte counters; matches rnr_natc_fastpath.S):
	 *   [8]      res_flags (bit0=VALID, bit1=VLAN_PUSH, bit2=VLAN_POP,
	 *                       bit3=PPPOE_PUSH, bit4=TTL, bit5=DMAC, bit6=SMAC)
	 *   [9]      egress_port (0..5 LAN, 6 pon0)
	 *   [10]     nat_flags (SNAT_IP=1, DNAT_IP=2, SNAT_PORT=4, DNAT_PORT=8,
	 *                       TTL_DEC=16, TTL_SET=32)
	 *   [11]     new_ttl (when TTL_SET)
	 *   [12..15] new_saddr4 (BE32)
	 *   [16..19] new_daddr4 (BE32)
	 *   [20..21] new_sport (BE16)
	 *   [22..23] new_dport (BE16)
	 *   [24..29] new_dmac[6]
	 *   [30]     smac_idx (0..7 index into Core 0 PORT_SMAC_TBL @ 0x0240)
	 *   [31]     encap_idx (0..15 index into Core 0 ENCAP_TBL @ 0x0080)
	 */
	res.data[8] = e->res_flags | BCM6856_RES_VALID;
	res.data[9] = e->egress_port;
	res.data[10] = e->nat_flags;
	res.data[11] = e->new_ttl;
	memcpy(&res.data[12], &e->new_saddr4, 4);
	memcpy(&res.data[16], &e->new_daddr4, 4);
	memcpy(&res.data[20], &e->new_sport, 2);
	memcpy(&res.data[22], &e->new_dport, 2);
	if (e->has_dmac_mangle)
		memcpy(&res.data[24], e->new_dmac, ETH_ALEN);
	res.data[30] = smac_idx;

	bcm6856_flow_resolve_acct_devs(e, dev, out_dev);

	e->last_stats.last_jiffies = jiffies;
	ret = bcm6856_natc_add_cookie(rnr, e->tbl_idx, &e->key, &res,
				      (u64)e->cookie, &e->hash_idx, &e->ddr_idx);
	if (ret) {
		rnr->flows_errors++;
		goto err_free;
	}

	ret = rhashtable_insert_fast(&rnr->flow_ht, &e->node,
				     bcm6856_flow_ht_params);
	if (ret) {
		bcm6856_natc_del_cookie(rnr, e->tbl_idx, &e->key, e->ddr_idx,
					(u64)e->cookie);
		rnr->flows_errors++;
		goto err_free;
	}

	rnr->active_flows++;
	if (e->is_ipv6)
		rnr->active_flows_v6++;
	else
		rnr->active_flows_v4++;
	rnr->flows_added++;
	return 0;

err_free:
	bcm6856_flow_release_hw_refs(e);
	kfree(e);
	return ret;
}

static int bcm6856_flow_destroy(struct bcm6856_rnr_dev *rnr,
				struct net_device *dev,
				struct flow_cls_offload *f)
{
	struct bcm6856_flow_entry *e;
	struct bcm6856_natc_stats cur = {};

	e = rhashtable_lookup_fast(&rnr->flow_ht, &f->cookie,
				   bcm6856_flow_ht_params);
	if (!e)
		return -ENOENT;
	if (dev && e->in_ifindex && dev->ifindex != e->in_ifindex)
		return -ENOENT;

	/* Flush final NATC hardware counter delta to logical upper netdevs before delete */
	if ((rnr->features & BCM6856_FEAT_HW_COUNTERS) &&
	    !bcm6856_natc_lookup_stats(rnr, e->tbl_idx, &e->key,
				       e->ddr_idx, &cur)) {
		u64 d_pkts = (cur.packets - e->last_stats.packets) & NATC_HIT_COUNT_MASK;
		u64 d_bytes = (cur.bytes - e->last_stats.bytes) &
			      GENMASK_ULL(NATC_BYTE_COUNT_BITS - 1, 0);

		bcm6856_flow_account_netdevs(e, d_pkts, d_bytes);
	}

	rhashtable_remove_fast(&rnr->flow_ht, &e->node, bcm6856_flow_ht_params);
	bcm6856_natc_del_cookie(rnr, e->tbl_idx, &e->key, e->ddr_idx,
				(u64)e->cookie);
	bcm6856_flow_release_hw_refs(e);
	if (rnr->active_flows > 0)
		rnr->active_flows--;
	if (e->is_ipv6) {
		if (rnr->active_flows_v6 > 0)
			rnr->active_flows_v6--;
	} else if (rnr->active_flows_v4 > 0) {
		rnr->active_flows_v4--;
	}
	rnr->flows_deleted++;
	kfree_rcu(e, rcu);
	return 0;
}

static int bcm6856_flow_stats(struct bcm6856_rnr_dev *rnr,
			      struct net_device *dev,
			      struct flow_cls_offload *f)
{
	struct bcm6856_flow_entry *e;
	struct bcm6856_natc_stats cur = {};
	u64 d_pkts, d_bytes;
	int ret;

	e = rhashtable_lookup_fast(&rnr->flow_ht, &f->cookie,
				   bcm6856_flow_ht_params);
	if (!e)
		return -ENOENT;
	if (dev && e->in_ifindex && dev->ifindex != e->in_ifindex)
		return -ENOENT;

	if (!(rnr->features & BCM6856_FEAT_HW_COUNTERS)) {
		flow_stats_update(&f->stats, 0, 0, 0,
				  e->last_stats.last_jiffies,
				  FLOW_ACTION_HW_STATS_DELAYED);
		return 0;
	}

	ret = bcm6856_natc_lookup_stats(rnr, e->tbl_idx, &e->key,
					e->ddr_idx, &cur);
	if (ret)
		return ret;

	d_pkts = (cur.packets - e->last_stats.packets) & NATC_HIT_COUNT_MASK;
	d_bytes = (cur.bytes - e->last_stats.bytes) &
		  GENMASK_ULL(NATC_BYTE_COUNT_BITS - 1, 0);
	e->last_stats.packets = cur.packets;
	e->last_stats.bytes = cur.bytes;
	if (d_pkts || d_bytes) {
		e->last_stats.last_jiffies = cur.last_jiffies;
		bcm6856_flow_account_netdevs(e, d_pkts, d_bytes);
	}

	flow_stats_update(&f->stats, d_bytes, d_pkts, 0,
			  e->last_stats.last_jiffies,
			  FLOW_ACTION_HW_STATS_DELAYED);
	return 0;
}

int bcm6856_rnr_setup_tc_ft(struct net_device *dev, enum tc_setup_type type,
			    void *type_data)
{
	struct flow_cls_offload *f = type_data;
	struct bcm6856_rnr_dev *rnr;
	int ret;

	if (type != TC_SETUP_CLSFLOWER)
		return -EOPNOTSUPP;

	mutex_lock(&g_rnr_global_lock);
	rnr = g_bcm6856_rnr;
	if (!rnr) {
		mutex_unlock(&g_rnr_global_lock);
		return -ENODEV;
	}

	mutex_lock(&rnr->lock);
	switch (f->command) {
	case FLOW_CLS_REPLACE:
		ret = bcm6856_flow_replace(rnr, dev, f);
		break;
	case FLOW_CLS_DESTROY:
		ret = bcm6856_flow_destroy(rnr, dev, f);
		break;
	case FLOW_CLS_STATS:
		ret = bcm6856_flow_stats(rnr, dev, f);
		break;
	default:
		ret = -EOPNOTSUPP;
		break;
	}
	mutex_unlock(&rnr->lock);
	mutex_unlock(&g_rnr_global_lock);
	return ret;
}
EXPORT_SYMBOL_GPL(bcm6856_rnr_setup_tc_ft);

static int bcm6856_tc_block_cb(enum tc_setup_type type, void *type_data,
			       void *cb_priv)
{
	struct net_device *ndev = cb_priv;

	if (!tc_can_offload(ndev))
		return -EOPNOTSUPP;
	if (type != TC_SETUP_CLSFLOWER)
		return -EOPNOTSUPP;

	return bcm6856_rnr_setup_tc_ft(ndev, type, type_data);
}

static int bcm6856_setup_tc_block(struct bcm6856_rnr_dev *rnr,
				  struct net_device *ndev, u8 port_id,
				  struct flow_block_offload *f)
{
	struct flow_block_cb *block_cb;

	if (f->binder_type != FLOW_BLOCK_BINDER_TYPE_CLSACT_INGRESS)
		return -EOPNOTSUPP;

	f->driver_block_list = &rnr->block_cb_list;

	switch (f->command) {
	case FLOW_BLOCK_BIND:
		block_cb = flow_block_cb_lookup(f->block, bcm6856_tc_block_cb,
						ndev);
		if (block_cb) {
			flow_block_cb_incref(block_cb);
			return 0;
		}
		block_cb = flow_block_cb_alloc(bcm6856_tc_block_cb, ndev, ndev,
					       NULL);
		if (IS_ERR(block_cb))
			return PTR_ERR(block_cb);
		if (!try_module_get(THIS_MODULE)) {
			flow_block_cb_free(block_cb);
			return -ENODEV;
		}
		flow_block_cb_incref(block_cb);
		flow_block_cb_add(block_cb, f);
		list_add_tail(&block_cb->driver_list, &rnr->block_cb_list);
		rnr->ft_bindings++;
		if (port_id < ARRAY_SIZE(rnr->ft_port_refs)) {
			if (++rnr->ft_port_refs[port_id] == 1)
				rnr->ft_bound_mask |= BIT(port_id);
		}
		return 0;
	case FLOW_BLOCK_UNBIND:
		block_cb = flow_block_cb_lookup(f->block, bcm6856_tc_block_cb,
						ndev);
		if (!block_cb)
			return -ENOENT;
		if (!flow_block_cb_decref(block_cb)) {
			flow_block_cb_remove(block_cb, f);
			list_del(&block_cb->driver_list);
			if (rnr->ft_bindings > 0)
				rnr->ft_bindings--;
			if (port_id < ARRAY_SIZE(rnr->ft_port_refs) &&
			    rnr->ft_port_refs[port_id] > 0) {
				if (--rnr->ft_port_refs[port_id] == 0)
					rnr->ft_bound_mask &= ~BIT(port_id);
			}
			module_put(THIS_MODULE);
		}
		return 0;
	default:
		return -EOPNOTSUPP;
	}
}

static int bcm6856_rnr_setup_tc(struct net_device *ndev, u8 port_id,
				enum tc_setup_type type, void *type_data)
{
	struct bcm6856_rnr_dev *rnr;
	int ret;

	if (type == TC_SETUP_CLSFLOWER)
		return bcm6856_rnr_setup_tc_ft(ndev, type, type_data);
	if (type != TC_SETUP_FT)
		return -EOPNOTSUPP;

	mutex_lock(&g_rnr_global_lock);
	rnr = g_bcm6856_rnr;
	if (!rnr) {
		mutex_unlock(&g_rnr_global_lock);
		return -ENODEV;
	}
	mutex_lock(&rnr->lock);
	ret = bcm6856_setup_tc_block(rnr, ndev, port_id, type_data);
	mutex_unlock(&rnr->lock);
	mutex_unlock(&g_rnr_global_lock);
	return ret;
}

/* -------------------------------------------------------------------------
 * Phase E: CNPL 96-Policer Hardware QoS Engine (0x82e48000)
 * ------------------------------------------------------------------------- */

static u32 bcm6856_cnpl_encode_param(u32 rate_kbps, u32 burst_bytes,
				     u32 *max_bits_out)
{
	/* PER_UP N=244 -> period = 244 * 8192 / 500MHz = 3.997696 ms (250.14 Hz) */
	u64 rate_bits = div_u64((u64)rate_kbps * 1000ULL * 8192ULL *
				CNPL_PER_UP_N_DEFAULT, 500000000ULL);
	u32 rf = (u32)clamp_t(u64, rate_bits, 1ULL, 0xffffffULL);
	u32 best_m = 15U, best_s = 0U;

	if (burst_bytes > 0) {
		u64 target = (u64)burst_bytes * 8ULL;
		u64 best_err = U64_MAX;
		u32 s, m;

		for (s = 0; s <= 3U; s++) {
			for (m = 1U; m <= 15U; m++) {
				u64 cand = ((u64)rf * m) >> s;
				u64 err = cand >= target ? (cand - target) :
							   (target - cand);
				if (err < best_err) {
					best_err = err;
					best_m = m;
					best_s = s;
				}
			}
		}
	}

	if (max_bits_out)
		*max_bits_out = (u32)(((u64)rf * best_m) >> best_s);

	return (rf << 8) | (best_m << 4) | (best_s << 2);
}

static u8 bcm6856_cnpl_police_hw_locked(struct bcm6856_rnr_dev *rnr,
					u8 pol_idx, u16 pkt_len)
{
	u32 cmd = ((u32)CNPL_CMD_PL_POLICE << 30) | (0U << 28) |
		  ((u32)pol_idx << 20) | ((u32)pkt_len << 4);
	int tries;

	writel(cmd, rnr->cnpl + CNPL_SW_CMD);
	for (tries = 0; tries < 1000; tries++) {
		if (!(readl(rnr->cnpl + CNPL_SW_STAT) & CNPL_STAT_PL_PLC_BUSY))
			return (u8)(readl(rnr->cnpl + CNPL_SW_PL_RSLT) >> 30);
		cpu_relax();
	}
	/* Fail-open GREEN on CNPL hardware busy timeout */
	return CNPL_COLOR_GREEN;
}

static void bcm6856_cnpl_write_policer_sram(struct bcm6856_rnr_dev *rnr,
					    u8 pol_idx, u32 pa_c, u32 pa_p,
					    u32 init_c, u32 init_p)
{
	u32 bk_off = CNPL_PL_BK_BA * 8U + (u32)pol_idx * 8U;
	u32 pa_off = CNPL_PL_PA_BA * 8U + (u32)pol_idx * 8U;

	writel(pa_c, rnr->cnpl + pa_off + 0U);
	writel(pa_p, rnr->cnpl + pa_off + 4U);
	writel(init_c, rnr->cnpl + bk_off + 0U);
	writel(init_p, rnr->cnpl + bk_off + 4U);
	wmb();
}

static void bcm6856_cnpl_init(struct bcm6856_rnr_dev *rnr)
{
	u32 i, pa_c, pa_p, cbs = 0, pbs = 0;

	if (!rnr->cnpl)
		return;

	writel(0U, rnr->cnpl + CNPL_PER_UP);
	for (i = 0; i < CNPL_SRAM_WORDS; i++)
		writel_relaxed(0U, rnr->cnpl + i * 4U);
	wmb();

	writel(1U, rnr->cnpl + CNPL_ARB_PRM);		/* RR with FW */
	writel(0U, rnr->cnpl + CNPL_COL_AWR_EN);	/* color-blind mode */

	/* Counter Group 0: 32 x double 4B counters at 0x0400 (ba=0x80) */
	writel(CNPL_CN_BA | (2U << 11) | BIT(13) | BIT(14),
	       rnr->cnpl + CNPL_CN_LOC_PROF(0));

	/* Policer Group 0: dual-bucket RFC 2698 trTCM, active policers 1..16 */
	writel(CNPL_PL_BK_BA | (CNPL_PL_PA_BA << 11) | BIT(22),
	       rnr->cnpl + CNPL_PL_LOC_PROF0(0));
	writel(CNPL_PL_PORT_BASE | (CNPL_PL_MAX_IDX << 8),
	       rnr->cnpl + CNPL_PL_LOC_PROF1(0));
	writel(0x0001ffffU, rnr->cnpl + CNPL_PL_CALC_TYPE(0)); /* trTCM */

	/* Policer #16: dedicated 10/20 Mbps watchdog policer for Core 4 PER_UP audit */
	pa_c = bcm6856_cnpl_encode_param(10000U, 0U, &cbs);
	pa_p = bcm6856_cnpl_encode_param(20000U, 0U, &pbs);
	bcm6856_cnpl_write_policer_sram(rnr, CNPL_PL_WATCHDOG_IDX,
					pa_c, pa_p, cbs, pbs);

	/* Enable hardware periodic token refill (N=244 -> 3.998 ms, 250.14 Hz) */
	writel(CNPL_PER_UP_EN | CNPL_PER_UP_N_DEFAULT, rnr->cnpl + CNPL_PER_UP);
	wmb();
	rnr->cnpl_ready = true;
}

static u8 bcm6856_rnr_police_tx(u8 port_id, u16 pkt_len)
{
	struct bcm6856_rnr_dev *rnr = g_bcm6856_rnr;
	unsigned long flags;
	u8 col = CNPL_COLOR_GREEN;

	if (unlikely(!rnr || !rnr->cnpl_ready || port_id >= CNPL_PL_NUM_PORTS))
		return CNPL_COLOR_GREEN;

	spin_lock_irqsave(&rnr->cnpl_lock, flags);
	if (likely(rnr->policers[port_id].enabled)) {
		col = bcm6856_cnpl_police_hw_locked(rnr,
						    CNPL_PL_PORT_BASE + port_id,
						    pkt_len);
		if (col == CNPL_COLOR_GREEN)
			rnr->policers[port_id].green_pkts++;
		else if (col == CNPL_COLOR_YELLOW)
			rnr->policers[port_id].yellow_pkts++;
		else
			rnr->policers[port_id].red_pkts++;
	}
	spin_unlock_irqrestore(&rnr->cnpl_lock, flags);
	return col;
}

static int bcm6856_cnpl_set_port_policer_locked(struct bcm6856_rnr_dev *rnr,
						u32 port, u32 cir_kbps,
						u32 pir_kbps, u32 burst_kb)
{
	struct bcm6856_port_policer *p;
	unsigned long flags;
	u8 pol_idx;

	if (!rnr->cnpl_ready)
		return -ENODEV;
	if (port >= CNPL_PL_NUM_PORTS)
		return -EINVAL;

	pol_idx = CNPL_PL_PORT_BASE + (u8)port;
	p = &rnr->policers[port];

	if (cir_kbps == 0) {
		spin_lock_irqsave(&rnr->cnpl_lock, flags);
		p->enabled = false;
		p->cir_kbps = 0;
		p->pir_kbps = 0;
		p->burst_kb = 0;
		p->cbs_bits = 0;
		p->pbs_bits = 0;
		bcm6856_cnpl_write_policer_sram(rnr, pol_idx, 0, 0, 0, 0);
		rnr->cnpl_policer_mask &= ~BIT(port);
		spin_unlock_irqrestore(&rnr->cnpl_lock, flags);
		bcm6856_xrdp_set_policer_mask(rnr->cnpl_policer_mask);
		if (rnr->rnr_workers && rnr->cores[1].role == BCM6856_ROLE_TX_QOS &&
		    rnr->cores[1].fw_loaded && bcm6856_xrdp_rnr_is_powered(1)) {
			writel((__force u32)cpu_to_be32(rnr->cnpl_policer_mask),
			       rnr->rnr_workers + RNR_WMB_CFG0);
			writel(0U, rnr->rnr_workers + RNR_WMB_CNPL_PORT_G(port));
			writel(0U, rnr->rnr_workers + RNR_WMB_CNPL_PORT_Y(port));
			writel(0U, rnr->rnr_workers + RNR_WMB_CNPL_PORT_R(port));
			wmb();
		}
		return 0;
	}

	cir_kbps = clamp_t(u32, cir_kbps, 64U, 4000000U);
	if (pir_kbps < cir_kbps)
		pir_kbps = min_t(u32, 4000000U, cir_kbps + cir_kbps / 4U);
	else
		pir_kbps = clamp_t(u32, pir_kbps, cir_kbps, 4000000U);

	{
		u32 burst_bytes = burst_kb ? clamp_t(u32, burst_kb, 2U, 4096U) * 1024U : 0U;
		u32 cbs_bits = 0, pbs_bits = 0;
		u32 pa_c = bcm6856_cnpl_encode_param(cir_kbps, burst_bytes, &cbs_bits);
		u32 pa_p = bcm6856_cnpl_encode_param(pir_kbps,
						     burst_bytes ? burst_bytes + burst_bytes / 2U : 0U,
						     &pbs_bits);

		spin_lock_irqsave(&rnr->cnpl_lock, flags);
		bcm6856_cnpl_write_policer_sram(rnr, pol_idx,
						pa_c, pa_p, cbs_bits, pbs_bits);
		p->enabled = true;
		p->cir_kbps = cir_kbps;
		p->pir_kbps = pir_kbps;
		p->burst_kb = burst_kb ? burst_kb : max_t(u32, 1U, cbs_bits / 8192U);
		p->cbs_bits = cbs_bits;
		p->pbs_bits = pbs_bits;
		p->green_pkts = 0;
		p->yellow_pkts = 0;
		p->red_pkts = 0;
		rnr->cnpl_policer_mask |= BIT(port);
		spin_unlock_irqrestore(&rnr->cnpl_lock, flags);
		bcm6856_xrdp_set_policer_mask(rnr->cnpl_policer_mask);
		if (rnr->rnr_workers && rnr->cores[1].role == BCM6856_ROLE_TX_QOS &&
		    rnr->cores[1].fw_loaded && bcm6856_xrdp_rnr_is_powered(1)) {
			writel(0U, rnr->rnr_workers + RNR_WMB_CNPL_PORT_G(port));
			writel(0U, rnr->rnr_workers + RNR_WMB_CNPL_PORT_Y(port));
			writel(0U, rnr->rnr_workers + RNR_WMB_CNPL_PORT_R(port));
			wmb();
			writel((__force u32)cpu_to_be32(rnr->cnpl_policer_mask),
			       rnr->rnr_workers + RNR_WMB_CFG0);
			wmb();
		}
	}
	return 0;
}

/* -------------------------------------------------------------------------
 * Phase E: HASH 2,112-Entry On-Chip L2 FDB Engine (0x82e20000)
 * ------------------------------------------------------------------------- */

static int bcm6856_hash_cam_wait_locked(struct bcm6856_rnr_dev *rnr)
{
	int tries;

	for (tries = 0; tries < 1000; tries++) {
		if (readl(rnr->hash + HASH_CAM_INDIR_OP_DONE) & 1U)
			return 0;
		udelay(1);
	}
	return -ETIMEDOUT;
}

static void bcm6856_hash_encode_cam_key(u8 tbl_id, const u8 mac[ETH_ALEN],
					u16 vid, u32 *ek0, u32 *ek1,
					u32 *em0, u32 *em1)
{
	u64 raw60 = (((u64)(vid & 0xfffU)) << 48) |
		    ((u64)mac[0] << 40) | ((u64)mac[1] << 32) |
		    ((u64)mac[2] << 24) | ((u64)mac[3] << 16) |
		    ((u64)mac[4] << 8)  | (u64)mac[5];
	u64 enc_k = (raw60 << 3) | (tbl_id & 7U);
	u64 enc_m = ((0x0fffffffffffffffULL << 3) | 7ULL) & ~enc_k;

	*ek0 = (u32)(enc_k >> 32);
	*ek1 = (u32)(enc_k & 0xffffffffU);
	if (em0)
		*em0 = (u32)(enc_m >> 32);
	if (em1)
		*em1 = (u32)(enc_m & 0xffffffffU);
}

static int bcm6856_hash_cam_write_locked(struct bcm6856_rnr_dev *rnr, u8 slot,
					 const u8 mac[ETH_ALEN], u16 vid, u8 port)
{
	u32 ek0, ek1, em0, em1;
	u32 ctx_idx = HASH_CAM_CTX_BASE + (u32)slot * 3U;
	int ret;

	bcm6856_hash_encode_cam_key(HASH_FDB_TBL_ID, mac, vid,
				    &ek0, &ek1, &em0, &em1);

	/* Atomic CAM update: invalidate slot (VLID_IN=0) FIRST -> Context -> Key1 -> Key0+VLID_IN=1 */
	writel(((u32)slot << 1) | 0U, rnr->hash + HASH_CAM_INDIR_ADDR);
	writel(0U, rnr->hash + HASH_CAM_INDIR_VLID_IN);
	writel(HASH_CAM_CMD_WRITE, rnr->hash + HASH_CAM_INDIR_OP);
	ret = bcm6856_hash_cam_wait_locked(rnr);
	if (ret)
		return ret;

	/* Write 48-bit (2 x 24-bit) external context into CONTEXT_RAM + clear 1-bit aging flag */
	writel((((u32)port << 16) | (vid & 0xfffU)) & 0x00ffffffU,
	       rnr->hash + HASH_CONTEXT_RAM_HI(ctx_idx));
	writel(0x00444200U | slot, rnr->hash + HASH_CONTEXT_RAM_LO(ctx_idx));
	{
		u32 age_idx = HASH_RAM_ENTRIES + (u32)slot;
		u32 age_w = age_idx >> 5;
		u32 age_v;

		if (age_w < HASH_AGING_RAM_WORDS) {
			age_v = readl(rnr->hash + HASH_AGING_RAM_WORD(age_w));
			age_v &= ~BIT(age_idx & 31U);
			writel(age_v, rnr->hash + HASH_AGING_RAM_WORD(age_w));
		}
	}

	/* Key1 (inverted mask) BEFORE activating VLID_IN=1 */
	writel(((u32)slot << 1) | 1U, rnr->hash + HASH_CAM_INDIR_ADDR);
	writel(em0, rnr->hash + HASH_CAM_INDIR_KEY_IN(0));
	writel(em1, rnr->hash + HASH_CAM_INDIR_KEY_IN(1));
	writel(HASH_CAM_CMD_WRITE, rnr->hash + HASH_CAM_INDIR_OP);
	ret = bcm6856_hash_cam_wait_locked(rnr);
	if (ret)
		return ret;

	/* Key0 (encoded 60b key + tbl_id) + VLID_IN=1 LAST */
	writel(1U, rnr->hash + HASH_CAM_INDIR_VLID_IN);
	writel(((u32)slot << 1) | 0U, rnr->hash + HASH_CAM_INDIR_ADDR);
	writel(ek0, rnr->hash + HASH_CAM_INDIR_KEY_IN(0));
	writel(ek1, rnr->hash + HASH_CAM_INDIR_KEY_IN(1));
	writel(HASH_CAM_CMD_WRITE, rnr->hash + HASH_CAM_INDIR_OP);
	return bcm6856_hash_cam_wait_locked(rnr);
}

static int bcm6856_hash_cam_search_locked(struct bcm6856_rnr_dev *rnr,
					  const u8 mac[ETH_ALEN], u16 vid,
					  bool *matched, u8 *slot_out,
					  u32 *ctx_hi_out, u32 *ctx_lo_out)
{
	u32 ek0, ek1, rslt;
	int ret;

	bcm6856_hash_encode_cam_key(HASH_FDB_TBL_ID, mac, vid,
				    &ek0, &ek1, NULL, NULL);
	writel(ek0, rnr->hash + HASH_CAM_INDIR_KEY_IN(0));
	writel(ek1, rnr->hash + HASH_CAM_INDIR_KEY_IN(1));
	writel(HASH_CAM_CMD_SEARCH, rnr->hash + HASH_CAM_INDIR_OP);
	ret = bcm6856_hash_cam_wait_locked(rnr);
	if (ret)
		return ret;

	rslt = readl(rnr->hash + HASH_CAM_INDIR_RSLT);
	*matched = !!(rslt & HASH_CAM_RSLT_MATCH);
	if (slot_out)
		*slot_out = (u8)((rslt & HASH_CAM_RSLT_IDX_MASK) >>
				 HASH_CAM_RSLT_IDX_SHIFT);
	if (*matched && (ctx_hi_out || ctx_lo_out)) {
		u8 s = (u8)((rslt & HASH_CAM_RSLT_IDX_MASK) >>
			    HASH_CAM_RSLT_IDX_SHIFT);
		u32 ctx_idx = HASH_CAM_CTX_BASE + (u32)s * 3U;

		if (ctx_hi_out)
			*ctx_hi_out = readl(rnr->hash + HASH_CONTEXT_RAM_HI(ctx_idx));
		if (ctx_lo_out)
			*ctx_lo_out = readl(rnr->hash + HASH_CONTEXT_RAM_LO(ctx_idx));
	}
	return 0;
}

static int bcm6856_hash_cam_del_locked(struct bcm6856_rnr_dev *rnr, u8 slot)
{
	writel(((u32)slot << 1) | 0U, rnr->hash + HASH_CAM_INDIR_ADDR);
	writel(0U, rnr->hash + HASH_CAM_INDIR_VLID_IN);
	writel(HASH_CAM_CMD_WRITE, rnr->hash + HASH_CAM_INDIR_OP);
	return bcm6856_hash_cam_wait_locked(rnr);
}

static void bcm6856_hash_init(struct bcm6856_rnr_dev *rnr)
{
	unsigned long flags;
	u32 i;

	if (!rnr->hash)
		return;

	spin_lock_irqsave(&rnr->hash_lock, flags);
	writel(0U, rnr->hash + HASH_PWR_SAV_EN);
	writel(0x05555555U, rnr->hash + HASH_PAD_HIGH);
	writel(0x55555555U, rnr->hash + HASH_PAD_LOW);

	/* Table 1 (idx 0): 512/eng x 4 = 2048 RAM + 64 CAM = 2112 L2 FDB entries */
	writel((0U << 0) | (5U << 16) | (7U << 20) | BIT(24),
	       rnr->hash + HASH_TBL_CFG(0));
	writel(0x0fffffffU, rnr->hash + HASH_KEY_MASK_HIGH(0));
	writel(0xffffffffU, rnr->hash + HASH_KEY_MASK_LOW(0));
	writel((0U << 0) | (0U << 12) | (2U << 28),
	       rnr->hash + HASH_CNTXT_CFG(0));
	writel(HASH_CAM_CTX_BASE, rnr->hash + HASH_CAM_CNTXT_CFG);

	/* Mark all 2,048 RAM entries empty (skp=1, cfg=0) and all 66 bit-packed aging words aged */
	for (i = 0; i < HASH_RAM_ENTRIES; i++) {
		writel_relaxed(0U, rnr->hash + HASH_RAM_ENG_HIGH(i));
		writel_relaxed(BIT(0), rnr->hash + HASH_RAM_ENG_LOW(i));
	}
	for (i = 0; i < HASH_AGING_RAM_WORDS; i++)
		writel_relaxed(0xffffffffU, rnr->hash + HASH_AGING_RAM_WORD(i));
	for (i = 0; i < HASH_CAM_ENTRIES; i++)
		bcm6856_hash_cam_del_locked(rnr, (u8)i);
	wmb();
	rnr->hash_ready = true;
	spin_unlock_irqrestore(&rnr->hash_lock, flags);
}

static const struct bcm6856_rnr_offload_ops bcm6856_natc_offload_ops = {
	.owner = THIS_MODULE,
	.setup_tc = bcm6856_rnr_setup_tc,
	.police_tx = bcm6856_rnr_police_tx,
};

/* -------------------------------------------------------------------------
 * Sysfs: /sys/kernel/bcm6856_rnr/{enable,features,natc_status,cores_status}
 * ------------------------------------------------------------------------- */

static ssize_t enable_show(struct kobject *kobj, struct kobj_attribute *attr,
			   char *buf)
{
	struct bcm6856_rnr_dev *rnr = g_bcm6856_rnr;

	return sysfs_emit(buf, "%u\n", (rnr && rnr->enabled) ? 1U : 0U);
}

static ssize_t enable_store(struct kobject *kobj, struct kobj_attribute *attr,
			    const char *buf, size_t count)
{
	struct bcm6856_rnr_dev *rnr = g_bcm6856_rnr;
	unsigned long flags;
	bool en;
	u32 cs;
	int ret;

	if (!rnr)
		return -ENODEV;
	ret = kstrtobool(buf, &en);
	if (ret)
		return ret;

	mutex_lock(&rnr->lock);
	if (en && rnr->natc) {
		if (!rnr->tables_ready) {
			ret = bcm6856_natc_init_table0(rnr);
			if (ret) {
				mutex_unlock(&rnr->lock);
				return ret;
			}
		}
		spin_lock_irqsave(&rnr->eng_lock, flags);
		writel(NATC_CS2_ALL_OFF_RUN, rnr->natc + NATC_CONTROL_STATUS2);
		writel(NATC_CS_ALL_OFF_RUN, rnr->natc + NATC_CONTROL_STATUS);
		spin_unlock_irqrestore(&rnr->eng_lock, flags);
		rnr->enabled = true;
		if (rnr->fp_paused_by_disable) {
			bcm6856_core0_fp_restore(rnr, true);
			rnr->fp_paused_by_disable = false;
		}
	} else if (!en && rnr->natc) {
		/* Pause Core 0 fastpath BEFORE evicting flows & clearing NATC_EN */
		if (bcm6856_core0_fp_pause(rnr))
			rnr->fp_paused_by_disable = true;
		rnr->enabled = false;
		if (rnr->tables_ready) {
			bcm6856_natc_flush(rnr, 0);
			bcm6856_natc_flush(rnr, 1);
		}
		spin_lock_irqsave(&rnr->eng_lock, flags);
		cs = readl(rnr->natc + NATC_CONTROL_STATUS);
		writel(cs & ~NATC_CS_NATC_EN, rnr->natc + NATC_CONTROL_STATUS);
		spin_unlock_irqrestore(&rnr->eng_lock, flags);
	} else {
		rnr->enabled = en;
	}
	mutex_unlock(&rnr->lock);
	return count;
}

static ssize_t flush_store(struct kobject *kobj, struct kobj_attribute *attr,
			   const char *buf, size_t count)
{
	struct bcm6856_rnr_dev *rnr = g_bcm6856_rnr;
	bool trigger = false;
	int ret;

	if (!rnr || !rnr->natc)
		return -ENODEV;
	ret = kstrtobool(buf, &trigger);
	if (ret)
		return ret;
	if (trigger) {
		mutex_lock(&rnr->lock);
		ret = bcm6856_natc_flush(rnr, 0);
		if (!ret)
			ret = bcm6856_natc_flush(rnr, 1);
		mutex_unlock(&rnr->lock);
		if (ret)
			return ret;
	}
	return count;
}

static ssize_t features_show(struct kobject *kobj, struct kobj_attribute *attr,
			     char *buf)
{
	struct bcm6856_rnr_dev *rnr = g_bcm6856_rnr;

	return sysfs_emit(buf, "0x%08x\n", rnr ? rnr->features : 0U);
}

static ssize_t features_store(struct kobject *kobj, struct kobj_attribute *attr,
			      const char *buf, size_t count)
{
	struct bcm6856_rnr_dev *rnr = g_bcm6856_rnr;
	u32 val;
	int ret;

	if (!rnr)
		return -ENODEV;
	ret = kstrtou32(buf, 0, &val);
	if (ret)
		return ret;

	mutex_lock(&rnr->lock);
	rnr->features = val & BCM6856_FEAT_SUPPORTED_MASK;
	mutex_unlock(&rnr->lock);
	return count;
}

static ssize_t natc_status_show(struct kobject *kobj,
				struct kobj_attribute *attr, char *buf)
{
	struct bcm6856_rnr_dev *rnr = g_bcm6856_rnr;
	u32 cs = 0, cs2 = 0, tbl_ctrl = 0, sm = 0;

	if (!rnr || !rnr->natc)
		return sysfs_emit(buf, "mapped=0 enabled=0 active_flows=0\n");

	cs = readl(rnr->natc + NATC_CONTROL_STATUS);
	cs2 = readl(rnr->natc + NATC_CONTROL_STATUS2);
	tbl_ctrl = readl(rnr->natc + NATC_TABLE_CONTROL);
	sm = readl(rnr->natc + NATC_DDR_CFG_SM_STATUS);

	return sysfs_emit(buf,
			  "mapped=1 enabled=%u hw_en=%u ddr_en=%u tables_ready=%u "
			  "ft_bindings=%u ft_bound_mask=0x%x "
			  "ctrl=0x%08x ctrl2=0x%08x tbl_ctrl=0x%08x sm=0x%08x "
			  "active_flows=%u active_v4=%u active_v6=%u "
			  "added=%llu deleted=%llu errors=%llu bypassed_proxy=%llu\n",
			  rnr->enabled ? 1U : 0U,
			  !!(cs & NATC_CS_NATC_EN),
			  !!(cs & NATC_CS_DDR_EN),
			  rnr->tables_ready ? 1U : 0U,
			  rnr->ft_bindings, rnr->ft_bound_mask,
			  cs, cs2, tbl_ctrl, sm,
			  rnr->active_flows, rnr->active_flows_v4, rnr->active_flows_v6,
			  rnr->flows_added, rnr->flows_deleted,
			  rnr->flows_errors, rnr->flows_bypassed_proxy);
}

static ssize_t cores_status_show(struct kobject *kobj,
				 struct kobj_attribute *attr, char *buf)
{
	struct bcm6856_rnr_dev *rnr = g_bcm6856_rnr;
	ssize_t len = 0;
	u32 i;

	if (!rnr || !rnr->rnr_regs)
		return sysfs_emit(buf, "mapped=0\n");

	mutex_lock(&rnr->lock);
	for (i = 0; i < BCM6856_RNR_NUM_CORES; i++) {
		void __iomem *base;
		u32 ctrl, pc, prof;

		if (!bcm6856_xrdp_rnr_is_powered(i)) {
			len += sysfs_emit_at(buf, len,
					     "core%u en=0 thr=0 idle_nt=1 pc=0x0000 ret=0x0000 ctrl=0x00000000 powered=0\n",
					     i);
			continue;
		}
		base = rnr->rnr_regs + i * BCM6856_RNR_REGS_STRIDE;
		ctrl = readl(base + RNR_GLOBAL_CTRL);
		pc = readl(base + RNR_PC_STS);
		prof = readl(base + RNR_PROFILING_STS);

		len += sysfs_emit_at(buf, len,
				     "core%u en=%u thr=%u idle_nt=%u pc=0x%04x ret=0x%04x ctrl=0x%08x powered=1\n",
				     i, !!(ctrl & RNR_GLOBAL_CTRL_EN),
				     (u32)((prof & RNR_PROF_CURR_THR_MASK) >> RNR_PROF_CURR_THR_SHIFT),
				     !!(prof & RNR_PROF_IDLE_NO_TASK),
				     (u32)(pc & RNR_PC_CURR_MASK),
				     (u32)((pc & RNR_PC_RET_MASK) >> RNR_PC_RET_SHIFT),
				     ctrl);
	}
	mutex_unlock(&rnr->lock);
	return len;
}

/* -------------------------------------------------------------------------
 * Isolated Runner Cores 1..7 v3.0 Real Packet-Plane Engine Manager
 *   100% packet-driven (ZERO 250ms host polling timer!). Every active core
 *   processes real live network packets via hardware inter-core DMA wakeups
 *   or direct TX/RX/DPI rings, and cleanly BPCM-sleeps when disabled.
 * ------------------------------------------------------------------------- */

static const char *bcm6856_role_name(u8 role)
{
	switch (role) {
	case BCM6856_ROLE_TX_QOS:	return "tx_qos_engine";
	case BCM6856_ROLE_L7_DPI:	return "l7_dpi";
	case BCM6856_ROLE_RX_DMA:	return "rx_dma_engine";
	case BCM6856_ROLE_HASH_FDB:	return "hash_l2_fdb";
	case BCM6856_ROLE_DOS_SHIELD:	return "dos_shield";
	case BCM6856_ROLE_M2U_TUNNEL:	return "m2u_tunnel";
	case BCM6856_ROLE_PKTGEN_BENCH:	return "silicon_bench";
	case BCM6856_ROLE_SELFTEST:	return "selftest";
	case BCM6856_ROLE_RX_RSS:	return "rx_dma_rss";
	default:			return "idle";
	}
}

static u8 bcm6856_default_core_role(u32 core)
{
	switch (core) {
	case 1: return BCM6856_ROLE_TX_QOS;
	case 2: return BCM6856_ROLE_L7_DPI;
	case 3: return BCM6856_ROLE_RX_DMA;
	case 4: return BCM6856_ROLE_HASH_FDB;
	case 5: return BCM6856_ROLE_DOS_SHIELD;
	case 6: return BCM6856_ROLE_M2U_TUNNEL;
	case 7: return BCM6856_ROLE_RX_RSS;
	default: return BCM6856_ROLE_IDLE;
	}
}

static int bcm6856_parse_role(const char *s, u8 *role_out)
{
	if (!strcmp(s, "idle") || !strcmp(s, "off") || !strcmp(s, "0")) {
		*role_out = BCM6856_ROLE_IDLE;
		return 0;
	}
	if (!strcmp(s, "tx_qos_engine") || !strcmp(s, "tx_qos") ||
	    !strcmp(s, "cnpl_qos") || !strcmp(s, "flow_telemetry") || !strcmp(s, "1")) {
		*role_out = BCM6856_ROLE_TX_QOS;
		return 0;
	}
	if (!strcmp(s, "geoip_dpi") || !strcmp(s, "geoip") ||
	    !strcmp(s, "l7_dpi") || !strcmp(s, "dpi") ||
	    !strcmp(s, "proxy_guard") || !strcmp(s, "2")) {
		*role_out = BCM6856_ROLE_L7_DPI;
		return 0;
	}
	if (!strcmp(s, "rx_dma_engine") || !strcmp(s, "rx_dma") ||
	    !strcmp(s, "natc_audit") || !strcmp(s, "3")) {
		*role_out = BCM6856_ROLE_RX_DMA;
		return 0;
	}
	if (!strcmp(s, "hash_l2_fdb") || !strcmp(s, "hash_fdb") ||
	    !strcmp(s, "fdb") || !strcmp(s, "4")) {
		*role_out = BCM6856_ROLE_HASH_FDB;
		return 0;
	}
	if (!strcmp(s, "dos_shield") || !strcmp(s, "dos") || !strcmp(s, "5")) {
		*role_out = BCM6856_ROLE_DOS_SHIELD;
		return 0;
	}
	if (!strcmp(s, "m2u_tunnel") || !strcmp(s, "m2u") || !strcmp(s, "6")) {
		*role_out = BCM6856_ROLE_M2U_TUNNEL;
		return 0;
	}
	if (!strcmp(s, "silicon_bench") || !strcmp(s, "bench") ||
	    !strcmp(s, "pktgen_bench") || !strcmp(s, "pktgen") || !strcmp(s, "7")) {
		*role_out = BCM6856_ROLE_PKTGEN_BENCH;
		return 0;
	}
	if (!strcmp(s, "rx_dma_rss") || !strcmp(s, "rx_rss") ||
	    !strcmp(s, "rss") || !strcmp(s, "9")) {
		*role_out = BCM6856_ROLE_RX_RSS;
		return 0;
	}
	return -EINVAL;
}

static inline void __iomem *rnr_core_regs(struct bcm6856_rnr_dev *rnr, u32 core)
{
	return rnr->rnr_regs + core * BCM6856_RNR_REGS_STRIDE;
}

static inline void __iomem *rnr_worker_slice(struct bcm6856_rnr_dev *rnr, u32 core)
{
	/* core must be 1..7; Core 0 is NOT mapped in rnr->rnr_workers */
	return rnr->rnr_workers + (core - 1U) * BCM6856_RNR_SLICE_STRIDE;
}

static inline u32 rnr_wmb_read(struct bcm6856_rnr_dev *rnr, u32 core, u32 off)
{
	void __iomem *mem = rnr_worker_slice(rnr, core) + BCM6856_RNR_SLICE_MEM_OFF;

	return be32_to_cpu((__force __be32)readl(mem + off));
}

static inline void rnr_wmb_write(struct bcm6856_rnr_dev *rnr, u32 core, u32 off, u32 val)
{
	void __iomem *mem = rnr_worker_slice(rnr, core) + BCM6856_RNR_SLICE_MEM_OFF;

	writel((__force u32)cpu_to_be32(val), mem + off);
}

static void rnr_wmb_write_bytes(struct bcm6856_rnr_dev *rnr, u32 core,
				u32 off, const u8 *src, size_t len)
{
	void __iomem *mem = rnr_worker_slice(rnr, core) + BCM6856_RNR_SLICE_MEM_OFF;
	size_t i;

	for (i = 0; i < len; i += 4U)
		writel((__force u32)cpu_to_be32(get_unaligned_be32(src + i)),
		       mem + off + i);
}

static void rnr_wmb_read_bytes(struct bcm6856_rnr_dev *rnr, u32 core,
			       u32 off, u8 *dst, size_t len)
{
	void __iomem *mem = rnr_worker_slice(rnr, core) + BCM6856_RNR_SLICE_MEM_OFF;
	size_t i;

	for (i = 0; i < len; i += 4U)
		put_unaligned_be32(be32_to_cpu((__force __be32)readl(mem + off + i)),
				   dst + i);
}

static void bcm6856_worker_probe_cores(struct bcm6856_rnr_dev *rnr)
{
	u32 c, j;

	rnr->cores[0].present = true;
	if (!rnr->rnr_workers || !rnr->rnr_regs)
		return;

	for (c = 1; c < BCM6856_RNR_NUM_CORES; c++) {
		u32 ctrl, tag = 0x524e5230U | c, rb;

		if (!bcm6856_xrdp_rnr_is_powered(c)) {
			rnr->cores[c].present = true;
			continue;
		}
		ctrl = readl(rnr_core_regs(rnr, c) + RNR_GLOBAL_CTRL);
		if (ctrl & RNR_GLOBAL_CTRL_EN) {
			rnr->cores[c].present = true;
			continue;
		}
		rnr_wmb_write(rnr, c, RNR_WMB_PROBE_TAG, tag);
		wmb();
		rb = rnr_wmb_read(rnr, c, RNR_WMB_PROBE_TAG);
		if (rb == tag) {
			bool aliased = false;
			for (j = 1; j < c; j++) {
				if (rnr->cores[j].present &&
				    bcm6856_xrdp_rnr_is_powered(j) &&
				    rnr_wmb_read(rnr, j, RNR_WMB_PROBE_TAG) == tag) {
					aliased = true;
					break;
				}
			}
			rnr->cores[c].present = !aliased;
		}
	}
	for (c = 1; c < BCM6856_RNR_NUM_CORES; c++) {
		if (rnr->cores[c].present &&
		    bcm6856_xrdp_rnr_is_powered(c) &&
		    !(readl(rnr_core_regs(rnr, c) + RNR_GLOBAL_CTRL) & RNR_GLOBAL_CTRL_EN))
			rnr_wmb_write(rnr, c, RNR_WMB_PROBE_TAG, 0);
	}
	wmb();
}

static void bcm6856_worker_halt_locked(struct bcm6856_rnr_dev *rnr, u32 core)
{
	void __iomem *regs;
	int tries;

	if (core == 0 || core >= BCM6856_RNR_NUM_CORES || !rnr->rnr_regs)
		return;
	if (!bcm6856_xrdp_rnr_is_powered(core)) {
		rnr->cores[core].util_permille = 0;
		return;
	}
	regs = rnr_core_regs(rnr, core);
	if (readl(regs + RNR_GLOBAL_CTRL) & RNR_GLOBAL_CTRL_EN) {
		for (tries = 0; tries < 500; tries++) {
			if (readl(regs + RNR_PROFILING_STS) & RNR_PROF_IDLE_NO_TASK)
				break;
			udelay(10);
		}
	}
	writel(BCM6856_RNR_CTRL_HALT, regs + RNR_GLOBAL_CTRL);
	(void)readl(regs + RNR_GLOBAL_CTRL);
	rnr->cores[core].util_permille = 0;
}

/* Briefly pause/resume a running worker core under rnr->lock for indirect-reg selftests */
static int bcm6856_worker_pause_locked(struct bcm6856_rnr_dev *rnr, u32 core,
				       bool *was_en_out)
{
	void __iomem *regs;
	u32 ctrl;
	int tries;

	*was_en_out = false;
	if (core == 0 || core >= BCM6856_RNR_NUM_CORES || !rnr->rnr_regs)
		return 0;
	if (!bcm6856_xrdp_rnr_is_powered(core))
		return 0;
	regs = rnr_core_regs(rnr, core);
	ctrl = readl(regs + RNR_GLOBAL_CTRL);
	if (!(ctrl & RNR_GLOBAL_CTRL_EN))
		return 0;
	for (tries = 0; tries < 200; tries++) {
		if (readl(regs + RNR_PROFILING_STS) & RNR_PROF_IDLE_NO_TASK) {
			writel(ctrl & ~RNR_GLOBAL_CTRL_EN, regs + RNR_GLOBAL_CTRL);
			(void)readl(regs + RNR_GLOBAL_CTRL);
			*was_en_out = true;
			return 0;
		}
		udelay(10);
	}
	/* Never force-halt mid-DMA; report -EBUSY to caller */
	return -EBUSY;
}

static void bcm6856_worker_resume_locked(struct bcm6856_rnr_dev *rnr, u32 core,
					 bool was_en)
{
	void __iomem *regs;

	if (!was_en || core == 0 || core >= BCM6856_RNR_NUM_CORES || !rnr->rnr_regs)
		return;
	if (!bcm6856_xrdp_rnr_is_powered(core))
		return;
	regs = rnr_core_regs(rnr, core);
	writel(BCM6856_RNR_CTRL_RUN, regs + RNR_GLOBAL_CTRL);
	(void)readl(regs + RNR_GLOBAL_CTRL);
	writel(0U, regs + RNR_CPU_WAKEUP);
	wmb();
}

static int bcm6856_worker_load_fw_locked(struct bcm6856_rnr_dev *rnr, u32 core)
{
	void __iomem *regs, *slice, *mem, *inst, *cntxt, *pred;
	phys_addr_t fpm_phys;
	u32 i;

	if (core == 0 || core >= BCM6856_RNR_NUM_CORES)
		return -EPERM;
	if (!rnr->rnr_workers || !rnr->rnr_regs || !rnr->cores[core].present)
		return -ENODEV;
	if (!bcm6856_xrdp_rnr_is_powered(core))
		return -EHOSTDOWN;
	fpm_phys = bcm6856_xrdp_get_fpm_phys();
	if (!fpm_phys) {
		dev_err(rnr->dev,
			"rdp_fpm physical base unavailable; cannot load worker core%u\n",
			core);
		return -ENODEV;
	}

	bcm6856_worker_halt_locked(rnr, core);

	regs = rnr_core_regs(rnr, core);
	slice = rnr_worker_slice(rnr, core);
	mem = slice + BCM6856_RNR_SLICE_MEM_OFF;
	inst = slice + BCM6856_RNR_SLICE_INST_OFF;
	cntxt = slice + BCM6856_RNR_SLICE_CNTXT_OFF;
	pred = slice + BCM6856_RNR_SLICE_PRED_OFF;

	writel(0, regs + RNR_BKPT_CFG);
	writel(0, regs + RNR_BKPT_IMM);
	writel(4, regs + RNR_SCH_CFG);		/* DRV_RNR_16SP */
	/* Dynamic FPM DDR base from DT rdp_fpm (bits [11:0] = phys >> 20, 512B chunks) */
	writel(0x00200000U | ((u32)(fpm_phys >> 20) & 0xfffU), regs + RNR_DDR_CFG);
	writel(0x00000826U, regs + RNR_PSRAM_CFG);

	for (i = 0; i < BCM6856_RNR_INST_WORDS; i++)
		writel_relaxed((__force u32)cpu_to_be32(BCM6856_RNR_EXIT_BE), inst + i * 4U);
	for (i = 0; i < BCM6856_RNR_WORKER_FW_WORD_COUNT; i++)
		writel_relaxed((__force u32)cpu_to_be32(bcm6856_rnr_worker_fw[i]), inst + i * 4U);

	/* Zero full 16 KiB of private Data SRAM (0x0000..0x3fff: mailbox + rings + burst queues) */
	for (i = 0; i < 4096U; i++)
		writel_relaxed(0, mem + i * 4U);
	for (i = 0; i < 384U; i++)
		writel_relaxed(0, cntxt + i * 4U);
	for (i = 0; i < 256U; i++)
		writel_relaxed(0, pred + i * 4U);

	/* Thread 0 entry byte PC = 0x0080 (word 0x20) in r16 (+0x20) */
	writel((__force u32)cpu_to_be32(0x00800000U), cntxt + 0x20U);
	wmb();

	rnr->cores[core].fw_loaded = true;
	return 0;
}

static void bcm6856_dpi_seed_default_rules_locked(struct bcm6856_rnr_dev *rnr, u32 core)
{
	static const char * const defaults[] = {
		"google.com", "youtube.com", "github.com", "cloudflare.com",
		"bilibili.com", "apple.com", "openai.com", "qq.com",
	};
	u32 i;

	for (i = 0; i < ARRAY_SIZE(defaults); i++) {
		u8 entry[64] = {};
		size_t n = strlen(defaults[i]);
		u32 off = RNR_WMB_DPI_RULES_TBL + i * 64U;

		entry[0] = 1U;
		entry[1] = (u8)n;
		memcpy(&entry[4], defaults[i], n);
		/* Publish payload (+4..63) BEFORE word 0 (valid byte) */
		rnr_wmb_write_bytes(rnr, core, off + 4U, entry + 4U, sizeof(entry) - 4U);
		wmb();
		rnr_wmb_write_bytes(rnr, core, off, entry, 4U);
		wmb();
	}
}

/*
 * Reclaim any stranded SBPM buffer chains left in Core 3 RXD_IN_RING /
 * RXD_Q1_IN_RING or Core 7 C7_JOB_RING after halting the core. Runs Role 10
 * (role_sbpm_reclaim) on the halted core itself to emit BB_ID_SBPM cmd=0x06
 * for each queued first_bn (zero CPU SBPM MMIO contention!).
 */
static void bcm6856_worker_reclaim_rx_sbpm_locked(struct bcm6856_rnr_dev *rnr,
						  u32 core)
{
	u32 bns[128];
	u32 cnt = 0, i, j, seq = 0, freed = 0;
	int tries;

	if ((core != 3U && core != 7U) || !rnr->rnr_workers || !rnr->rnr_regs)
		return;
	if (!bcm6856_xrdp_rnr_is_powered(core) || !rnr->cores[core].fw_loaded)
		return;

	if (core == 3U) {
		/* Walk RXD_IN_RING (64 x 16B @ 0x1200) & RXD_Q1_IN_RING (64 x 16B @ 0x1600) */
		static const u32 rings[2] = { RNR_WMB_RXD_IN_RING, RNR_WMB_RXD_Q1_IN_RING };
		u32 r;

		for (r = 0; r < ARRAY_SIZE(rings); r++) {
			for (i = 0; i < 64U && cnt < ARRAY_SIZE(bns); i++) {
				u32 off = rings[r] + i * 16U;
				u32 w1 = rnr_wmb_read(rnr, 3U, off + 12U);
				u32 w0, bn;
				bool dup = false;

				if (!w1)
					continue;
				w0 = rnr_wmb_read(rnr, 3U, off + 0U);
				bn = (w0 >> 14) & 0x3fffU;
				if (bn >= 0x3fffU)
					continue;
				for (j = 0; j < cnt; j++) {
					if (bns[j] == bn) {
						dup = true;
						break;
					}
				}
				if (!dup)
					bns[cnt++] = bn;
			}
		}
	} else {
		/* Walk Core 7 C7_JOB_RING (128 x 64B @ 0x1200): +44=W1_owner, +4[31:16]=bn[0] */
		for (i = 0; i < 128U && cnt < ARRAY_SIZE(bns); i++) {
			u32 off = RNR_WMB_C7_JOB_RING + i * 64U;
			u32 w1 = rnr_wmb_read(rnr, 7U, off + 44U);
			u32 bn0_w, bn;
			bool dup = false;

			if (!w1)
				continue;
			bn0_w = rnr_wmb_read(rnr, 7U, off + 4U);
			bn = (bn0_w >> 16) & 0x3fffU;
			if (bn >= 0x3fffU)
				continue;
			for (j = 0; j < cnt; j++) {
				if (bns[j] == bn) {
					dup = true;
					break;
				}
			}
			if (!dup)
				bns[cnt++] = bn;
		}
	}

	if (!cnt)
		return;

	if (bcm6856_worker_load_fw_locked(rnr, core))
		return;

	for (i = 0; i < cnt; i++)
		rnr_wmb_write(rnr, core, RNR_WMB_SBPM_RECLAIM_LIST + i * 4U, bns[i]);
	rnr_wmb_write(rnr, core, RNR_WMB_CFG0, cnt);
	rnr_wmb_write(rnr, core, RNR_WMB_ROLE, BCM6856_ROLE_SBPM_RECLAIM);
	rnr_wmb_write(rnr, core, RNR_WMB_DONE_SEQ, 0U);
	wmb();

	writel(BCM6856_RNR_CTRL_RUN, rnr_core_regs(rnr, core) + RNR_GLOBAL_CTRL);
	wmb();
	udelay(10);
	writel(0U, rnr_core_regs(rnr, core) + RNR_CPU_WAKEUP);
	wmb();

	for (tries = 0; tries < 500; tries++) {
		seq = rnr_wmb_read(rnr, core, RNR_WMB_DONE_SEQ);
		if (seq >= 1U)
			break;
		udelay(10);
	}
	freed = rnr_wmb_read(rnr, core, RNR_WMB_STAT(0));
	bcm6856_worker_halt_locked(rnr, core);
	dev_info(rnr->dev, "core%u reclaimed %u/%u stranded RX SBPM chains\n",
		 core, freed, cnt);
}

static int bcm6856_worker_set_bpcm_power(u32 core, bool power_on);

/* Cleanly detach a core from the live datapath BEFORE halting or switching roles */
static void bcm6856_worker_detach_role_locked(struct bcm6856_rnr_dev *rnr, u32 core)
{
	u8 old = rnr->cores[core].role;

	if (old == BCM6856_ROLE_TX_QOS && core == 1) {
		void __iomem *c1_mem = rnr_worker_slice(rnr, 1) + BCM6856_RNR_SLICE_MEM_OFF;

		rnr->dispatch_mask &= ~BIT(1);
		bcm6856_xrdp_set_dispatch_mask(rnr->dispatch_mask);
		bcm6856_xrdp_set_tx_core(false, NULL, NULL);
		usleep_range(1500, 2000);
		/* Halt Core 1 BEFORE reclaiming stranded FPM/SBPM tokens (zero double-free!) */
		bcm6856_worker_halt_locked(rnr, 1);
		if (bcm6856_xrdp_rnr_is_powered(1))
			bcm6856_xrdp_reclaim_tx_core(c1_mem);
	} else if (old == BCM6856_ROLE_L7_DPI && core == 2) {
		bcm6856_xrdp_set_dpi_core(false, NULL, NULL, NULL, 0);
		usleep_range(200, 500);
	} else if (old == BCM6856_ROLE_RX_DMA && core == 3) {
		/* Core 7 RX RSS depends on Core 3: detach, halt, & reclaim Core 7 FIRST! */
		if (rnr->cores[7].role == BCM6856_ROLE_RX_RSS) {
			bcm6856_worker_detach_role_locked(rnr, 7U);
			rnr->cores[7].role = BCM6856_ROLE_IDLE;
			rnr->cores[7].fw_loaded = false;
			bcm6856_worker_set_bpcm_power(7U, false);
		}
		rnr->dispatch_mask &= ~(BIT(3) | BIT(7));
		bcm6856_xrdp_set_dispatch_mask(rnr->dispatch_mask);
		usleep_range(1500, 2000);
		bcm6856_xrdp_set_rx_dma_core(false, NULL, NULL, NULL, 0);
		bcm6856_worker_halt_locked(rnr, 3U);
		bcm6856_worker_reclaim_rx_sbpm_locked(rnr, 3U);
	} else if (old == BCM6856_ROLE_HASH_FDB && core == 4) {
		rnr->dispatch_mask &= ~BIT(4);
		bcm6856_xrdp_set_dispatch_mask(rnr->dispatch_mask);
		usleep_range(200, 500);
	} else if (old == BCM6856_ROLE_DOS_SHIELD && core == 5) {
		rnr->dispatch_mask &= ~BIT(5);
		bcm6856_xrdp_set_dispatch_mask(rnr->dispatch_mask);
		usleep_range(200, 500);
	} else if (old == BCM6856_ROLE_M2U_TUNNEL && core == 6) {
		rnr->dispatch_mask &= ~BIT(6);
		bcm6856_xrdp_set_dispatch_mask(rnr->dispatch_mask);
		usleep_range(200, 500);
	} else if (old == BCM6856_ROLE_RX_RSS && core == 7) {
		rnr->dispatch_mask &= ~BIT(7);
		bcm6856_xrdp_set_dispatch_mask(rnr->dispatch_mask);
		usleep_range(1500, 2000);
		bcm6856_xrdp_set_rx_rss_core(false, NULL, NULL, NULL, 0);
		bcm6856_worker_halt_locked(rnr, 7U);
		bcm6856_worker_reclaim_rx_sbpm_locked(rnr, 7U);
	}
}

/* Safe BPCM power control helper for isolated worker Cores 1..7 (NEVER Core 0!) */
static int bcm6856_worker_set_bpcm_power(u32 core, bool power_on)
{
	u32 dev = 0x100bU + core;
	u32 caps = 0, val = 0;
	int z, nzones, wait, ret;

	if (core == 0 || core >= BCM6856_RNR_NUM_CORES)
		return -EPERM;

	ret = bcm6856_xrdp_bpcm_read(dev, 0x01U, &caps);
	if (ret)
		return ret;
	nzones = min_t(int, caps & 0xffU, 4);
	if (nzones == 0)
		return -EOPNOTSUPP;

	for (z = 0; z < nzones; z++) {
		u32 word = (((u32)(z + 4) * 8U) & ~7U);

		ret = bcm6856_xrdp_bpcm_read(dev, word, &val);
		if (ret)
			return ret;
		if (power_on) {
			if (val & BIT(26))
				continue;
			val = (val & ~0x1f00U) | 0x1d00U;
			ret = bcm6856_xrdp_bpcm_write(dev, word, val);
			if (ret)
				return ret;
			for (wait = 0; wait < 100; wait++) {
				if (!bcm6856_xrdp_bpcm_read(dev, word, &val) &&
				    (val & BIT(26)))
					break;
				usleep_range(50, 100);
			}
			if (wait == 100)
				return -ETIMEDOUT;
		} else {
			if (val & BIT(25))
				continue;
			val = (val & ~(BIT(10) | BIT(9))) | BIT(9);
			ret = bcm6856_xrdp_bpcm_write(dev, word, val);
			if (ret)
				return ret;
			for (wait = 0; wait < 100; wait++) {
				if (!bcm6856_xrdp_bpcm_read(dev, word, &val) &&
				    (val & BIT(25)))
					break;
				usleep_range(50, 100);
			}
			if (wait == 100)
				return -ETIMEDOUT;
		}
	}
	return 0;
}

static int bcm6856_worker_set_role_locked(struct bcm6856_rnr_dev *rnr, u32 core, u8 role)
{
	void __iomem *mem, *wakeup;
	bool c7_was_rss = false;
	int ret;

	if (core == 0 || core >= BCM6856_RNR_NUM_CORES)
		return -EPERM;
	if (!rnr->rnr_workers || !rnr->rnr_regs || !rnr->cores[core].present)
		return -ENODEV;

	/* Validate ALL preconditions BEFORE detaching, powering BPCM, or mutating role! */
	if (role != BCM6856_ROLE_IDLE) {
		if (role == BCM6856_ROLE_TX_QOS && core != 1)
			return -EINVAL;
		if (role == BCM6856_ROLE_L7_DPI && core != 2)
			return -EINVAL;
		if (role == BCM6856_ROLE_RX_DMA && core != 3)
			return -EINVAL;
		if (role == BCM6856_ROLE_HASH_FDB && core != 4)
			return -EINVAL;
		if (role == BCM6856_ROLE_DOS_SHIELD && core != 5)
			return -EINVAL;
		if (role == BCM6856_ROLE_M2U_TUNNEL && core != 6)
			return -EINVAL;
		if (role == BCM6856_ROLE_RX_RSS && core != 7)
			return -EINVAL;
		if (role == BCM6856_ROLE_L7_DPI &&
		    (!rnr->dpi_ring_va || !rnr->dpi_ring_pa))
			return -ENOMEM;
		if (role == BCM6856_ROLE_RX_DMA &&
		    (!rnr->rxd_buf_va || !rnr->rxd_buf_pa))
			return -ENOMEM;
		if (role == BCM6856_ROLE_RX_RSS) {
			if (!rnr->rxd7_buf_va || !rnr->rxd7_buf_pa)
				return -ENOMEM;
			if (rnr->cores[3].role != BCM6856_ROLE_RX_DMA ||
			    !bcm6856_xrdp_rnr_is_powered(3)) {
				dev_warn(rnr->dev,
					 "Core 7 rx_dma_rss requires Core 3 rx_dma_engine active\n");
				return -EINVAL;
			}
		}
	}

	if (core == 3 && role == BCM6856_ROLE_RX_DMA &&
	    rnr->cores[7].role == BCM6856_ROLE_RX_RSS)
		c7_was_rss = true;

	/* Detach previous datapath wiring cleanly */
	bcm6856_worker_detach_role_locked(rnr, core);

	if (role == BCM6856_ROLE_IDLE) {
		bcm6856_worker_halt_locked(rnr, core);
		rnr->cores[core].role = BCM6856_ROLE_IDLE;
		rnr->cores[core].fw_loaded = false;
		bcm6856_worker_set_bpcm_power(core, false);
		return 0;
	}

	if (!bcm6856_xrdp_rnr_is_powered(core)) {
		ret = bcm6856_worker_set_bpcm_power(core, true);
		if (ret) {
			rnr->cores[core].role = BCM6856_ROLE_IDLE;
			rnr->cores[core].fw_loaded = false;
			return ret;
		}
		udelay(50);
		rnr->cores[core].fw_loaded = false;
	}

	ret = bcm6856_worker_load_fw_locked(rnr, core);
	if (ret) {
		rnr->cores[core].role = BCM6856_ROLE_IDLE;
		return ret;
	}

	mem = rnr_worker_slice(rnr, core) + BCM6856_RNR_SLICE_MEM_OFF;
	wakeup = rnr_core_regs(rnr, core) + RNR_CPU_WAKEUP;

	rnr_wmb_write(rnr, core, RNR_WMB_ROLE, role);
	rnr_wmb_write(rnr, core, RNR_WMB_MAGIC, RNR_WMB_MAGIC_RUN);

	if (role == BCM6856_ROLE_TX_QOS) {
		u8 hcnt[7] = {};
		u32 i;

		bcm6856_xrdp_sync_host_tx_cnt(hcnt);
		for (i = 0; i < 7U; i++)
			writeb_relaxed(hcnt[i], mem + RNR_WMB_TX_HOST_CNT + i);
		for (i = 0; i < BCM6856_TX_NUM_QUEUES; i++)
			writeb_relaxed(rnr->tx_quanta[i], mem + RNR_WMB_TX_Q_QUANTA + i);
		rnr_wmb_write(rnr, core, RNR_WMB_CFG0, rnr->cnpl_policer_mask);
		wmb();
		writel(BCM6856_RNR_CTRL_RUN, rnr_core_regs(rnr, core) + RNR_GLOBAL_CTRL);
		wmb();
		udelay(10);
		ret = bcm6856_xrdp_set_tx_core(true, mem, wakeup);
		if (ret) {
			bcm6856_worker_halt_locked(rnr, core);
			rnr->cores[core].role = BCM6856_ROLE_IDLE;
			return ret;
		}
		rnr->cores[core].role = role;
		rnr->dispatch_mask |= BIT(1);
		bcm6856_xrdp_set_dispatch_mask(rnr->dispatch_mask);
		return 0;
	}

	if (role == BCM6856_ROLE_L7_DPI) {
		memset(rnr->dpi_ring_va, 0, BCM6856_DPI_RING_BYTES);
		dma_wmb();
		rnr_wmb_write(rnr, core, RNR_WMB_CFG0, (u32)rnr->dpi_ring_pa);
		rnr_wmb_write(rnr, core, RNR_WMB_CFG1, 0U);
		bcm6856_dpi_seed_default_rules_locked(rnr, core);
		wmb();
		writel(BCM6856_RNR_CTRL_RUN, rnr_core_regs(rnr, core) + RNR_GLOBAL_CTRL);
		wmb();
		udelay(10);
		bcm6856_xrdp_set_dpi_core(true, mem, wakeup,
					  rnr->dpi_ring_va, rnr->dpi_ring_pa);
		rnr->cores[core].role = role;
		return 0;
	}

	if (role == BCM6856_ROLE_RX_DMA) {
		memset(rnr->rxd_buf_va, 0, BCM6856_RXD_BUF_BYTES);
		dma_sync_single_for_device(rnr->dev, rnr->rxd_buf_pa,
					   BCM6856_RXD_BUF_BYTES, DMA_FROM_DEVICE);
		/* Zero C7_JOB_RING producer (0x00a8) & Q1 ingress consumer (0x00ac) BEFORE starting Core 3 */
		rnr_wmb_write(rnr, core, 0x00a8U, 0U);
		rnr_wmb_write(rnr, core, 0x00acU, 0U);
		rnr_wmb_write(rnr, core, RNR_WMB_CFG0, (u32)rnr->rxd_buf_pa);
		rnr_wmb_write(rnr, core, RNR_WMB_CFG1, 1U); /* UBUS_SLV_ITR BIT(0) -> GIC_SPI 128 */
		wmb();
		writel(BCM6856_RNR_CTRL_RUN, rnr_core_regs(rnr, core) + RNR_GLOBAL_CTRL);
		wmb();
		udelay(10);
		ret = bcm6856_xrdp_set_rx_dma_core(true, mem, rnr->dev,
						   rnr->rxd_buf_va, rnr->rxd_buf_pa);
		if (ret) {
			bcm6856_worker_halt_locked(rnr, core);
			rnr->cores[core].role = BCM6856_ROLE_IDLE;
			return ret;
		}
		rnr->cores[core].role = role;
		rnr->dispatch_mask |= BIT(3);
		bcm6856_xrdp_set_dispatch_mask(rnr->dispatch_mask);
		/* If Core 7 was running rx_dma_rss before Core 3 reload, re-sync Core 7 now */
		if (c7_was_rss)
			bcm6856_worker_set_role_locked(rnr, 7U, BCM6856_ROLE_RX_RSS);
		return 0;
	}

	if (role == BCM6856_ROLE_RX_RSS) {
		bool c3_paused = false;

		memset(rnr->rxd7_buf_va, 0, BCM6856_RXD_BUF_BYTES);
		dma_sync_single_for_device(rnr->dev, rnr->rxd7_buf_pa,
					   BCM6856_RXD_BUF_BYTES, DMA_FROM_DEVICE);
		/* Reset Core 3's C7_JOB_RING producer (0x00a8) & Q1 ingress consumer (0x00ac) while BIT(7) masked */
		if (!bcm6856_worker_pause_locked(rnr, 3U, &c3_paused)) {
			rnr_wmb_write(rnr, 3U, 0x00a8U, 0U);
			rnr_wmb_write(rnr, 3U, 0x00acU, 0U);
			wmb();
			bcm6856_worker_resume_locked(rnr, 3U, c3_paused);
		} else {
			/* BIT(7) is masked so Core 3 is not writing 0x00a8/0x00ac */
			rnr_wmb_write(rnr, 3U, 0x00a8U, 0U);
			rnr_wmb_write(rnr, 3U, 0x00acU, 0U);
			wmb();
		}
		rnr_wmb_write(rnr, core, RNR_WMB_CFG0, (u32)rnr->rxd7_buf_pa);
		rnr_wmb_write(rnr, core, RNR_WMB_CFG1, 2U); /* UBUS_SLV_ITR BIT(1) -> GIC_SPI 129 */
		wmb();
		writel(BCM6856_RNR_CTRL_RUN, rnr_core_regs(rnr, core) + RNR_GLOBAL_CTRL);
		wmb();
		udelay(10);
		ret = bcm6856_xrdp_set_rx_rss_core(true, mem, rnr->dev,
						   rnr->rxd7_buf_va, rnr->rxd7_buf_pa);
		if (ret) {
			bcm6856_worker_halt_locked(rnr, core);
			rnr->cores[core].role = BCM6856_ROLE_IDLE;
			return ret;
		}
		rnr->cores[core].role = role;
		rnr->dispatch_mask |= BIT(7);
		bcm6856_xrdp_set_dispatch_mask(rnr->dispatch_mask);
		return 0;
	}

	if (role == BCM6856_ROLE_HASH_FDB) {
		unsigned long flags;
		u8 s;

		if (rnr->hash_ready) {
			spin_lock_irqsave(&rnr->hash_lock, flags);
			for (s = 0; s < 48U; s++)
				bcm6856_hash_cam_del_locked(rnr, s);
			spin_unlock_irqrestore(&rnr->hash_lock, flags);
		}
		rnr_wmb_write(rnr, core, RNR_WMB_CFG0, rnr->fdb_spoof_lock);
		wmb();
		writel(BCM6856_RNR_CTRL_RUN, rnr_core_regs(rnr, core) + RNR_GLOBAL_CTRL);
		wmb();
		udelay(10);
		rnr->cores[core].role = role;
		rnr->dispatch_mask |= BIT(4);
		bcm6856_xrdp_set_dispatch_mask(rnr->dispatch_mask);
		return 0;
	}

	if (role == BCM6856_ROLE_DOS_SHIELD) {
		rnr_wmb_write(rnr, core, RNR_WMB_CFG0,
			      rnr->dos_syn_thresh ? rnr->dos_syn_thresh : 128U);
		wmb();
		writel(BCM6856_RNR_CTRL_RUN, rnr_core_regs(rnr, core) + RNR_GLOBAL_CTRL);
		wmb();
		udelay(10);
		rnr->cores[core].role = role;
		rnr->dispatch_mask |= BIT(5);
		bcm6856_xrdp_set_dispatch_mask(rnr->dispatch_mask);
		return 0;
	}

	if (role == BCM6856_ROLE_M2U_TUNNEL) {
		wmb();
		writel(BCM6856_RNR_CTRL_RUN, rnr_core_regs(rnr, core) + RNR_GLOBAL_CTRL);
		wmb();
		udelay(10);
		rnr->cores[core].role = role;
		rnr->dispatch_mask |= BIT(6);
		bcm6856_xrdp_set_dispatch_mask(rnr->dispatch_mask);
		return 0;
	}

	/* Role 7 (pktgen_bench): keep ready & sleeping until triggered on demand */
	rnr->cores[core].role = role;
	wmb();
	writel(BCM6856_RNR_CTRL_RUN, rnr_core_regs(rnr, core) + RNR_GLOBAL_CTRL);
	wmb();
	return 0;
}

static int bcm6856_worker_selftest_locked(struct bcm6856_rnr_dev *rnr, u32 core)
{
	u8 saved_role;
	bool was_powered, was_running = false;
	u32 magic = 0, csum = 0, faults = 0, seq = 0;
	u64 t0, elapsed_us = 0;
	int tries, ret;
	bool pass;

	if (core == 0 || core >= BCM6856_RNR_NUM_CORES)
		return -EPERM;
	if (!rnr->rnr_workers || !rnr->rnr_regs || !rnr->cores[core].present)
		return -ENODEV;

	saved_role = rnr->cores[core].role;
	was_powered = bcm6856_xrdp_rnr_is_powered(core);
	if (was_powered) {
		was_running = !!(readl(rnr_core_regs(rnr, core) + RNR_GLOBAL_CTRL) &
				 RNR_GLOBAL_CTRL_EN);
		bcm6856_worker_detach_role_locked(rnr, core);
	} else {
		ret = bcm6856_worker_set_bpcm_power(core, true);
		if (ret)
			return ret;
		udelay(50);
	}

	ret = bcm6856_worker_load_fw_locked(rnr, core);
	if (ret)
		goto out_restore;

	rnr_wmb_write(rnr, core, RNR_WMB_ROLE, BCM6856_ROLE_SELFTEST);
	wmb();
	writel(BCM6856_RNR_CTRL_RUN, rnr_core_regs(rnr, core) + RNR_GLOBAL_CTRL);
	wmb();
	udelay(10);

	t0 = ktime_get_ns();
	writel(0, rnr_core_regs(rnr, core) + RNR_CPU_WAKEUP);
	wmb();

	for (tries = 0; tries < 500; tries++) {
		seq = rnr_wmb_read(rnr, core, RNR_WMB_DONE_SEQ);
		if (seq >= 1U)
			break;
		udelay(10);
	}
	elapsed_us = max_t(u64, 1ULL, (ktime_get_ns() - t0) / 1000ULL);

	magic = rnr_wmb_read(rnr, core, RNR_WMB_MAGIC);
	csum = rnr_wmb_read(rnr, core, RNR_WMB_STAT(0));
	faults = rnr_wmb_read(rnr, core, RNR_WMB_FAULTS);
	pass = (seq >= 1U && magic == RNR_WMB_MAGIC_PASS &&
		csum == RNR_WMB_SELFTEST_CSUM && faults == 0U);

	rnr->cores[core].last_test_pass = pass ? 1U : 0U;
	rnr->cores[core].last_test_csum = csum;
	rnr->cores[core].last_test_us = (u32)elapsed_us;
	rnr->cores[core].last_test_hb_delta = seq;
	ret = pass ? 0 : -EIO;

out_restore:
	if (was_powered && was_running && saved_role != BCM6856_ROLE_IDLE) {
		rnr->cores[core].role = BCM6856_ROLE_IDLE;
		bcm6856_worker_set_role_locked(rnr, core, saved_role);
	} else {
		bcm6856_worker_halt_locked(rnr, core);
		rnr->cores[core].role = saved_role;
		rnr->cores[core].fw_loaded = false;
		if (!was_powered)
			bcm6856_worker_set_bpcm_power(core, false);
	}
	return ret;
}

/*
 * Core 7 On-Demand Silicon ALU + Dual-Stack NATC Benchmark (auto-BPCM sleep)
 */
static int bcm6856_worker_bench_locked(struct bcm6856_rnr_dev *rnr, u32 core)
{
	struct bcm6856_natc_key k4 = {}, k6 = {};
	struct bcm6856_natc_result res = {};
	struct in6_addr s6 = {}, d6 = {};
	u32 h4 = 0, d4 = 0, h6 = 0, d6_idx = 0;
	u32 orig_cs = 0, orig_cs2 = 0;
	u32 seq, alu_ops = 0, alu_csum = 0, v4_hits = 0, v6_hits = 0, faults = 0;
	u64 t0, alu_us = 1, natc_us = 1;
	u8 saved_role;
	bool was_powered, was_running = false, added4 = false, added6 = false;
	bool natc_saved = false;
	unsigned long eflags;
	const u32 pairs = 2048U;
	int tries, ret = 0;

	if (core == 0 || core >= BCM6856_RNR_NUM_CORES)
		return -EPERM;
	if (!rnr->rnr_workers || !rnr->rnr_regs || !rnr->natc)
		return -ENODEV;

	saved_role = rnr->cores[core].role;
	was_powered = bcm6856_xrdp_rnr_is_powered(core);
	if (!was_powered) {
		ret = bcm6856_worker_set_bpcm_power(core, true);
		if (ret)
			return ret;
		udelay(50);
		rnr->cores[core].present = true;
	} else {
		was_running = !!(readl(rnr_core_regs(rnr, core) + RNR_GLOBAL_CTRL) &
				 RNR_GLOBAL_CTRL_EN);
		bcm6856_worker_detach_role_locked(rnr, core);
	}

	if (!rnr->tables_ready) {
		ret = bcm6856_natc_init_table0(rnr);
		if (ret)
			goto out_restore_pwr;
	}

	ret = bcm6856_worker_load_fw_locked(rnr, core);
	if (ret)
		goto out_restore_pwr;

	/* Stage 1: Mode 0 — 524,288 real silicon ALU/Bitfield ops */
	rnr_wmb_write(rnr, core, RNR_WMB_ROLE, BCM6856_ROLE_PKTGEN_BENCH);
	rnr_wmb_write(rnr, core, RNR_WMB_CFG0, 0U);
	rnr_wmb_write(rnr, core, RNR_WMB_FAULTS, 0U);
	wmb();

	writel(BCM6856_RNR_CTRL_RUN, rnr_core_regs(rnr, core) + RNR_GLOBAL_CTRL);
	wmb();
	udelay(10);

	t0 = ktime_get_ns();
	writel(0, rnr_core_regs(rnr, core) + RNR_CPU_WAKEUP);
	wmb();
	for (tries = 0; tries < 2000; tries++) {
		seq = rnr_wmb_read(rnr, core, RNR_WMB_DONE_SEQ);
		if (seq >= 1U)
			break;
		udelay(10);
	}
	alu_us = max_t(u64, 1ULL, (ktime_get_ns() - t0) / 1000ULL);
	alu_ops = rnr_wmb_read(rnr, core, RNR_WMB_STAT(0));
	alu_csum = rnr_wmb_read(rnr, core, RNR_WMB_STAT(2));
	if (seq < 1U || rnr_wmb_read(rnr, core, RNR_WMB_MAGIC) != RNR_WMB_MAGIC_BENCH) {
		ret = -ETIMEDOUT;
		goto out_restore_core;
	}

	/* Stage 2: Mode 1 — 4,096 real silicon Dual-Stack NATC lookups */
	spin_lock_irqsave(&rnr->eng_lock, eflags);
	orig_cs = readl(rnr->natc + NATC_CONTROL_STATUS);
	orig_cs2 = readl(rnr->natc + NATC_CONTROL_STATUS2);
	writel(NATC_CS2_ALL_OFF_RUN, rnr->natc + NATC_CONTROL_STATUS2);
	writel(NATC_CS_ALL_OFF_RUN, rnr->natc + NATC_CONTROL_STATUS);
	spin_unlock_irqrestore(&rnr->eng_lock, eflags);
	natc_saved = true;

	k4.key_len = NATC_KEY_LEN_16B;
	k4.data[0] = 0x80;
	k4.data[1] = IPPROTO_UDP;
	k4.data[4] = 198; k4.data[5] = 51; k4.data[6] = 100; k4.data[7] = 251;
	k4.data[8] = 203; k4.data[9] = 0;  k4.data[10] = 113; k4.data[11] = 251;
	put_unaligned_be16(58881, &k4.data[12]);
	put_unaligned_be16(58882, &k4.data[14]);
	res.data[8] = BCM6856_RES_VALID;
	res.data[9] = 5;

	ret = bcm6856_natc_add(rnr, 0, &k4, &res, &h4, &d4);
	if (ret)
		goto out_cleanup_natc;
	added4 = true;

	s6.s6_addr[0] = 0x20; s6.s6_addr[1] = 0x01; s6.s6_addr[2] = 0x0d; s6.s6_addr[3] = 0xb8;
	s6.s6_addr[15] = 0x71;
	d6.s6_addr[0] = 0x20; d6.s6_addr[1] = 0x01; d6.s6_addr[2] = 0x0d; d6.s6_addr[3] = 0xb8;
	d6.s6_addr[15] = 0x72;
	bcm6856_pack_ipv6_key(&k6, IPPROTO_TCP, &s6, &d6, htons(58883), htons(58884), 0, 0);
	ret = bcm6856_natc_add(rnr, 1, &k6, &res, &h6, &d6_idx);
	if (ret)
		goto out_cleanup_natc;
	added6 = true;

	rnr_wmb_write(rnr, core, RNR_WMB_KEY_SLOTS, 0U);
	rnr_wmb_write_bytes(rnr, core, RNR_WMB_KEY_SLOTS + 4U,
			    k4.data, NATC_KEY_LEN_16B);
	rnr_wmb_write(rnr, core, RNR_WMB_KEY_SLOTS + RNR_WMB_KEY_STRIDE, (1U << 27));
	rnr_wmb_write_bytes(rnr, core,
			    RNR_WMB_KEY_SLOTS + RNR_WMB_KEY_STRIDE + 4U,
			    k6.data, NATC_KEY_LEN_32B);
	rnr_wmb_write(rnr, core, RNR_WMB_CFG0, 1U);
	rnr_wmb_write(rnr, core, RNR_WMB_CFG1, pairs);
	rnr_wmb_write(rnr, core, RNR_WMB_CFG3, 0U);
	rnr_wmb_write(rnr, core, RNR_WMB_FAULTS, 0U);
	wmb();

	t0 = ktime_get_ns();
	writel(0, rnr_core_regs(rnr, core) + RNR_CPU_WAKEUP);
	wmb();
	for (tries = 0; tries < 5000; tries++) {
		if (rnr_wmb_read(rnr, core, RNR_WMB_DONE_SEQ) >= 2U)
			break;
		udelay(10);
	}
	natc_us = max_t(u64, 1ULL, (ktime_get_ns() - t0) / 1000ULL);
	v4_hits = rnr_wmb_read(rnr, core, RNR_WMB_STAT(3));
	v6_hits = rnr_wmb_read(rnr, core, RNR_WMB_STAT(4));
	faults = rnr_wmb_read(rnr, core, RNR_WMB_FAULTS);

	rnr->bench.valid = true;
	rnr->bench.core = core;
	rnr->bench.alu_ops = alu_ops;
	rnr->bench.alu_us = (u32)alu_us;
	rnr->bench.alu_csum = alu_csum;
	rnr->bench.natc_pairs = pairs;
	rnr->bench.natc_v4_hits = v4_hits;
	rnr->bench.natc_v6_hits = v6_hits;
	rnr->bench.natc_us = (u32)natc_us;
	rnr->bench.natc_ns_per_lkp = (u32)((natc_us * 1000ULL) / (pairs * 2U));
	rnr->bench.faults = faults;
	rnr->bench.pass = (v4_hits == pairs && v6_hits == pairs &&
			   faults == 0 && alu_ops == 524288U);
	rnr->bench.timestamp_ms = ktime_get_boottime_ns() / 1000000ULL;
	ret = rnr->bench.pass ? 0 : -EIO;

out_cleanup_natc:
	if (added6)
		bcm6856_natc_del(rnr, 1, &k6, d6_idx);
	if (added4)
		bcm6856_natc_del(rnr, 0, &k4, d4);
	if (natc_saved) {
		spin_lock_irqsave(&rnr->eng_lock, eflags);
		writel(orig_cs2, rnr->natc + NATC_CONTROL_STATUS2);
		writel(orig_cs, rnr->natc + NATC_CONTROL_STATUS);
		spin_unlock_irqrestore(&rnr->eng_lock, eflags);
	}

out_restore_core:
	if (was_powered && was_running && saved_role != BCM6856_ROLE_IDLE) {
		rnr->cores[core].role = BCM6856_ROLE_IDLE;
		bcm6856_worker_set_role_locked(rnr, core, saved_role);
	} else {
		bcm6856_worker_halt_locked(rnr, core);
		rnr->cores[core].role = saved_role;
		rnr->cores[core].fw_loaded = false;
	}

out_restore_pwr:
	if (!was_powered) {
		bcm6856_worker_set_bpcm_power(core, false);
		rnr->cores[core].fw_loaded = false;
	}
	return ret;
}

/*
 * Core 7 On-Demand Wire-Speed RFC2544 BBH_TX Hardware Packet Generator:
 * Generates real Ethernet/IPv4/UDP RFC2544 frames directly out BBH_TX_LAN
 * (0% ARM CPU, fpm_free_dis=1 -> 0 FPM leaks!), verifies exact UniMAC HW TX
 * MIB delta, measures real Mpps/Mbps, and auto-returns Core 7 to BPCM sleep.
 */
static int bcm6856_worker_pktgen_locked(struct bcm6856_rnr_dev *rnr, u32 core,
					u32 port, u32 pkt_len, u32 count)
{
	u32 fpm_idx = 0, mib_before, mib_after, sent_rnr = 0, seq = 0, i;
	void *buf_va = NULL;
	u8 hcnt[7] = {};
	u8 saved_role;
	bool was_powered, was_running = false;
	u64 t0, elapsed_us = 1;
	int tries, ret = 0;

	if (core == 0 || core >= BCM6856_RNR_NUM_CORES)
		return -EPERM;
	if (port >= 6U || port == 3U || port == 4U)
		return -EINVAL;
	pkt_len = clamp_t(u32, pkt_len, 64U, 1500U);
	count = clamp_t(u32, count, 64U, 65535U);

	ret = bcm6856_xrdp_alloc_pktgen_buf(port, pkt_len, &fpm_idx, &buf_va);
	if (ret)
		return ret;

	/* Build RFC2544 Ethernet + IPv4 (198.18.254.1 -> 198.18.254.2) + UDP/2544 frame */
	{
		u8 *p = buf_va;
		u16 ip_len = (u16)(pkt_len - 14U);
		u16 udp_len = (u16)(ip_len - 20U);

		memset(p, 0x5a, pkt_len);
		/* Locally-administered test DMAC/SMAC (non-broadcast, zero switch storm!) */
		p[0] = 0x02; p[1] = 0x68; p[2] = 0x56; p[3] = 0x25; p[4] = 0x44; p[5] = 0x02;
		p[6] = 0x02; p[7] = 0x68; p[8] = 0x56; p[9] = 0x25; p[10] = 0x44; p[11] = 0x01;
		put_unaligned_be16(ETH_P_IP, p + 12);
		p[14] = 0x45; p[15] = 0x00;
		put_unaligned_be16(ip_len, p + 16);
		put_unaligned_be16(0x2544, p + 18);
		put_unaligned_be16(0x4000, p + 20);
		p[22] = 1; p[23] = IPPROTO_UDP;
		put_unaligned_be16(0, p + 24);
		p[26] = 198; p[27] = 18; p[28] = 254; p[29] = 1;
		p[30] = 198; p[31] = 18; p[32] = 254; p[33] = 2;
		put_unaligned(ip_fast_csum(p + 14, 5), (__sum16 *)(p + 24));
		put_unaligned_be16(2544, p + 34);
		put_unaligned_be16(2544, p + 36);
		put_unaligned_be16(udp_len, p + 38);
		put_unaligned_be16(0, p + 40);
		dma_wmb();
	}

	saved_role = rnr->cores[core].role;
	was_powered = bcm6856_xrdp_rnr_is_powered(core);
	if (!was_powered) {
		ret = bcm6856_worker_set_bpcm_power(core, true);
		if (ret)
			goto out_free_fpm;
		udelay(50);
	} else {
		was_running = !!(readl(rnr_core_regs(rnr, core) + RNR_GLOBAL_CTRL) &
				 RNR_GLOBAL_CTRL_EN);
		bcm6856_worker_detach_role_locked(rnr, core);
	}

	/* Quiesce Linux Host TX + detach Core 1 cleanly during Core 7 burst */
	{
		bool c1_was_tx = (core != 1 && rnr->cores[1].role == BCM6856_ROLE_TX_QOS &&
				  bcm6856_xrdp_rnr_is_powered(1));

		bcm6856_xrdp_pktgen_tx_quiesce(true);
		if (c1_was_tx) {
			void __iomem *c1_mem = rnr_worker_slice(rnr, 1) + BCM6856_RNR_SLICE_MEM_OFF;

			rnr->dispatch_mask &= ~BIT(1);
			bcm6856_xrdp_set_dispatch_mask(rnr->dispatch_mask);
			bcm6856_xrdp_set_tx_core(false, NULL, NULL);
			usleep_range(1500, 2000);
			bcm6856_worker_halt_locked(rnr, 1);
			bcm6856_xrdp_reclaim_tx_core(c1_mem);
		}
		bcm6856_xrdp_resync_host_tx_cnt(hcnt);

		ret = bcm6856_worker_load_fw_locked(rnr, core);
		if (!ret) {
			void __iomem *mem = rnr_worker_slice(rnr, core) + BCM6856_RNR_SLICE_MEM_OFF;

			for (i = 0; i < 7U; i++)
				writeb_relaxed(hcnt[i], mem + RNR_WMB_TX_HOST_CNT + i);

			rnr_wmb_write(rnr, core, RNR_WMB_ROLE, BCM6856_ROLE_PKTGEN_BENCH);
			rnr_wmb_write(rnr, core, RNR_WMB_CFG0, 2U); /* Mode 2: RFC2544 wire-speed TX */
			rnr_wmb_write(rnr, core, RNR_WMB_CFG1, count);
			rnr_wmb_write(rnr, core, RNR_WMB_CFG2, 0x20U + (port << 6));
			/* W1: last=1 (bit31), fpm_free_dis=1 (bit29) -> single FPM buf reused N times! */
			rnr_wmb_write(rnr, core, RNR_WMB_CFG3, 0xa0000000U | (pkt_len & 0x3fffU));
			rnr_wmb_write(rnr, core, RNR_WMB_CFG4, fpm_idx);
			wmb();

			writel(BCM6856_RNR_CTRL_RUN, rnr_core_regs(rnr, core) + RNR_GLOBAL_CTRL);
			wmb();
			udelay(10);

			mib_before = bcm6856_xrdp_read_umac_tx_pkts(port);
			t0 = ktime_get_ns();
			writel(0, rnr_core_regs(rnr, core) + RNR_CPU_WAKEUP);
			wmb();

			for (tries = 0; tries < 2000; tries++) {
				seq = rnr_wmb_read(rnr, core, RNR_WMB_DONE_SEQ);
				if (seq >= 1U)
					break;
				if (tries < 50)
					udelay(20);
				else
					usleep_range(500, 1000);
			}
			elapsed_us = max_t(u64, 1ULL, (ktime_get_ns() - t0) / 1000ULL);
			sent_rnr = rnr_wmb_read(rnr, core, RNR_WMB_STAT(6));
			/* Poll UniMAC TX counter up to 20 ms until in-flight frames drain before freeing FPM */
			mib_after = bcm6856_xrdp_read_umac_tx_pkts(port);
			for (tries = 0; tries < 200; tries++) {
				if ((mib_after - mib_before) >= sent_rnr)
					break;
				usleep_range(80, 120);
				mib_after = bcm6856_xrdp_read_umac_tx_pkts(port);
			}

			rnr->pktgen.valid = true;
			rnr->pktgen.core = core;
			rnr->pktgen.port = port;
			rnr->pktgen.pkt_len = pkt_len;
			rnr->pktgen.requested = count;
			rnr->pktgen.sent_rnr = sent_rnr;
			rnr->pktgen.umac_tx_delta = mib_after - mib_before;
			rnr->pktgen.elapsed_us = (u32)elapsed_us;
			rnr->pktgen.kpps = (u32)div_u64((u64)sent_rnr * 1000ULL, elapsed_us);
			/* Wire rate including 20B Ethernet preamble+IFG+FCS (+24B) */
			rnr->pktgen.mbps = (u32)div_u64((u64)sent_rnr * (pkt_len + 24ULL) * 8ULL,
							elapsed_us);
			rnr->pktgen.pass = (seq >= 1U && sent_rnr == count);
			rnr->pktgen.timestamp_ms = ktime_get_boottime_ns() / 1000000ULL;
			ret = rnr->pktgen.pass ? 0 : -EIO;
		}

		/* Resync HOST_TX_CNT directly from hardware TX_SEQ once BBH_TX settles */
		bcm6856_xrdp_resync_host_tx_cnt(hcnt);

		if (c1_was_tx) {
			/* Cleanly reload Core 1 via set_role_locked (restores TX_HOST_CNT, tx_quanta, CNPL mask) */
			rnr->cores[1].role = BCM6856_ROLE_IDLE;
			if (bcm6856_worker_set_role_locked(rnr, 1, BCM6856_ROLE_TX_QOS)) {
				rnr->cores[1].role = BCM6856_ROLE_IDLE;
				rnr->cores[1].fw_loaded = false;
			}
		}

		bcm6856_xrdp_pktgen_tx_quiesce(false);
	}

	if (was_powered && was_running && saved_role != BCM6856_ROLE_IDLE) {
		rnr->cores[core].role = BCM6856_ROLE_IDLE;
		bcm6856_worker_set_role_locked(rnr, core, saved_role);
	} else {
		bcm6856_worker_halt_locked(rnr, core);
		rnr->cores[core].role = saved_role;
		rnr->cores[core].fw_loaded = false;
		if (!was_powered)
			bcm6856_worker_set_bpcm_power(core, false);
	}

out_free_fpm:
	bcm6856_xrdp_free_pktgen_buf(fpm_idx, pkt_len);
	return ret;
}

/*
 * Phase D Non-Intrusive UBUS_SLV + RNR_QUAD Hardware Cycle Profiler:
 * Arms a 200ms (100M @ 500MHz) global profiling window via UBUS_SLV (0x82d98100)
 * and RNR_QUAD_GENERAL_CONFIG_PROFILING_CONFIG (0x82d08534). Points trace range
 * to an unused 256B top-of-SRAM sink (0x3f00..0x3ff8) with idle/wakeup logging
 * disabled so live SRAM is never touched, then reads RNR_IDLE_CNT1 / STALL / JMP.
 */
static void bcm6856_prof_tick_fn(struct work_struct *work)
{
	struct bcm6856_rnr_dev *rnr = container_of(work, struct bcm6856_rnr_dev,
						   prof_work.work);
	u32 c;

	if (!rnr->ubus_slv || !rnr->rnr_regs || !rnr->rnr_quad)
		return;

	mutex_lock(&rnr->lock);
	if (!rnr->prof_armed) {
		u32 en_mask0 = 0, en_mask1 = 0;

		/*
		 * RNR_IDLE_CNT1 is a 24-bit saturating counter (max 16,777,215).
		 * 5,000,000 @ 500 MHz = 10 ms window -> 14,000,000 cycles @ 1400 MHz
		 * — never saturates, 0.01% resolution across BOTH Quad 0 & Quad 1!
		 */
		rnr->prof_window_cyc = 5000000U;
		writel_relaxed(rnr->prof_window_cyc, rnr->ubus_slv + UBUS_SLV_PROF_CYCLE_NUM);
		writel_relaxed(0, rnr->ubus_slv + UBUS_SLV_PROF_CFG);
		wmb();

		for (c = 0; c < BCM6856_RNR_NUM_CORES; c++) {
			void __iomem *b;

			if (!bcm6856_xrdp_rnr_is_powered(c))
				continue;
			b = rnr_core_regs(rnr, c);
			writel_relaxed(RNR_PROF_SAFE_TRACE_RANGE, b + RNR_PROFILING_CFG_0);
			writel_relaxed(RNR_PROF_CFG1_DISABLE_IDLE_IN |
				       RNR_PROF_CFG1_DISABLE_WAKEUP |
				       RNR_PROF_CFG1_RESET_FIFO |
				       RNR_PROF_CFG1_CLR_OVERRUN,
				       b + RNR_PROFILING_CFG_1);
			wmb();
			writel_relaxed(RNR_PROF_CFG1_DISABLE_IDLE_IN |
				       RNR_PROF_CFG1_DISABLE_WAKEUP,
				       b + RNR_PROFILING_CFG_1);
			if (c < 4U)
				en_mask0 |= BIT(8 + c);
			else
				en_mask1 |= BIT(8 + (c - 4U));
		}
		writel_relaxed(en_mask0, rnr->rnr_quad + RNR_QUAD_PROF_CFG);
		writel_relaxed(en_mask1, rnr->rnr_quad + RNR_QUAD1_PROF_CFG);
		wmb();
		writel_relaxed(rnr->prof_window_cyc, rnr->ubus_slv + UBUS_SLV_PROF_CYCLE_NUM);
		writel_relaxed(UBUS_SLV_PROF_CNT_EN | UBUS_SLV_PROF_START,
			       rnr->ubus_slv + UBUS_SLV_PROF_CFG);
		wmb();
		rnr->prof_armed = true;
		mutex_unlock(&rnr->lock);
		schedule_delayed_work(&rnr->prof_work, msecs_to_jiffies(25));
		return;
	}

	{
		u32 sts = readl_relaxed(rnr->ubus_slv + UBUS_SLV_PROF_STATUS);

		if (sts & UBUS_SLV_PROF_ON) {
			/* Still counting; check again shortly */
			mutex_unlock(&rnr->lock);
			schedule_delayed_work(&rnr->prof_work, msecs_to_jiffies(50));
			return;
		}
		/* Gate off trace bits between measurement windows on BOTH quads */
		writel_relaxed(0, rnr->rnr_quad + RNR_QUAD_PROF_CFG);
		writel_relaxed(0, rnr->rnr_quad + RNR_QUAD1_PROF_CFG);
		wmb();
		{
			u32 cyc_500m = sts >> 1;
			/* Silicon-proven on BCM68560_B1: IDLE_CNT1 ticks at 1,400 MHz (14/5 x 500 MHz) */
			u64 total_rnr = (cyc_500m > 0) ?
				((u64)cyc_500m * 14ULL) / 5ULL :
				((u64)rnr->prof_window_cyc * 14ULL) / 5ULL;

			for (c = 0; c < BCM6856_RNR_NUM_CORES; c++) {
				if (!bcm6856_xrdp_rnr_is_powered(c)) {
					rnr->cores[c].hw_util_pm = 0;
					rnr->cores[c].hw_idle_cnt = 0;
					rnr->cores[c].hw_prof_cyc = 0;
					continue;
				}
				{
					void __iomem *b = rnr_core_regs(rnr, c);
					u32 idle = readl_relaxed(b + RNR_IDLE_CNT1);
					u32 s1 = readl_relaxed(b + RNR_STALL_CNT1);
					u32 s2 = readl_relaxed(b + RNR_STALL_CNT2);
					u32 jmp = readl_relaxed(b + RNR_JMP_CNT);
					u32 busy_pm = 0;

					if (idle == 0 && (readl_relaxed(b + RNR_PROFILING_STS) & RNR_PROF_IDLE_NO_TASK)) {
						/* Core powered on after window started; keep prior estimate */
						busy_pm = rnr->cores[c].util_permille;
					} else if (total_rnr > 0 && (u64)idle < total_rnr) {
						busy_pm = (u32)(((total_rnr - (u64)idle) * 1000ULL) / total_rnr);
						if (busy_pm > 1000U)
							busy_pm = 1000U;
					}
					rnr->cores[c].hw_idle_cnt = idle;
					rnr->cores[c].hw_prof_cyc = cyc_500m;
					rnr->cores[c].hw_util_pm = busy_pm;
					rnr->cores[c].hw_ld_stall = s1 & 0xffffU;
					rnr->cores[c].hw_acc_stall = s1 >> 16;
					rnr->cores[c].hw_ldio_stall = s2 & 0xffffU;
					rnr->cores[c].hw_st_stall = s2 >> 16;
					rnr->cores[c].hw_jmp_miss = (jmp & 0xffffU) + (jmp >> 16);
					if (c == 0)
						rnr->cores[0].util_permille = busy_pm;
				}
			}
			if (!rnr->prof_logged) {
				rnr->prof_logged = true;
				dev_info(rnr->dev,
					 "HW profiler calibrated: cyc_500m=%u c0_idle=%u(util=%u.%u%%) c1_idle=%u(util=%u.%u%%) c2_idle=%u c3_idle=%u\n",
					 cyc_500m,
					 rnr->cores[0].hw_idle_cnt,
					 rnr->cores[0].hw_util_pm / 10U, rnr->cores[0].hw_util_pm % 10U,
					 rnr->cores[1].hw_idle_cnt,
					 rnr->cores[1].hw_util_pm / 10U, rnr->cores[1].hw_util_pm % 10U,
					 rnr->cores[2].hw_idle_cnt, rnr->cores[3].hw_idle_cnt);
			}
		}
		rnr->prof_armed = false;
		mutex_unlock(&rnr->lock);
		schedule_delayed_work(&rnr->prof_work, msecs_to_jiffies(1000));
	}
}

static ssize_t cores_detail_show(struct kobject *kobj,
				 struct kobj_attribute *attr, char *buf)
{
	struct bcm6856_rnr_dev *rnr = g_bcm6856_rnr;
	ssize_t len = 0;
	u32 i;

	if (!rnr || !rnr->rnr_regs)
		return sysfs_emit(buf, "mapped=0\n");

	mutex_lock(&rnr->lock);
	for (i = 0; i < BCM6856_RNR_NUM_CORES; i++) {
		const char *role_str = (i == 0) ? "core0" : bcm6856_role_name(rnr->cores[i].role);
		u32 role_id = (i == 0) ? 10U : rnr->cores[i].role;
		bool powered = bcm6856_xrdp_rnr_is_powered(i);
		u32 ctrl = 0, sch = 0, pc = 0, prof = 0, stalls = 0, tmask = 0;
		u32 pkts = 0, ops = 0, faults = 0, magic = 0;
		u32 st[10] = {};

		if (powered) {
			void __iomem *b = rnr_core_regs(rnr, i);
			u32 s1, s2;

			ctrl = readl(b + RNR_GLOBAL_CTRL);
			sch = readl(b + RNR_SCH_CFG);
			pc = readl(b + RNR_PC_STS);
			prof = readl(b + RNR_PROFILING_STS);
			s1 = readl(b + RNR_STALL_CNT1);
			s2 = readl(b + RNR_STALL_CNT2);
			stalls = (s1 & 0xffffU) + (s1 >> 16) + (s2 & 0xffffU) + (s2 >> 16);

			if (i == 0) {
				/* Core 0 hardware CNTXT binds T0 (DSPTCHR RX NATC) + T1 (Host TX Ring) */
				tmask = (ctrl & RNR_GLOBAL_CTRL_EN) ? 0x0003U : 0U;
			} else if (rnr->rnr_workers && rnr->cores[i].present &&
				   rnr->cores[i].fw_loaded) {
				u32 k;

				magic = rnr_wmb_read(rnr, i, RNR_WMB_MAGIC);
				pkts = rnr_wmb_read(rnr, i, RNR_WMB_PKTS);
				ops = rnr_wmb_read(rnr, i, RNR_WMB_OPS);
				faults = rnr_wmb_read(rnr, i, RNR_WMB_FAULTS);
				for (k = 0; k < 10U; k++)
					st[k] = rnr_wmb_read(rnr, i, RNR_WMB_STAT(k));
				/* Worker firmware binds Thread 0 in CNTXT RAM (+0x20 = 0x00800000) */
				if (ctrl & RNR_GLOBAL_CTRL_EN)
					tmask = BIT(0);
			}
		}

		len += sysfs_emit_at(buf, len,
				     "core%u present=%u powered=%u en=%u role=%s role_id=%u",
				     i, rnr->cores[i].present ? 1U : 0U,
				     powered ? 1U : 0U,
				     powered ? !!(ctrl & RNR_GLOBAL_CTRL_EN) : 0U,
				     role_str, role_id);
		if (i > 0U && powered) {
			u32 k;

			len += sysfs_emit_at(buf, len,
					     " magic=0x%08x pkts=%u ops=%u faults=%u",
					     magic, pkts, ops, faults);
			for (k = 0; k < 10U; k++) {
				if (st[k])
					len += sysfs_emit_at(buf, len, " s%u=%u", k, st[k]);
			}
		}
		if (powered) {
			len += sysfs_emit_at(buf, len,
					     " hw_util_pm=%u idle_cnt=%u prof_cyc=%u"
					     " ld_stall=%u acc_stall=%u ldio_stall=%u st_stall=%u jmp_miss=%u"
					     " pc=0x%04x ret=0x%04x thr=%u tmask=0x%04x idle_nt=%u stalls=%u"
					     " usec_val=%u sch=%u",
					     rnr->cores[i].hw_util_pm,
					     rnr->cores[i].hw_idle_cnt,
					     rnr->cores[i].hw_prof_cyc,
					     rnr->cores[i].hw_ld_stall,
					     rnr->cores[i].hw_acc_stall,
					     rnr->cores[i].hw_ldio_stall,
					     rnr->cores[i].hw_st_stall,
					     rnr->cores[i].hw_jmp_miss,
					     (u32)(pc & RNR_PC_CURR_MASK),
					     (u32)((pc & RNR_PC_RET_MASK) >> RNR_PC_RET_SHIFT),
					     (u32)((prof & RNR_PROF_CURR_THR_MASK) >> RNR_PROF_CURR_THR_SHIFT),
					     tmask,
					     !!(prof & RNR_PROF_IDLE_NO_TASK),
					     stalls,
					     (u32)((ctrl & RNR_GLOBAL_CTRL_USEC_MASK) >> RNR_GLOBAL_CTRL_USEC_SHIFT),
					     sch & 0x7U);
		}
		if (rnr->cores[i].last_test_pass || rnr->cores[i].last_test_us ||
		    rnr->cores[i].last_test_hb_delta) {
			len += sysfs_emit_at(buf, len,
					     " test_pass=%u test_csum=0x%08x test_us=%u test_hb=%u",
					     rnr->cores[i].last_test_pass,
					     rnr->cores[i].last_test_csum,
					     rnr->cores[i].last_test_us,
					     rnr->cores[i].last_test_hb_delta);
		}
		if (i == 1U) {
			u32 qp[BCM6856_TX_NUM_QUEUES] = {};
			u8 qa[BCM6856_TX_NUM_QUEUES];
			u32 q, sp_mask = 0;

			memcpy(qa, rnr->tx_quanta, sizeof(qa));
			if (powered && rnr->rnr_workers && rnr->cores[1].present &&
			    rnr->cores[1].fw_loaded && rnr->cores[1].role == BCM6856_ROLE_TX_QOS) {
				void __iomem *c1_mem = rnr_worker_slice(rnr, 1U) + BCM6856_RNR_SLICE_MEM_OFF;

				for (q = 0; q < BCM6856_TX_NUM_QUEUES; q++) {
					qp[q] = rnr_wmb_read(rnr, 1U, RNR_WMB_TX_Q_PKTS(q));
					qa[q] = readb_relaxed(c1_mem + RNR_WMB_TX_Q_QUANTA + q);
				}
			}
			for (q = 0; q < BCM6856_TX_NUM_QUEUES; q++) {
				if (qa[q] & BCM6856_TX_Q_SP_BIT)
					sp_mask |= BIT(q);
			}
			len += sysfs_emit_at(buf, len,
					     " q0=%u q1=%u q2=%u q3=%u q4=%u q5=%u q6=%u q7=%u "
					     "quanta=%u,%u,%u,%u,%u,%u,%u,%u sp_mask=0x%02x",
					     qp[0], qp[1], qp[2], qp[3],
					     qp[4], qp[5], qp[6], qp[7],
					     qa[0] & BCM6856_TX_Q_QUANTUM_MASK,
					     qa[1] & BCM6856_TX_Q_QUANTUM_MASK,
					     qa[2] & BCM6856_TX_Q_QUANTUM_MASK,
					     qa[3] & BCM6856_TX_Q_QUANTUM_MASK,
					     qa[4] & BCM6856_TX_Q_QUANTUM_MASK,
					     qa[5] & BCM6856_TX_Q_QUANTUM_MASK,
					     qa[6] & BCM6856_TX_Q_QUANTUM_MASK,
					     qa[7] & BCM6856_TX_Q_QUANTUM_MASK,
					     sp_mask);
		}
		len += sysfs_emit_at(buf, len, "\n");
	}
	mutex_unlock(&rnr->lock);
	return len;
}

static ssize_t core_ctrl_store(struct kobject *kobj, struct kobj_attribute *attr,
			       const char *buf, size_t count)
{
	struct bcm6856_rnr_dev *rnr = g_bcm6856_rnr;
	char kbuf[96], cmd[24], arg2[32];
	char *p;
	u32 core = 0, a3 = 0, a4 = 0, a5 = 0;
	u8 role = BCM6856_ROLE_IDLE;
	int n, ret = 0;

	if (!rnr)
		return -ENODEV;
	if (count >= sizeof(kbuf))
		return -E2BIG;

	strscpy(kbuf, buf, sizeof(kbuf));
	p = strim(kbuf);

	if (!strcmp(p, "sleep_idle")) {
		u32 c;
		mutex_lock(&rnr->lock);
		for (c = 1; c < BCM6856_RNR_NUM_CORES; c++) {
			if (rnr->cores[c].present && rnr->cores[c].role == BCM6856_ROLE_IDLE) {
				bcm6856_worker_detach_role_locked(rnr, c);
				bcm6856_worker_halt_locked(rnr, c);
				rnr->cores[c].fw_loaded = false;
				bcm6856_worker_set_bpcm_power(c, false);
			}
		}
		mutex_unlock(&rnr->lock);
		return count;
	}

	if (!strncmp(p, "tx_quanta ", 10)) {
		static const u8 default_quanta[BCM6856_TX_NUM_QUEUES] = {
			1U, 2U, 6U, 8U, 12U, 20U,
			BCM6856_TX_Q_SP_BIT | 32U, BCM6856_TX_Q_SP_BIT | 32U
		};
		u8 parsed[BCM6856_TX_NUM_QUEUES];
		char *qstr = strim(p + 10);
		u32 q;

		if (!strcmp(qstr, "default")) {
			memcpy(parsed, default_quanta, sizeof(parsed));
		} else {
			for (q = 0; q < BCM6856_TX_NUM_QUEUES; q++) {
				char *tok;
				bool is_sp = false;
				u32 val = 32U;

				while (qstr && (*qstr == ' ' || *qstr == '\t'))
					qstr++;
				tok = strsep(&qstr, " \t,");
				if (!tok || !*tok)
					return -EINVAL;
				if (!strcasecmp(tok, "sp")) {
					is_sp = true;
					val = 32U;
				} else if ((tok[0] == 'S' || tok[0] == 's') && tok[1]) {
					is_sp = true;
					if (kstrtou32(tok + 1, 10, &val) || val < 1U || val > 64U)
						return -EINVAL;
				} else {
					if (kstrtou32(tok, 10, &val) || val < 1U || val > 64U)
						return -EINVAL;
				}
				parsed[q] = (u8)(val | (is_sp ? BCM6856_TX_Q_SP_BIT : 0U));
			}
			if (qstr && *strim(qstr))
				return -EINVAL;
		}

		mutex_lock(&rnr->lock);
		memcpy(rnr->tx_quanta, parsed, sizeof(parsed));
		if (rnr->rnr_workers && rnr->cores[1].present &&
		    rnr->cores[1].fw_loaded && rnr->cores[1].role == BCM6856_ROLE_TX_QOS &&
		    bcm6856_xrdp_rnr_is_powered(1U)) {
			void __iomem *c1_mem = rnr_worker_slice(rnr, 1U) + BCM6856_RNR_SLICE_MEM_OFF;

			for (q = 0; q < BCM6856_TX_NUM_QUEUES; q++)
				writeb_relaxed(rnr->tx_quanta[q], c1_mem + RNR_WMB_TX_Q_QUANTA + q);
			wmb();
		}
		mutex_unlock(&rnr->lock);
		return count;
	}

	if (!strncmp(p, "pktgen ", 7)) {
		n = sscanf(p, "%23s %u %u %u %u", cmd, &core, &a3, &a4, &a5);
		if (n < 2 || core == 0 || core >= BCM6856_RNR_NUM_CORES)
			return -EINVAL;
		mutex_lock(&rnr->lock);
		ret = bcm6856_worker_pktgen_locked(rnr, core,
						   n >= 3 ? a3 : 5U,
						   n >= 4 ? a4 : 1024U,
						   n >= 5 ? a5 : 4096U);
		mutex_unlock(&rnr->lock);
		return ret ? ret : count;
	}

	n = sscanf(p, "%23s %u %31s", cmd, &core, arg2);
	if (n < 2)
		return -EINVAL;
	if (core == 0 || core >= BCM6856_RNR_NUM_CORES)
		return -EPERM;

	mutex_lock(&rnr->lock);
	if (!strcmp(cmd, "role")) {
		if (n < 3 || bcm6856_parse_role(arg2, &role))
			ret = -EINVAL;
		else
			ret = bcm6856_worker_set_role_locked(rnr, core, role);
	} else if (!strcmp(cmd, "start")) {
		u8 target = rnr->cores[core].role != BCM6856_ROLE_IDLE ?
			    rnr->cores[core].role : bcm6856_default_core_role(core);
		ret = bcm6856_worker_set_role_locked(rnr, core, target);
	} else if (!strcmp(cmd, "halt")) {
		bcm6856_worker_detach_role_locked(rnr, core);
		bcm6856_worker_halt_locked(rnr, core);
		rnr->cores[core].role = BCM6856_ROLE_IDLE;
		rnr->cores[core].fw_loaded = false;
		bcm6856_worker_set_bpcm_power(core, false);
	} else if (!strcmp(cmd, "reset")) {
		u8 prev = rnr->cores[core].role;
		ret = bcm6856_worker_set_role_locked(rnr, core,
						     prev != BCM6856_ROLE_IDLE ? prev :
						     bcm6856_default_core_role(core));
	} else if (!strcmp(cmd, "selftest")) {
		ret = bcm6856_worker_selftest_locked(rnr, core);
	} else if (!strcmp(cmd, "bench")) {
		ret = bcm6856_worker_bench_locked(rnr, core);
	} else {
		ret = -EINVAL;
	}
	mutex_unlock(&rnr->lock);

	return ret ? ret : count;
}

static ssize_t pktgen_result_show(struct kobject *kobj,
				  struct kobj_attribute *attr, char *buf)
{
	struct bcm6856_rnr_dev *rnr = g_bcm6856_rnr;
	struct bcm6856_pktgen_result pg;

	if (!rnr)
		return -ENODEV;

	mutex_lock(&rnr->lock);
	pg = rnr->pktgen;
	mutex_unlock(&rnr->lock);

	if (!pg.valid)
		return sysfs_emit(buf, "valid=0\n");

	return sysfs_emit(buf,
			  "valid=1 pass=%u core=%u port=%u pkt_len=%u requested=%u "
			  "sent_rnr=%u umac_tx_delta=%u elapsed_us=%u kpps=%u mbps=%u ts_ms=%llu\n",
			  pg.pass ? 1U : 0U, pg.core, pg.port, pg.pkt_len,
			  pg.requested, pg.sent_rnr, pg.umac_tx_delta,
			  pg.elapsed_us, pg.kpps, pg.mbps, pg.timestamp_ms);
}

static ssize_t dpi_audit_show(struct kobject *kobj,
			      struct kobj_attribute *attr, char *buf)
{
	static const char * const type_names[] = {
		"none", "tls_sni", "http_host", "dns", "quic", "ssh", "p2p_stun"
	};
	struct bcm6856_rnr_dev *rnr = g_bcm6856_rnr;
	ssize_t len = 0;
	u32 i;

	if (!rnr || !rnr->rnr_workers)
		return sysfs_emit(buf, "active=0\n");

	mutex_lock(&rnr->lock);
	if (!bcm6856_xrdp_rnr_is_powered(2) ||
	    rnr->cores[2].role != BCM6856_ROLE_L7_DPI || !rnr->cores[2].fw_loaded) {
		mutex_unlock(&rnr->lock);
		return sysfs_emit(buf, "active=0\n");
	}

	len += sysfs_emit_at(buf, len,
			     "active=1 pkts=%u ops=%u tls_sni=%u http_host=%u dns=%u "
			     "quic=%u ssh=%u p2p=%u fakeip=%u rule_hits=%u audit_seq=%u bytes=%u\n",
			     rnr_wmb_read(rnr, 2, RNR_WMB_PKTS),
			     rnr_wmb_read(rnr, 2, RNR_WMB_OPS),
			     rnr_wmb_read(rnr, 2, RNR_WMB_STAT(0)),
			     rnr_wmb_read(rnr, 2, RNR_WMB_STAT(1)),
			     rnr_wmb_read(rnr, 2, RNR_WMB_STAT(2)),
			     rnr_wmb_read(rnr, 2, RNR_WMB_STAT(3)),
			     rnr_wmb_read(rnr, 2, RNR_WMB_STAT(4)),
			     rnr_wmb_read(rnr, 2, RNR_WMB_STAT(5)),
			     rnr_wmb_read(rnr, 2, RNR_WMB_STAT(6)),
			     rnr_wmb_read(rnr, 2, RNR_WMB_STAT(7)),
			     rnr_wmb_read(rnr, 2, RNR_WMB_STAT(8)),
			     rnr_wmb_read(rnr, 2, RNR_WMB_STAT(9)));

	for (i = 0; i < 16U && len < PAGE_SIZE - 160; i++) {
		u8 raw[64];
		u32 seq, sip, dip, k;
		u16 dport;
		u8 ltype, hlen;
		char host[49];

		rnr_wmb_read_bytes(rnr, 2, RNR_WMB_DPI_AUDIT_RING + i * 64U,
				   raw, sizeof(raw));
		seq = get_unaligned_be32(raw + 0);
		if (!seq)
			continue;
		sip = get_unaligned_be32(raw + 4);
		dip = get_unaligned_be32(raw + 8);
		dport = get_unaligned_be16(raw + 12);
		ltype = raw[14] & 0x0fU;
		hlen = min_t(u8, raw[15], 47U);
		for (k = 0; k < hlen; k++) {
			unsigned char ch = raw[16 + k];

			host[k] = (isprint(ch) && !isspace(ch)) ? (char)ch : '.';
		}
		host[hlen] = '\0';
		len += sysfs_emit_at(buf, len,
				     "audit seq=%u type=%s dport=%u src=%u.%u.%u.%u dst=%u.%u.%u.%u host=%s\n",
				     seq, ltype < ARRAY_SIZE(type_names) ? type_names[ltype] : "l7",
				     dport,
				     (sip >> 24) & 0xff, (sip >> 16) & 0xff,
				     (sip >> 8) & 0xff, sip & 0xff,
				     (dip >> 24) & 0xff, (dip >> 16) & 0xff,
				     (dip >> 8) & 0xff, dip & 0xff,
				     hlen ? host : "-");
	}

	for (i = 0; i < 16U && len < PAGE_SIZE - 120; i++) {
		u8 raw[64];
		u8 rlen;
		u16 hits;
		u32 k;
		char pat[60];

		rnr_wmb_read_bytes(rnr, 2, RNR_WMB_DPI_RULES_TBL + i * 64U,
				   raw, sizeof(raw));
		if (!raw[0])
			continue;
		rlen = min_t(u8, raw[1], 58U);
		hits = get_unaligned_be16(raw + 2);
		for (k = 0; k < rlen; k++) {
			unsigned char ch = raw[4 + k];

			pat[k] = (isprint(ch) && !isspace(ch)) ? (char)ch : '.';
		}
		pat[rlen] = '\0';
		len += sysfs_emit_at(buf, len, "rule idx=%u hits=%u pat=%s\n",
				     i, hits, pat);
	}
	mutex_unlock(&rnr->lock);
	return len;
}

static ssize_t dpi_audit_store(struct kobject *kobj, struct kobj_attribute *attr,
			       const char *buf, size_t count)
{
	struct bcm6856_rnr_dev *rnr = g_bcm6856_rnr;
	char kbuf[96], cmd[16], dom[60];
	char *p;
	u32 i;

	if (!rnr || !rnr->rnr_workers)
		return -ENODEV;
	if (count >= sizeof(kbuf))
		return -E2BIG;

	strscpy(kbuf, buf, sizeof(kbuf));
	p = strim(kbuf);
	mutex_lock(&rnr->lock);
	if (!bcm6856_xrdp_rnr_is_powered(2) ||
	    rnr->cores[2].role != BCM6856_ROLE_L7_DPI || !rnr->cores[2].fw_loaded) {
		mutex_unlock(&rnr->lock);
		return -ENODEV;
	}
	if (!strcmp(p, "clear")) {
		u8 zero[64] = {};
		for (i = 0; i < 16U; i++) {
			u32 off = RNR_WMB_DPI_RULES_TBL + i * 64U;

			/* Clear valid word 0 FIRST, then payload */
			rnr_wmb_write_bytes(rnr, 2, off, zero, 4U);
			wmb();
			rnr_wmb_write_bytes(rnr, 2, off + 4U, zero + 4U, sizeof(zero) - 4U);
		}
		wmb();
		mutex_unlock(&rnr->lock);
		return count;
	}
	if (sscanf(p, "%15s %58s", cmd, dom) == 2 && !strcmp(cmd, "add")) {
		size_t n = strlen(dom);
		u8 entry[64] = {};
		u32 k;
		bool placed = false;

		for (k = 0; k < n; k++)
			if (dom[k] >= 'A' && dom[k] <= 'Z')
				dom[k] += ('a' - 'A');
		entry[0] = 1U;
		entry[1] = (u8)n;
		memcpy(&entry[4], dom, n);
		for (i = 0; i < 16U; i++) {
			u8 cur[64];
			u32 off = RNR_WMB_DPI_RULES_TBL + i * 64U;

			rnr_wmb_read_bytes(rnr, 2, off, cur, sizeof(cur));
			if (!cur[0]) {
				/* Publish payload (+4..63) FIRST, wmb(), word 0 (valid) LAST */
				rnr_wmb_write_bytes(rnr, 2, off + 4U,
						    entry + 4U, sizeof(entry) - 4U);
				wmb();
				rnr_wmb_write_bytes(rnr, 2, off, entry, 4U);
				wmb();
				placed = true;
				break;
			}
		}
		mutex_unlock(&rnr->lock);
		return placed ? count : -ENOSPC;
	}
	mutex_unlock(&rnr->lock);
	return -EINVAL;
}

static ssize_t fdb_table_show(struct kobject *kobj,
			      struct kobj_attribute *attr, char *buf)
{
	static const char * const port_names[7] = {
		"eth3", "eth2", "eth1", "port3", "port4", "eth0", "pon0"
	};
	struct bcm6856_rnr_dev *rnr = g_bcm6856_rnr;
	ssize_t len = 0;
	u32 i;

	if (!rnr || !rnr->rnr_workers)
		return sysfs_emit(buf, "active=0\n");

	mutex_lock(&rnr->lock);
	if (!bcm6856_xrdp_rnr_is_powered(4) ||
	    rnr->cores[4].role != BCM6856_ROLE_HASH_FDB || !rnr->cores[4].fw_loaded) {
		mutex_unlock(&rnr->lock);
		return sysfs_emit(buf, "active=0\n");
	}

	len += sysfs_emit_at(buf, len,
			     "active=1 pkts=%u lookups=%u hits=%u learned=%u moves=%u "
			     "spoof_alerts=%u spoof_lock=%u bcast=%u mcast=%u ucast=%u cam_used=%u\n",
			     rnr_wmb_read(rnr, 4, RNR_WMB_PKTS),
			     rnr_wmb_read(rnr, 4, RNR_WMB_OPS),
			     rnr_wmb_read(rnr, 4, RNR_WMB_STAT(0)),
			     rnr_wmb_read(rnr, 4, RNR_WMB_STAT(1)),
			     rnr_wmb_read(rnr, 4, RNR_WMB_STAT(2)),
			     rnr_wmb_read(rnr, 4, RNR_WMB_STAT(3)),
			     rnr->fdb_spoof_lock,
			     rnr_wmb_read(rnr, 4, RNR_WMB_STAT(4)),
			     rnr_wmb_read(rnr, 4, RNR_WMB_STAT(5)),
			     rnr_wmb_read(rnr, 4, RNR_WMB_STAT(7)),
			     rnr_wmb_read(rnr, 4, RNR_WMB_STAT(6)));

	for (i = 0; i < 48U && len < PAGE_SIZE - 160; i++) {
		u8 raw[16];
		u32 w0, hits;
		u8 port;
		u16 vid, moves;

		rnr_wmb_read_bytes(rnr, 4, RNR_WMB_FDB_MIRROR_TBL + i * 16U,
				   raw, sizeof(raw));
		w0 = get_unaligned_be32(raw + 0);
		if (!(w0 & BIT(31)))
			continue;
		port = (u8)((w0 >> 24) & 0x1fU);
		vid = (u16)((w0 >> 12) & 0xfffU);
		moves = (u16)(w0 & 0xfffU);
		hits = get_unaligned_be32(raw + 12);
		len += sysfs_emit_at(buf, len,
				     "fdb slot=%u mac=%02x:%02x:%02x:%02x:%02x:%02x vid=%u port=%u ifname=%s hits=%u moves=%u\n",
				     i, raw[4], raw[5], raw[6], raw[7], raw[8], raw[9],
				     vid, port, port < 7U ? port_names[port] : "unk",
				     hits, moves);
	}
	mutex_unlock(&rnr->lock);
	return len;
}

static ssize_t fdb_table_store(struct kobject *kobj, struct kobj_attribute *attr,
			       const char *buf, size_t count)
{
	struct bcm6856_rnr_dev *rnr = g_bcm6856_rnr;
	char kbuf[64];
	char *p;
	u32 val = 0;

	if (!rnr)
		return -ENODEV;
	if (count >= sizeof(kbuf))
		return -E2BIG;
	strscpy(kbuf, buf, sizeof(kbuf));
	p = strim(kbuf);
	mutex_lock(&rnr->lock);
	if (sscanf(p, "spoof_lock %u", &val) == 1) {
		rnr->fdb_spoof_lock = val ? 1U : 0U;
		if (rnr->rnr_workers && bcm6856_xrdp_rnr_is_powered(4) &&
		    rnr->cores[4].role == BCM6856_ROLE_HASH_FDB && rnr->cores[4].fw_loaded)
			rnr_wmb_write(rnr, 4, RNR_WMB_CFG0, rnr->fdb_spoof_lock);
		mutex_unlock(&rnr->lock);
		return count;
	}
	if (!strcmp(p, "flush") && rnr->cores[4].role == BCM6856_ROLE_HASH_FDB) {
		bcm6856_worker_set_role_locked(rnr, 4, BCM6856_ROLE_HASH_FDB);
		mutex_unlock(&rnr->lock);
		return count;
	}
	mutex_unlock(&rnr->lock);
	return -EINVAL;
}

static ssize_t dos_status_show(struct kobject *kobj,
			       struct kobj_attribute *attr, char *buf)
{
	struct bcm6856_rnr_dev *rnr = g_bcm6856_rnr;
	u8 alert[16];
	u32 acode, sip, dip, ports;
	ssize_t len;

	if (!rnr || !rnr->rnr_workers)
		return sysfs_emit(buf, "active=0\n");

	mutex_lock(&rnr->lock);
	if (!bcm6856_xrdp_rnr_is_powered(5) ||
	    rnr->cores[5].role != BCM6856_ROLE_DOS_SHIELD || !rnr->cores[5].fw_loaded) {
		mutex_unlock(&rnr->lock);
		return sysfs_emit(buf, "active=0\n");
	}

	rnr_wmb_read_bytes(rnr, 5, RNR_WMB_DOS_LAST_ALERT, alert, sizeof(alert));
	acode = get_unaligned_be32(alert + 0);
	sip = get_unaligned_be32(alert + 4);
	dip = get_unaligned_be32(alert + 8);
	ports = get_unaligned_be32(alert + 12);

	len = sysfs_emit(buf,
			 "active=1 pkts=%u checks=%u alerts=%u syn_seen=%u land_blat=%u "
			 "xmas_null=%u syn_fin_rst=%u bad_frag_ihl=%u icmp_pod=%u bogon_src=%u "
			 "scan_alerts=%u smurf_fraggle=%u ipv6_anom=%u "
			 "last_code=%u last_src=%u.%u.%u.%u last_dst=%u.%u.%u.%u last_sport=%u last_dport=%u\n",
			 rnr_wmb_read(rnr, 5, RNR_WMB_PKTS),
			 rnr_wmb_read(rnr, 5, RNR_WMB_OPS),
			 rnr_wmb_read(rnr, 5, RNR_WMB_FAULTS),
			 rnr_wmb_read(rnr, 5, RNR_WMB_STAT(0)),
			 rnr_wmb_read(rnr, 5, RNR_WMB_STAT(1)),
			 rnr_wmb_read(rnr, 5, RNR_WMB_STAT(2)),
			 rnr_wmb_read(rnr, 5, RNR_WMB_STAT(3)),
			 rnr_wmb_read(rnr, 5, RNR_WMB_STAT(4)),
			 rnr_wmb_read(rnr, 5, RNR_WMB_STAT(5)),
			 rnr_wmb_read(rnr, 5, RNR_WMB_STAT(6)),
			 rnr_wmb_read(rnr, 5, RNR_WMB_STAT(7)),
			 rnr_wmb_read(rnr, 5, RNR_WMB_STAT(8)),
			 rnr_wmb_read(rnr, 5, RNR_WMB_STAT(9)),
			 acode,
			 (sip >> 24) & 0xff, (sip >> 16) & 0xff,
			 (sip >> 8) & 0xff, sip & 0xff,
			 (dip >> 24) & 0xff, (dip >> 16) & 0xff,
			 (dip >> 8) & 0xff, dip & 0xff,
			 ports >> 16, ports & 0xffffU);
	mutex_unlock(&rnr->lock);
	return len;
}

static ssize_t m2u_status_show(struct kobject *kobj,
			       struct kobj_attribute *attr, char *buf)
{
	struct bcm6856_rnr_dev *rnr = g_bcm6856_rnr;
	u8 info[16];
	u32 grp, vni, proto, port, i, sub_cnt = 0;
	ssize_t len = 0;

	if (!rnr || !rnr->rnr_workers)
		return sysfs_emit(buf, "active=0\n");

	mutex_lock(&rnr->lock);
	if (!bcm6856_xrdp_rnr_is_powered(6) ||
	    rnr->cores[6].role != BCM6856_ROLE_M2U_TUNNEL || !rnr->cores[6].fw_loaded) {
		mutex_unlock(&rnr->lock);
		return sysfs_emit(buf, "active=0\n");
	}

	rnr_wmb_read_bytes(rnr, 6, RNR_WMB_M2U_LAST_INFO, info, sizeof(info));
	grp = get_unaligned_be32(info + 0);
	vni = get_unaligned_be32(info + 4);
	proto = get_unaligned_be32(info + 8);
	port = get_unaligned_be32(info + 12);

	for (i = 0; i < 16U; i++) {
		u32 w0 = rnr_wmb_read(rnr, 6, RNR_WMB_M2U_SUB_TBL + i * 16U);
		if (w0 & BIT(31))
			sub_cnt++;
	}

	len += sysfs_emit_at(buf, len,
			     "active=1 pkts=%u ops=%u mcast_v4=%u m2u_replicas=%u igmp=%u "
			     "vxlan=%u gre=%u mapt_6in4=%u mcast_v6=%u last_vni=%u bytes=%u "
			     "subs=%u last_grp=%u.%u.%u.%u last_proto=%u last_port=%u\n",
			     rnr_wmb_read(rnr, 6, RNR_WMB_PKTS),
			     rnr_wmb_read(rnr, 6, RNR_WMB_OPS),
			     rnr_wmb_read(rnr, 6, RNR_WMB_STAT(0)),
			     rnr_wmb_read(rnr, 6, RNR_WMB_STAT(1)),
			     rnr_wmb_read(rnr, 6, RNR_WMB_STAT(2)),
			     rnr_wmb_read(rnr, 6, RNR_WMB_STAT(3)),
			     rnr_wmb_read(rnr, 6, RNR_WMB_STAT(4)),
			     rnr_wmb_read(rnr, 6, RNR_WMB_STAT(5)),
			     rnr_wmb_read(rnr, 6, RNR_WMB_STAT(6)),
			     vni,
			     rnr_wmb_read(rnr, 6, RNR_WMB_STAT(8)),
			     sub_cnt,
			     (grp >> 24) & 0xff, (grp >> 16) & 0xff,
			     (grp >> 8) & 0xff, grp & 0xff,
			     proto, port);
	mutex_unlock(&rnr->lock);
	return len;
}

static ssize_t m2u_status_store(struct kobject *kobj, struct kobj_attribute *attr,
				const char *buf, size_t count)
{
	struct bcm6856_rnr_dev *rnr = g_bcm6856_rnr;
	char kbuf[96];
	char *p;
	u32 port, a, b, c, d, m[6], i;

	if (!rnr || !rnr->rnr_workers)
		return -ENODEV;
	if (count >= sizeof(kbuf))
		return -E2BIG;

	strscpy(kbuf, buf, sizeof(kbuf));
	p = strim(kbuf);
	mutex_lock(&rnr->lock);
	if (!bcm6856_xrdp_rnr_is_powered(6) ||
	    rnr->cores[6].role != BCM6856_ROLE_M2U_TUNNEL || !rnr->cores[6].fw_loaded) {
		mutex_unlock(&rnr->lock);
		return -ENODEV;
	}
	if (!strcmp(p, "clear")) {
		u8 zero[16] = {};
		for (i = 0; i < 16U; i++) {
			u32 off = RNR_WMB_M2U_SUB_TBL + i * 16U;

			/* Clear valid word 0 FIRST, then payload */
			rnr_wmb_write_bytes(rnr, 6, off, zero, 4U);
			wmb();
			rnr_wmb_write_bytes(rnr, 6, off + 4U, zero + 4U, sizeof(zero) - 4U);
		}
		wmb();
		mutex_unlock(&rnr->lock);
		return count;
	}
	if (sscanf(p, "add %u %u.%u.%u.%u %x:%x:%x:%x:%x:%x",
		   &port, &a, &b, &c, &d, &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) == 11 &&
	    port < 7U && a <= 255U && b <= 255U && c <= 255U && d <= 255U &&
	    m[0] <= 0xffU && m[1] <= 0xffU && m[2] <= 0xffU &&
	    m[3] <= 0xffU && m[4] <= 0xffU && m[5] <= 0xffU) {
		u8 entry[16] = {};
		u32 ip = (a << 24) | (b << 16) | (c << 8) | d;
		bool placed = false;

		put_unaligned_be32(BIT(31) | (port << 24), entry + 0);
		put_unaligned_be32(ip, entry + 4);
		for (i = 0; i < 6U; i++)
			entry[8 + i] = (u8)m[i];
		for (i = 0; i < 16U; i++) {
			u32 off = RNR_WMB_M2U_SUB_TBL + i * 16U;

			if (!(rnr_wmb_read(rnr, 6, off) & BIT(31))) {
				/* Publish payload (+4..15) FIRST, wmb(), word 0 (valid) LAST */
				rnr_wmb_write_bytes(rnr, 6, off + 4U,
						    entry + 4U, sizeof(entry) - 4U);
				wmb();
				rnr_wmb_write_bytes(rnr, 6, off, entry, 4U);
				wmb();
				placed = true;
				break;
			}
		}
		mutex_unlock(&rnr->lock);
		return placed ? count : -ENOSPC;
	}
	mutex_unlock(&rnr->lock);
	return -EINVAL;
}

static ssize_t bench_result_show(struct kobject *kobj,
				 struct kobj_attribute *attr, char *buf)
{
	struct bcm6856_rnr_dev *rnr = g_bcm6856_rnr;
	struct bcm6856_bench_result b;

	if (!rnr)
		return -ENODEV;

	mutex_lock(&rnr->lock);
	b = rnr->bench;
	mutex_unlock(&rnr->lock);

	if (!b.valid)
		return sysfs_emit(buf, "valid=0\n");

	return sysfs_emit(buf,
			  "valid=1 pass=%u core=%u alu_ops=%u alu_us=%u alu_mips=%u alu_csum=0x%08x "
			  "natc_lookups=%u natc_v4_hits=%u natc_v6_hits=%u natc_us=%u natc_ns=%u "
			  "natc_kpps_1c=%u faults=%u ts_ms=%llu\n",
			  b.pass ? 1U : 0U, b.core, b.alu_ops, b.alu_us,
			  b.alu_us ? (b.alu_ops / b.alu_us) : 0U, b.alu_csum,
			  b.natc_pairs * 2U, b.natc_v4_hits, b.natc_v6_hits,
			  b.natc_us, b.natc_ns_per_lkp,
			  b.natc_us ? ((b.natc_pairs * 2000U) / b.natc_us) : 0U,
			  b.faults, b.timestamp_ms);
}

static ssize_t qos_policer_show(struct kobject *kobj,
				struct kobj_attribute *attr, char *buf)
{
	static const char * const port_names[CNPL_PL_NUM_PORTS] = {
		"eth3", "eth2", "eth1", "port3", "port4", "eth0", "pon0"
	};
	struct bcm6856_rnr_dev *rnr = g_bcm6856_rnr;
	u64 port_g[CNPL_PL_NUM_PORTS], port_y[CNPL_PL_NUM_PORTS], port_r[CNPL_PL_NUM_PORTS];
	u64 tot_g = 0, tot_y = 0, tot_r = 0;
	u32 active = 0, per_up = 0, pl_err = 0, i;
	bool c1_live;
	ssize_t len = 0;

	if (!rnr || !rnr->cnpl_ready)
		return sysfs_emit(buf, "ready=0\n");

	mutex_lock(&rnr->lock);
	per_up = readl(rnr->cnpl + CNPL_PER_UP);
	pl_err = readl(rnr->cnpl + CNPL_PM_PL_UP_ERR);
	c1_live = (rnr->rnr_workers && bcm6856_xrdp_rnr_is_powered(1) &&
		   rnr->cores[1].role == BCM6856_ROLE_TX_QOS && rnr->cores[1].fw_loaded);
	for (i = 0; i < CNPL_PL_NUM_PORTS; i++) {
		if (rnr->policers[i].enabled)
			active++;
		port_g[i] = rnr->policers[i].green_pkts;
		port_y[i] = rnr->policers[i].yellow_pkts;
		port_r[i] = rnr->policers[i].red_pkts;
		/* Include per-port hardware CNPL trTCM counts executed inside Runner Core 1 (Phase 1 + Phase 2) */
		if (c1_live) {
			port_g[i] += rnr_wmb_read(rnr, 1, RNR_WMB_CNPL_PORT_G(i));
			port_y[i] += rnr_wmb_read(rnr, 1, RNR_WMB_CNPL_PORT_Y(i));
			port_r[i] += rnr_wmb_read(rnr, 1, RNR_WMB_CNPL_PORT_R(i));
		}
		tot_g += port_g[i];
		tot_y += port_y[i];
		tot_r += port_r[i];
	}

	len += sysfs_emit_at(buf, len,
			     "ready=1 mode=trTCM total_policers=96 active=%u mask=0x%02x "
			     "per_up_en=%u per_up_n=%u period_us=3998 pl_up_err=%u "
			     "green=%llu yellow=%llu red=%llu\n",
			     active, rnr->cnpl_policer_mask,
			     !!(per_up & CNPL_PER_UP_EN), per_up & 0xffU, pl_err,
			     tot_g, tot_y, tot_r);

	for (i = 0; i < CNPL_PL_NUM_PORTS; i++) {
		struct bcm6856_port_policer *p = &rnr->policers[i];
		u32 bk_off = CNPL_PL_BK_BA * 8U + (CNPL_PL_PORT_BASE + i) * 8U;
		s32 bk_c = (s32)readl(rnr->cnpl + bk_off);
		s32 bk_p = (s32)readl(rnr->cnpl + bk_off + 4U);

		len += sysfs_emit_at(buf, len,
				     "port%u ifname=%s en=%u cir_kbps=%u pir_kbps=%u burst_kb=%u "
				     "bk_c=%d bk_p=%d cbs_bits=%u pbs_bits=%u "
				     "green=%llu yellow=%llu red=%llu\n",
				     i, port_names[i], p->enabled ? 1U : 0U,
				     p->cir_kbps, p->pir_kbps, p->burst_kb,
				     bk_c, bk_p, p->cbs_bits, p->pbs_bits,
				     port_g[i], port_y[i], port_r[i]);
	}
	mutex_unlock(&rnr->lock);
	return len;
}

static ssize_t qos_policer_store(struct kobject *kobj, struct kobj_attribute *attr,
				 const char *buf, size_t count)
{
	struct bcm6856_rnr_dev *rnr = g_bcm6856_rnr;
	char kbuf[96];
	char *p;
	u32 port = 0, cir = 0, pir = 0, burst = 0;
	int n, ret;

	if (!rnr)
		return -ENODEV;
	if (count >= sizeof(kbuf))
		return -E2BIG;

	strscpy(kbuf, buf, sizeof(kbuf));
	p = strim(kbuf);
	if (!strcmp(p, "clear") || !strcmp(p, "reset")) {
		u32 i;
		mutex_lock(&rnr->lock);
		for (i = 0; i < CNPL_PL_NUM_PORTS; i++)
			bcm6856_cnpl_set_port_policer_locked(rnr, i, 0, 0, 0);
		mutex_unlock(&rnr->lock);
		return count;
	}

	n = sscanf(p, "%u %u %u %u", &port, &cir, &pir, &burst);
	if (n < 2)
		return -EINVAL;

	mutex_lock(&rnr->lock);
	ret = bcm6856_cnpl_set_port_policer_locked(rnr, port, cir,
						   n >= 3 ? pir : 0U,
						   n >= 4 ? burst : 0U);
	mutex_unlock(&rnr->lock);
	return ret ? ret : count;
}

static ssize_t hash_status_sysfs_show(struct kobject *kobj,
				      struct kobj_attribute *attr, char *buf)
{
	struct bcm6856_rnr_dev *rnr = g_bcm6856_rnr;
	u32 cam_used = 0;
	u64 verify_hits = 0, verify_miss = 0;

	if (!rnr || !rnr->hash_ready)
		return sysfs_emit(buf, "ready=0\n");

	mutex_lock(&rnr->lock);
	if (rnr->rnr_workers && bcm6856_xrdp_rnr_is_powered(4) &&
	    rnr->cores[4].role == BCM6856_ROLE_HASH_FDB && rnr->cores[4].fw_loaded) {
		cam_used = rnr_wmb_read(rnr, 4, RNR_WMB_STAT(6));
		verify_hits = rnr_wmb_read(rnr, 4, RNR_WMB_STAT(0));
		verify_miss = rnr_wmb_read(rnr, 4, RNR_WMB_STAT(1));
	}
	mutex_unlock(&rnr->lock);

	return sysfs_emit(buf,
			  "ready=1 ram_cap=%u cam_cap=%u total_cap=%u cam_used=%u "
			  "verify_hits=%llu verify_miss=%llu "
			  "pm_hits=%u pm_srchs=%u pm_miss=%u "
			  "hit_1st=%u hit_2nd=%u hit_3rd=%u hit_4th=%u "
			  "mult_hit_err=%u pwr_sav=%u\n",
			  HASH_RAM_ENTRIES, HASH_CAM_ENTRIES, HASH_TOTAL_ENTRIES,
			  cam_used, verify_hits, verify_miss,
			  readl(rnr->hash + HASH_PM_HITS),
			  readl(rnr->hash + HASH_PM_SRCHS),
			  readl(rnr->hash + HASH_PM_MISS),
			  readl(rnr->hash + HASH_PM_HIT_1ST),
			  readl(rnr->hash + HASH_PM_HIT_2ND),
			  readl(rnr->hash + HASH_PM_HIT_3RD),
			  readl(rnr->hash + HASH_PM_HIT_4TH),
			  readl(rnr->hash + HASH_MULT_HIT_ERR) & 0xffU,
			  readl(rnr->hash + HASH_PWR_SAV_EN) & 1U);
}

/* -------------------------------------------------------------------------
 * Hardware TCAM (0x82e00000) — 512 x 256-bit Ternary Ingress Classifier
 * Silicon-proven BCM68560_B1 protocol:
 *   - Bank enable: +0x4000 = 0xff (8 banks), global_mask[0..7] = 0xffffffff
 *   - Ternary planes: key1 = mask & ~key (addr=(idx<<1)|1, written FIRST),
 *                     key0 = mask & key  (addr=(idx<<1)|0, VLID_IN=1, SECOND)
 *   - Key byte order: KEY_IN[7 - i] = be32(key[4*i .. 4*i+3])
 *   - 16B Context RAM: +0x0000 + (idx*4 + i)*4 = ctx[3 - i] (Runner reads ctx[0..3] BE)
 *   - Runner 0x44 (tcam_lkp.sync) returns 16B ctx + status word (bit31=HIT, [30:21]=slot)
 * ------------------------------------------------------------------------- */

static bool bcm6856_tcam_wait_done_locked(struct bcm6856_rnr_dev *rnr)
{
	int i;

	for (i = 0; i < 1000; i++) {
		if (readl(rnr->tcam + TCAM_INDIRECT_OP_DONE) & 1U)
			return true;
		udelay(1);
	}
	return false;
}

static void bcm6856_tcam_write_key_in_locked(struct bcm6856_rnr_dev *rnr,
					     const u8 k[32])
{
	int i;

	for (i = 0; i < 8; i++) {
		u32 w = ((u32)k[i * 4 + 0] << 24) |
			((u32)k[i * 4 + 1] << 16) |
			((u32)k[i * 4 + 2] << 8)  |
			((u32)k[i * 4 + 3]);
		writel(w, rnr->tcam + TCAM_INDIRECT_KEY_IN(7 - i));
	}
}

static void bcm6856_tcam_hw_invalidate_locked(struct bcm6856_rnr_dev *rnr,
					      u16 slot)
{
	int i;

	writel(((u32)slot << 1) | 0U, rnr->tcam + TCAM_INDIRECT_ADDR);
	writel(0U, rnr->tcam + TCAM_INDIRECT_VLID_IN);
	writel(TCAM_OP_WRITE, rnr->tcam + TCAM_INDIRECT_OP);
	bcm6856_tcam_wait_done_locked(rnr);

	writel(0U, rnr->tcam + TCAM_DEBUG_BUS_SEL);
	for (i = 0; i < 4; i++)
		writel(0U, rnr->tcam + TCAM_CONTEXT_RAM((u32)slot * 4U + i));
}

static void bcm6856_tcam_hw_write_locked(struct bcm6856_rnr_dev *rnr,
					 u16 slot, const u8 key[32],
					 const u8 mask[32], const u32 ctx[4])
{
	u8 k0[32], k1[32];
	int i;

	/* Atomic update: invalidate first -> write 16B ctx -> key1 -> key0+valid */
	writel(((u32)slot << 1) | 0U, rnr->tcam + TCAM_INDIRECT_ADDR);
	writel(0U, rnr->tcam + TCAM_INDIRECT_VLID_IN);
	writel(TCAM_OP_WRITE, rnr->tcam + TCAM_INDIRECT_OP);
	bcm6856_tcam_wait_done_locked(rnr);

	writel(0U, rnr->tcam + TCAM_DEBUG_BUS_SEL);
	for (i = 0; i < 4; i++)
		writel(ctx[3 - i], rnr->tcam + TCAM_CONTEXT_RAM((u32)slot * 4U + i));

	for (i = 0; i < 32; i++) {
		k0[i] = mask[i] & key[i];
		k1[i] = mask[i] & (u8)(~key[i]);
	}

	bcm6856_tcam_write_key_in_locked(rnr, k1);
	writel(((u32)slot << 1) | 1U, rnr->tcam + TCAM_INDIRECT_ADDR);
	writel(TCAM_OP_WRITE, rnr->tcam + TCAM_INDIRECT_OP);
	bcm6856_tcam_wait_done_locked(rnr);

	bcm6856_tcam_write_key_in_locked(rnr, k0);
	writel(((u32)slot << 1) | 0U, rnr->tcam + TCAM_INDIRECT_ADDR);
	writel(1U, rnr->tcam + TCAM_INDIRECT_VLID_IN);
	writel(TCAM_OP_WRITE, rnr->tcam + TCAM_INDIRECT_OP);
	bcm6856_tcam_wait_done_locked(rnr);
}

static void bcm6856_tcam_hw_read_ctx_locked(struct bcm6856_rnr_dev *rnr,
					    u16 slot, u32 ctx_out[4])
{
	int i;

	writel(0U, rnr->tcam + TCAM_DEBUG_BUS_SEL);
	for (i = 0; i < 4; i++)
		ctx_out[3 - i] = readl(rnr->tcam + TCAM_CONTEXT_RAM((u32)slot * 4U + i));
}

static bool bcm6856_tcam_hw_compare_locked(struct bcm6856_rnr_dev *rnr,
					   const u8 key[32], u16 *idx_out)
{
	u32 rslt;

	bcm6856_tcam_write_key_in_locked(rnr, key);
	writel(TCAM_OP_COMPARE, rnr->tcam + TCAM_INDIRECT_OP);
	bcm6856_tcam_wait_done_locked(rnr);
	rslt = readl(rnr->tcam + TCAM_INDIRECT_RSLT);
	if (idx_out)
		*idx_out = (u16)((rslt & TCAM_RSLT_IDX_MASK) >> TCAM_RSLT_IDX_SHIFT);
	return !!(rslt & TCAM_RSLT_MATCH);
}

static void bcm6856_tcam_init(struct bcm6856_rnr_dev *rnr)
{
	unsigned long flags;
	u32 i;

	if (!rnr->tcam)
		return;

	spin_lock_irqsave(&rnr->tcam_lock, flags);
	writel(0xffU, rnr->tcam + TCAM_BANK_EN);
	for (i = 0; i < 8U; i++)
		writel(0xffffffffU, rnr->tcam + TCAM_GLOBAL_MASK(i));
	writel(TCAM_OP_INVALIDATE_ALL, rnr->tcam + TCAM_INDIRECT_OP);
	bcm6856_tcam_wait_done_locked(rnr);
	writel(0U, rnr->tcam + TCAM_DEBUG_BUS_SEL);
	for (i = 0; i < TCAM_HW_CAPACITY * 4U; i++)
		writel_relaxed(0U, rnr->tcam + TCAM_CONTEXT_RAM(i));
	wmb();
	/* Hardware TCAM_SRCH_* / TCAM_HIT_* registers are clear-on-read (COR): drain on init */
	(void)readl(rnr->tcam + TCAM_SRCH_256_CNT);
	(void)readl(rnr->tcam + TCAM_HIT_256_CNT);
	(void)readl(rnr->tcam + TCAM_SRCH_512_CNT);
	(void)readl(rnr->tcam + TCAM_HIT_512_CNT);
	rnr->tcam_srch256_acc = 0ULL;
	rnr->tcam_hit256_acc = 0ULL;
	rnr->tcam_srch512_acc = 0ULL;
	rnr->tcam_hit512_acc = 0ULL;
	memset(rnr->tcam_rules, 0, sizeof(rnr->tcam_rules));
	rnr->tcam_active_rules = 0U;
	rnr->tcam_master_en = true;
	rnr->tcam_ready = true;
	spin_unlock_irqrestore(&rnr->tcam_lock, flags);

	bcm6856_xrdp_set_tcam_enabled(false);
	bcm6856_xrdp_clear_tcam_rule_hits(0, true);
}

/*
 * BCM68560_B1 TCAM hardware performance counters (+0x4220..+0x422c) are
 * clear-on-read (COR). Accumulate every hardware read into 64-bit software
 * totals under tcam_lock so concurrent sysfs/debugfs/UI polls never steal
 * counts from each other or reset totals back to zero.
 */
static void bcm6856_tcam_sample_counters(struct bcm6856_rnr_dev *rnr,
					 u64 *s256, u64 *h256,
					 u64 *s512, u64 *h512)
{
	unsigned long flags;

	spin_lock_irqsave(&rnr->tcam_lock, flags);
	rnr->tcam_srch256_acc += readl(rnr->tcam + TCAM_SRCH_256_CNT);
	rnr->tcam_hit256_acc  += readl(rnr->tcam + TCAM_HIT_256_CNT);
	rnr->tcam_srch512_acc += readl(rnr->tcam + TCAM_SRCH_512_CNT);
	rnr->tcam_hit512_acc  += readl(rnr->tcam + TCAM_HIT_512_CNT);
	if (s256)
		*s256 = rnr->tcam_srch256_acc;
	if (h256)
		*h256 = rnr->tcam_hit256_acc;
	if (s512)
		*s512 = rnr->tcam_srch512_acc;
	if (h512)
		*h512 = rnr->tcam_hit512_acc;
	spin_unlock_irqrestore(&rnr->tcam_lock, flags);
}

static void bcm6856_tcam_reset_counters(struct bcm6856_rnr_dev *rnr)
{
	unsigned long flags;

	spin_lock_irqsave(&rnr->tcam_lock, flags);
	(void)readl(rnr->tcam + TCAM_SRCH_256_CNT);
	(void)readl(rnr->tcam + TCAM_HIT_256_CNT);
	(void)readl(rnr->tcam + TCAM_SRCH_512_CNT);
	(void)readl(rnr->tcam + TCAM_HIT_512_CNT);
	rnr->tcam_srch256_acc = 0ULL;
	rnr->tcam_hit256_acc = 0ULL;
	rnr->tcam_srch512_acc = 0ULL;
	rnr->tcam_hit512_acc = 0ULL;
	spin_unlock_irqrestore(&rnr->tcam_lock, flags);
}

static void bcm6856_tcam_sync_core0_locked(struct bcm6856_rnr_dev *rnr)
{
	u32 i, active = 0;

	for (i = 0; i < TCAM_USER_SLOTS; i++) {
		if (rnr->tcam_rules[i].valid && rnr->tcam_rules[i].enabled)
			active++;
	}
	rnr->tcam_active_rules = active;
	bcm6856_xrdp_set_tcam_enabled(rnr->tcam_ready && rnr->tcam_master_en && active > 0U);
}

static void bcm6856_tcam_encode_rule(struct bcm6856_tcam_rule *r)
{
	memset(r->key, 0, sizeof(r->key));
	memset(r->mask, 0, sizeof(r->mask));
	memset(r->ctx, 0, sizeof(r->ctx));

	if (r->has_port) {
		r->key[0] = r->src_port;
		r->mask[0] = 0xffU;
	}
	if (r->has_proto) {
		r->key[1] = r->ip_proto;
		r->mask[1] = 0xffU;
	}
	if (r->has_dscp) {
		r->key[2] = r->dscp & 0x3fU;
		r->mask[2] = 0x3fU;
	}
	if (r->has_vlan) {
		r->key[3] |= BIT(0);
		r->mask[3] |= BIT(0);
		put_unaligned_be16(r->vlan_id & 0x0fffU, &r->key[4]);
		put_unaligned_be16(0x0fffU, &r->mask[4]);
	}
	if (r->has_ethertype) {
		put_unaligned_be16(r->ethertype, &r->key[6]);
		put_unaligned_be16(0xffffU, &r->mask[6]);
	}
	if (r->has_src_ip) {
		u32 m4 = r->src_prefix ? (~0U << (32U - r->src_prefix)) : 0U;

		/* Ensure IPv4 match only (flags.bit3 = is_ipv4) */
		r->key[3] |= BIT(3);
		r->mask[3] |= BIT(3);
		put_unaligned_be32(r->saddr4 & m4, &r->key[8]);
		put_unaligned_be32(m4, &r->mask[8]);
	}
	if (r->has_dst_ip) {
		u32 m4 = r->dst_prefix ? (~0U << (32U - r->dst_prefix)) : 0U;

		r->key[3] |= BIT(3);
		r->mask[3] |= BIT(3);
		put_unaligned_be32(r->daddr4 & m4, &r->key[12]);
		put_unaligned_be32(m4, &r->mask[12]);
	}
	if (r->has_sport) {
		r->key[3] |= BIT(4);
		r->mask[3] |= BIT(4);
		put_unaligned_be16(r->sport & r->sport_mask, &r->key[16]);
		put_unaligned_be16(r->sport_mask, &r->mask[16]);
	}
	if (r->has_dport) {
		r->key[3] |= BIT(4);
		r->mask[3] |= BIT(4);
		put_unaligned_be16(r->dport & r->dport_mask, &r->key[18]);
		put_unaligned_be16(r->dport_mask, &r->mask[18]);
	}
	if (r->has_smac) {
		int i;

		for (i = 0; i < ETH_ALEN; i++) {
			r->key[20 + i] = r->smac[i] & r->smac_mask[i];
			r->mask[20 + i] = r->smac_mask[i];
		}
	}
	if (r->has_dmac) {
		int i;

		for (i = 0; i < ETH_ALEN; i++) {
			r->key[26 + i] = r->dmac[i] & r->dmac_mask[i];
			r->mask[26 + i] = r->dmac_mask[i];
		}
	}

	{
		bool qos_valid = (r->action == BCM6856_TCAM_ACT_QOS_CLASSIFY) || r->has_qos_q;

		r->ctx[0] = ((u32)r->action << 24) |
			    (qos_valid ? BIT(19) : 0U) |
			    ((u32)(r->qos_q & 7U) << 16) |
			    (r->dscp_remark_en ? (BIT(15) | ((u32)(r->dscp_remark_val & 0x3fU) << 8)) : 0U);
	}
}

static const char *bcm6856_tcam_action_str(u8 act)
{
	switch (act) {
	case BCM6856_TCAM_ACT_HW_DROP:		return "hw_drop";
	case BCM6856_TCAM_ACT_PROXY_BYPASS:	return "proxy_bypass";
	case BCM6856_TCAM_ACT_DIRECT_FASTPATH:	return "direct_fastpath";
	case BCM6856_TCAM_ACT_QOS_CLASSIFY:	return "qos_classify";
	default:				return "none";
	}
}

static int bcm6856_tcam_parse_action(const char *s, u8 *out)
{
	if (!strcmp(s, "hw_drop") || !strcmp(s, "drop") || !strcmp(s, "1"))
		*out = BCM6856_TCAM_ACT_HW_DROP;
	else if (!strcmp(s, "proxy_bypass") || !strcmp(s, "bypass") || !strcmp(s, "2"))
		*out = BCM6856_TCAM_ACT_PROXY_BYPASS;
	else if (!strcmp(s, "direct_fastpath") || !strcmp(s, "direct") || !strcmp(s, "3"))
		*out = BCM6856_TCAM_ACT_DIRECT_FASTPATH;
	else if (!strcmp(s, "qos_classify") || !strcmp(s, "qos") || !strcmp(s, "4"))
		*out = BCM6856_TCAM_ACT_QOS_CLASSIFY;
	else
		return -EINVAL;
	return 0;
}

static int bcm6856_tcam_parse_cidr(const char *s, u32 *ip_out, u8 *pfx_out)
{
	char tmp[32];
	char *slash;
	u8 ipb[4];
	u32 pfx = 32U;

	strscpy(tmp, s, sizeof(tmp));
	slash = strchr(tmp, '/');
	if (slash) {
		*slash++ = '\0';
		if (kstrtou32(slash, 10, &pfx) || pfx > 32U)
			return -EINVAL;
	}
	if (!in4_pton(tmp, -1, ipb, -1, NULL))
		return -EINVAL;
	*ip_out = ((u32)ipb[0] << 24) | ((u32)ipb[1] << 16) |
		  ((u32)ipb[2] << 8)  | (u32)ipb[3];
	*pfx_out = (u8)pfx;
	return 0;
}

static int bcm6856_tcam_parse_port_mask(const char *s, u16 *port_out, u16 *mask_out)
{
	char tmp[32];
	char *slash;
	u32 p = 0, m = 0xffffU;

	strscpy(tmp, s, sizeof(tmp));
	slash = strchr(tmp, '/');
	if (slash) {
		*slash++ = '\0';
		if (kstrtou32(slash, 0, &m) || m > 0xffffU)
			return -EINVAL;
	}
	if (kstrtou32(tmp, 0, &p) || p > 0xffffU)
		return -EINVAL;
	*port_out = (u16)p;
	*mask_out = (u16)m;
	return 0;
}

static int bcm6856_tcam_parse_mac_mask(const char *s, u8 mac[ETH_ALEN], u8 mask[ETH_ALEN])
{
	char tmp[48];
	char *slash;

	strscpy(tmp, s, sizeof(tmp));
	slash = strchr(tmp, '/');
	if (slash) {
		*slash++ = '\0';
		if (!mac_pton(slash, mask))
			return -EINVAL;
	} else {
		memset(mask, 0xff, ETH_ALEN);
	}
	if (!mac_pton(tmp, mac))
		return -EINVAL;
	return 0;
}

static void bcm6856_tcam_format_rule_line(char *dst, size_t sz,
					  const struct bcm6856_tcam_rule *r,
					  u32 hits)
{
	char s_port[12] = "any", s_vlan[12] = "any", s_et[12] = "any";
	char s_proto[12] = "any", s_dscp[12] = "any";
	char s_src[24] = "any", s_dst[24] = "any";
	char s_sp[20] = "any", s_dp[20] = "any";
	char s_smac[40] = "any", s_dmac[40] = "any";

	if (r->has_port)
		snprintf(s_port, sizeof(s_port), "%u", r->src_port);
	if (r->has_vlan)
		snprintf(s_vlan, sizeof(s_vlan), "%u", r->vlan_id);
	if (r->has_ethertype)
		snprintf(s_et, sizeof(s_et), "0x%04x", r->ethertype);
	if (r->has_proto)
		snprintf(s_proto, sizeof(s_proto), "%u", r->ip_proto);
	if (r->has_dscp)
		snprintf(s_dscp, sizeof(s_dscp), "%u", r->dscp);
	if (r->has_src_ip)
		snprintf(s_src, sizeof(s_src), "%u.%u.%u.%u/%u",
			 (r->saddr4 >> 24) & 0xff, (r->saddr4 >> 16) & 0xff,
			 (r->saddr4 >> 8) & 0xff, r->saddr4 & 0xff, r->src_prefix);
	if (r->has_dst_ip)
		snprintf(s_dst, sizeof(s_dst), "%u.%u.%u.%u/%u",
			 (r->daddr4 >> 24) & 0xff, (r->daddr4 >> 16) & 0xff,
			 (r->daddr4 >> 8) & 0xff, r->daddr4 & 0xff, r->dst_prefix);
	if (r->has_sport) {
		if (r->sport_mask == 0xffffU)
			snprintf(s_sp, sizeof(s_sp), "%u", r->sport);
		else
			snprintf(s_sp, sizeof(s_sp), "%u/0x%04x", r->sport, r->sport_mask);
	}
	if (r->has_dport) {
		if (r->dport_mask == 0xffffU)
			snprintf(s_dp, sizeof(s_dp), "%u", r->dport);
		else
			snprintf(s_dp, sizeof(s_dp), "%u/0x%04x", r->dport, r->dport_mask);
	}
	if (r->has_smac) {
		if (!memchr_inv(r->smac_mask, 0xff, ETH_ALEN))
			snprintf(s_smac, sizeof(s_smac), "%pM", r->smac);
		else
			snprintf(s_smac, sizeof(s_smac), "%pM/%pM", r->smac, r->smac_mask);
	}
	if (r->has_dmac) {
		if (!memchr_inv(r->dmac_mask, 0xff, ETH_ALEN))
			snprintf(s_dmac, sizeof(s_dmac), "%pM", r->dmac);
		else
			snprintf(s_dmac, sizeof(s_dmac), "%pM/%pM", r->dmac, r->dmac_mask);
	}

	snprintf(dst, sz,
		 "rule slot=%u en=%u action=%s q=%u q_en=%u dscp_rmk=%d hits=%u "
		 "port=%s vlan=%s et=%s proto=%s dscp=%s src=%s dst=%s "
		 "sport=%s dport=%s smac=%s dmac=%s name=%s\n",
		 r->slot, r->enabled ? 1U : 0U,
		 bcm6856_tcam_action_str(r->action), r->qos_q,
		 (r->action == BCM6856_TCAM_ACT_QOS_CLASSIFY || r->has_qos_q) ? 1U : 0U,
		 r->dscp_remark_en ? (int)r->dscp_remark_val : -1,
		 hits, s_port, s_vlan, s_et, s_proto, s_dscp, s_src, s_dst,
		 s_sp, s_dp, s_smac, s_dmac,
		 r->name[0] ? r->name : "-");
}

static ssize_t tcam_rules_show(struct kobject *kobj,
			       struct kobj_attribute *attr, char *buf)
{
	struct bcm6856_rnr_dev *rnr = g_bcm6856_rnr;
	u64 s256 = 0, h256 = 0, s512 = 0, h512 = 0;
	u32 fp_hits = 0, fp_drop = 0, fp_bypass = 0, fp_direct = 0, fp_qos = 0;
	ssize_t len = 0;
	u32 i;

	if (!rnr || !rnr->tcam || !rnr->tcam_ready)
		return sysfs_emit(buf, "ready=0\n");

	mutex_lock(&rnr->lock);
	bcm6856_tcam_sample_counters(rnr, &s256, &h256, &s512, &h512);
	bcm6856_xrdp_get_tcam_stats(&fp_hits, &fp_drop, &fp_bypass,
				    &fp_direct, &fp_qos);
	len += sysfs_emit_at(buf, len,
			     "ready=1 enabled=%u active=%u capacity=%u user_slots=%u "
			     "bank_en=0x%02x srch256=%llu hit256=%llu srch512=%llu hit512=%llu "
			     "fp_hits=%u fp_drop=%u fp_bypass=%u fp_direct=%u fp_qos=%u\n",
			     rnr->tcam_master_en ? 1U : 0U,
			     rnr->tcam_active_rules,
			     TCAM_HW_CAPACITY, TCAM_USER_SLOTS,
			     readl(rnr->tcam + TCAM_BANK_EN) & 0xffU,
			     s256, h256, s512, h512,
			     fp_hits, fp_drop, fp_bypass, fp_direct, fp_qos);

	for (i = 0; i < TCAM_USER_SLOTS && len < PAGE_SIZE - 336; i++) {
		char line[320];

		if (!rnr->tcam_rules[i].valid)
			continue;
		bcm6856_tcam_format_rule_line(line, sizeof(line),
					      &rnr->tcam_rules[i],
					      bcm6856_xrdp_get_tcam_rule_hits((u16)i));
		len += sysfs_emit_at(buf, len, "%s", line);
	}
	mutex_unlock(&rnr->lock);
	return len;
}

static ssize_t tcam_rules_store(struct kobject *kobj,
				struct kobj_attribute *attr,
				const char *buf, size_t count)
{
	struct bcm6856_rnr_dev *rnr = g_bcm6856_rnr;
	char kbuf[384];
	char *p, *tok;
	unsigned long flags;
	int ret = 0;

	if (!rnr || !rnr->tcam || !rnr->tcam_ready)
		return -ENODEV;
	if (count >= sizeof(kbuf))
		return -E2BIG;

	strscpy(kbuf, buf, sizeof(kbuf));
	p = strim(kbuf);
	if (!*p)
		return count;

	tok = strsep(&p, " \t");
	mutex_lock(&rnr->lock);

	if (!strcmp(tok, "enable")) {
		u32 en = 1;

		if (!p || kstrtou32(strim(p), 0, &en)) {
			ret = -EINVAL;
		} else {
			rnr->tcam_master_en = !!en;
			bcm6856_tcam_sync_core0_locked(rnr);
		}
	} else if (!strcmp(tok, "flush") || !strcmp(tok, "clear")) {
		u32 i;

		spin_lock_irqsave(&rnr->tcam_lock, flags);
		writel(TCAM_OP_INVALIDATE_ALL, rnr->tcam + TCAM_INDIRECT_OP);
		bcm6856_tcam_wait_done_locked(rnr);
		writel(0U, rnr->tcam + TCAM_DEBUG_BUS_SEL);
		for (i = 0; i < TCAM_USER_SLOTS * 4U; i++)
			writel_relaxed(0U, rnr->tcam + TCAM_CONTEXT_RAM(i));
		wmb();
		memset(rnr->tcam_rules, 0, sizeof(rnr->tcam_rules));
		spin_unlock_irqrestore(&rnr->tcam_lock, flags);
		bcm6856_tcam_reset_counters(rnr);
		bcm6856_xrdp_clear_tcam_rule_hits(0, true);
		bcm6856_tcam_sync_core0_locked(rnr);
	} else if (!strcmp(tok, "clear_hits")) {
		bcm6856_tcam_reset_counters(rnr);
		bcm6856_xrdp_clear_tcam_rule_hits(0, true);
	} else if (!strcmp(tok, "del")) {
		u32 slot = 0;

		if (!p || kstrtou32(strim(p), 0, &slot) || slot >= TCAM_USER_SLOTS) {
			ret = -EINVAL;
		} else {
			spin_lock_irqsave(&rnr->tcam_lock, flags);
			bcm6856_tcam_hw_invalidate_locked(rnr, (u16)slot);
			memset(&rnr->tcam_rules[slot], 0, sizeof(rnr->tcam_rules[slot]));
			spin_unlock_irqrestore(&rnr->tcam_lock, flags);
			bcm6856_xrdp_clear_tcam_rule_hits((u16)slot, false);
			bcm6856_tcam_sync_core0_locked(rnr);
		}
	} else if (!strcmp(tok, "toggle")) {
		u32 slot = 0, en = 0;

		if (!p || sscanf(p, "%u %u", &slot, &en) != 2 ||
		    slot >= TCAM_USER_SLOTS || !rnr->tcam_rules[slot].valid) {
			ret = -EINVAL;
		} else {
			struct bcm6856_tcam_rule *r = &rnr->tcam_rules[slot];

			r->enabled = !!en;
			spin_lock_irqsave(&rnr->tcam_lock, flags);
			if (r->enabled)
				bcm6856_tcam_hw_write_locked(rnr, r->slot, r->key,
							     r->mask, r->ctx);
			else
				bcm6856_tcam_hw_invalidate_locked(rnr, r->slot);
			spin_unlock_irqrestore(&rnr->tcam_lock, flags);
			bcm6856_tcam_sync_core0_locked(rnr);
		}
	} else if (!strcmp(tok, "add")) {
		struct bcm6856_tcam_rule nr = {};
		int slot_req = -1;
		bool has_any_match = false;
		bool has_q = false;

		nr.valid = true;
		nr.enabled = true;
		nr.action = BCM6856_TCAM_ACT_QOS_CLASSIFY;
		nr.qos_q = 6U;

		while (p && *p) {
			char *kv = strsep(&p, " \t");
			char *eq;
			const char *k, *v;

			if (!kv || !*kv)
				continue;
			eq = strchr(kv, '=');
			if (!eq) {
				ret = -EINVAL;
				break;
			}
			*eq = '\0';
			k = kv;
			v = eq + 1;
			if (!*v || !strcmp(v, "any") || !strcmp(v, "-"))
				continue;

			if (!strcmp(k, "slot")) {
				u32 s;

				if (kstrtou32(v, 0, &s) || s >= TCAM_USER_SLOTS) {
					ret = -EINVAL;
					break;
				}
				slot_req = (int)s;
			} else if (!strcmp(k, "en")) {
				u32 ev;

				if (kstrtou32(v, 0, &ev)) {
					ret = -EINVAL;
					break;
				}
				nr.enabled = !!ev;
			} else if (!strcmp(k, "action")) {
				if (bcm6856_tcam_parse_action(v, &nr.action)) {
					ret = -EINVAL;
					break;
				}
			} else if (!strcmp(k, "q")) {
				u32 qv;

				if (kstrtou32(v, 0, &qv) || qv > 7U) {
					ret = -EINVAL;
					break;
				}
				nr.qos_q = (u8)qv;
				nr.has_qos_q = true;
				has_q = true;
			} else if (!strcmp(k, "dscp_rmk")) {
				int dv;

				if (kstrtoint(v, 0, &dv) || dv < -1 || dv > 63) {
					ret = -EINVAL;
					break;
				}
				if (dv >= 0) {
					nr.dscp_remark_en = true;
					nr.dscp_remark_val = (u8)dv;
				}
			} else if (!strcmp(k, "port")) {
				u32 pv;

				if (kstrtou32(v, 0, &pv) || pv >= 7U) {
					ret = -EINVAL;
					break;
				}
				nr.has_port = true;
				nr.src_port = (u8)pv;
				has_any_match = true;
			} else if (!strcmp(k, "vlan")) {
				u32 vv;

				if (kstrtou32(v, 0, &vv) || vv > 4095U) {
					ret = -EINVAL;
					break;
				}
				nr.has_vlan = true;
				nr.vlan_id = (u16)vv;
				has_any_match = true;
			} else if (!strcmp(k, "et")) {
				u32 ev;

				if (kstrtou32(v, 0, &ev) || ev > 0xffffU) {
					ret = -EINVAL;
					break;
				}
				nr.has_ethertype = true;
				nr.ethertype = (u16)ev;
				has_any_match = true;
			} else if (!strcmp(k, "proto")) {
				u32 pr;

				if (!strcmp(v, "tcp"))
					pr = IPPROTO_TCP;
				else if (!strcmp(v, "udp"))
					pr = IPPROTO_UDP;
				else if (!strcmp(v, "icmp"))
					pr = IPPROTO_ICMP;
				else if (!strcmp(v, "icmpv6"))
					pr = IPPROTO_ICMPV6;
				else if (kstrtou32(v, 0, &pr) || pr > 255U) {
					ret = -EINVAL;
					break;
				}
				nr.has_proto = true;
				nr.ip_proto = (u8)pr;
				has_any_match = true;
			} else if (!strcmp(k, "dscp")) {
				u32 dv;

				if (kstrtou32(v, 0, &dv) || dv > 63U) {
					ret = -EINVAL;
					break;
				}
				nr.has_dscp = true;
				nr.dscp = (u8)dv;
				has_any_match = true;
			} else if (!strcmp(k, "src")) {
				if (bcm6856_tcam_parse_cidr(v, &nr.saddr4, &nr.src_prefix)) {
					ret = -EINVAL;
					break;
				}
				nr.has_src_ip = true;
				has_any_match = true;
			} else if (!strcmp(k, "dst")) {
				if (bcm6856_tcam_parse_cidr(v, &nr.daddr4, &nr.dst_prefix)) {
					ret = -EINVAL;
					break;
				}
				nr.has_dst_ip = true;
				has_any_match = true;
			} else if (!strcmp(k, "sport")) {
				if (bcm6856_tcam_parse_port_mask(v, &nr.sport, &nr.sport_mask)) {
					ret = -EINVAL;
					break;
				}
				nr.has_sport = true;
				has_any_match = true;
			} else if (!strcmp(k, "dport")) {
				if (bcm6856_tcam_parse_port_mask(v, &nr.dport, &nr.dport_mask)) {
					ret = -EINVAL;
					break;
				}
				nr.has_dport = true;
				has_any_match = true;
			} else if (!strcmp(k, "smac")) {
				if (bcm6856_tcam_parse_mac_mask(v, nr.smac, nr.smac_mask)) {
					ret = -EINVAL;
					break;
				}
				nr.has_smac = true;
				has_any_match = true;
			} else if (!strcmp(k, "dmac")) {
				if (bcm6856_tcam_parse_mac_mask(v, nr.dmac, nr.dmac_mask)) {
					ret = -EINVAL;
					break;
				}
				nr.has_dmac = true;
				has_any_match = true;
			} else if (!strcmp(k, "name")) {
				strscpy(nr.name, v, sizeof(nr.name));
			} else {
				ret = -EINVAL;
				break;
			}
		}

		if (!has_q)
			nr.qos_q = (nr.action == BCM6856_TCAM_ACT_QOS_CLASSIFY) ? 6U : 2U;

		if (!ret && !has_any_match)
			ret = -EINVAL;

		if (!ret) {
			if (slot_req < 0) {
				int i;

				for (i = 0; i < (int)TCAM_USER_SLOTS; i++) {
					if (!rnr->tcam_rules[i].valid) {
						slot_req = i;
						break;
					}
				}
				if (slot_req < 0)
					ret = -ENOSPC;
			}
		}

		if (!ret) {
			nr.slot = (u16)slot_req;
			bcm6856_tcam_encode_rule(&nr);
			spin_lock_irqsave(&rnr->tcam_lock, flags);
			rnr->tcam_rules[slot_req] = nr;
			if (nr.enabled)
				bcm6856_tcam_hw_write_locked(rnr, nr.slot, nr.key,
							     nr.mask, nr.ctx);
			else
				bcm6856_tcam_hw_invalidate_locked(rnr, nr.slot);
			spin_unlock_irqrestore(&rnr->tcam_lock, flags);
			bcm6856_xrdp_clear_tcam_rule_hits(nr.slot, false);
			bcm6856_tcam_sync_core0_locked(rnr);
		}
	} else {
		ret = -EINVAL;
	}

	mutex_unlock(&rnr->lock);
	return ret ? ret : count;
}

static struct kobj_attribute attr_enable = __ATTR_RW(enable);
static struct kobj_attribute attr_features = __ATTR_RW(features);
static struct kobj_attribute attr_flush = __ATTR_WO(flush);
static struct kobj_attribute attr_natc_status = __ATTR_RO(natc_status);
static struct kobj_attribute attr_cores_status = __ATTR_RO(cores_status);
static struct kobj_attribute attr_cores_detail = __ATTR_RO(cores_detail);
static struct kobj_attribute attr_core_ctrl = __ATTR_WO(core_ctrl);
static struct kobj_attribute attr_bench_result = __ATTR_RO(bench_result);
static struct kobj_attribute attr_pktgen_result = __ATTR_RO(pktgen_result);
static struct kobj_attribute attr_dpi_audit = __ATTR_RW(dpi_audit);
static struct kobj_attribute attr_fdb_table = __ATTR_RW(fdb_table);
static struct kobj_attribute attr_dos_status = __ATTR_RO(dos_status);
static struct kobj_attribute attr_m2u_status = __ATTR_RW(m2u_status);
static struct kobj_attribute attr_qos_policer = __ATTR_RW(qos_policer);
static struct kobj_attribute attr_hash_status = __ATTR(hash_status, 0444, hash_status_sysfs_show, NULL);
static struct kobj_attribute attr_tcam_rules = __ATTR_RW(tcam_rules);

static struct attribute *bcm6856_rnr_attrs[] = {
	&attr_enable.attr,
	&attr_features.attr,
	&attr_flush.attr,
	&attr_natc_status.attr,
	&attr_cores_status.attr,
	&attr_cores_detail.attr,
	&attr_core_ctrl.attr,
	&attr_bench_result.attr,
	&attr_pktgen_result.attr,
	&attr_dpi_audit.attr,
	&attr_fdb_table.attr,
	&attr_dos_status.attr,
	&attr_m2u_status.attr,
	&attr_qos_policer.attr,
	&attr_hash_status.attr,
	&attr_tcam_rules.attr,
	NULL,
};

static const struct attribute_group bcm6856_rnr_attr_group = {
	.attrs = bcm6856_rnr_attrs,
};

/* -------------------------------------------------------------------------
 * Debugfs: /sys/kernel/debug/bcm6856_rnr/
 * ------------------------------------------------------------------------- */

static int natc_ctrs_show(struct seq_file *m, void *private)
{
	struct bcm6856_rnr_dev *rnr = m->private;
	u32 t;

	if (!rnr->natc) {
		seq_puts(m, "NATC not mapped\n");
		return 0;
	}

	seq_puts(m, "tbl  cache_hit   cache_miss  ddr_req     ddr_evict   ddr_block\n");
	for (t = 0; t < NATC_NUM_TABLES; t++) {
		seq_printf(m, "%-4u %-11u %-11u %-11u %-11u %-11u\n",
			   t,
			   readl(rnr->natc + NATC_CTRS_CACHE_HIT(t)),
			   readl(rnr->natc + NATC_CTRS_CACHE_MISS(t)),
			   readl(rnr->natc + NATC_CTRS_DDR_REQ(t)),
			   readl(rnr->natc + NATC_CTRS_DDR_EVICT(t)),
			   readl(rnr->natc + NATC_CTRS_DDR_BLOCK(t)));
	}
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(natc_ctrs);

static int rnr_cores_show(struct seq_file *m, void *private)
{
	struct bcm6856_rnr_dev *rnr = m->private;
	u32 i;

	if (!rnr->rnr_regs) {
		seq_puts(m, "RNR_REGS not mapped\n");
		return 0;
	}

	mutex_lock(&rnr->lock);
	for (i = 0; i < BCM6856_RNR_NUM_CORES; i++) {
		void __iomem *b;
		u32 ctrl, sch, pc, prof, s1, s2, idle, jmp;

		if (!bcm6856_xrdp_rnr_is_powered(i)) {
			seq_printf(m, "core%u: BPCM_POWERED_OFF\n", i);
			continue;
		}
		b = rnr->rnr_regs + i * BCM6856_RNR_REGS_STRIDE;
		ctrl = readl(b + RNR_GLOBAL_CTRL);
		sch = readl(b + RNR_SCH_CFG);
		pc = readl(b + RNR_PC_STS);
		prof = readl(b + RNR_PROFILING_STS);
		s1 = readl(b + RNR_STALL_CNT1);
		s2 = readl(b + RNR_STALL_CNT2);
		idle = readl(b + RNR_IDLE_CNT1);
		jmp = readl(b + RNR_JMP_CNT);

		seq_printf(m,
			   "core%u: en=%u usec_val=%u sch=%u pc=0x%04x ret=0x%04x "
			   "thr=%u idle_nt=%u prof_act=%u overrun=%u "
			   "ld_stall=%u acc_stall=%u ldio_stall=%u st_stall=%u "
			   "idle_cnt=%u jmp_miss_u=%u jmp_miss_t=%u\n",
			   i, !!(ctrl & RNR_GLOBAL_CTRL_EN),
			   (u32)((ctrl & RNR_GLOBAL_CTRL_USEC_MASK) >> RNR_GLOBAL_CTRL_USEC_SHIFT),
			   sch & 0x7U,
			   (u32)(pc & RNR_PC_CURR_MASK),
			   (u32)((pc & RNR_PC_RET_MASK) >> RNR_PC_RET_SHIFT),
			   (u32)((prof & RNR_PROF_CURR_THR_MASK) >> RNR_PROF_CURR_THR_SHIFT),
			   !!(prof & RNR_PROF_IDLE_NO_TASK),
			   !!(prof & RNR_PROF_ACTIVE),
			   !!(prof & RNR_PROF_FIFO_OVERRUN),
			   s1 & 0xffffU, s1 >> 16,
			   s2 & 0xffffU, s2 >> 16,
			   idle, jmp & 0xffffU, jmp >> 16);
	}
	mutex_unlock(&rnr->lock);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(rnr_cores);

static int cores_detail_dbg_show(struct seq_file *m, void *private)
{
	struct bcm6856_rnr_dev *rnr = m->private;
	u32 i;

	if (!rnr || !rnr->rnr_regs) {
		seq_puts(m, "mapped=0\n");
		return 0;
	}

	mutex_lock(&rnr->lock);
	for (i = 0; i < BCM6856_RNR_NUM_CORES; i++) {
		const char *role_str = (i == 0) ? "core0" : bcm6856_role_name(rnr->cores[i].role);
		u32 role_id = (i == 0) ? 10U : rnr->cores[i].role;
		bool powered = bcm6856_xrdp_rnr_is_powered(i);
		u32 ctrl = 0, sch = 0, pc = 0, prof = 0, stalls = 0, tmask = 0;
		u32 pkts = 0, ops = 0, faults = 0, magic = 0;
		u32 st[10] = {};

		if (powered) {
			void __iomem *b = rnr_core_regs(rnr, i);
			u32 s1, s2;

			ctrl = readl(b + RNR_GLOBAL_CTRL);
			sch = readl(b + RNR_SCH_CFG);
			pc = readl(b + RNR_PC_STS);
			prof = readl(b + RNR_PROFILING_STS);
			s1 = readl(b + RNR_STALL_CNT1);
			s2 = readl(b + RNR_STALL_CNT2);
			stalls = (s1 & 0xffffU) + (s1 >> 16) + (s2 & 0xffffU) + (s2 >> 16);

			if (i == 0) {
				tmask = (ctrl & RNR_GLOBAL_CTRL_EN) ? 0x0003U : 0U;
			} else if (rnr->rnr_workers && rnr->cores[i].present &&
				   rnr->cores[i].fw_loaded) {
				u32 k;

				magic = rnr_wmb_read(rnr, i, RNR_WMB_MAGIC);
				pkts = rnr_wmb_read(rnr, i, RNR_WMB_PKTS);
				ops = rnr_wmb_read(rnr, i, RNR_WMB_OPS);
				faults = rnr_wmb_read(rnr, i, RNR_WMB_FAULTS);
				for (k = 0; k < 10U; k++)
					st[k] = rnr_wmb_read(rnr, i, RNR_WMB_STAT(k));
				if (ctrl & RNR_GLOBAL_CTRL_EN)
					tmask = BIT(0);
			}
		}

		seq_printf(m,
			   "core%u present=%u powered=%u en=%u role=%s role_id=%u magic=0x%08x "
			   "pkts=%u ops=%u faults=%u "
			   "s0=%u s1=%u s2=%u s3=%u s4=%u s5=%u s6=%u s7=%u s8=%u s9=%u "
			   "hw_util_pm=%u idle_cnt=%u prof_cyc=%u ld_stall=%u acc_stall=%u "
			   "ldio_stall=%u st_stall=%u jmp_miss=%u "
			   "pc=0x%04x ret=0x%04x thr=%u tmask=0x%04x idle_nt=%u stalls=%u "
			   "usec_val=%u sch=%u test_pass=%u test_csum=0x%08x test_us=%u test_hb=%u",
			   i, rnr->cores[i].present ? 1U : 0U,
			   powered ? 1U : 0U,
			   powered ? !!(ctrl & RNR_GLOBAL_CTRL_EN) : 0U,
			   role_str, role_id, magic,
			   pkts, ops, faults,
			   st[0], st[1], st[2], st[3], st[4],
			   st[5], st[6], st[7], st[8], st[9],
			   powered ? rnr->cores[i].hw_util_pm : 0U,
			   powered ? rnr->cores[i].hw_idle_cnt : 0U,
			   powered ? rnr->cores[i].hw_prof_cyc : 0U,
			   powered ? rnr->cores[i].hw_ld_stall : 0U,
			   powered ? rnr->cores[i].hw_acc_stall : 0U,
			   powered ? rnr->cores[i].hw_ldio_stall : 0U,
			   powered ? rnr->cores[i].hw_st_stall : 0U,
			   powered ? rnr->cores[i].hw_jmp_miss : 0U,
			   (u32)(pc & RNR_PC_CURR_MASK),
			   (u32)((pc & RNR_PC_RET_MASK) >> RNR_PC_RET_SHIFT),
			   (u32)((prof & RNR_PROF_CURR_THR_MASK) >> RNR_PROF_CURR_THR_SHIFT),
			   tmask,
			   powered ? !!(prof & RNR_PROF_IDLE_NO_TASK) : 1U,
			   stalls,
			   (u32)((ctrl & RNR_GLOBAL_CTRL_USEC_MASK) >> RNR_GLOBAL_CTRL_USEC_SHIFT),
			   sch & 0x7U,
			   rnr->cores[i].last_test_pass,
			   rnr->cores[i].last_test_csum,
			   rnr->cores[i].last_test_us,
			   rnr->cores[i].last_test_hb_delta);
		if (i == 1U) {
			u32 qp[BCM6856_TX_NUM_QUEUES] = {};
			u8 qa[BCM6856_TX_NUM_QUEUES];
			u32 q, sp_mask = 0;

			memcpy(qa, rnr->tx_quanta, sizeof(qa));
			if (powered && rnr->rnr_workers && rnr->cores[1].present &&
			    rnr->cores[1].fw_loaded && rnr->cores[1].role == BCM6856_ROLE_TX_QOS) {
				void __iomem *c1_mem = rnr_worker_slice(rnr, 1U) + BCM6856_RNR_SLICE_MEM_OFF;

				for (q = 0; q < BCM6856_TX_NUM_QUEUES; q++) {
					qp[q] = rnr_wmb_read(rnr, 1U, RNR_WMB_TX_Q_PKTS(q));
					qa[q] = readb_relaxed(c1_mem + RNR_WMB_TX_Q_QUANTA + q);
				}
			}
			for (q = 0; q < BCM6856_TX_NUM_QUEUES; q++) {
				if (qa[q] & BCM6856_TX_Q_SP_BIT)
					sp_mask |= BIT(q);
			}
			seq_printf(m,
				   " q0=%u q1=%u q2=%u q3=%u q4=%u q5=%u q6=%u q7=%u "
				   "quanta=%u,%u,%u,%u,%u,%u,%u,%u sp_mask=0x%02x",
				   qp[0], qp[1], qp[2], qp[3],
				   qp[4], qp[5], qp[6], qp[7],
				   qa[0] & BCM6856_TX_Q_QUANTUM_MASK,
				   qa[1] & BCM6856_TX_Q_QUANTUM_MASK,
				   qa[2] & BCM6856_TX_Q_QUANTUM_MASK,
				   qa[3] & BCM6856_TX_Q_QUANTUM_MASK,
				   qa[4] & BCM6856_TX_Q_QUANTUM_MASK,
				   qa[5] & BCM6856_TX_Q_QUANTUM_MASK,
				   qa[6] & BCM6856_TX_Q_QUANTUM_MASK,
				   qa[7] & BCM6856_TX_Q_QUANTUM_MASK,
				   sp_mask);
		}
		seq_puts(m, "\n");
	}
	mutex_unlock(&rnr->lock);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(cores_detail_dbg);

static int qm_status_show(struct seq_file *m, void *private)
{
	struct bcm6856_rnr_dev *rnr = m->private;

	if (!rnr->qm) {
		seq_puts(m, "QM not mapped\n");
		return 0;
	}

	seq_printf(m,
		   "enable_ctrl=0x%08x sw_rst=0x%08x fpm_base=0x%08x\n"
		   "dqm_full=0x%08x dqm_not_empty=0x%08x\n"
		   "good_lvl1_pkts=%u good_lvl1_bytes=%u\n"
		   "wred_drops=%u fpm_congest_drops=%u\n",
		   readl(rnr->qm + QM_ENABLE_CTRL),
		   readl(rnr->qm + QM_SW_RST_CTRL),
		   readl(rnr->qm + QM_FPM_BASE_ADDR),
		   readl(rnr->qm + QM_DQM_FULL),
		   readl(rnr->qm + QM_DQM_NOT_EMPTY),
		   readl(rnr->qm + QM_GOOD_LVL1_PKTS),
		   readl(rnr->qm + QM_GOOD_LVL1_BYTES),
		   readl(rnr->qm + QM_WRED_DROP_CNT),
		   readl(rnr->qm + QM_FPM_CONGEST_DROP_CNT));
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(qm_status);

static int fpm_status_show(struct seq_file *m, void *private)
{
	struct bcm6856_rnr_dev *rnr = m->private;
	u32 ctl, s1, s2, s3, s4, s8;

	if (!rnr->fpm) {
		seq_puts(m, "FPM not mapped\n");
		return 0;
	}

	ctl = readl(rnr->fpm + FPM_CTL);
	s1 = readl(rnr->fpm + FPM_POOL1_STAT1);
	s2 = readl(rnr->fpm + FPM_POOL1_STAT2);
	s3 = readl(rnr->fpm + FPM_POOL1_STAT3);
	s4 = readl(rnr->fpm + FPM_POOL1_STAT4);
	s8 = readl(rnr->fpm + FPM_POOL1_STAT8);

	seq_printf(m,
		   "ctl=0x%08x pool1_en=%u pool2_en=%u intr_sts=0x%08x\n"
		   "pool1_tokens_avail=%u low_wtmk=%u full=%u free_empty=%u alloc_empty=%u\n"
		   "ovrfl=%u undrfl=%u invalid_free=%u invalid_multi=%u\n"
		   "xon_xoff=0x%08x\n",
		   ctl, !!(ctl & FPM_CTL_POOL1_EN), !!(ctl & FPM_CTL_POOL2_EN),
		   readl(rnr->fpm + FPM_POOL1_INTR_STS),
		   (u32)(s2 & FPM_STAT2_TOK_AVAIL_MASK),
		   (u32)(s8 & FPM_STAT8_LOW_WTMK_MASK),
		   !!(s2 & FPM_STAT2_POOL_FULL),
		   !!(s2 & FPM_STAT2_FREE_EMPTY),
		   !!(s2 & FPM_STAT2_ALLOC_EMPTY),
		   s1 >> 16, s1 & 0xffffU,
		   (u32)(s3 & FPM_STAT2_TOK_AVAIL_MASK),
		   (u32)(s4 & FPM_STAT2_TOK_AVAIL_MASK),
		   readl(rnr->fpm + FPM_POOL1_XON_XOFF_CFG));
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(fpm_status);

static int cnpl_status_show(struct seq_file *m, void *private)
{
	struct bcm6856_rnr_dev *rnr = m->private;

	if (!rnr->cnpl) {
		seq_puts(m, "CNPL not mapped\n");
		return 0;
	}

	seq_printf(m,
		   "ready=%u prof0=0x%08x prof1=0x%08x calc_type=0x%08x per_up=0x%08x\n"
		   "arb_prm=0x%08x sw_stat=0x%08x pol_up_st=0x%08x\n"
		   "pm_tot_cyc=%u pm_gnt_cyc=%u pm_arb_cyc=%u pl_up_err=%u\n",
		   rnr->cnpl_ready ? 1U : 0U,
		   readl(rnr->cnpl + CNPL_PL_LOC_PROF0(0)),
		   readl(rnr->cnpl + CNPL_PL_LOC_PROF1(0)),
		   readl(rnr->cnpl + CNPL_PL_CALC_TYPE(0)),
		   readl(rnr->cnpl + CNPL_PER_UP),
		   readl(rnr->cnpl + CNPL_ARB_PRM),
		   readl(rnr->cnpl + CNPL_SW_STAT),
		   readl(rnr->cnpl + CNPL_DBG_POL_UP_ST),
		   readl(rnr->cnpl + CNPL_PM_TOT_CYC),
		   readl(rnr->cnpl + CNPL_PM_GNT_CYC),
		   readl(rnr->cnpl + CNPL_PM_ARB_CYC),
		   readl(rnr->cnpl + CNPL_PM_PL_UP_ERR));
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(cnpl_status);

static int cnpl_selftest_show(struct seq_file *m, void *private)
{
	struct bcm6856_rnr_dev *rnr = m->private;
	unsigned long flags;
	u32 pa_c, pa_p, cbs = 0, pbs = 0;
	u32 bk_off = CNPL_PL_BK_BA * 8U + CNPL_PL_SELFTEST_IDX * 8U;
	s32 bk_c_burst = 0, bk_p_burst = 0, bk_c_refill = 0, bk_p_refill = 0;
	u32 g_cnt = 0, y_cnt = 0, r_cnt = 0, i, pl_err;
	u8 refill_col = 0;
	bool c1_paused = false;
	bool pass;

	if (!rnr->cnpl_ready) {
		seq_puts(m, "FAIL: CNPL not initialized\n");
		return 0;
	}

	mutex_lock(&rnr->lock);
	/* Configure scratch Policer #15: CIR=10Mbps (CBS~20kb), PIR=20Mbps (PBS~40kb) */
	pa_c = bcm6856_cnpl_encode_param(10000U, 2500U, &cbs);
	pa_p = bcm6856_cnpl_encode_param(20000U, 5000U, &pbs);

	/* Pause Core 1 briefly ONLY if Core 1 is actively issuing CNPL_SW_CMD */
	if (rnr->cores[1].role == BCM6856_ROLE_TX_QOS && rnr->cnpl_policer_mask) {
		if (bcm6856_worker_pause_locked(rnr, 1, &c1_paused)) {
			mutex_unlock(&rnr->lock);
			seq_puts(m, "FAIL: core1 busy (-EBUSY)\n");
			return 0;
		}
	}
	spin_lock_irqsave(&rnr->cnpl_lock, flags);
	bcm6856_cnpl_write_policer_sram(rnr, CNPL_PL_SELFTEST_IDX,
					pa_c, pa_p, cbs, pbs);
	/* Burst 6 x 1500B (12,000 bits each) -> proves Green -> Yellow -> Red */
	for (i = 0; i < 6U; i++) {
		u8 col = bcm6856_cnpl_police_hw_locked(rnr, CNPL_PL_SELFTEST_IDX,
						       1500U);
		if (col == CNPL_COLOR_GREEN)
			g_cnt++;
		else if (col == CNPL_COLOR_YELLOW)
			y_cnt++;
		else if (col == CNPL_COLOR_RED)
			r_cnt++;
	}
	bk_c_burst = (s32)readl(rnr->cnpl + bk_off);
	bk_p_burst = (s32)readl(rnr->cnpl + bk_off + 4U);
	spin_unlock_irqrestore(&rnr->cnpl_lock, flags);
	bcm6856_worker_resume_locked(rnr, 1, c1_paused);

	/* Wait 12 ms (~3 real silicon PER_UP ticks, ZERO CPU writes) for HW refill */
	msleep(12);

	c1_paused = false;
	if (rnr->cores[1].role == BCM6856_ROLE_TX_QOS && rnr->cnpl_policer_mask) {
		if (bcm6856_worker_pause_locked(rnr, 1, &c1_paused)) {
			/* Clean up scratch Policer #15 safely (separate SRAM slot) */
			spin_lock_irqsave(&rnr->cnpl_lock, flags);
			bcm6856_cnpl_write_policer_sram(rnr, CNPL_PL_SELFTEST_IDX, 0, 0, 0, 0);
			spin_unlock_irqrestore(&rnr->cnpl_lock, flags);
			mutex_unlock(&rnr->lock);
			seq_puts(m, "FAIL: core1 busy during refill (-EBUSY)\n");
			return 0;
		}
	}
	spin_lock_irqsave(&rnr->cnpl_lock, flags);
	bk_c_refill = (s32)readl(rnr->cnpl + bk_off);
	bk_p_refill = (s32)readl(rnr->cnpl + bk_off + 4U);
	refill_col = bcm6856_cnpl_police_hw_locked(rnr, CNPL_PL_SELFTEST_IDX, 1500U);
	pl_err = readl(rnr->cnpl + CNPL_PM_PL_UP_ERR);
	/* Clean up scratch Policer #15 */
	bcm6856_cnpl_write_policer_sram(rnr, CNPL_PL_SELFTEST_IDX, 0, 0, 0, 0);
	spin_unlock_irqrestore(&rnr->cnpl_lock, flags);
	bcm6856_worker_resume_locked(rnr, 1, c1_paused);
	mutex_unlock(&rnr->lock);

	pass = (g_cnt >= 1 && y_cnt >= 1 && r_cnt >= 1 &&
		bk_c_burst < 0 && bk_p_burst < 0 &&
		bk_c_refill > 0 && bk_p_refill > 0 &&
		refill_col == CNPL_COLOR_GREEN && pl_err == 0);

	seq_printf(m,
		   "%s mode=trTCM per_up_n=%u period_us=3998 cbs=%u pbs=%u "
		   "burst_colors=G:%u,Y:%u,R:%u bk_burst=%d/%d bk_refill=%d/%d "
		   "refill_color=%s pl_up_err=%u\n",
		   pass ? "PASS" : "FAIL", CNPL_PER_UP_N_DEFAULT, cbs, pbs,
		   g_cnt, y_cnt, r_cnt, bk_c_burst, bk_p_burst,
		   bk_c_refill, bk_p_refill,
		   refill_col == CNPL_COLOR_GREEN ? "GREEN" :
		   (refill_col == CNPL_COLOR_YELLOW ? "YELLOW" : "RED"),
		   pl_err);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(cnpl_selftest);

static int hash_status_show(struct seq_file *m, void *private)
{
	struct bcm6856_rnr_dev *rnr = m->private;
	u32 cam_used = 0;
	u64 verify_hits = 0, verify_miss = 0;

	if (!rnr->hash) {
		seq_puts(m, "HASH not mapped\n");
		return 0;
	}

	mutex_lock(&rnr->lock);
	if (rnr->rnr_workers && bcm6856_xrdp_rnr_is_powered(4) &&
	    rnr->cores[4].role == BCM6856_ROLE_HASH_FDB && rnr->cores[4].fw_loaded) {
		cam_used = rnr_wmb_read(rnr, 4, RNR_WMB_STAT(6));
		verify_hits = rnr_wmb_read(rnr, 4, RNR_WMB_STAT(0));
		verify_miss = rnr_wmb_read(rnr, 4, RNR_WMB_STAT(1));
	}
	mutex_unlock(&rnr->lock);

	seq_printf(m,
		   "ready=%u ram_cap=%u cam_cap=%u total_cap=%u cam_used=%u\n"
		   "tbl1_cfg=0x%08x mask=0x%07x_%08x cam_ctx_base=0x%04x mult_hit_err=%u\n"
		   "pm_hits=%u pm_srchs=%u pm_miss=%u hit_1st=%u hit_2nd=%u hit_3rd=%u hit_4th=%u\n"
		   "verify_hits=%llu verify_miss=%llu\n",
		   rnr->hash_ready ? 1U : 0U,
		   HASH_RAM_ENTRIES, HASH_CAM_ENTRIES, HASH_TOTAL_ENTRIES,
		   cam_used,
		   readl(rnr->hash + HASH_TBL_CFG(0)),
		   readl(rnr->hash + HASH_KEY_MASK_HIGH(0)) & 0x0fffffffU,
		   readl(rnr->hash + HASH_KEY_MASK_LOW(0)),
		   readl(rnr->hash + HASH_CAM_CNTXT_CFG) & 0xfffU,
		   readl(rnr->hash + HASH_MULT_HIT_ERR) & 0xffU,
		   readl(rnr->hash + HASH_PM_HITS),
		   readl(rnr->hash + HASH_PM_SRCHS),
		   readl(rnr->hash + HASH_PM_MISS),
		   readl(rnr->hash + HASH_PM_HIT_1ST),
		   readl(rnr->hash + HASH_PM_HIT_2ND),
		   readl(rnr->hash + HASH_PM_HIT_3RD),
		   readl(rnr->hash + HASH_PM_HIT_4TH),
		   verify_hits, verify_miss);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(hash_status);

static int hash_selftest_show(struct seq_file *m, void *private)
{
	static const u8 test_mac[ETH_ALEN] = { 0x02, 0x68, 0x56, 0xf0, 0x0d, 0x01 };
	struct bcm6856_rnr_dev *rnr = m->private;
	unsigned long flags;
	bool hit1 = false, hit2 = false, ctx_ok = false, ram_ok = false;
	bool c4_paused = false;
	u8 found_slot = 0xffU;
	u32 ctx_hi = 0, ctx_lo = 0, ram_hi, ram_lo;
	u32 exp_hi = (((1U << 16) | 100U) & 0x00ffffffU);
	u32 exp_lo = 0x00444200U | HASH_CAM_SELFTEST_SLOT;
	int ret1, ret2, ret3, ret4;
	bool pass;

	if (!rnr->hash_ready) {
		seq_puts(m, "FAIL: HASH not initialized\n");
		return 0;
	}

	mutex_lock(&rnr->lock);
	/* Quiesce Core 4 HASH_FDB (~15 us) to prevent HASH_CAM_INDIR_* race */
	if (rnr->cores[4].role == BCM6856_ROLE_HASH_FDB) {
		if (bcm6856_worker_pause_locked(rnr, 4, &c4_paused)) {
			mutex_unlock(&rnr->lock);
			seq_puts(m, "FAIL: core4 busy (-EBUSY)\n");
			return 0;
		}
	}

	spin_lock_irqsave(&rnr->hash_lock, flags);
	ret1 = bcm6856_hash_cam_write_locked(rnr, HASH_CAM_SELFTEST_SLOT,
					     test_mac, 100U, 1U);
	ret2 = bcm6856_hash_cam_search_locked(rnr, test_mac, 100U,
					      &hit1, &found_slot,
					      &ctx_hi, &ctx_lo);
	ctx_ok = (ctx_hi == exp_hi && ctx_lo == exp_lo);

	/* Also prove direct RAM engine entry 2047 write/readback & restore */
	writel(0x0a5a5a5aU, rnr->hash + HASH_RAM_ENG_HIGH(HASH_RAM_ENTRIES - 1U));
	writel((0x1234U << 16) | (0x567U << 4) | (HASH_FDB_TBL_ID << 1),
	       rnr->hash + HASH_RAM_ENG_LOW(HASH_RAM_ENTRIES - 1U));
	ram_hi = readl(rnr->hash + HASH_RAM_ENG_HIGH(HASH_RAM_ENTRIES - 1U));
	ram_lo = readl(rnr->hash + HASH_RAM_ENG_LOW(HASH_RAM_ENTRIES - 1U));
	ram_ok = (ram_hi == 0x0a5a5a5aU &&
		  ram_lo == ((0x1234U << 16) | (0x567U << 4) | (HASH_FDB_TBL_ID << 1)));
	writel(0U, rnr->hash + HASH_RAM_ENG_HIGH(HASH_RAM_ENTRIES - 1U));
	writel(BIT(0), rnr->hash + HASH_RAM_ENG_LOW(HASH_RAM_ENTRIES - 1U));

	ret3 = bcm6856_hash_cam_del_locked(rnr, HASH_CAM_SELFTEST_SLOT);
	ret4 = bcm6856_hash_cam_search_locked(rnr, test_mac, 100U,
					      &hit2, NULL, NULL, NULL);
	spin_unlock_irqrestore(&rnr->hash_lock, flags);

	bcm6856_worker_resume_locked(rnr, 4, c4_paused);
	mutex_unlock(&rnr->lock);

	pass = (!ret1 && !ret2 && !ret3 && !ret4 &&
		hit1 && found_slot == HASH_CAM_SELFTEST_SLOT &&
		ctx_ok && ram_ok && !hit2);

	seq_printf(m,
		   "%s mac=%pM vid=100 cam_slot=%u found_slot=%u "
		   "cam_hit=%u ctx_match=%u ram_verify=%u del_miss=%u total_cap=%u\n",
		   pass ? "PASS" : "FAIL", test_mac,
		   HASH_CAM_SELFTEST_SLOT, found_slot,
		   hit1 ? 1U : 0U, ctx_ok ? 1U : 0U, ram_ok ? 1U : 0U,
		   hit2 ? 0U : 1U, HASH_TOTAL_ENTRIES);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(hash_selftest);

static int sbpm_status_show(struct seq_file *m, void *private)
{
	struct bcm6856_rnr_dev *rnr = m->private;
	u32 trsh;

	if (!rnr->sbpm) {
		seq_puts(m, "SBPM not mapped\n");
		return 0;
	}

	trsh = readl(rnr->sbpm + SBPM_GL_TRSH);
	seq_printf(m,
		   "init_free=0x%08x gl_bat=%u gl_bah=%u\n"
		   "gl_bac=0x%08x ug0_bac=0x%08x ug1_bac=0x%08x\n"
		   "ug_status=0x%08x isr=0x%08x\n",
		   readl(rnr->sbpm + SBPM_INIT_FREE_LIST),
		   (u32)(trsh & SBPM_GL_BAT_MASK),
		   (u32)((trsh & SBPM_GL_BAH_MASK) >> SBPM_GL_BAH_SHIFT),
		   readl(rnr->sbpm + SBPM_GL_BAC),
		   readl(rnr->sbpm + SBPM_UG0_BAC),
		   readl(rnr->sbpm + SBPM_UG1_BAC),
		   readl(rnr->sbpm + SBPM_UG_STATUS),
		   readl(rnr->sbpm + SBPM_INTR_ISR));
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(sbpm_status);

static int tcam_status_show(struct seq_file *m, void *private)
{
	struct bcm6856_rnr_dev *rnr = m->private;
	u64 s256 = 0, h256 = 0, s512 = 0, h512 = 0;
	u32 fp_hits = 0, fp_drop = 0, fp_bypass = 0, fp_direct = 0, fp_qos = 0;

	if (!rnr->tcam) {
		seq_puts(m, "TCAM not mapped\n");
		return 0;
	}

	bcm6856_tcam_sample_counters(rnr, &s256, &h256, &s512, &h512);
	bcm6856_xrdp_get_tcam_stats(&fp_hits, &fp_drop, &fp_bypass,
				    &fp_direct, &fp_qos);
	seq_printf(m,
		   "ready=%u enabled=%u active=%u capacity=%u bank_en=0x%02x "
		   "srch_256=%llu hit_256=%llu srch_512=%llu hit_512=%llu "
		   "fp_hits=%u fp_drop=%u fp_bypass=%u fp_direct=%u fp_qos=%u\n",
		   rnr->tcam_ready ? 1U : 0U,
		   rnr->tcam_master_en ? 1U : 0U,
		   rnr->tcam_active_rules,
		   TCAM_HW_CAPACITY,
		   readl(rnr->tcam + TCAM_BANK_EN) & 0xffU,
		   s256, h256, s512, h512,
		   fp_hits, fp_drop, fp_bypass, fp_direct, fp_qos);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(tcam_status);

static int tcam_rules_dbg_show(struct seq_file *m, void *private)
{
	struct bcm6856_rnr_dev *rnr = m->private;
	u64 s256 = 0, h256 = 0, s512 = 0, h512 = 0;
	u32 fp_hits = 0, fp_drop = 0, fp_bypass = 0, fp_direct = 0, fp_qos = 0;
	u32 i;

	if (!rnr->tcam || !rnr->tcam_ready) {
		seq_puts(m, "ready=0\n");
		return 0;
	}

	mutex_lock(&rnr->lock);
	bcm6856_tcam_sample_counters(rnr, &s256, &h256, &s512, &h512);
	bcm6856_xrdp_get_tcam_stats(&fp_hits, &fp_drop, &fp_bypass,
				    &fp_direct, &fp_qos);
	seq_printf(m,
		   "ready=1 enabled=%u active=%u capacity=%u user_slots=%u "
		   "bank_en=0x%02x srch256=%llu hit256=%llu srch512=%llu hit512=%llu "
		   "fp_hits=%u fp_drop=%u fp_bypass=%u fp_direct=%u fp_qos=%u\n",
		   rnr->tcam_master_en ? 1U : 0U,
		   rnr->tcam_active_rules,
		   TCAM_HW_CAPACITY, TCAM_USER_SLOTS,
		   readl(rnr->tcam + TCAM_BANK_EN) & 0xffU,
		   s256, h256, s512, h512,
		   fp_hits, fp_drop, fp_bypass, fp_direct, fp_qos);

	for (i = 0; i < TCAM_USER_SLOTS; i++) {
		char line[320];

		if (!rnr->tcam_rules[i].valid)
			continue;
		bcm6856_tcam_format_rule_line(line, sizeof(line),
					      &rnr->tcam_rules[i],
					      bcm6856_xrdp_get_tcam_rule_hits((u16)i));
		seq_puts(m, line);
	}
	mutex_unlock(&rnr->lock);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(tcam_rules_dbg);

static int tcam_selftest_show(struct seq_file *m, void *private)
{
	struct bcm6856_rnr_dev *rnr = m->private;
	u8 key[32] = {}, mask[32] = {}, q_hit[32] = {}, q_miss[32] = {};
	u32 ctx_in[4] = { 0x040fb000U, 0x68560509U, 0xa5a55a5aU, 0x12345678U };
	u32 ctx_out[4] = {};
	u16 idx_hit = 0, idx_miss = 0, idx_post = 0;
	bool hit_ok, miss_ok, post_ok, ctx_ok;
	unsigned long flags;
	ktime_t t0;
	s64 us;

	if (!rnr->tcam || !rnr->tcam_ready) {
		seq_puts(m, "FAIL reason=tcam_not_ready\n");
		return 0;
	}

	/* Unique non-routable signature (240.68.56.0/24 + proto 253 + dport 65432) in reserved slot 509 */
	key[1] = 253U;  mask[1] = 0xffU;
	key[3] = BIT(3) | BIT(4); mask[3] = BIT(3) | BIT(4);
	key[8] = 240U;  key[9] = 68U;  key[10] = 56U;  key[11] = 0U;
	mask[8] = 0xffU; mask[9] = 0xffU; mask[10] = 0xffU; mask[11] = 0x00U;
	key[18] = 0xffU; key[19] = 0x98U;
	mask[18] = 0xffU; mask[19] = 0xffU;

	memcpy(q_hit, key, 32);
	q_hit[0] = 5U;
	q_hit[11] = 200U; /* wildcard octet inside /24 */
	memcpy(q_miss, q_hit, 32);
	q_miss[19] = 0x99U;

	mutex_lock(&rnr->lock);
	t0 = ktime_get();
	spin_lock_irqsave(&rnr->tcam_lock, flags);
	bcm6856_tcam_hw_write_locked(rnr, TCAM_SELFTEST_SLOT, key, mask, ctx_in);
	hit_ok = bcm6856_tcam_hw_compare_locked(rnr, q_hit, &idx_hit);
	miss_ok = !bcm6856_tcam_hw_compare_locked(rnr, q_miss, &idx_miss);
	bcm6856_tcam_hw_read_ctx_locked(rnr, TCAM_SELFTEST_SLOT, ctx_out);
	bcm6856_tcam_hw_invalidate_locked(rnr, TCAM_SELFTEST_SLOT);
	post_ok = !bcm6856_tcam_hw_compare_locked(rnr, q_hit, &idx_post);
	spin_unlock_irqrestore(&rnr->tcam_lock, flags);
	us = ktime_us_delta(ktime_get(), t0);
	mutex_unlock(&rnr->lock);

	ctx_ok = !memcmp(ctx_in, ctx_out, sizeof(ctx_in));
	if (hit_ok && idx_hit == TCAM_SELFTEST_SLOT && miss_ok && post_ok && ctx_ok) {
		seq_printf(m,
			   "PASS slot=%u hit=1 idx=%u miss_ok=1 inv_ok=1 ctx_ok=1 "
			   "bank_en=0x%02x us=%lld\n",
			   TCAM_SELFTEST_SLOT, idx_hit,
			   readl(rnr->tcam + TCAM_BANK_EN) & 0xffU, us);
	} else {
		seq_printf(m,
			   "FAIL slot=%u hit=%u idx=%u miss_ok=%u inv_ok=%u ctx_ok=%u us=%lld\n",
			   TCAM_SELFTEST_SLOT, hit_ok ? 1U : 0U, idx_hit,
			   miss_ok ? 1U : 0U, post_ok ? 1U : 0U, ctx_ok ? 1U : 0U, us);
	}
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(tcam_selftest);

static int flows_show(struct seq_file *m, void *private)
{
	struct bcm6856_rnr_dev *rnr = m->private;
	struct rhashtable_iter iter;
	struct bcm6856_flow_entry *e;

	rhashtable_walk_enter(&rnr->flow_ht, &iter);
	rhashtable_walk_start(&iter);
	while ((e = rhashtable_walk_next(&iter)) != NULL) {
		if (IS_ERR(e))
			continue;
		if (e->is_ipv6)
			seq_printf(m,
				   "cookie=%016lx tbl=%u idx=%u proto=%u %pI6c:%u->%pI6c:%u port=%u if=%d dmac=%pM vlan=%u vpop=%u pppoe=%u ttl_dec=%u nat_flags=0x%02x flags=0x%02x pkts=%llu bytes=%llu\n",
				   e->cookie, e->tbl_idx, e->ddr_idx, e->ip_proto,
				   &e->saddr6, ntohs(e->sport),
				   &e->daddr6, ntohs(e->dport),
				   e->egress_port, e->out_ifindex, e->new_dmac,
				   e->vlan_id, e->vlan_pop ? 1U : 0U,
				   e->pppoe_sid,
				   !!(e->nat_flags & (BCM6856_NAT_TTL_DEC | BCM6856_NAT_TTL_SET)),
				   e->nat_flags, e->res_flags,
				   e->last_stats.packets, e->last_stats.bytes);
		else
			seq_printf(m,
				   "cookie=%016lx tbl=%u idx=%u proto=%u %pI4:%u->%pI4:%u port=%u if=%d dmac=%pM snat=%pI4:%u dnat=%pI4:%u vlan=%u vpop=%u pppoe=%u ttl_dec=%u nat_flags=0x%02x flags=0x%02x pkts=%llu bytes=%llu\n",
				   e->cookie, e->tbl_idx, e->ddr_idx, e->ip_proto,
				   &e->saddr4, ntohs(e->sport),
				   &e->daddr4, ntohs(e->dport),
				   e->egress_port, e->out_ifindex, e->new_dmac,
				   &e->new_saddr4, ntohs(e->new_sport),
				   &e->new_daddr4, ntohs(e->new_dport),
				   e->vlan_id, e->vlan_pop ? 1U : 0U,
				   e->pppoe_sid,
				   !!(e->nat_flags & (BCM6856_NAT_TTL_DEC | BCM6856_NAT_TTL_SET)),
				   e->nat_flags, e->res_flags,
				   e->last_stats.packets, e->last_stats.bytes);
	}
	rhashtable_walk_stop(&iter);
	rhashtable_walk_exit(&iter);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(flows);

static int selftest_show(struct seq_file *m, void *private)
{
	struct bcm6856_rnr_dev *rnr = m->private;
	struct bcm6856_natc_key key = {};
	struct bcm6856_natc_result res = {};
	struct bcm6856_natc_stats stats = {};
	u32 orig_cs, orig_cs2, expected_hash, hash_idx = 0, ddr_idx = 0;
	u32 st1 = 0, st2 = 0, cache_slot = 0, flush_word;
	bool added = false, cache_slot_valid = false;
	unsigned long flags;
	int ret;

	if (!rnr->natc) {
		seq_puts(m, "FAIL: NATC MMIO not mapped\n");
		return 0;
	}

	mutex_lock(&rnr->lock);
	if (rnr->active_flows > 0) {
		seq_printf(m, "SKIP: active_flows=%u (quiesce flows before running selftest)\n",
			   rnr->active_flows);
		mutex_unlock(&rnr->lock);
		return 0;
	}

	if (!rnr->tables_ready) {
		ret = bcm6856_natc_init_table0(rnr);
		if (ret) {
			seq_printf(m, "FAIL: init_table0 err=%d\n", ret);
			mutex_unlock(&rnr->lock);
			return 0;
		}
	}

	orig_cs = readl(rnr->natc + NATC_CONTROL_STATUS);
	orig_cs2 = readl(rnr->natc + NATC_CONTROL_STATUS2);

	/* Dedicated RFC 5737 scratch 5-tuple (198.51.100.250:59999 -> 203.0.113.250:59998/udp, 16B key) */
	key.key_len = NATC_KEY_LEN_16B;
	key.data[0] = 0x80;
	key.data[1] = IPPROTO_UDP;
	key.data[4] = 198; key.data[5] = 51; key.data[6] = 100; key.data[7] = 250;
	key.data[8] = 203; key.data[9] = 0;  key.data[10] = 113; key.data[11] = 250;
	put_unaligned_be16(59999, &key.data[12]);
	put_unaligned_be16(59998, &key.data[14]);

	res.data[8] = BCM6856_RES_VALID;
	res.data[9] = 5;
	res.data[10] = 0;

	expected_hash = bcm6856_natc_hash_key(&key, rnr->tbls[0].num_entries);

	/* Ensure clean ALL_OFF mode with NATC enabled for self-test */
	spin_lock_irqsave(&rnr->eng_lock, flags);
	writel(NATC_CS2_ALL_OFF_RUN, rnr->natc + NATC_CONTROL_STATUS2);
	writel(NATC_CS_ALL_OFF_RUN, rnr->natc + NATC_CONTROL_STATUS);
	spin_unlock_irqrestore(&rnr->eng_lock, flags);

	ret = bcm6856_natc_add(rnr, 0, &key, &res, &hash_idx, &ddr_idx);
	if (ret) {
		seq_printf(m, "FAIL: ADD err=%d expected_hash=0x%04x\n",
			   ret, expected_hash);
		goto out_restore;
	}
	added = true;

	/* Temporarily enable SMEM_INC_ON_LKP for CPU reg-lookup counter proof */
	spin_lock_irqsave(&rnr->eng_lock, flags);
	writel(NATC_CS_ALL_OFF_RUN | NATC_CS_SMEM_INC_ON_LKP,
	       rnr->natc + NATC_CONTROL_STATUS);
	writel(128, rnr->natc + NATC_ENG_PKT_LEN(NATC_ENG_CMD_LOOKUP));

	/* Step 1: Lookup #1 (hits cache or DDR, increments counter) */
	bcm6856_natc_write_key_result(rnr, NATC_ENG_CMD_LOOKUP,
				      key.data, key.key_len, NULL, 0);
	ret = bcm6856_natc_submit_cmd(rnr, NATC_ENG_CMD_LOOKUP, 0,
				      NATC_ENG_CMD_LOOKUP, false, &st1);
	if (ret) {
		spin_unlock_irqrestore(&rnr->eng_lock, flags);
		seq_printf(m, "FAIL: LOOKUP1 err=%d st1=0x%08x\n", ret, st1);
		goto out_restore;
	}
	if (st1 & NATC_ENG_CACHE_HIT) {
		cache_slot = readl(rnr->natc + NATC_ENG_HASH(NATC_ENG_CMD_LOOKUP)) & 0x3ffU;
		cache_slot_valid = true;
	}

	/* Step 2: Flush cache slot to DDR and evict via ENG 3 DEL to force genuine DDR fetch */
	if (st1 & NATC_ENG_CACHE_HIT) {
		flush_word = cache_slot << 22;
		writel(flush_word, rnr->natc + NATC_ENG_KEY_RESULT(NATC_ENG_CMD_LOOKUP, 3));
		ret = bcm6856_natc_submit_cmd(rnr, NATC_ENG_CMD_LOOKUP, 0,
					      NATC_ENG_CMD_LOOKUP, true, NULL);
		if (ret) {
			spin_unlock_irqrestore(&rnr->eng_lock, flags);
			seq_printf(m, "FAIL: FLUSH1 err=%d\n", ret);
			goto out_restore;
		}
		bcm6856_natc_write_key_result(rnr, NATC_ENG_CMD_DEL,
					      key.data, key.key_len, NULL, 0);
		bcm6856_natc_submit_cmd(rnr, NATC_ENG_CMD_DEL, 0,
					NATC_ENG_CMD_DEL, false, NULL);
		cache_slot_valid = false;
	}

	/* Step 3: Lookup #2 must fetch from coherent ARM64 DDR over UBUS */
	bcm6856_natc_write_key_result(rnr, NATC_ENG_CMD_LOOKUP,
				      key.data, key.key_len, NULL, 0);
	ret = bcm6856_natc_submit_cmd(rnr, NATC_ENG_CMD_LOOKUP, 0,
				      NATC_ENG_CMD_LOOKUP, false, &st2);
	if (!ret && (st2 & NATC_ENG_CACHE_HIT)) {
		cache_slot = readl(rnr->natc + NATC_ENG_HASH(NATC_ENG_CMD_LOOKUP)) & 0x3ffU;
		cache_slot_valid = true;
	}
	spin_unlock_irqrestore(&rnr->eng_lock, flags);
	if (ret) {
		seq_printf(m, "FAIL: DDR_FETCH err=%d st2=0x%08x\n", ret, st2);
		goto out_restore;
	}

	/* Step 4: CACHE_FLUSH & readback counters from DDR at known ddr_idx */
	ret = bcm6856_natc_lookup_stats(rnr, 0, &key, ddr_idx, &stats);
	if (ret) {
		seq_printf(m, "FAIL: LOOKUP_STATS err=%d\n", ret);
		goto out_restore;
	}

	/* Step 5: Phase B Dual-Stack NATC Table 1 (32-byte IPv6 key) silicon proof */
	{
		struct bcm6856_natc_key k6 = {};
		struct bcm6856_natc_result r6 = {};
		struct bcm6856_natc_stats s6 = {};
		struct in6_addr src6 = {{{ 0x20,0x01,0x0d,0xb8, 0x00,0x01,0x00,0x02,
					   0xaa,0xbb,0xcc,0xdd, 0x00,0x00,0x00,0x10 }}};
		struct in6_addr dst6 = {{{ 0x20,0x01,0x0d,0xb8, 0x00,0x03,0x00,0x04,
					   0x11,0x22,0x33,0x44, 0x00,0x00,0x00,0x20 }}};
		u32 exp6, h6 = 0, d6 = 0, st6 = 0, cslot6 = 0;
		bool v6_ok = false, cslot6_valid = false;

		bcm6856_pack_ipv6_key(&k6, IPPROTO_TCP, &src6, &dst6,
				      htons(51234), htons(443), 0, 0);
		r6.data[8] = BCM6856_RES_VALID | BCM6856_RES_TTL_DEC;
		r6.data[9] = 5;
		exp6 = bcm6856_natc_hash_key(&k6, rnr->tbls[1].num_entries);

		ret = bcm6856_natc_add(rnr, 1, &k6, &r6, &h6, &d6);
		if (!ret) {
			spin_lock_irqsave(&rnr->eng_lock, flags);
			writel(NATC_CS_ALL_OFF_RUN | NATC_CS_SMEM_INC_ON_LKP,
			       rnr->natc + NATC_CONTROL_STATUS);
			writel(128, rnr->natc + NATC_ENG_PKT_LEN(NATC_ENG_CMD_LOOKUP));
			bcm6856_natc_write_key_result(rnr, NATC_ENG_CMD_LOOKUP,
						      k6.data, k6.key_len, NULL, 0);
			ret = bcm6856_natc_submit_cmd(rnr, NATC_ENG_CMD_LOOKUP, 1,
						      NATC_ENG_CMD_LOOKUP, false, &st6);
			if (!ret && (st6 & NATC_ENG_CACHE_HIT)) {
				cslot6 = readl(rnr->natc + NATC_ENG_HASH(NATC_ENG_CMD_LOOKUP)) & 0x3ffU;
				cslot6_valid = true;
			}
			spin_unlock_irqrestore(&rnr->eng_lock, flags);

			if (!ret && !(st6 & NATC_ENG_MISS))
				ret = bcm6856_natc_lookup_stats(rnr, 1, &k6, d6, &s6);

			v6_ok = (!ret && h6 == exp6 && !(st6 & NATC_ENG_MISS) && s6.packets >= 1);
			bcm6856_natc_del(rnr, 1, &k6, d6);
			if (cslot6_valid) {
				spin_lock_irqsave(&rnr->eng_lock, flags);
				bcm6856_natc_clear_cache_slot(rnr, cslot6);
				spin_unlock_irqrestore(&rnr->eng_lock, flags);
			}
		}

		seq_printf(m,
			   "%s hash=0x%04x expected=0x%04x ddr_idx=%u cache_slot=%u st1=0x%08x st2=0x%08x pkts=%llu bytes=%llu v6_tbl1=%s v6_hash=0x%04x v6_idx=%u v6_pkts=%llu\n",
			   (hash_idx == expected_hash && !(st1 & NATC_ENG_MISS) &&
			    !(st2 & NATC_ENG_MISS) && stats.packets >= 1 && v6_ok) ? "PASS" : "FAIL",
			   hash_idx, expected_hash, ddr_idx, cache_slot,
			   st1, st2, stats.packets, stats.bytes,
			   v6_ok ? "PASS" : "FAIL", h6, d6, s6.packets);
	}

out_restore:
	spin_lock_irqsave(&rnr->eng_lock, flags);
	writel(NATC_CS_ALL_OFF_RUN, rnr->natc + NATC_CONTROL_STATUS);
	spin_unlock_irqrestore(&rnr->eng_lock, flags);
	if (added) {
		bcm6856_natc_del(rnr, 0, &key, ddr_idx);
		if (cache_slot_valid) {
			spin_lock_irqsave(&rnr->eng_lock, flags);
			bcm6856_natc_clear_cache_slot(rnr, cache_slot);
			spin_unlock_irqrestore(&rnr->eng_lock, flags);
		}
	}
	spin_lock_irqsave(&rnr->eng_lock, flags);
	writel(orig_cs2, rnr->natc + NATC_CONTROL_STATUS2);
	writel(orig_cs & ~NATC_CS_SMEM_INC_ON_LKP, rnr->natc + NATC_CONTROL_STATUS);
	spin_unlock_irqrestore(&rnr->eng_lock, flags);
	mutex_unlock(&rnr->lock);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(selftest);

/* -------------------------------------------------------------------------
 * Platform driver lifecycle
 * ------------------------------------------------------------------------- */

static void __iomem *bcm6856_map_block(struct platform_device *pdev,
				       const char *name,
				       resource_size_t fallback_phys,
				       resource_size_t fallback_size)
{
	struct resource *res;

	res = platform_get_resource_byname(pdev, IORESOURCE_MEM, name);
	if (res)
		return devm_ioremap_resource(&pdev->dev, res);
	if (!safe_fallback_ioremap)
		return NULL;
	return devm_ioremap(&pdev->dev, fallback_phys, fallback_size);
}

static int bcm6856_rnr_probe(struct platform_device *pdev)
{
	struct bcm6856_rnr_dev *rnr;
	int ret;

	rnr = devm_kzalloc(&pdev->dev, sizeof(*rnr), GFP_KERNEL);
	if (!rnr)
		return -ENOMEM;

	rnr->dev = &pdev->dev;
	mutex_init(&rnr->lock);
	spin_lock_init(&rnr->eng_lock);
	spin_lock_init(&rnr->cnpl_lock);
	spin_lock_init(&rnr->hash_lock);
	spin_lock_init(&rnr->tcam_lock);
	INIT_DELAYED_WORK(&rnr->prof_work, bcm6856_prof_tick_fn);
	INIT_LIST_HEAD(&rnr->block_cb_list);
	rnr->dos_syn_thresh = 128U;
	rnr->fdb_spoof_lock = 1U;
	rnr->tx_quanta[0] = 1U;
	rnr->tx_quanta[1] = 2U;
	rnr->tx_quanta[2] = 6U;
	rnr->tx_quanta[3] = 8U;
	rnr->tx_quanta[4] = 12U;
	rnr->tx_quanta[5] = 20U;
	rnr->tx_quanta[6] = BCM6856_TX_Q_SP_BIT | 32U;
	rnr->tx_quanta[7] = BCM6856_TX_Q_SP_BIT | 32U;
	rnr->features = BCM6856_FEAT_NATC_L3 | BCM6856_FEAT_IPV6_OFFLOAD |
			BCM6856_FEAT_VLAN_REWRITE | BCM6856_FEAT_PPPOE_OFFLOAD |
			BCM6856_FEAT_HW_COUNTERS | BCM6856_FEAT_FAKEIP_GUARD;

	/* Guarantee 32-bit UBUS-reachable DMA addresses for coherent NATC tables */
	ret = dma_set_mask_and_coherent(rnr->dev, DMA_BIT_MASK(32));
	if (ret)
		dev_warn(&pdev->dev, "dma_set_mask_and_coherent(32) failed: %d\n", ret);

	ret = rhashtable_init(&rnr->flow_ht, &bcm6856_flow_ht_params);
	if (ret)
		return ret;

	rnr->natc = bcm6856_map_block(pdev, "natc", BCM6856_NATC_BASE, BCM6856_NATC_SIZE);
	if (IS_ERR(rnr->natc))
		rnr->natc = NULL;
	rnr->qm = bcm6856_map_block(pdev, "qm", BCM6856_QM_BASE, BCM6856_QM_SIZE);
	if (IS_ERR(rnr->qm))
		rnr->qm = NULL;
	rnr->fpm = bcm6856_map_block(pdev, "fpm", BCM6856_FPM_BASE, BCM6856_FPM_SIZE);
	if (IS_ERR(rnr->fpm))
		rnr->fpm = NULL;
	rnr->cnpl = bcm6856_map_block(pdev, "cnpl", BCM6856_CNPL_BASE, BCM6856_CNPL_SIZE);
	if (IS_ERR(rnr->cnpl))
		rnr->cnpl = NULL;
	rnr->tcam = bcm6856_map_block(pdev, "tcam", BCM6856_TCAM_BASE, BCM6856_TCAM_SIZE);
	if (IS_ERR(rnr->tcam))
		rnr->tcam = NULL;
	rnr->hash = bcm6856_map_block(pdev, "hash", BCM6856_HASH_BASE, BCM6856_HASH_SIZE);
	if (IS_ERR(rnr->hash))
		rnr->hash = NULL;
	rnr->sbpm = bcm6856_map_block(pdev, "sbpm", BCM6856_SBPM_BASE, BCM6856_SBPM_SIZE);
	if (IS_ERR(rnr->sbpm))
		rnr->sbpm = NULL;
	rnr->ubus_slv = devm_ioremap(&pdev->dev, BCM6856_UBUS_SLV_BASE, BCM6856_UBUS_SLV_SIZE);
	rnr->rnr_quad = devm_ioremap(&pdev->dev, BCM6856_RNR_QUAD_BASE, BCM6856_RNR_QUAD_SIZE);
	rnr->rnr_regs = bcm6856_map_block(pdev, "rnr_regs",
					  BCM6856_RNR_REGS_BASE, BCM6856_RNR_REGS_SIZE);
	if (IS_ERR(rnr->rnr_regs))
		rnr->rnr_regs = NULL;

	/* Map isolated Runner Cores 1..7 non-exclusively (strictly excludes Core 0) */
	{
		struct resource *wres = platform_get_resource_byname(pdev, IORESOURCE_MEM,
								     "rnr_workers");
		if (wres && wres->start >= BCM6856_RNR_WORKERS_BASE)
			rnr->rnr_workers = devm_ioremap(&pdev->dev, wres->start,
							resource_size(wres));
		else if (rnr->rnr_regs)
			rnr->rnr_workers = devm_ioremap(&pdev->dev, BCM6856_RNR_WORKERS_BASE,
							BCM6856_RNR_WORKERS_SIZE);
	}
	/* Map 8-byte Core 0 FP_INIT_DONE/FP_ENABLE control window for safe NATC flush/disable pause */
	if (rnr->natc)
		rnr->core0_fp_ctrl = devm_ioremap(&pdev->dev,
						  BCM6856_CORE0_FP_CTRL_BASE,
						  BCM6856_CORE0_FP_CTRL_SIZE);
	bcm6856_worker_probe_cores(rnr);

	if (alloc_tables && rnr->natc) {
		ret = bcm6856_natc_init_table0(rnr);
		if (ret)
			dev_warn(&pdev->dev, "NATC tbl0 alloc failed: %d\n", ret);
	}
	bcm6856_cnpl_init(rnr);
	bcm6856_hash_init(rnr);
	bcm6856_tcam_init(rnr);

	/* Allocate DDR rings: Core 2 (8 KiB L7 DPI), Core 3 (256 KiB RX Q0) & Core 7 (256 KiB RX RSS Q1) */
	rnr->dpi_ring_va = dma_alloc_coherent(rnr->dev, BCM6856_DPI_RING_BYTES,
					      &rnr->dpi_ring_pa, GFP_KERNEL);
	rnr->rxd_buf_va = alloc_pages_exact(BCM6856_RXD_BUF_BYTES,
					    GFP_KERNEL | GFP_DMA32);
	if (rnr->rxd_buf_va) {
		memset(rnr->rxd_buf_va, 0, BCM6856_RXD_BUF_BYTES);
		rnr->rxd_buf_pa = dma_map_single(rnr->dev, rnr->rxd_buf_va,
						 BCM6856_RXD_BUF_BYTES,
						 DMA_FROM_DEVICE);
		if (dma_mapping_error(rnr->dev, rnr->rxd_buf_pa)) {
			free_pages_exact(rnr->rxd_buf_va, BCM6856_RXD_BUF_BYTES);
			rnr->rxd_buf_va = NULL;
			rnr->rxd_buf_pa = 0;
		}
	}
	rnr->rxd7_buf_va = alloc_pages_exact(BCM6856_RXD_BUF_BYTES,
					     GFP_KERNEL | GFP_DMA32);
	if (rnr->rxd7_buf_va) {
		memset(rnr->rxd7_buf_va, 0, BCM6856_RXD_BUF_BYTES);
		rnr->rxd7_buf_pa = dma_map_single(rnr->dev, rnr->rxd7_buf_va,
						  BCM6856_RXD_BUF_BYTES,
						  DMA_FROM_DEVICE);
		if (dma_mapping_error(rnr->dev, rnr->rxd7_buf_pa)) {
			free_pages_exact(rnr->rxd7_buf_va, BCM6856_RXD_BUF_BYTES);
			rnr->rxd7_buf_va = NULL;
			rnr->rxd7_buf_pa = 0;
		}
	}
	if (!rnr->dpi_ring_va || !rnr->rxd_buf_va || !rnr->rxd7_buf_va)
		dev_warn(&pdev->dev, "multi-core DDR ring alloc partial (dpi=%d rxd=%d rxd7=%d)\n",
			 !!rnr->dpi_ring_va, !!rnr->rxd_buf_va, !!rnr->rxd7_buf_va);

	platform_set_drvdata(pdev, rnr);
	mutex_lock(&g_rnr_global_lock);
	g_bcm6856_rnr = rnr;
	mutex_unlock(&g_rnr_global_lock);

	ret = bcm6856_xrdp_register_offload(&bcm6856_natc_offload_ops);
	if (ret)
		dev_warn(&pdev->dev, "bcm6856_xrdp offload register failed: %d\n", ret);

	rnr->sysfs_kobj = kobject_create_and_add("bcm6856_rnr", kernel_kobj);
	if (rnr->sysfs_kobj) {
		ret = sysfs_create_group(rnr->sysfs_kobj, &bcm6856_rnr_attr_group);
		if (ret)
			dev_warn(&pdev->dev, "sysfs group failed: %d\n", ret);
	}

	rnr->debugfs_dir = debugfs_create_dir("bcm6856_rnr", NULL);
	if (!IS_ERR_OR_NULL(rnr->debugfs_dir)) {
		debugfs_create_file("natc_ctrs", 0444, rnr->debugfs_dir, rnr, &natc_ctrs_fops);
		debugfs_create_file("rnr_cores", 0444, rnr->debugfs_dir, rnr, &rnr_cores_fops);
		debugfs_create_file("cores_detail", 0444, rnr->debugfs_dir, rnr, &cores_detail_dbg_fops);
		debugfs_create_file("qm_status", 0444, rnr->debugfs_dir, rnr, &qm_status_fops);
		debugfs_create_file("fpm_status", 0444, rnr->debugfs_dir, rnr, &fpm_status_fops);
		debugfs_create_file("cnpl_status", 0444, rnr->debugfs_dir, rnr, &cnpl_status_fops);
		debugfs_create_file("cnpl_selftest", 0444, rnr->debugfs_dir, rnr, &cnpl_selftest_fops);
		debugfs_create_file("hash_status", 0444, rnr->debugfs_dir, rnr, &hash_status_fops);
		debugfs_create_file("hash_selftest", 0444, rnr->debugfs_dir, rnr, &hash_selftest_fops);
		debugfs_create_file("sbpm_status", 0444, rnr->debugfs_dir, rnr, &sbpm_status_fops);
		debugfs_create_file("tcam_status", 0444, rnr->debugfs_dir, rnr, &tcam_status_fops);
		debugfs_create_file("tcam_rules", 0444, rnr->debugfs_dir, rnr, &tcam_rules_dbg_fops);
		debugfs_create_file("tcam_selftest", 0444, rnr->debugfs_dir, rnr, &tcam_selftest_fops);
		debugfs_create_file("flows", 0444, rnr->debugfs_dir, rnr, &flows_fops);
		debugfs_create_file("selftest", 0444, rnr->debugfs_dir, rnr, &selftest_fops);
	}

	{
		u32 c, pmask = 0;
		for (c = 0; c < BCM6856_RNR_NUM_CORES; c++)
			if (rnr->cores[c].present)
				pmask |= BIT(c);
		dev_info(&pdev->dev,
			 "BCM6856 Runner/NATC offload ready (natc=%d qm=%d fpm=%d cnpl=%d hash=%d tcam=%d sbpm=%d rnr=%d workers=%d present=0x%02x)\n",
			 !!rnr->natc, !!rnr->qm, !!rnr->fpm, !!rnr->cnpl,
			 !!rnr->hash, !!rnr->tcam, !!rnr->sbpm, !!rnr->rnr_regs,
			 !!rnr->rnr_workers, pmask);
	}
	if (rnr->ubus_slv && rnr->rnr_regs)
		schedule_delayed_work(&rnr->prof_work, msecs_to_jiffies(1000));
	return 0;
}

static void bcm6856_rnr_remove(struct platform_device *pdev)
{
	struct bcm6856_rnr_dev *rnr = platform_get_drvdata(pdev);
	int c;

	/* 1. Tear down debugfs & sysfs first and unpublish global pointer */
	debugfs_remove_recursive(rnr->debugfs_dir);
	rnr->debugfs_dir = NULL;
	if (rnr->sysfs_kobj) {
		sysfs_remove_group(rnr->sysfs_kobj, &bcm6856_rnr_attr_group);
		kobject_put(rnr->sysfs_kobj);
		rnr->sysfs_kobj = NULL;
	}
	mutex_lock(&g_rnr_global_lock);
	if (g_bcm6856_rnr == rnr)
		g_bcm6856_rnr = NULL;
	mutex_unlock(&g_rnr_global_lock);

	/* 2. Disable TCAM/policer/fastpath and unregister offload hooks */
	bcm6856_xrdp_set_tcam_enabled(false);
	if (rnr->tcam) {
		unsigned long tflags;

		spin_lock_irqsave(&rnr->tcam_lock, tflags);
		writel(TCAM_OP_INVALIDATE_ALL, rnr->tcam + TCAM_INDIRECT_OP);
		bcm6856_tcam_wait_done_locked(rnr);
		spin_unlock_irqrestore(&rnr->tcam_lock, tflags);
	}
	bcm6856_xrdp_set_policer_mask(0U);
	if (rnr->cnpl)
		writel(0U, rnr->cnpl + CNPL_PER_UP);
	(void)bcm6856_xrdp_set_fastpath(false);
	bcm6856_xrdp_unregister_offload(&bcm6856_natc_offload_ops);

	/* 3. Stop profiler work before halting/power-gating cores */
	cancel_delayed_work_sync(&rnr->prof_work);

	/* 4. Detach & halt Cores 7..1 under rnr->lock, then free & NULL DDR rings */
	mutex_lock(&rnr->lock);
	for (c = (int)BCM6856_RNR_NUM_CORES - 1; c >= 1; c--) {
		if (rnr->cores[c].present && rnr->cores[c].role != BCM6856_ROLE_IDLE) {
			bcm6856_worker_detach_role_locked(rnr, (u32)c);
			bcm6856_worker_halt_locked(rnr, (u32)c);
			rnr->cores[c].role = BCM6856_ROLE_IDLE;
			rnr->cores[c].fw_loaded = false;
		}
	}
	if (rnr->dpi_ring_va) {
		dma_free_coherent(rnr->dev, BCM6856_DPI_RING_BYTES,
				  rnr->dpi_ring_va, rnr->dpi_ring_pa);
		rnr->dpi_ring_va = NULL;
		rnr->dpi_ring_pa = 0;
	}
	if (rnr->rxd_buf_va) {
		dma_unmap_single(rnr->dev, rnr->rxd_buf_pa,
				 BCM6856_RXD_BUF_BYTES, DMA_FROM_DEVICE);
		free_pages_exact(rnr->rxd_buf_va, BCM6856_RXD_BUF_BYTES);
		rnr->rxd_buf_va = NULL;
		rnr->rxd_buf_pa = 0;
	}
	if (rnr->rxd7_buf_va) {
		dma_unmap_single(rnr->dev, rnr->rxd7_buf_pa,
				 BCM6856_RXD_BUF_BYTES, DMA_FROM_DEVICE);
		free_pages_exact(rnr->rxd7_buf_va, BCM6856_RXD_BUF_BYTES);
		rnr->rxd7_buf_va = NULL;
		rnr->rxd7_buf_pa = 0;
	}

	/* 5. Flush NATC tables and explicitly disable NATC hardware DMA before freeing DDR */
	if (rnr->natc) {
		unsigned long flags;

		bcm6856_natc_flush(rnr, 0);
		bcm6856_natc_flush(rnr, 1);
		spin_lock_irqsave(&rnr->eng_lock, flags);
		writel(0U, rnr->natc + NATC_CONTROL_STATUS);
		writel(0U, rnr->natc + NATC_CONTROL_STATUS2);
		(void)readl(rnr->natc + NATC_CONTROL_STATUS);
		spin_unlock_irqrestore(&rnr->eng_lock, flags);
	}
	rnr->enabled = false;
	mutex_unlock(&rnr->lock);

	/* 6. Drain RCU flow frees before freeing NATC tables & destroying flow_ht */
	rcu_barrier();
	bcm6856_natc_free_tables(rnr);
	rhashtable_destroy(&rnr->flow_ht);
}

static const struct of_device_id bcm6856_rnr_of_match[] = {
	{ .compatible = "brcm,bcm6856-rnr-offload" },
	{ .compatible = "brcm,bcm6856-natc" },
	{ /* sentinel */ }
};
MODULE_DEVICE_TABLE(of, bcm6856_rnr_of_match);

static struct platform_driver bcm6856_rnr_driver = {
	.probe = bcm6856_rnr_probe,
	.remove = bcm6856_rnr_remove,
	.driver = {
		.name = "bcm6856-rnr-offload",
		.of_match_table = bcm6856_rnr_of_match,
		.suppress_bind_attrs = true,
	},
};

module_platform_driver(bcm6856_rnr_driver);

MODULE_AUTHOR("Broadcom BCM685xx OpenWrt Contributors");
MODULE_DESCRIPTION("Broadcom BCM685xx XRDP Runner & NATC transparent flow offload driver");
MODULE_LICENSE("GPL");
