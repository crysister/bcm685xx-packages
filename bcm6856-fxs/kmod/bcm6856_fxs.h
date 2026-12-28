/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Internal definitions, locking hierarchy, and module prototypes for the
 * clean-room Broadcom BCM68560_B1 + Si32192-FM1 zero-blob FXS driver.
 */

#ifndef _BCM6856_FXS_H_
#define _BCM6856_FXS_H_

#include <linux/atomic.h>
#include <linux/cache.h>
#include <linux/cdev.h>
#include <linux/device.h>
#include <linux/gpio/consumer.h>
#include <linux/hrtimer.h>
#include <linux/kobject.h>
#include <linux/kref.h>
#include <linux/leds.h>
#include <linux/mutex.h>
#include <linux/spi/spi.h>
#include <linux/spinlock.h>
#include <linux/types.h>
#include <linux/wait.h>
#include <linux/workqueue.h>

#if IS_ENABLED(CONFIG_SND_PCM)
#include <sound/core.h>
#include <sound/initval.h>
#include <sound/pcm.h>
#endif

#include "bcm6856_pcm_hw.h"
#include "si3219x_hw.h"
#include <linux/bcm6856_fxs.h>
#include "bcm6856_fxs_dsp.h"
#include "fxs-cid.h"

#define BCM6856_FXS_DRV_NAME		"bcm6856-fxs"
#define BCM6856_FXS_POLL_INTERVAL_MS	20u
#define BCM6856_FXS_PCM_HRTIMER_NS	(5ULL * 1000ULL * 1000ULL)  /* 5 ms safety net */
#define BCM6856_FXS_PCM_WATCHDOG_NS	(50ULL * 1000ULL * 1000ULL) /* 50 ms IRQ stall watchdog */

/*
 * Locking Hierarchy:
 *   1. slic_lock (mutex, sleeping context): ISI/SPI CS7, Si32192 regs/RAM,
 *      DC-DC, linefeed, ringing cadence, AC profile, gain, hook polling.
 *   2. pcm_lock (spinlock_t, irqsave): BCM6856 PCM IUDMA ch4/ch5 ping-pong BDs,
 *      8192-sample RX/TX FIFOs, tone synth, CID FSK, ALSA pointers, counters.
 *      Ordering: slic_lock -> pcm_lock (NEVER pcm_lock -> slic_lock).
 */
struct bcm6856_fxs {
	struct kref kref;
	struct device *dev;
	struct spi_device *spi;
	void __iomem *pcm_base;		/* 0xff860000 (0x2000) */
	void __iomem *pcm_mux_base;	/* 0x83058600 (0x10) */

	struct gpio_desc *reset_gpio;
	int irq;
	bool irq_requested;

	/* Hardware / runtime configuration */
	u16 tx_slot_bit;
	u16 rx_slot_bit;
	u32 rx_acgain_override;
	u32 tx_acgain_override;
	s32 tx_gain_db;
	s32 rx_gain_db;
	bool swap_bytes;
	bool auto_mode;
	bool highpass;
	bool skip_lbcal;

	/* Core locks & lifecycle flags */
	struct mutex slic_lock;
	spinlock_t pcm_lock;
	bool shutting_down;
	bool iface_started;
	bool dma_running;
	bool dcdc_powered;

	/* BCM6856 PCM IUDMA ch4 (RX) & ch5 (TX) 2-BD ping-pong rings */
	struct bcm6856_iudma_bd *rx_ring;
	struct bcm6856_iudma_bd *tx_ring;
	dma_addr_t rx_ring_dma;
	dma_addr_t tx_ring_dma;
	u8 *rx_buf;
	u8 *tx_buf;
	dma_addr_t rx_buf_dma;
	dma_addr_t tx_buf_dma;
	u32 rx_bd_idx;
	u32 tx_bd_idx;
	struct hrtimer pcm_timer;

	/* Audio FIFOs, tone synth, CID FSK, waitqueues & counters (pcm_lock) */
	struct bcm6856_fxs_fifo rx_fifo;
	struct bcm6856_fxs_fifo tx_fifo;
	struct bcm6856_fxs_tone_gen tone_gen;
	struct fxs_cid cid;
	u32 default_dial_tone;
	u32 cdev_write_count;
	wait_queue_head_t rx_wait;
	wait_queue_head_t tx_wait;
	atomic_t open_count;
	atomic_t hook_seq;

	u64 rx_frames;
	u64 tx_frames;
	u64 rx_overruns;
	u64 tx_underruns;
	u64 dma_errors;
	u64 irq_count;
	u64 hrtimer_count;
	u64 hrtimer_last_irq_count;

	/* Si32192 state (slic_lock) */
	u8 chip_id;
	u8 chip_part;
	u8 chip_rev;
	u32 state;
	u32 ring_mode;
	u32 ring_preset;
	u32 ac_profile;
	u32 loopback;
	u32 hook;
	u8 hook_debounce_raw;
	u8 hook_debounce_cnt;
	s32 last_vbat_mv;
	bool ring_cad_active;
	u64 ring_cad_start_ns;
	struct delayed_work poll_work;

	/* Character device & sysfs class */
	dev_t devt;
	struct kobject cdev_kobj;
	struct cdev cdev;
	struct class *fxs_class;
	struct device *fxs_dev;

#if IS_ENABLED(CONFIG_LEDS_TRIGGERS)
	struct led_trigger *led_trig;
#endif

#if IS_ENABLED(CONFIG_SND_PCM)
	struct snd_card *alsa_card;
	struct snd_pcm *alsa_pcm;
	struct mutex alsa_notify_lock;
	struct work_struct alsa_notify_work;
	struct snd_pcm_substream *alsa_pb_substream;
	struct snd_pcm_substream *alsa_cap_substream;
	bool alsa_pb_running;
	bool alsa_cap_running;
	bool alsa_pb_elapsed;
	bool alsa_cap_elapsed;
	u32 alsa_pb_pos;
	u32 alsa_cap_pos;
	u32 alsa_pb_period_acc;
	u32 alsa_cap_period_acc;
#endif

	/* DMA-safe cacheline-aligned SPI/ISI transfer buffers (serialized by slic_lock) */
	u8 isi_tx ____cacheline_aligned;
	u8 isi_rx ____cacheline_aligned;
};

/* =========================================================================
 * Pinmux & HSSPI CS7 ISI Transport (bcm6856_isi.c)
 * ========================================================================= */

int bcm6856_isi_init_hw(struct bcm6856_fxs *fxs);
void bcm6856_isi_reset_slic(struct bcm6856_fxs *fxs);
int bcm6856_isi_read_reg(struct bcm6856_fxs *fxs, u8 reg, u8 *val);
int bcm6856_isi_write_reg(struct bcm6856_fxs *fxs, u8 reg, u8 val);

/* =========================================================================
 * BCM6856 PCM / NCO / ISI / IUDMA Engine (bcm6856_pcm.c)
 * ========================================================================= */

int bcm6856_pcm_alloc_rings(struct bcm6856_fxs *fxs);
void bcm6856_pcm_free_rings(struct bcm6856_fxs *fxs);
int bcm6856_pcm_start_iface(struct bcm6856_fxs *fxs);
void bcm6856_pcm_enable_clk_run(struct bcm6856_fxs *fxs);
int bcm6856_pcm_start_dma(struct bcm6856_fxs *fxs);
void bcm6856_pcm_stop_dma(struct bcm6856_fxs *fxs);
void bcm6856_pcm_set_tone(struct bcm6856_fxs *fxs, u32 tone_mode);
u32 bcm6856_pcm_get_tone(struct bcm6856_fxs *fxs);
void bcm6856_pcm_cancel_cid(struct bcm6856_fxs *fxs);
void bcm6856_pcm_reset_fifos(struct bcm6856_fxs *fxs);

/* =========================================================================
 * Si32192 Zero-Blob ROM DSP Backend (bcm6856_si3219x.c)
 * ========================================================================= */

int si3219x_read_reg(struct bcm6856_fxs *fxs, u8 reg, u8 *val);
int si3219x_write_reg(struct bcm6856_fxs *fxs, u8 reg, u8 val);
int si3219x_read_ram(struct bcm6856_fxs *fxs, u16 addr, u32 *val);
int si3219x_write_ram(struct bcm6856_fxs *fxs, u16 addr, u32 val);

int si3219x_probe_and_init(struct bcm6856_fxs *fxs);
void si3219x_power_down(struct bcm6856_fxs *fxs);

int si3219x_set_state(struct bcm6856_fxs *fxs, u32 state);
int si3219x_set_ring(struct bcm6856_fxs *fxs, u32 ring_mode);
int si3219x_set_ring_cid(struct bcm6856_fxs *fxs, const struct fxs_cid *cid);
int si3219x_set_ring_preset(struct bcm6856_fxs *fxs, u32 preset);
int si3219x_set_ac_profile(struct bcm6856_fxs *fxs, u32 profile);
int si3219x_set_gains_locked(struct bcm6856_fxs *fxs, s32 tx_db, s32 rx_db);
int si3219x_set_highpass(struct bcm6856_fxs *fxs, bool enable);
int si3219x_set_loopback(struct bcm6856_fxs *fxs, bool enable);
int si3219x_read_vbat_mv(struct bcm6856_fxs *fxs, s32 *vbat_mv);
void si3219x_poll_work_fn(struct work_struct *work);

/* LED trigger helper (bcm6856_fxs_main.c) */
void bcm6856_fxs_update_led(struct bcm6856_fxs *fxs);

#endif /* _BCM6856_FXS_H_ */
