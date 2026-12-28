// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Broadcom BCM68560_B1 PCM / NCO / ISI Clock & IUDMA Ping-Pong DMA Engine
 * (Ch 4 RX, Ch 5 TX, GIC_SPI 114, 5 ms / 40-sample 8 kHz ticks).
 */

#include <linux/delay.h>
#include <linux/dma-mapping.h>
#include <linux/errno.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/ktime.h>
#include <linux/of_device.h>
#include <linux/string.h>
#include <linux/unaligned.h>

#include "bcm6856_fxs.h"

#define BCM6856_IUDMA_RING_BYTES \
	(BCM6856_IUDMA_BD_COUNT * sizeof(struct bcm6856_iudma_bd))

/* 64-entry sine LUT (peak 5000, ~-16 dBFS) for Bell 202 Type-I FSK Caller ID */
static const s16 bcm6856_cid_sine64[64] = {
	    0,   490,   975,  1451,  1913,  2357,  2778,  3172,
	 3536,  3865,  4157,  4410,  4619,  4785,  4904,  4976,
	 5000,  4976,  4904,  4785,  4619,  4410,  4157,  3865,
	 3536,  3172,  2778,  2357,  1913,  1451,   975,   490,
	    0,  -490,  -975, -1451, -1913, -2357, -2778, -3172,
	-3536, -3865, -4157, -4410, -4619, -4785, -4904, -4976,
	-5000, -4976, -4904, -4785, -4619, -4410, -4157, -3865,
	-3536, -3172, -2778, -2357, -1913, -1451,  -975,  -490,
};

static inline u32 bcm6856_bd_arm_val(u32 idx)
{
	u32 flags = BCM6856_IUDMA_BD_OWN;

	if (idx == BCM6856_IUDMA_BD_COUNT - 1U)
		flags |= BCM6856_IUDMA_BD_WRAP;
	return (BCM6856_PCM_DMA_BUF_BYTES << BCM6856_IUDMA_BD_LEN_SHIFT) | flags;
}

static void bcm6856_iudma_rearm_bd(struct bcm6856_fxs *fxs,
				   struct bcm6856_iudma_bd *ring,
				   dma_addr_t buf_dma, u32 idx, u32 ch)
{
	struct bcm6856_iudma_bd *bd = &ring[idx];
	u32 ch_stat;

	bd->addr = cpu_to_le32((u32)(buf_dma + (u64)idx * BCM6856_PCM_DMA_BUF_BYTES));
	if (ch == BCM6856_IUDMA_CH_RX)
		dma_mb();
	else
		dma_wmb();
	WRITE_ONCE(bd->len_stat, cpu_to_le32(bcm6856_bd_arm_val(idx)));
	dma_wmb();

	ch_stat = readl_relaxed(fxs->pcm_base + BCM6856_IUDMA_CH_INT_STAT(ch));
	if (ch_stat) {
		writel_relaxed(ch_stat,
			       fxs->pcm_base + BCM6856_IUDMA_CH_INT_STAT(ch));
		wmb();
	}
	/* Kick channel enable after BD re-arm (matches BCM6856 IUDMA contract) */
	writel_relaxed(BCM6856_IUDMA_CH_CFG_ENABLE,
		       fxs->pcm_base + BCM6856_IUDMA_CH_CFG(ch));
}

static void bcm6856_pcm_fill_tx_buf(struct bcm6856_fxs *fxs, u8 *dst_slot_buf,
				    bool *need_alsa_work)
{
	s16 frame[BCM6856_PCM_TICK_SAMPLES];
	u32 k;

	if (fxs->cid.playing) {
		for (k = 0; k < BCM6856_PCM_TICK_SAMPLES; k++) {
			if (fxs->cid.playing)
				frame[k] = fxs_cid_sample(&fxs->cid,
							  bcm6856_cid_sine64);
			else
				frame[k] = 0;
		}
	} else if (fxs->tone_gen.mode != FXS_TONE_OFF) {
		bcm6856_fxs_tone_render(&fxs->tone_gen, frame,
					BCM6856_PCM_TICK_SAMPLES);
#if IS_ENABLED(CONFIG_SND_PCM)
	} else if (fxs->alsa_pb_running && fxs->alsa_pb_substream &&
		   fxs->alsa_pb_substream->runtime &&
		   fxs->alsa_pb_substream->runtime->dma_area) {
		struct snd_pcm_runtime *rt = fxs->alsa_pb_substream->runtime;
		const s16 *src = (const s16 *)rt->dma_area;
		u32 buf_frames = rt->buffer_size;
		u32 pos = fxs->alsa_pb_pos;
		u32 first = min_t(u32, BCM6856_PCM_TICK_SAMPLES,
				  buf_frames - pos);

		memcpy(frame, src + pos, first * sizeof(s16));
		if (first < BCM6856_PCM_TICK_SAMPLES)
			memcpy(frame + first, src,
			       (BCM6856_PCM_TICK_SAMPLES - first) * sizeof(s16));

		fxs->alsa_pb_pos = (pos + BCM6856_PCM_TICK_SAMPLES) % buf_frames;
		fxs->alsa_pb_period_acc += BCM6856_PCM_TICK_SAMPLES;
		if (fxs->alsa_pb_period_acc >= rt->period_size) {
			fxs->alsa_pb_period_acc %= rt->period_size;
			fxs->alsa_pb_elapsed = true;
			*need_alsa_work = true;
		}
#endif
	} else {
		u32 popped = bcm6856_fxs_fifo_pop(&fxs->tx_fifo, frame,
						  BCM6856_PCM_TICK_SAMPLES);
		if (popped < BCM6856_PCM_TICK_SAMPLES) {
			memset(frame + popped, 0,
			       (BCM6856_PCM_TICK_SAMPLES - popped) * sizeof(s16));
			if (popped > 0)
				fxs->tx_underruns++;
		}
	}

	memset(dst_slot_buf, 0, BCM6856_PCM_DMA_BUF_BYTES);
	for (k = 0; k < BCM6856_PCM_TICK_SAMPLES; k++) {
		u8 *p = dst_slot_buf + k * BCM6856_PCM_DMA_FRAME_STRIDE;

		if (fxs->swap_bytes)
			put_unaligned_be16((u16)frame[k], p);
		else
			put_unaligned_le16((u16)frame[k], p);
	}
}

static void bcm6856_pcm_service_rings(struct bcm6856_fxs *fxs, bool from_irq)
{
	s16 frame[BCM6856_PCM_TICK_SAMPLES];
	bool rx_moved = false;
	bool tx_moved = false;
	bool need_alsa_work = false;
	unsigned long flags;
	u32 iter, k;

	spin_lock_irqsave(&fxs->pcm_lock, flags);

	if (!fxs->dma_running) {
		spin_unlock_irqrestore(&fxs->pcm_lock, flags);
		return;
	}

	if (!from_irq)
		fxs->hrtimer_count++;

	/* Service completed RX ping-pong BDs on IUDMA channel 4 */
	for (iter = 0; iter < BCM6856_IUDMA_BD_COUNT; iter++) {
		u32 idx = fxs->rx_bd_idx;
		u32 st = le32_to_cpu(READ_ONCE(fxs->rx_ring[idx].len_stat));
		const u8 *slot_buf;
		u32 pushed;

		if (st & BCM6856_IUDMA_BD_OWN) {
			/* Resync ring index if another BD completed out of phase */
			u32 probe;
			bool found = false;

			for (probe = 1; probe < BCM6856_IUDMA_BD_COUNT; probe++) {
				u32 alt = (idx + probe) % BCM6856_IUDMA_BD_COUNT;

				st = le32_to_cpu(READ_ONCE(fxs->rx_ring[alt].len_stat));
				if (!(st & BCM6856_IUDMA_BD_OWN)) {
					idx = alt;
					found = true;
					break;
				}
			}
			if (!found)
				break;
		}

		dma_rmb();

		slot_buf = fxs->rx_buf + idx * BCM6856_PCM_DMA_BUF_BYTES;
		for (k = 0; k < BCM6856_PCM_TICK_SAMPLES; k++) {
			const u8 *p = slot_buf + k * BCM6856_PCM_DMA_FRAME_STRIDE;

			if (fxs->swap_bytes)
				frame[k] = (s16)get_unaligned_be16(p);
			else
				frame[k] = (s16)get_unaligned_le16(p);
		}

#if IS_ENABLED(CONFIG_SND_PCM)
		if (fxs->alsa_cap_running && fxs->alsa_cap_substream &&
		    fxs->alsa_cap_substream->runtime &&
		    fxs->alsa_cap_substream->runtime->dma_area) {
			struct snd_pcm_runtime *rt = fxs->alsa_cap_substream->runtime;
			s16 *dst = (s16 *)rt->dma_area;
			u32 buf_frames = rt->buffer_size;
			u32 pos = fxs->alsa_cap_pos;
			u32 first = min_t(u32, BCM6856_PCM_TICK_SAMPLES,
					  buf_frames - pos);

			memcpy(dst + pos, frame, first * sizeof(s16));
			if (first < BCM6856_PCM_TICK_SAMPLES)
				memcpy(dst, frame + first,
				       (BCM6856_PCM_TICK_SAMPLES - first) * sizeof(s16));

			fxs->alsa_cap_pos = (pos + BCM6856_PCM_TICK_SAMPLES) % buf_frames;
			fxs->alsa_cap_period_acc += BCM6856_PCM_TICK_SAMPLES;
			if (fxs->alsa_cap_period_acc >= rt->period_size) {
				fxs->alsa_cap_period_acc %= rt->period_size;
				fxs->alsa_cap_elapsed = true;
				need_alsa_work = true;
			}
		}
#endif

		if (atomic_read(&fxs->open_count) > 0) {
			pushed = bcm6856_fxs_fifo_push(&fxs->rx_fifo, frame,
						       BCM6856_PCM_TICK_SAMPLES);
			if (pushed < BCM6856_PCM_TICK_SAMPLES)
				fxs->rx_overruns++;
		}

		fxs->rx_frames++;
		rx_moved = true;
		fxs->rx_bd_idx = (idx + 1U) % BCM6856_IUDMA_BD_COUNT;

		bcm6856_iudma_rearm_bd(fxs, fxs->rx_ring, fxs->rx_buf_dma,
				       idx, BCM6856_IUDMA_CH_RX);
	}

	/* Service completed TX ping-pong BDs on IUDMA channel 5 */
	for (iter = 0; iter < BCM6856_IUDMA_BD_COUNT; iter++) {
		u32 idx = fxs->tx_bd_idx;
		u32 st = le32_to_cpu(READ_ONCE(fxs->tx_ring[idx].len_stat));
		u8 *slot_buf;

		if (st & BCM6856_IUDMA_BD_OWN) {
			u32 probe;
			bool found = false;

			for (probe = 1; probe < BCM6856_IUDMA_BD_COUNT; probe++) {
				u32 alt = (idx + probe) % BCM6856_IUDMA_BD_COUNT;

				st = le32_to_cpu(READ_ONCE(fxs->tx_ring[alt].len_stat));
				if (!(st & BCM6856_IUDMA_BD_OWN)) {
					idx = alt;
					found = true;
					break;
				}
			}
			if (!found)
				break;
		}

		slot_buf = fxs->tx_buf + idx * BCM6856_PCM_DMA_BUF_BYTES;
		bcm6856_pcm_fill_tx_buf(fxs, slot_buf, &need_alsa_work);

		fxs->tx_frames++;
		tx_moved = true;
		fxs->tx_bd_idx = (idx + 1U) % BCM6856_IUDMA_BD_COUNT;

		bcm6856_iudma_rearm_bd(fxs, fxs->tx_ring, fxs->tx_buf_dma,
				       idx, BCM6856_IUDMA_CH_TX);
	}

	spin_unlock_irqrestore(&fxs->pcm_lock, flags);

	if (rx_moved)
		wake_up_interruptible(&fxs->rx_wait);
	if (tx_moved)
		wake_up_interruptible(&fxs->tx_wait);
#if IS_ENABLED(CONFIG_SND_PCM)
	if (need_alsa_work)
		schedule_work(&fxs->alsa_notify_work);
#else
	(void)need_alsa_work;
#endif
}

static enum hrtimer_restart bcm6856_pcm_hrtimer_cb(struct hrtimer *timer)
{
	struct bcm6856_fxs *fxs = container_of(timer, struct bcm6856_fxs, pcm_timer);
	u64 next_ns = BCM6856_FXS_PCM_HRTIMER_NS;
	bool need_service = true;
	bool stalled = false;
	unsigned long flags;

	spin_lock_irqsave(&fxs->pcm_lock, flags);
	if (!fxs->dma_running) {
		spin_unlock_irqrestore(&fxs->pcm_lock, flags);
		return HRTIMER_NORESTART;
	}
	if (fxs->irq > 0 && fxs->irq_count > 8) {
		next_ns = BCM6856_FXS_PCM_WATCHDOG_NS;
		if (fxs->irq_count != fxs->hrtimer_last_irq_count) {
			fxs->hrtimer_last_irq_count = fxs->irq_count;
			need_service = false;
		} else {
			stalled = true;
		}
	} else {
		fxs->hrtimer_last_irq_count = fxs->irq_count;
	}
	spin_unlock_irqrestore(&fxs->pcm_lock, flags);

	if (need_service) {
		bcm6856_pcm_service_rings(fxs, false);
		if (stalled && READ_ONCE(fxs->dma_running)) {
			writel_relaxed(BCM6856_IUDMA_CH_CFG_ENABLE,
				       fxs->pcm_base + BCM6856_IUDMA_CH_CFG(BCM6856_IUDMA_CH_RX));
			writel_relaxed(BCM6856_IUDMA_CH_CFG_ENABLE,
				       fxs->pcm_base + BCM6856_IUDMA_CH_CFG(BCM6856_IUDMA_CH_TX));
		}
	}

	if (!READ_ONCE(fxs->dma_running))
		return HRTIMER_NORESTART;

	hrtimer_forward_now(timer, ns_to_ktime(next_ns));
	return HRTIMER_RESTART;
}

static irqreturn_t bcm6856_pcm_irq(int irq, void *dev_id)
{
	struct bcm6856_fxs *fxs = dev_id;
	u32 gbl_stat, rx_stat, tx_stat;
	unsigned long flags;

	gbl_stat = readl_relaxed(fxs->pcm_base + BCM6856_IUDMA_GBL_INT_STAT);
	if (!(gbl_stat & (BIT(BCM6856_IUDMA_CH_RX) | BIT(BCM6856_IUDMA_CH_TX))))
		return IRQ_NONE;

	rx_stat = readl_relaxed(fxs->pcm_base +
				BCM6856_IUDMA_CH_INT_STAT(BCM6856_IUDMA_CH_RX));
	tx_stat = readl_relaxed(fxs->pcm_base +
				BCM6856_IUDMA_CH_INT_STAT(BCM6856_IUDMA_CH_TX));

	if (rx_stat)
		writel_relaxed(rx_stat, fxs->pcm_base +
			       BCM6856_IUDMA_CH_INT_STAT(BCM6856_IUDMA_CH_RX));
	if (tx_stat)
		writel_relaxed(tx_stat, fxs->pcm_base +
			       BCM6856_IUDMA_CH_INT_STAT(BCM6856_IUDMA_CH_TX));
	wmb();

	spin_lock_irqsave(&fxs->pcm_lock, flags);
	fxs->irq_count++;
	if ((rx_stat | tx_stat) & BCM6856_IUDMA_INT_NOTVLD) {
		bool audio_active = atomic_read(&fxs->open_count) > 0 ||
				    fxs->tone_gen.mode != FXS_TONE_OFF ||
				    fxs->cid.playing;
#if IS_ENABLED(CONFIG_SND_PCM)
		audio_active = audio_active ||
			       fxs->alsa_pb_running || fxs->alsa_cap_running;
#endif
		if (audio_active)
			fxs->dma_errors++;
	}
	spin_unlock_irqrestore(&fxs->pcm_lock, flags);

	bcm6856_pcm_service_rings(fxs, true);
	return IRQ_HANDLED;
}

int bcm6856_pcm_alloc_rings(struct bcm6856_fxs *fxs)
{
	int ret;

	/* spi_device has no default DMA ops/mask; coerce mask first to avoid noisy warning */
	ret = dma_coerce_mask_and_coherent(fxs->dev, DMA_BIT_MASK(32));
	if (ret) {
		dev_err(fxs->dev, "failed to set 32-bit DMA mask: %d\n", ret);
		return ret;
	}

	if (fxs->dev->of_node) {
		ret = of_dma_configure(fxs->dev, fxs->dev->of_node, true);
		if (ret)
			dev_warn(fxs->dev, "of_dma_configure returned %d\n", ret);
	}

	ret = dma_set_mask_and_coherent(fxs->dev, DMA_BIT_MASK(32));
	if (ret) {
		dev_err(fxs->dev, "failed to confirm 32-bit DMA mask: %d\n", ret);
		return ret;
	}

	fxs->rx_ring = dma_alloc_coherent(fxs->dev, BCM6856_IUDMA_RING_BYTES,
					  &fxs->rx_ring_dma, GFP_KERNEL);
	if (!fxs->rx_ring)
		return -ENOMEM;

	fxs->tx_ring = dma_alloc_coherent(fxs->dev, BCM6856_IUDMA_RING_BYTES,
					  &fxs->tx_ring_dma, GFP_KERNEL);
	if (!fxs->tx_ring)
		goto err_free;

	fxs->rx_buf = dma_alloc_coherent(fxs->dev, BCM6856_PCM_DMA_SLAB_BYTES,
					 &fxs->rx_buf_dma, GFP_KERNEL);
	if (!fxs->rx_buf)
		goto err_free;

	fxs->tx_buf = dma_alloc_coherent(fxs->dev, BCM6856_PCM_DMA_SLAB_BYTES,
					 &fxs->tx_buf_dma, GFP_KERNEL);
	if (!fxs->tx_buf)
		goto err_free;

	hrtimer_setup(&fxs->pcm_timer, bcm6856_pcm_hrtimer_cb,
		      CLOCK_MONOTONIC, HRTIMER_MODE_REL);

	if (fxs->irq > 0) {
		ret = request_irq(fxs->irq, bcm6856_pcm_irq,
				  0, BCM6856_FXS_DRV_NAME, fxs);
		if (ret) {
			dev_warn(fxs->dev,
				 "PCM IUDMA IRQ %d request failed (%d), using hrtimer fallback\n",
				 fxs->irq, ret);
			fxs->irq = 0;
		} else {
			fxs->irq_requested = true;
		}
	}

	return 0;

err_free:
	bcm6856_pcm_free_rings(fxs);
	return -ENOMEM;
}

void bcm6856_pcm_free_rings(struct bcm6856_fxs *fxs)
{
	if (fxs->irq_requested) {
		free_irq(fxs->irq, fxs);
		fxs->irq_requested = false;
	}
	if (fxs->tx_buf) {
		dma_free_coherent(fxs->dev, BCM6856_PCM_DMA_SLAB_BYTES,
				  fxs->tx_buf, fxs->tx_buf_dma);
		fxs->tx_buf = NULL;
	}
	if (fxs->rx_buf) {
		dma_free_coherent(fxs->dev, BCM6856_PCM_DMA_SLAB_BYTES,
				  fxs->rx_buf, fxs->rx_buf_dma);
		fxs->rx_buf = NULL;
	}
	if (fxs->tx_ring) {
		dma_free_coherent(fxs->dev, BCM6856_IUDMA_RING_BYTES,
				  fxs->tx_ring, fxs->tx_ring_dma);
		fxs->tx_ring = NULL;
	}
	if (fxs->rx_ring) {
		dma_free_coherent(fxs->dev, BCM6856_IUDMA_RING_BYTES,
				  fxs->rx_ring, fxs->rx_ring_dma);
		fxs->rx_ring = NULL;
	}
}

int bcm6856_pcm_start_iface(struct bcm6856_fxs *fxs)
{
	if (fxs->iface_started)
		return 0;

	/* 1. Power/route PCM bus mux (0x83058600 = 0x5, matches pmc_pcm_power_up) */
	writel(BCM6856_PCM_MUX_ENABLE_VAL, fxs->pcm_mux_base);
	msleep(5);

	/* 2. Quiesce IUDMA before configuring PCM/NCO/ISI clocks */
	writel(0, fxs->pcm_base + BCM6856_IUDMA_GBL_INT_MASK);
	writel(0, fxs->pcm_base + BCM6856_IUDMA_CTRL_CFG);
	writel(0, fxs->pcm_base + BCM6856_PCM_SLOT_ALLOC_0);
	writel(0, fxs->pcm_base + BCM6856_PCM_SLOT_ALLOC_1);
	writel(0, fxs->pcm_base + BCM6856_PCM_SLOT_ALLOC_2);
	writel(0, fxs->pcm_base + BCM6856_PCM_SLOT_ALLOC_3);

	/* 3. Exact OEM dsphal.ko pcm_clk_init() sequence for ISI mode */
	writel(BCM6856_PCM_CTRL_INIT_BASE, fxs->pcm_base + BCM6856_PCM_CTRL);
	writel(0, fxs->pcm_base + BCM6856_PCM_CHAN_CTRL);
	writel(0, fxs->pcm_base + BCM6856_PCM_INT_MASK);
	writel(BCM6856_PCM_NCO_FCW_VAL, fxs->pcm_base + BCM6856_PCM_NCO_FCW);
	writel(BCM6856_PCM_NCO_SHIFT_ISI,
	       fxs->pcm_base + BCM6856_PCM_NCO_SHIFT_SCALE);
	writel(0, fxs->pcm_base + BCM6856_PCM_ZSI_CFG);
	writel(BCM6856_PCM_ISI_ENABLE, fxs->pcm_base + BCM6856_PCM_ISI_CFG);

	/* Latch NCO FCW via MUX_CNTL strobe sequence: 0xb0 -> 0x30 -> 0x70 -> 0x30 */
	writel(0x000000b0U, fxs->pcm_base + BCM6856_PCM_NCO_MUX_CNTL);
	udelay(10);
	writel(0x00000030U, fxs->pcm_base + BCM6856_PCM_NCO_MUX_CNTL);
	udelay(10);
	writel(0x00000070U, fxs->pcm_base + BCM6856_PCM_NCO_MUX_CNTL);
	udelay(10);
	writel(0x00000030U, fxs->pcm_base + BCM6856_PCM_NCO_MUX_CNTL);
	msleep(2);

	/* Apply ISI mode bits & divider (0x2341c010) */
	writel(BCM6856_PCM_CTRL_ISI_INIT, fxs->pcm_base + BCM6856_PCM_CTRL);
	wmb();
	msleep(5);

	fxs->iface_started = true;
	return 0;
}

void bcm6856_pcm_enable_clk_run(struct bcm6856_fxs *fxs)
{
	u32 ctrl = readl(fxs->pcm_base + BCM6856_PCM_CTRL);

	if (!(ctrl & BCM6856_PCM_CTRL_ENABLE)) {
		writel(ctrl | BCM6856_PCM_CTRL_ENABLE,
		       fxs->pcm_base + BCM6856_PCM_CTRL);
		wmb();
		msleep(5);
	}
}

static void bcm6856_iudma_halt_ch(struct bcm6856_fxs *fxs, u32 ch)
{
	int i;

	writel(BCM6856_IUDMA_CH_CFG_HALT,
	       fxs->pcm_base + BCM6856_IUDMA_CH_CFG(ch));
	for (i = 0; i < 200; i++) {
		if (!(readl(fxs->pcm_base + BCM6856_IUDMA_CH_CFG(ch)) &
		      BCM6856_IUDMA_CH_CFG_ENABLE))
			break;
		udelay(100);
	}
	writel(BCM6856_IUDMA_CH_CFG_DISABLE,
	       fxs->pcm_base + BCM6856_IUDMA_CH_CFG(ch));
}

static void bcm6856_iudma_setup_ch(struct bcm6856_fxs *fxs, u32 ch,
				   struct bcm6856_iudma_bd *ring,
				   dma_addr_t ring_dma, dma_addr_t buf_dma)
{
	u32 i;

	for (i = 0; i < BCM6856_IUDMA_BD_COUNT; i++) {
		ring[i].addr = cpu_to_le32((u32)(buf_dma +
						 (u64)i * BCM6856_PCM_DMA_BUF_BYTES));
		ring[i].len_stat = cpu_to_le32(bcm6856_bd_arm_val(i));
	}
	dma_wmb();

	writel(0, fxs->pcm_base + BCM6856_IUDMA_CH_INT_MASK(ch));
	writel(BCM6856_IUDMA_INT_ALL,
	       fxs->pcm_base + BCM6856_IUDMA_CH_INT_STAT(ch));
	writel(1U, fxs->pcm_base + BCM6856_IUDMA_CH_MAX_BURST(ch));

	writel((u32)ring_dma, fxs->pcm_base + BCM6856_IUDMA_STRAM_BASE(ch));
	writel(0, fxs->pcm_base + BCM6856_IUDMA_STRAM_STATE(ch));
	writel(0, fxs->pcm_base + BCM6856_IUDMA_STRAM_LEN(ch));
	writel(0, fxs->pcm_base + BCM6856_IUDMA_STRAM_BUFPTR(ch));
	writel(BCM6856_IUDMA_INT_ENABLE_MASK,
	       fxs->pcm_base + BCM6856_IUDMA_CH_INT_MASK(ch));
}

int bcm6856_pcm_start_dma(struct bcm6856_fxs *fxs)
{
	unsigned long flags;

	if (fxs->dma_running)
		return 0;

	/* Quiesce & reset IUDMA channels 4 (RX) and 5 (TX) */
	writel(0, fxs->pcm_base + BCM6856_IUDMA_GBL_INT_MASK);
	writel(0, fxs->pcm_base + BCM6856_IUDMA_CTRL_CFG);
	bcm6856_iudma_halt_ch(fxs, BCM6856_IUDMA_CH_RX);
	bcm6856_iudma_halt_ch(fxs, BCM6856_IUDMA_CH_TX);
	writel(BIT(BCM6856_IUDMA_CH_RX) | BIT(BCM6856_IUDMA_CH_TX),
	       fxs->pcm_base + BCM6856_IUDMA_CTRL_RST);
	msleep(10);
	writel(0, fxs->pcm_base + BCM6856_IUDMA_CTRL_RST);

	memset(fxs->rx_buf, 0, BCM6856_PCM_DMA_SLAB_BYTES);
	memset(fxs->tx_buf, 0, BCM6856_PCM_DMA_SLAB_BYTES);

	spin_lock_irqsave(&fxs->pcm_lock, flags);
	bcm6856_fxs_fifo_reset(&fxs->rx_fifo);
	bcm6856_fxs_fifo_reset(&fxs->tx_fifo);
	fxs->rx_bd_idx = 0;
	fxs->tx_bd_idx = 0;
	fxs->hrtimer_last_irq_count = fxs->irq_count;

	bcm6856_iudma_setup_ch(fxs, BCM6856_IUDMA_CH_RX, fxs->rx_ring,
			       fxs->rx_ring_dma, fxs->rx_buf_dma);
	bcm6856_iudma_setup_ch(fxs, BCM6856_IUDMA_CH_TX, fxs->tx_ring,
			       fxs->tx_ring_dma, fxs->tx_buf_dma);

	/* Allocate 16-bit timeslot 0 (8-bit slots 0 & 1) */
	writel(0x00000001U, fxs->pcm_base + BCM6856_PCM_SLOT_ALLOC_0);
	writel(0, fxs->pcm_base + BCM6856_PCM_SLOT_ALLOC_1);
	writel(0, fxs->pcm_base + BCM6856_PCM_SLOT_ALLOC_2);
	writel(0, fxs->pcm_base + BCM6856_PCM_SLOT_ALLOC_3);

	/* Unmask global RX channel 4 interrupt (drives both RX & TX every 5 ms) */
	writel(BIT(BCM6856_IUDMA_CH_RX),
	       fxs->pcm_base + BCM6856_IUDMA_GBL_INT_MASK);
	writel(BCM6856_IUDMA_CH_CFG_ENABLE,
	       fxs->pcm_base + BCM6856_IUDMA_CH_CFG(BCM6856_IUDMA_CH_RX));
	writel(BCM6856_IUDMA_CH_CFG_ENABLE,
	       fxs->pcm_base + BCM6856_IUDMA_CH_CFG(BCM6856_IUDMA_CH_TX));
	writel(BCM6856_IUDMA_CTRL_ENABLE,
	       fxs->pcm_base + BCM6856_IUDMA_CTRL_CFG);

	/* Enable PCM core (PCM_CTRL |= BIT(31)) */
	writel(BCM6856_PCM_CTRL_ISI_INIT | BCM6856_PCM_CTRL_ENABLE,
	       fxs->pcm_base + BCM6856_PCM_CTRL);
	wmb();

	fxs->dma_running = true;
	spin_unlock_irqrestore(&fxs->pcm_lock, flags);

	hrtimer_start(&fxs->pcm_timer, ns_to_ktime(BCM6856_FXS_PCM_HRTIMER_NS),
		      HRTIMER_MODE_REL);

	return 0;
}

void bcm6856_pcm_stop_dma(struct bcm6856_fxs *fxs)
{
	unsigned long flags;

	spin_lock_irqsave(&fxs->pcm_lock, flags);
	fxs->dma_running = false;
	writel(0, fxs->pcm_base + BCM6856_IUDMA_GBL_INT_MASK);
	writel(0, fxs->pcm_base + BCM6856_IUDMA_CH_INT_MASK(BCM6856_IUDMA_CH_RX));
	writel(0, fxs->pcm_base + BCM6856_IUDMA_CH_INT_MASK(BCM6856_IUDMA_CH_TX));
	spin_unlock_irqrestore(&fxs->pcm_lock, flags);

	hrtimer_cancel(&fxs->pcm_timer);

	bcm6856_iudma_halt_ch(fxs, BCM6856_IUDMA_CH_RX);
	bcm6856_iudma_halt_ch(fxs, BCM6856_IUDMA_CH_TX);
	writel(0, fxs->pcm_base + BCM6856_IUDMA_CTRL_CFG);
	writel(0, fxs->pcm_base + BCM6856_PCM_SLOT_ALLOC_0);
	/* Keep PCM_NCO & PCM_ISI_CFG running so Si32192 ISI stays alive for HV discharge */
	wmb();

	if (fxs->irq > 0)
		synchronize_irq(fxs->irq);
}

void bcm6856_pcm_set_tone(struct bcm6856_fxs *fxs, u32 tone_mode)
{
	unsigned long flags;

	if (tone_mode >= FXS_TONE_MAX)
		tone_mode = FXS_TONE_OFF;

	spin_lock_irqsave(&fxs->pcm_lock, flags);
	bcm6856_fxs_tone_set(&fxs->tone_gen, tone_mode);
	spin_unlock_irqrestore(&fxs->pcm_lock, flags);
}

u32 bcm6856_pcm_get_tone(struct bcm6856_fxs *fxs)
{
	unsigned long flags;
	u32 mode;

	spin_lock_irqsave(&fxs->pcm_lock, flags);
	mode = fxs->tone_gen.mode;
	spin_unlock_irqrestore(&fxs->pcm_lock, flags);
	return mode;
}

void bcm6856_pcm_cancel_cid(struct bcm6856_fxs *fxs)
{
	unsigned long flags;

	spin_lock_irqsave(&fxs->pcm_lock, flags);
	memset(&fxs->cid, 0, sizeof(fxs->cid));
	spin_unlock_irqrestore(&fxs->pcm_lock, flags);
}

void bcm6856_pcm_reset_fifos(struct bcm6856_fxs *fxs)
{
	unsigned long flags;

	spin_lock_irqsave(&fxs->pcm_lock, flags);
	bcm6856_fxs_fifo_reset(&fxs->rx_fifo);
	bcm6856_fxs_fifo_reset(&fxs->tx_fifo);
	spin_unlock_irqrestore(&fxs->pcm_lock, flags);
}
