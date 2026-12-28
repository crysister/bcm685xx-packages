// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Broadcom BCM68560_B1 (Tianyi TEWA-1108V) + Si32192-FM1 Zero-Blob FXS Driver:
 *   - SPI device driver bound to HSSPI CS7 ("brcm,bcm6856-fxs")
 *   - /dev/fxs0 character device (8000 Hz mono S16_LE PCM + FXS_IOC_* ioctls)
 *   - /sys/class/fxs/fxs0/ telemetry and control attributes
 *   - Optional ALSA PCM full-duplex sound card (CONFIG_SND_PCM)
 *   - LED trigger "fxs0" (bound to front-panel green:voip1 on GPIO 2)
 */

#include <linux/compat.h>
#include <linux/device.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/gpio/consumer.h>
#include <linux/io.h>
#include <linux/kernel.h>
#include <linux/mod_devicetable.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/of_irq.h>
#include <linux/poll.h>
#include <linux/slab.h>
#include <linux/spi/spi.h>
#include <linux/string.h>
#include <linux/sysfs.h>
#include <linux/uaccess.h>

#include "bcm6856_fxs.h"

/* =========================================================================
 * Module Parameters
 * ========================================================================= */

static int tx_slot_bit = -1;
module_param(tx_slot_bit, int, 0444);
MODULE_PARM_DESC(tx_slot_bit,
		 "Override Si32192 PCM TX start PCLK bit offset (-1 = DT/default 1)");

static int rx_slot_bit = -1;
module_param(rx_slot_bit, int, 0444);
MODULE_PARM_DESC(rx_slot_bit,
		 "Override Si32192 PCM RX start PCLK bit offset (-1 = DT/default 1)");

static unsigned int rx_acgain;
module_param(rx_acgain, uint, 0444);
MODULE_PARM_DESC(rx_acgain,
		 "Optional raw 29-bit RAM override for RXACGAIN (0x0220)");

static unsigned int tx_acgain;
module_param(tx_acgain, uint, 0444);
MODULE_PARM_DESC(tx_acgain,
		 "Optional raw 29-bit RAM override for TXACGAIN (0x0221/0x038a)");

static int tx_gain_db;
module_param(tx_gain_db, int, 0444);
MODULE_PARM_DESC(tx_gain_db,
		 "Initial capture gain trim in dB (-24..+12, default 0)");

static int rx_gain_db;
module_param(rx_gain_db, int, 0444);
MODULE_PARM_DESC(rx_gain_db,
		 "Initial playback gain trim in dB (-24..+12, default 0)");

static int ac_profile = FXS_AC_PROFILE_CN;
module_param(ac_profile, int, 0444);
MODULE_PARM_DESC(ac_profile,
		 "Initial AC impedance profile (0=600R, 1=CN PSTN [default], 2=RAW)");

static int ring_preset = FXS_RING_PRESET_CN_25HZ;
module_param(ring_preset, int, 0444);
MODULE_PARM_DESC(ring_preset,
		 "Initial ringing preset (0=CN 25 Hz, 1=US 20 Hz)");

static bool swap_bytes = true;
module_param(swap_bytes, bool, 0444);
MODULE_PARM_DESC(swap_bytes,
		 "Byte-swap 16-bit PCM DMA samples (big-endian on wire, default true)");

static bool auto_mode = true;
module_param(auto_mode, bool, 0444);
MODULE_PARM_DESC(auto_mode,
		 "Automatic standby<->active and dial tone on hook transitions (default true)");

static bool skip_lbcal;
module_param(skip_lbcal, bool, 0444);
MODULE_PARM_DESC(skip_lbcal,
		 "Skip longitudinal balance calibration Pass 3 (default false)");

/* =========================================================================
 * LED Trigger Helper
 * ========================================================================= */

void bcm6856_fxs_update_led(struct bcm6856_fxs *fxs)
{
#if IS_ENABLED(CONFIG_LEDS_TRIGGERS)
	if (!fxs->led_trig)
		return;

	if (fxs->ring_mode != FXS_RING_OFF || fxs->state == FXS_STATE_RING) {
		led_trigger_blink(fxs->led_trig, 250, 250);
	} else {
		/* Cancel software blink cleanly before setting steady state on sleeping GPIO LEDs */
		led_trigger_blink(fxs->led_trig, 0, 1);
		led_trigger_event(fxs->led_trig,
				  READ_ONCE(fxs->hook) ? LED_FULL : LED_OFF);
	}
#else
	(void)fxs;
#endif
}

/* =========================================================================
 * String Name Tables for Sysfs
 * ========================================================================= */

static const char * const fxs_state_names[FXS_STATE_MAX] = {
	[FXS_STATE_DISCONNECT] = "disconnect",
	[FXS_STATE_STANDBY]    = "standby",
	[FXS_STATE_ACTIVE]     = "active",
	[FXS_STATE_POLREV]     = "polrev",
	[FXS_STATE_RING]       = "ring",
};

static const char * const fxs_ring_names[FXS_RING_MAX] = {
	[FXS_RING_OFF]     = "off",
	[FXS_RING_CADENCE] = "cadence",
	[FXS_RING_CONT]    = "cont",
};

static const char * const fxs_tone_names[FXS_TONE_MAX] = {
	[FXS_TONE_OFF]      = "off",
	[FXS_TONE_DIAL]     = "dial",
	[FXS_TONE_US_DIAL]  = "us_dial",
	[FXS_TONE_JP_DIAL]  = "jp_dial",
	[FXS_TONE_BUSY]     = "busy",
	[FXS_TONE_RINGBACK] = "ringback",
	[FXS_TONE_CED]      = "ced",
	[FXS_TONE_1KHZ]     = "1khz",
};

static const char * const fxs_ac_names[FXS_AC_PROFILE_MAX] = {
	[FXS_AC_PROFILE_600R] = "600r",
	[FXS_AC_PROFILE_CN]   = "cn",
	[FXS_AC_PROFILE_RAW]  = "raw",
};

static const char * const fxs_ring_preset_names[FXS_RING_PRESET_MAX] = {
	[FXS_RING_PRESET_CN_25HZ] = "cn_25hz",
	[FXS_RING_PRESET_US_20HZ] = "us_20hz",
};

static int fxs_parse_enum(const char *buf, const char * const *names,
			  size_t count, u32 *out)
{
	size_t i;
	u32 val;

	for (i = 0; i < count; i++) {
		if (sysfs_streq(buf, names[i])) {
			*out = (u32)i;
			return 0;
		}
	}

	if (kstrtou32(buf, 0, &val) == 0 && val < count) {
		*out = val;
		return 0;
	}

	return -EINVAL;
}

/* =========================================================================
 * Lifetime Management (kref + cdev parent kobject)
 * ========================================================================= */

static void bcm6856_fxs_kref_release(struct kref *kref)
{
	struct bcm6856_fxs *fxs = container_of(kref, struct bcm6856_fxs, kref);

	kfree(fxs);
}

static void bcm6856_fxs_cdev_kobj_release(struct kobject *kobj)
{
	struct bcm6856_fxs *fxs = container_of(kobj, struct bcm6856_fxs, cdev_kobj);

	kref_put(&fxs->kref, bcm6856_fxs_kref_release);
}

static const struct kobj_type bcm6856_fxs_cdev_ktype = {
	.release = bcm6856_fxs_cdev_kobj_release,
};

/* =========================================================================
 * /dev/fxs0 Character Device
 * ========================================================================= */

struct bcm6856_fxs_file_ctx {
	struct bcm6856_fxs *fxs;
	int hook_seq;
	bool write_open;
};

static int bcm6856_fxs_open(struct inode *inode, struct file *filp)
{
	struct bcm6856_fxs *fxs = container_of(inode->i_cdev,
					       struct bcm6856_fxs, cdev);
	struct bcm6856_fxs_file_ctx *ctx;
	bool want_write = (filp->f_mode & FMODE_WRITE) != 0;
	unsigned long flags;

	if (!kref_get_unless_zero(&fxs->kref))
		return -ENODEV;

	if (READ_ONCE(fxs->shutting_down)) {
		kref_put(&fxs->kref, bcm6856_fxs_kref_release);
		return -ENODEV;
	}

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx) {
		kref_put(&fxs->kref, bcm6856_fxs_kref_release);
		return -ENOMEM;
	}

	if (want_write) {
		spin_lock_irqsave(&fxs->pcm_lock, flags);
#if IS_ENABLED(CONFIG_SND_PCM)
		if (fxs->alsa_pb_substream) {
			spin_unlock_irqrestore(&fxs->pcm_lock, flags);
			kfree(ctx);
			kref_put(&fxs->kref, bcm6856_fxs_kref_release);
			return -EBUSY;
		}
#endif
		fxs->cdev_write_count++;
		spin_unlock_irqrestore(&fxs->pcm_lock, flags);
	}

	ctx->fxs = fxs;
	ctx->hook_seq = atomic_read(&fxs->hook_seq);
	ctx->write_open = want_write;
	filp->private_data = ctx;

	if (atomic_inc_return(&fxs->open_count) == 1)
		bcm6856_pcm_reset_fifos(fxs);

	return 0;
}

static int bcm6856_fxs_release(struct inode *inode, struct file *filp)
{
	struct bcm6856_fxs_file_ctx *ctx = filp->private_data;

	if (ctx) {
		struct bcm6856_fxs *fxs = ctx->fxs;
		unsigned long flags;

		if (ctx->write_open) {
			spin_lock_irqsave(&fxs->pcm_lock, flags);
			fxs->cdev_write_count--;
			spin_unlock_irqrestore(&fxs->pcm_lock, flags);
		}

		if (atomic_dec_and_test(&fxs->open_count)) {
			bcm6856_pcm_set_tone(fxs, FXS_TONE_OFF);
			if (!READ_ONCE(fxs->shutting_down)) {
				bool restore_stby;

				if (READ_ONCE(fxs->loopback))
					si3219x_set_loopback(fxs, false);

				mutex_lock(&fxs->slic_lock);
				restore_stby = !fxs->auto_mode &&
					       !fxs->ring_mode &&
					       !READ_ONCE(fxs->hook) &&
					       fxs->state == FXS_STATE_ACTIVE;
				mutex_unlock(&fxs->slic_lock);

				if (restore_stby)
					si3219x_set_state(fxs, FXS_STATE_STANDBY);
			}
		}
		kfree(ctx);
		filp->private_data = NULL;
		kref_put(&fxs->kref, bcm6856_fxs_kref_release);
	}
	return 0;
}

static ssize_t bcm6856_fxs_read(struct file *filp, char __user *buf,
				size_t count, loff_t *ppos)
{
	struct bcm6856_fxs_file_ctx *ctx = filp->private_data;
	struct bcm6856_fxs *fxs = ctx->fxs;
	s16 kbuf[256];
	size_t want_samples, done_samples = 0;
	unsigned long flags;
	u32 popped;
	int ret;

	if (READ_ONCE(fxs->shutting_down))
		return -ENODEV;
	if (count < sizeof(s16))
		return -EINVAL;

	want_samples = count / sizeof(s16);

	while (done_samples < want_samples) {
		u32 chunk = min_t(u32, want_samples - done_samples,
				  ARRAY_SIZE(kbuf));

		spin_lock_irqsave(&fxs->pcm_lock, flags);
		popped = bcm6856_fxs_fifo_pop(&fxs->rx_fifo, kbuf, chunk);
		spin_unlock_irqrestore(&fxs->pcm_lock, flags);

		if (popped > 0) {
			if (copy_to_user(buf + done_samples * sizeof(s16),
					 kbuf, popped * sizeof(s16)))
				return done_samples ?
					(ssize_t)(done_samples * sizeof(s16)) : -EFAULT;
			done_samples += popped;
			break;
		}

		if (done_samples > 0)
			break;
		if (READ_ONCE(fxs->shutting_down))
			return -ENODEV;
		if (filp->f_flags & O_NONBLOCK)
			return -EAGAIN;

		ret = wait_event_interruptible(fxs->rx_wait,
			READ_ONCE(fxs->shutting_down) ||
			bcm6856_fxs_fifo_count(&fxs->rx_fifo) > 0);
		if (ret)
			return ret;
	}

	return (ssize_t)(done_samples * sizeof(s16));
}

static ssize_t bcm6856_fxs_write(struct file *filp, const char __user *buf,
				 size_t count, loff_t *ppos)
{
	struct bcm6856_fxs_file_ctx *ctx = filp->private_data;
	struct bcm6856_fxs *fxs = ctx->fxs;
	s16 kbuf[256];
	size_t total_samples, done_samples = 0;
	unsigned long flags;
	u32 pushed;
	int ret;

	if (count < sizeof(s16))
		return -EINVAL;

	total_samples = count / sizeof(s16);

	while (done_samples < total_samples) {
		u32 chunk = min_t(u32, total_samples - done_samples,
				  ARRAY_SIZE(kbuf));

		if (copy_from_user(kbuf, buf + done_samples * sizeof(s16),
				   chunk * sizeof(s16)))
			return done_samples ?
				(ssize_t)(done_samples * sizeof(s16)) : -EFAULT;

		for (;;) {
			if (READ_ONCE(fxs->shutting_down))
				return done_samples ?
					(ssize_t)(done_samples * sizeof(s16)) : -ENODEV;

			spin_lock_irqsave(&fxs->pcm_lock, flags);
			pushed = bcm6856_fxs_fifo_push(&fxs->tx_fifo, kbuf, chunk);
			spin_unlock_irqrestore(&fxs->pcm_lock, flags);

			if (pushed > 0) {
				done_samples += pushed;
				break;
			}

			if (done_samples > 0)
				return (ssize_t)(done_samples * sizeof(s16));
			if (filp->f_flags & O_NONBLOCK)
				return -EAGAIN;

			ret = wait_event_interruptible(fxs->tx_wait,
				READ_ONCE(fxs->shutting_down) ||
				bcm6856_fxs_fifo_space(&fxs->tx_fifo) > 0);
			if (ret)
				return ret;
		}
	}

	return (ssize_t)(done_samples * sizeof(s16));
}

static __poll_t bcm6856_fxs_poll(struct file *filp, poll_table *wait)
{
	struct bcm6856_fxs_file_ctx *ctx = filp->private_data;
	struct bcm6856_fxs *fxs = ctx->fxs;
	__poll_t mask = 0;
	unsigned long flags;

	poll_wait(filp, &fxs->rx_wait, wait);
	poll_wait(filp, &fxs->tx_wait, wait);

	if (READ_ONCE(fxs->shutting_down))
		return EPOLLERR | EPOLLHUP;

	spin_lock_irqsave(&fxs->pcm_lock, flags);
	if (bcm6856_fxs_fifo_count(&fxs->rx_fifo) > 0)
		mask |= EPOLLIN | EPOLLRDNORM;
	if (bcm6856_fxs_fifo_space(&fxs->tx_fifo) > 0)
		mask |= EPOLLOUT | EPOLLWRNORM;
	spin_unlock_irqrestore(&fxs->pcm_lock, flags);

	if (ctx->hook_seq != atomic_read(&fxs->hook_seq))
		mask |= EPOLLPRI;

	return mask;
}

static void bcm6856_fxs_fill_info(struct bcm6856_fxs *fxs,
				  struct bcm6856_fxs_info *info)
{
	unsigned long flags;
	s32 vbat_mv = fxs->last_vbat_mv;

	memset(info, 0, sizeof(*info));

	if (si3219x_read_vbat_mv(fxs, &vbat_mv) != 0)
		vbat_mv = fxs->last_vbat_mv;

	mutex_lock(&fxs->slic_lock);
	info->version = BCM6856_FXS_ABI_VERSION;
	info->chip_id = fxs->chip_id;
	info->chip_part = fxs->chip_part;
	info->chip_rev = fxs->chip_rev;
	strscpy(info->chip_name, si3219x_part_name(fxs->chip_part),
		sizeof(info->chip_name));
	strscpy(info->bus_name, "ISI-CS7", sizeof(info->bus_name));
	info->vbat_mv = vbat_mv;
	info->hook = READ_ONCE(fxs->hook);
	info->state = fxs->state;
	info->ring_mode = fxs->ring_mode;
	info->ac_profile = fxs->ac_profile;
	info->ring_preset = fxs->ring_preset;
	info->loopback = fxs->loopback;
	info->tx_gain_db = fxs->tx_gain_db;
	info->rx_gain_db = fxs->rx_gain_db;

	spin_lock_irqsave(&fxs->pcm_lock, flags);
	info->tone_mode = fxs->tone_gen.mode;
	info->rx_frames = fxs->rx_frames;
	info->tx_frames = fxs->tx_frames;
	info->rx_overruns = fxs->rx_overruns;
	info->tx_underruns = fxs->tx_underruns;
	info->dma_errors = fxs->dma_errors;
	info->irq_count = fxs->irq_count;
	spin_unlock_irqrestore(&fxs->pcm_lock, flags);

	mutex_unlock(&fxs->slic_lock);
}

static long bcm6856_fxs_ioctl(struct file *filp, unsigned int cmd,
			      unsigned long arg)
{
	struct bcm6856_fxs_file_ctx *ctx = filp->private_data;
	struct bcm6856_fxs *fxs = ctx->fxs;
	struct bcm6856_fxs_info info;
	int val;

	if (READ_ONCE(fxs->shutting_down))
		return -ENODEV;

	switch (cmd) {
	case FXS_IOC_GET_HOOK: {
		int seq = atomic_read_acquire(&fxs->hook_seq);

		val = (int)READ_ONCE(fxs->hook);
		if (put_user(val, (int __user *)arg))
			return -EFAULT;
		ctx->hook_seq = seq;
		return 0;
	}

	case FXS_IOC_SET_STATE:
		if (get_user(val, (int __user *)arg))
			return -EFAULT;
		if (val < 0 || val >= (int)FXS_STATE_MAX)
			return -EINVAL;
		return si3219x_set_state(fxs, (u32)val);

	case FXS_IOC_SET_RING:
		if (get_user(val, (int __user *)arg))
			return -EFAULT;
		if (val < 0 || val >= (int)FXS_RING_MAX)
			return -EINVAL;
		return si3219x_set_ring(fxs, (u32)val);

	case FXS_IOC_SET_TONE:
		if (get_user(val, (int __user *)arg))
			return -EFAULT;
		if (val < 0 || val >= (int)FXS_TONE_MAX)
			return -EINVAL;
		bcm6856_pcm_set_tone(fxs, (u32)val);
		return 0;

	case FXS_IOC_SET_LOOPBACK:
		if (get_user(val, (int __user *)arg))
			return -EFAULT;
		if (val != 0 && val != 1)
			return -EINVAL;
		return si3219x_set_loopback(fxs, val != 0);

	case FXS_IOC_SET_AC_PROFILE:
		if (get_user(val, (int __user *)arg))
			return -EFAULT;
		if (val < 0 || val >= (int)FXS_AC_PROFILE_MAX)
			return -EINVAL;
		return si3219x_set_ac_profile(fxs, (u32)val);

	case FXS_IOC_GET_INFO:
		bcm6856_fxs_fill_info(fxs, &info);
		if (copy_to_user((void __user *)arg, &info, sizeof(info)))
			return -EFAULT;
		return 0;

	default:
		return -ENOTTY;
	}
}

static const struct file_operations bcm6856_fxs_fops = {
	.owner          = THIS_MODULE,
	.open           = bcm6856_fxs_open,
	.release        = bcm6856_fxs_release,
	.read           = bcm6856_fxs_read,
	.write          = bcm6856_fxs_write,
	.poll           = bcm6856_fxs_poll,
	.unlocked_ioctl = bcm6856_fxs_ioctl,
	.compat_ioctl   = compat_ptr_ioctl,
};

/* =========================================================================
 * /sys/class/fxs/fxs0/ Sysfs Attributes (exact ABI match with VoIP/LuCI)
 * ========================================================================= */

static ssize_t chip_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct bcm6856_fxs *fxs = dev_get_drvdata(dev);

	return sysfs_emit(buf, "%s\n", si3219x_part_name(fxs->chip_part));
}
static DEVICE_ATTR_RO(chip);

static ssize_t bus_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "ISI-CS7\n");
}
static DEVICE_ATTR_RO(bus);

static ssize_t chip_id_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct bcm6856_fxs *fxs = dev_get_drvdata(dev);

	return sysfs_emit(buf, "0x%02x\n", fxs->chip_id);
}
static DEVICE_ATTR_RO(chip_id);

static ssize_t hook_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct bcm6856_fxs *fxs = dev_get_drvdata(dev);

	return sysfs_emit(buf, "%u\n", READ_ONCE(fxs->hook));
}
static DEVICE_ATTR_RO(hook);

static ssize_t vbat_mv_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct bcm6856_fxs *fxs = dev_get_drvdata(dev);
	s32 vbat_mv = 0;
	int ret;

	ret = si3219x_read_vbat_mv(fxs, &vbat_mv);
	if (ret)
		return ret;
	return sysfs_emit(buf, "%d\n", vbat_mv);
}
static DEVICE_ATTR_RO(vbat_mv);

static ssize_t stats_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct bcm6856_fxs *fxs = dev_get_drvdata(dev);
	u64 rx_f, tx_f, rx_ov, tx_un, dma_e, irq_c, hrt_c;
	unsigned long flags;

	spin_lock_irqsave(&fxs->pcm_lock, flags);
	rx_f = fxs->rx_frames;
	tx_f = fxs->tx_frames;
	rx_ov = fxs->rx_overruns;
	tx_un = fxs->tx_underruns;
	dma_e = fxs->dma_errors;
	irq_c = fxs->irq_count;
	hrt_c = fxs->hrtimer_count;
	spin_unlock_irqrestore(&fxs->pcm_lock, flags);

	return sysfs_emit(buf,
			  "rx_frames: %llu\n"
			  "tx_frames: %llu\n"
			  "rx_overruns: %llu\n"
			  "tx_underruns: %llu\n"
			  "dma_errors: %llu\n"
			  "irq_count: %llu\n"
			  "hrtimer_count: %llu\n",
			  rx_f, tx_f, rx_ov, tx_un, dma_e, irq_c, hrt_c);
}
static DEVICE_ATTR_RO(stats);

static ssize_t regs_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct bcm6856_fxs *fxs = dev_get_drvdata(dev);
	u8 id = 0, mstr = 0, pcmmode = 0, txlo = 0, txhi = 0, rxlo = 0, rxhi = 0;
	u8 lf = 0, lcrrtp = 0, lb = 0, digcon = 0, zscale = 0;
	u8 enh = 0, autoreg = 0, jmpen = 0, umode = 0;
	u32 vbat = 0, dcdc_ctrl = 0, dcdc_st = 0, rx_g = 0, tx_g = 0;
	int len = 0;

	mutex_lock(&fxs->slic_lock);
	si3219x_read_reg(fxs, SI3219X_REG_ID, &id);
	si3219x_read_reg(fxs, SI3219X_REG_MSTRSTAT, &mstr);
	si3219x_read_reg(fxs, SI3219X_REG_PCMMODE, &pcmmode);
	si3219x_read_reg(fxs, SI3219X_REG_PCMTXLO, &txlo);
	si3219x_read_reg(fxs, SI3219X_REG_PCMTXHI, &txhi);
	si3219x_read_reg(fxs, SI3219X_REG_PCMRXLO, &rxlo);
	si3219x_read_reg(fxs, SI3219X_REG_PCMRXHI, &rxhi);
	si3219x_read_reg(fxs, SI3219X_REG_LINEFEED, &lf);
	si3219x_read_reg(fxs, SI3219X_REG_LCRRTP, &lcrrtp);
	si3219x_read_reg(fxs, SI3219X_REG_LOOPBACK, &lb);
	si3219x_read_reg(fxs, SI3219X_REG_DIGCON, &digcon);
	si3219x_read_reg(fxs, SI3219X_REG_ZSYNTH_SCALE, &zscale);
	si3219x_read_reg(fxs, SI3219X_REG_ENHANCE, &enh);
	si3219x_read_reg(fxs, SI3219X_REG_AUTO, &autoreg);
	si3219x_read_reg(fxs, SI3219X_REG_JMPEN, &jmpen);
	si3219x_read_reg(fxs, SI3219X_REG_USERMODE, &umode);

	si3219x_read_ram(fxs, SI3219X_RAM_MADC_VBAT, &vbat);
	si3219x_read_ram(fxs, SI3219X_RAM_DCDC_CTRL, &dcdc_ctrl);
	si3219x_read_ram(fxs, SI3219X_RAM_DCDC_STATUS, &dcdc_st);
	si3219x_read_ram(fxs, SI3219X_RAM_RXACGAIN, &rx_g);
	si3219x_read_ram(fxs, SI3219X_RAM_TXACGAIN, &tx_g);
	mutex_unlock(&fxs->slic_lock);

	len += sysfs_emit_at(buf, len,
			     "PCM_MUX=0x%08x PCM_CTRL=0x%08x NCO_FCW=0x%08x NCO_SHIFT=0x%08x ISI_CFG=0x%08x\n",
			     readl(fxs->pcm_mux_base),
			     readl(fxs->pcm_base + BCM6856_PCM_CTRL),
			     readl(fxs->pcm_base + BCM6856_PCM_NCO_FCW),
			     readl(fxs->pcm_base + BCM6856_PCM_NCO_SHIFT_SCALE),
			     readl(fxs->pcm_base + BCM6856_PCM_ISI_CFG));
	len += sysfs_emit_at(buf, len,
			     "SLOT0=0x%08x IUDMA_CFG=0x%08x GBL_STAT=0x%08x GBL_MASK=0x%08x CH4_CFG=0x%08x CH5_CFG=0x%08x\n",
			     readl(fxs->pcm_base + BCM6856_PCM_SLOT_ALLOC_0),
			     readl(fxs->pcm_base + BCM6856_IUDMA_CTRL_CFG),
			     readl(fxs->pcm_base + BCM6856_IUDMA_GBL_INT_STAT),
			     readl(fxs->pcm_base + BCM6856_IUDMA_GBL_INT_MASK),
			     readl(fxs->pcm_base + BCM6856_IUDMA_CH_CFG(BCM6856_IUDMA_CH_RX)),
			     readl(fxs->pcm_base + BCM6856_IUDMA_CH_CFG(BCM6856_IUDMA_CH_TX)));
	len += sysfs_emit_at(buf, len,
			     "SI32192 ID=0x%02x MSTRSTAT=0x%02x PCMMODE=0x%02x TX=%u RX=%u\n",
			     id, mstr, pcmmode,
			     ((u32)(txhi & 0x03u) << 8) | txlo,
			     ((u32)(rxhi & 0x03u) << 8) | rxlo);
	len += sysfs_emit_at(buf, len,
			     "SI32192 LINEFEED=0x%02x LCRRTP=0x%02x LOOPBACK=0x%02x DIGCON=0x%02x ZSCALE=0x%02x\n",
			     lf, lcrrtp, lb, digcon, zscale);
	len += sysfs_emit_at(buf, len,
			     "SI32192 ENHANCE=0x%02x AUTO=0x%02x JMPEN=0x%02x USERMODE=0x%02x\n",
			     enh, autoreg, jmpen, umode);
	len += sysfs_emit_at(buf, len,
			     "SI32192 RAM VBAT=0x%08x (%d mV) DCDC_CTRL=0x%08x DCDC_ST=0x%08x RXG=0x%08x TXG=0x%08x\n",
			     vbat, si3219x_vbat_raw_to_mv(vbat),
			     dcdc_ctrl, dcdc_st, rx_g, tx_g);

	return len;
}
static DEVICE_ATTR_RO(regs);

static ssize_t state_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct bcm6856_fxs *fxs = dev_get_drvdata(dev);
	u32 st;

	mutex_lock(&fxs->slic_lock);
	st = fxs->state;
	mutex_unlock(&fxs->slic_lock);
	return sysfs_emit(buf, "%s\n",
			  st < FXS_STATE_MAX ? fxs_state_names[st] : "unknown");
}

static ssize_t state_store(struct device *dev, struct device_attribute *attr,
			   const char *buf, size_t count)
{
	struct bcm6856_fxs *fxs = dev_get_drvdata(dev);
	u32 st;
	int ret;

	ret = fxs_parse_enum(buf, fxs_state_names, FXS_STATE_MAX, &st);
	if (ret)
		return ret;
	ret = si3219x_set_state(fxs, st);
	return ret ? ret : count;
}
static DEVICE_ATTR_RW(state);

static ssize_t ring_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct bcm6856_fxs *fxs = dev_get_drvdata(dev);
	u32 rm;

	mutex_lock(&fxs->slic_lock);
	rm = fxs->ring_mode;
	mutex_unlock(&fxs->slic_lock);
	return sysfs_emit(buf, "%s\n",
			  rm < FXS_RING_MAX ? fxs_ring_names[rm] : "off");
}

static ssize_t ring_store(struct device *dev, struct device_attribute *attr,
			  const char *buf, size_t count)
{
	struct bcm6856_fxs *fxs = dev_get_drvdata(dev);
	u32 rm;
	int ret;

	ret = fxs_parse_enum(buf, fxs_ring_names, FXS_RING_MAX, &rm);
	if (ret)
		return ret;
	ret = si3219x_set_ring(fxs, rm);
	return ret ? ret : count;
}
static DEVICE_ATTR_RW(ring);

static ssize_t ring_cid_store(struct device *dev, struct device_attribute *attr,
			      const char *buf, size_t count)
{
	struct bcm6856_fxs *fxs = dev_get_drvdata(dev);
	struct fxs_cid cid = {};
	int ret;

	if (!fxs_cid_prepare(&cid, buf, count))
		return -EINVAL;
	ret = si3219x_set_ring_cid(fxs, &cid);
	return ret ? ret : count;
}
static DEVICE_ATTR_WO(ring_cid);

static ssize_t tone_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct bcm6856_fxs *fxs = dev_get_drvdata(dev);
	u32 tm = bcm6856_pcm_get_tone(fxs);

	return sysfs_emit(buf, "%s\n",
			  tm < FXS_TONE_MAX ? fxs_tone_names[tm] : "off");
}

static ssize_t tone_store(struct device *dev, struct device_attribute *attr,
			  const char *buf, size_t count)
{
	struct bcm6856_fxs *fxs = dev_get_drvdata(dev);
	u32 tm;
	int ret;

	ret = fxs_parse_enum(buf, fxs_tone_names, FXS_TONE_MAX, &tm);
	if (ret)
		return ret;
	bcm6856_pcm_set_tone(fxs, tm);
	return count;
}
static DEVICE_ATTR_RW(tone);

static ssize_t dial_tone_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct bcm6856_fxs *fxs = dev_get_drvdata(dev);
	u32 dt;

	mutex_lock(&fxs->slic_lock);
	dt = fxs->default_dial_tone;
	mutex_unlock(&fxs->slic_lock);
	return sysfs_emit(buf, "%s\n",
			  dt < FXS_TONE_MAX ? fxs_tone_names[dt] : "dial");
}

static ssize_t dial_tone_store(struct device *dev, struct device_attribute *attr,
			       const char *buf, size_t count)
{
	struct bcm6856_fxs *fxs = dev_get_drvdata(dev);
	u32 dt;
	int ret;

	ret = fxs_parse_enum(buf, fxs_tone_names, FXS_TONE_MAX, &dt);
	if (ret)
		return ret;
	if (dt != FXS_TONE_OFF && dt != FXS_TONE_DIAL &&
	    dt != FXS_TONE_US_DIAL && dt != FXS_TONE_JP_DIAL)
		return -EINVAL;

	mutex_lock(&fxs->slic_lock);
	fxs->default_dial_tone = dt;
	mutex_unlock(&fxs->slic_lock);
	return count;
}
static DEVICE_ATTR_RW(dial_tone);

static ssize_t ac_profile_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct bcm6856_fxs *fxs = dev_get_drvdata(dev);
	u32 ap;

	mutex_lock(&fxs->slic_lock);
	ap = fxs->ac_profile;
	mutex_unlock(&fxs->slic_lock);
	return sysfs_emit(buf, "%s\n",
			  ap < FXS_AC_PROFILE_MAX ? fxs_ac_names[ap] : "cn");
}

static ssize_t ac_profile_store(struct device *dev, struct device_attribute *attr,
				const char *buf, size_t count)
{
	struct bcm6856_fxs *fxs = dev_get_drvdata(dev);
	u32 ap;
	int ret;

	ret = fxs_parse_enum(buf, fxs_ac_names, FXS_AC_PROFILE_MAX, &ap);
	if (ret)
		return ret;
	ret = si3219x_set_ac_profile(fxs, ap);
	return ret ? ret : count;
}
static DEVICE_ATTR_RW(ac_profile);

static ssize_t highpass_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct bcm6856_fxs *fxs = dev_get_drvdata(dev);
	bool hp;

	mutex_lock(&fxs->slic_lock);
	hp = fxs->highpass;
	mutex_unlock(&fxs->slic_lock);
	return sysfs_emit(buf, "%u\n", hp ? 1u : 0u);
}

static ssize_t highpass_store(struct device *dev, struct device_attribute *attr,
			      const char *buf, size_t count)
{
	struct bcm6856_fxs *fxs = dev_get_drvdata(dev);
	bool hp;
	int ret;

	ret = kstrtobool(buf, &hp);
	if (ret)
		return ret;
	ret = si3219x_set_highpass(fxs, hp);
	return ret ? ret : count;
}
static DEVICE_ATTR_RW(highpass);

static ssize_t loopback_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct bcm6856_fxs *fxs = dev_get_drvdata(dev);
	u32 lb;

	mutex_lock(&fxs->slic_lock);
	lb = fxs->loopback;
	mutex_unlock(&fxs->slic_lock);
	return sysfs_emit(buf, "%u\n", lb);
}

static ssize_t loopback_store(struct device *dev, struct device_attribute *attr,
			      const char *buf, size_t count)
{
	struct bcm6856_fxs *fxs = dev_get_drvdata(dev);
	bool lb;
	int ret;

	ret = kstrtobool(buf, &lb);
	if (ret)
		return ret;
	ret = si3219x_set_loopback(fxs, lb);
	return ret ? ret : count;
}
static DEVICE_ATTR_RW(loopback);

static ssize_t auto_mode_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct bcm6856_fxs *fxs = dev_get_drvdata(dev);
	bool am;

	mutex_lock(&fxs->slic_lock);
	am = fxs->auto_mode;
	mutex_unlock(&fxs->slic_lock);
	return sysfs_emit(buf, "%u\n", am ? 1u : 0u);
}

static ssize_t auto_mode_store(struct device *dev, struct device_attribute *attr,
			       const char *buf, size_t count)
{
	struct bcm6856_fxs *fxs = dev_get_drvdata(dev);
	bool am;
	int ret;

	ret = kstrtobool(buf, &am);
	if (ret)
		return ret;
	mutex_lock(&fxs->slic_lock);
	fxs->auto_mode = am;
	mutex_unlock(&fxs->slic_lock);
	return count;
}
static DEVICE_ATTR_RW(auto_mode);

static ssize_t ring_preset_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct bcm6856_fxs *fxs = dev_get_drvdata(dev);
	u32 rp;

	mutex_lock(&fxs->slic_lock);
	rp = fxs->ring_preset;
	mutex_unlock(&fxs->slic_lock);
	return sysfs_emit(buf, "%s\n",
			  rp < FXS_RING_PRESET_MAX ? fxs_ring_preset_names[rp] : "cn_25hz");
}

static ssize_t ring_preset_store(struct device *dev, struct device_attribute *attr,
				 const char *buf, size_t count)
{
	struct bcm6856_fxs *fxs = dev_get_drvdata(dev);
	u32 rp;
	int ret;

	ret = fxs_parse_enum(buf, fxs_ring_preset_names, FXS_RING_PRESET_MAX, &rp);
	if (ret)
		return ret;
	ret = si3219x_set_ring_preset(fxs, rp);
	return ret ? ret : count;
}
static DEVICE_ATTR_RW(ring_preset);

static ssize_t tx_gain_db_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct bcm6856_fxs *fxs = dev_get_drvdata(dev);
	s32 db;

	mutex_lock(&fxs->slic_lock);
	db = fxs->tx_gain_db;
	mutex_unlock(&fxs->slic_lock);
	return sysfs_emit(buf, "%d\n", db);
}

static ssize_t tx_gain_db_store(struct device *dev, struct device_attribute *attr,
				const char *buf, size_t count)
{
	struct bcm6856_fxs *fxs = dev_get_drvdata(dev);
	s32 db;
	int ret;

	ret = kstrtos32(buf, 10, &db);
	if (ret)
		return ret;
	mutex_lock(&fxs->slic_lock);
	ret = si3219x_set_gains_locked(fxs, db, fxs->rx_gain_db);
	mutex_unlock(&fxs->slic_lock);
	return ret ? ret : count;
}
static DEVICE_ATTR_RW(tx_gain_db);

static ssize_t rx_gain_db_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct bcm6856_fxs *fxs = dev_get_drvdata(dev);
	s32 db;

	mutex_lock(&fxs->slic_lock);
	db = fxs->rx_gain_db;
	mutex_unlock(&fxs->slic_lock);
	return sysfs_emit(buf, "%d\n", db);
}

static ssize_t rx_gain_db_store(struct device *dev, struct device_attribute *attr,
				const char *buf, size_t count)
{
	struct bcm6856_fxs *fxs = dev_get_drvdata(dev);
	s32 db;
	int ret;

	ret = kstrtos32(buf, 10, &db);
	if (ret)
		return ret;
	mutex_lock(&fxs->slic_lock);
	ret = si3219x_set_gains_locked(fxs, fxs->tx_gain_db, db);
	mutex_unlock(&fxs->slic_lock);
	return ret ? ret : count;
}
static DEVICE_ATTR_RW(rx_gain_db);

static struct attribute *bcm6856_fxs_attrs[] = {
	&dev_attr_chip.attr,
	&dev_attr_bus.attr,
	&dev_attr_chip_id.attr,
	&dev_attr_hook.attr,
	&dev_attr_vbat_mv.attr,
	&dev_attr_stats.attr,
	&dev_attr_regs.attr,
	&dev_attr_state.attr,
	&dev_attr_ring.attr,
	&dev_attr_ring_cid.attr,
	&dev_attr_tone.attr,
	&dev_attr_dial_tone.attr,
	&dev_attr_ac_profile.attr,
	&dev_attr_highpass.attr,
	&dev_attr_loopback.attr,
	&dev_attr_auto_mode.attr,
	&dev_attr_ring_preset.attr,
	&dev_attr_tx_gain_db.attr,
	&dev_attr_rx_gain_db.attr,
	NULL,
};

static const struct attribute_group bcm6856_fxs_group = {
	.attrs = bcm6856_fxs_attrs,
};

static const struct attribute_group *bcm6856_fxs_groups[] = {
	&bcm6856_fxs_group,
	NULL,
};

/* =========================================================================
 * Optional ALSA PCM Full-Duplex Sound Card (8000 Hz, S16_LE, mono)
 * ========================================================================= */

#if IS_ENABLED(CONFIG_SND_PCM)

static const struct snd_pcm_hardware bcm6856_alsa_pcm_hw = {
	.info = SNDRV_PCM_INFO_MMAP |
		SNDRV_PCM_INFO_INTERLEAVED |
		SNDRV_PCM_INFO_MMAP_VALID,
	.formats = SNDRV_PCM_FMTBIT_S16_LE,
	.rates = SNDRV_PCM_RATE_8000,
	.rate_min = BCM6856_PCM_SAMPLE_RATE,
	.rate_max = BCM6856_PCM_SAMPLE_RATE,
	.channels_min = 1,
	.channels_max = 1,
	.buffer_bytes_max = 65536,
	.period_bytes_min = BCM6856_PCM_TICK_BYTES,
	.period_bytes_max = 8192,
	.periods_min = 2,
	.periods_max = 64,
};

static void bcm6856_alsa_notify_work_fn(struct work_struct *work)
{
	struct bcm6856_fxs *fxs = container_of(work, struct bcm6856_fxs,
					       alsa_notify_work);
	struct snd_pcm_substream *pb = NULL;
	struct snd_pcm_substream *cap = NULL;
	unsigned long flags;

	mutex_lock(&fxs->alsa_notify_lock);

	spin_lock_irqsave(&fxs->pcm_lock, flags);
	if (fxs->alsa_pb_elapsed && fxs->alsa_pb_running) {
		fxs->alsa_pb_elapsed = false;
		pb = fxs->alsa_pb_substream;
	}
	if (fxs->alsa_cap_elapsed && fxs->alsa_cap_running) {
		fxs->alsa_cap_elapsed = false;
		cap = fxs->alsa_cap_substream;
	}
	spin_unlock_irqrestore(&fxs->pcm_lock, flags);

	if (pb)
		snd_pcm_period_elapsed(pb);
	if (cap)
		snd_pcm_period_elapsed(cap);

	mutex_unlock(&fxs->alsa_notify_lock);
}

static int bcm6856_alsa_open(struct snd_pcm_substream *substream)
{
	struct bcm6856_fxs *fxs = snd_pcm_substream_chip(substream);
	unsigned long flags;

	substream->runtime->hw = bcm6856_alsa_pcm_hw;

	mutex_lock(&fxs->alsa_notify_lock);
	spin_lock_irqsave(&fxs->pcm_lock, flags);
	if (substream->stream == SNDRV_PCM_STREAM_PLAYBACK) {
		if (fxs->cdev_write_count > 0 || fxs->alsa_pb_substream) {
			spin_unlock_irqrestore(&fxs->pcm_lock, flags);
			mutex_unlock(&fxs->alsa_notify_lock);
			return -EBUSY;
		}
		fxs->alsa_pb_substream = substream;
		fxs->alsa_pb_running = false;
		fxs->alsa_pb_elapsed = false;
		fxs->alsa_pb_pos = 0;
		fxs->alsa_pb_period_acc = 0;
	} else {
		fxs->alsa_cap_substream = substream;
		fxs->alsa_cap_running = false;
		fxs->alsa_cap_elapsed = false;
		fxs->alsa_cap_pos = 0;
		fxs->alsa_cap_period_acc = 0;
	}
	spin_unlock_irqrestore(&fxs->pcm_lock, flags);
	mutex_unlock(&fxs->alsa_notify_lock);

	return 0;
}

static int bcm6856_alsa_close(struct snd_pcm_substream *substream)
{
	struct bcm6856_fxs *fxs = snd_pcm_substream_chip(substream);
	unsigned long flags;

	mutex_lock(&fxs->alsa_notify_lock);
	spin_lock_irqsave(&fxs->pcm_lock, flags);
	if (substream->stream == SNDRV_PCM_STREAM_PLAYBACK) {
		fxs->alsa_pb_running = false;
		fxs->alsa_pb_elapsed = false;
		fxs->alsa_pb_substream = NULL;
	} else {
		fxs->alsa_cap_running = false;
		fxs->alsa_cap_elapsed = false;
		fxs->alsa_cap_substream = NULL;
	}
	spin_unlock_irqrestore(&fxs->pcm_lock, flags);
	mutex_unlock(&fxs->alsa_notify_lock);

	return 0;
}

static int bcm6856_alsa_prepare(struct snd_pcm_substream *substream)
{
	struct bcm6856_fxs *fxs = snd_pcm_substream_chip(substream);
	unsigned long flags;

	spin_lock_irqsave(&fxs->pcm_lock, flags);
	if (substream->stream == SNDRV_PCM_STREAM_PLAYBACK) {
		fxs->alsa_pb_pos = 0;
		fxs->alsa_pb_period_acc = 0;
		fxs->alsa_pb_elapsed = false;
	} else {
		fxs->alsa_cap_pos = 0;
		fxs->alsa_cap_period_acc = 0;
		fxs->alsa_cap_elapsed = false;
	}
	spin_unlock_irqrestore(&fxs->pcm_lock, flags);
	return 0;
}

static int bcm6856_alsa_trigger(struct snd_pcm_substream *substream, int cmd)
{
	struct bcm6856_fxs *fxs = snd_pcm_substream_chip(substream);
	unsigned long flags;
	bool start;

	switch (cmd) {
	case SNDRV_PCM_TRIGGER_START:
	case SNDRV_PCM_TRIGGER_RESUME:
		start = true;
		break;
	case SNDRV_PCM_TRIGGER_STOP:
	case SNDRV_PCM_TRIGGER_SUSPEND:
		start = false;
		break;
	default:
		return -EINVAL;
	}

	spin_lock_irqsave(&fxs->pcm_lock, flags);
	if (substream->stream == SNDRV_PCM_STREAM_PLAYBACK)
		fxs->alsa_pb_running = start;
	else
		fxs->alsa_cap_running = start;
	spin_unlock_irqrestore(&fxs->pcm_lock, flags);
	return 0;
}

static snd_pcm_uframes_t bcm6856_alsa_pointer(struct snd_pcm_substream *substream)
{
	struct bcm6856_fxs *fxs = snd_pcm_substream_chip(substream);
	unsigned long flags;
	u32 pos;

	spin_lock_irqsave(&fxs->pcm_lock, flags);
	pos = (substream->stream == SNDRV_PCM_STREAM_PLAYBACK) ?
	      fxs->alsa_pb_pos : fxs->alsa_cap_pos;
	spin_unlock_irqrestore(&fxs->pcm_lock, flags);

	return pos;
}

static const struct snd_pcm_ops bcm6856_alsa_pcm_ops = {
	.open    = bcm6856_alsa_open,
	.close   = bcm6856_alsa_close,
	.ioctl   = snd_pcm_lib_ioctl,
	.prepare = bcm6856_alsa_prepare,
	.trigger = bcm6856_alsa_trigger,
	.pointer = bcm6856_alsa_pointer,
};

static int bcm6856_fxs_alsa_init(struct bcm6856_fxs *fxs)
{
	struct snd_card *card;
	struct snd_pcm *pcm;
	int ret;

	mutex_init(&fxs->alsa_notify_lock);
	INIT_WORK(&fxs->alsa_notify_work, bcm6856_alsa_notify_work_fn);

	ret = snd_card_new(fxs->dev, SNDRV_DEFAULT_IDX1, "bcm6856fxs",
			   THIS_MODULE, 0, &card);
	if (ret)
		return ret;

	strscpy(card->driver, BCM6856_FXS_DRV_NAME, sizeof(card->driver));
	strscpy(card->shortname, "BCM6856 FXS", sizeof(card->shortname));
	snprintf(card->longname, sizeof(card->longname),
		 "Broadcom BCM6856 FXS (%s)", si3219x_part_name(fxs->chip_part));

	ret = snd_pcm_new(card, "FXS PCM", 0, 1, 1, &pcm);
	if (ret)
		goto err_card;

	pcm->private_data = fxs;
	strscpy(pcm->name, "BCM6856 FXS PCM", sizeof(pcm->name));
	snd_pcm_set_ops(pcm, SNDRV_PCM_STREAM_PLAYBACK, &bcm6856_alsa_pcm_ops);
	snd_pcm_set_ops(pcm, SNDRV_PCM_STREAM_CAPTURE, &bcm6856_alsa_pcm_ops);
	snd_pcm_set_managed_buffer_all(pcm, SNDRV_DMA_TYPE_VMALLOC,
				       NULL, 16384, 65536);

	ret = snd_card_register(card);
	if (ret)
		goto err_card;

	fxs->alsa_card = card;
	fxs->alsa_pcm = pcm;
	return 0;

err_card:
	snd_card_free(card);
	return ret;
}

static void bcm6856_fxs_alsa_exit(struct bcm6856_fxs *fxs)
{
	if (fxs->alsa_card) {
		cancel_work_sync(&fxs->alsa_notify_work);
		snd_card_free(fxs->alsa_card);
		fxs->alsa_card = NULL;
		fxs->alsa_pcm = NULL;
	}
}

#else /* !CONFIG_SND_PCM */

static inline int bcm6856_fxs_alsa_init(struct bcm6856_fxs *fxs)
{
	return 0;
}

static inline void bcm6856_fxs_alsa_exit(struct bcm6856_fxs *fxs)
{
}

#endif /* CONFIG_SND_PCM */

/* =========================================================================
 * SPI Driver Probe / Remove / Shutdown
 * ========================================================================= */

static void bcm6856_fxs_parse_config(struct bcm6856_fxs *fxs)
{
	struct device_node *np = fxs->dev->of_node;
	u32 val;

	fxs->tx_slot_bit = 1;
	fxs->rx_slot_bit = 1;
	fxs->highpass = true;
	fxs->default_dial_tone = FXS_TONE_DIAL;

	if (np) {
		if (of_property_read_u32(np, "brcm,tx-slot-bit", &val) == 0 &&
		    val <= 0x3ffu)
			fxs->tx_slot_bit = (u16)val;
		if (of_property_read_u32(np, "brcm,rx-slot-bit", &val) == 0 &&
		    val <= 0x3ffu)
			fxs->rx_slot_bit = (u16)val;
	}

	if (tx_slot_bit >= 0 && tx_slot_bit <= 0x3ff)
		fxs->tx_slot_bit = (u16)tx_slot_bit;
	if (rx_slot_bit >= 0 && rx_slot_bit <= 0x3ff)
		fxs->rx_slot_bit = (u16)rx_slot_bit;

	fxs->rx_acgain_override = rx_acgain;
	fxs->tx_acgain_override = tx_acgain;
	fxs->tx_gain_db = clamp_t(s32, tx_gain_db,
				  SI3219X_GAIN_DB_MIN, SI3219X_GAIN_DB_MAX);
	fxs->rx_gain_db = clamp_t(s32, rx_gain_db,
				  SI3219X_GAIN_DB_MIN, SI3219X_GAIN_DB_MAX);
	fxs->ac_profile = (ac_profile >= 0 && ac_profile < (int)FXS_AC_PROFILE_MAX) ?
			  (u32)ac_profile : FXS_AC_PROFILE_CN;
	fxs->ring_preset = (ring_preset >= 0 && ring_preset < (int)FXS_RING_PRESET_MAX) ?
			   (u32)ring_preset : FXS_RING_PRESET_CN_25HZ;
	fxs->swap_bytes = swap_bytes;
	fxs->auto_mode = auto_mode;
	fxs->skip_lbcal = skip_lbcal;
}

static int bcm6856_fxs_read_phys_prop(struct device_node *np, const char *prop,
				      phys_addr_t def_base, size_t def_size,
				      phys_addr_t *base_out, size_t *size_out)
{
	u64 vals[2];

	if (np && of_property_read_u64_array(np, prop, vals, 2) == 0) {
		*base_out = (phys_addr_t)vals[0];
		*size_out = (size_t)vals[1];
		return 0;
	}

	*base_out = def_base;
	*size_out = def_size;
	return 0;
}

static int bcm6856_fxs_probe(struct spi_device *spi)
{
	struct bcm6856_fxs *fxs;
	phys_addr_t pcm_phys, mux_phys;
	size_t pcm_size, mux_size;
	int ret;

	fxs = kzalloc(sizeof(*fxs), GFP_KERNEL);
	if (!fxs)
		return -ENOMEM;

	kref_init(&fxs->kref);
	fxs->dev = &spi->dev;
	fxs->spi = spi;
	spi_set_drvdata(spi, fxs);

	mutex_init(&fxs->slic_lock);
	spin_lock_init(&fxs->pcm_lock);
	init_waitqueue_head(&fxs->rx_wait);
	init_waitqueue_head(&fxs->tx_wait);
	atomic_set(&fxs->open_count, 0);
	atomic_set(&fxs->hook_seq, 0);
	bcm6856_fxs_tone_set(&fxs->tone_gen, FXS_TONE_OFF);
	INIT_DELAYED_WORK(&fxs->poll_work, si3219x_poll_work_fn);

	bcm6856_fxs_parse_config(fxs);

	/* Map PCM/NCO/ISI/IUDMA (0xff860000) and PCM bus mux (0x83058600) */
	bcm6856_fxs_read_phys_prop(spi->dev.of_node, "brcm,pcm-base",
				   BCM6856_PCM_PHYS_BASE, BCM6856_PCM_PHYS_SIZE,
				   &pcm_phys, &pcm_size);
	bcm6856_fxs_read_phys_prop(spi->dev.of_node, "brcm,pcm-mux-base",
				   BCM6856_PCM_MUX_PHYS_BASE,
				   BCM6856_PCM_MUX_PHYS_SIZE,
				   &mux_phys, &mux_size);

	fxs->pcm_base = devm_ioremap(&spi->dev, pcm_phys, pcm_size);
	if (!fxs->pcm_base) {
		ret = -ENOMEM;
		goto err_put;
	}

	fxs->pcm_mux_base = devm_ioremap(&spi->dev, mux_phys, mux_size);
	if (!fxs->pcm_mux_base) {
		ret = -ENOMEM;
		goto err_put;
	}

	/* Active-low Si32192 reset GPIO (GPIO 24), initially asserted */
	fxs->reset_gpio = devm_gpiod_get_optional(&spi->dev, "reset",
						  GPIOD_OUT_HIGH);
	if (IS_ERR(fxs->reset_gpio)) {
		ret = PTR_ERR(fxs->reset_gpio);
		goto err_put;
	}

	/* PCM IUDMA interrupt (GIC_SPI 114); falls back to hrtimer if absent */
	ret = of_irq_get(spi->dev.of_node, 0);
	if (ret > 0)
		fxs->irq = ret;
	else if (ret == -EPROBE_DEFER)
		goto err_put;
	else
		fxs->irq = 0;

	/* Allocate 32-bit coherent IUDMA ping-pong rings & buffers */
	ret = bcm6856_pcm_alloc_rings(fxs);
	if (ret)
		goto err_put;

	/* Step 1: Pinmux (GPIO 45/46/47/75 -> func 1, GPIO 24 -> func 4) & HSSPI CS7 setup */
	ret = bcm6856_isi_init_hw(fxs);
	if (ret)
		goto err_free_rings;

	/* Step 2: Power PCM bus mux (0x83058600=0x5), start NCO/ISI & PCLK/FSYNC */
	ret = bcm6856_pcm_start_iface(fxs);
	if (ret)
		goto err_free_rings;
	bcm6856_pcm_enable_clk_run(fxs);

	/* Step 3: Release/pulse GPIO 24 reset after ISI clocks are live */
	bcm6856_isi_reset_slic(fxs);

	/* Step 4: Probe & initialize Si32192-FM1 in zero-blob ROM DSP mode */
	ret = si3219x_probe_and_init(fxs);
	if (ret)
		goto err_reset_low;

	/* Step 5: Start BCM6856 IUDMA ch4 (RX) / ch5 (TX) ping-pong DMA */
	ret = bcm6856_pcm_start_dma(fxs);
	if (ret)
		goto err_slic_down;

	/* Step 6: Register /dev/fxs0 & /sys/class/fxs/fxs0/ */
	ret = alloc_chrdev_region(&fxs->devt, 0, 1, "fxs");
	if (ret)
		goto err_slic_down;

	kref_get(&fxs->kref);
	kobject_init(&fxs->cdev_kobj, &bcm6856_fxs_cdev_ktype);
	cdev_init(&fxs->cdev, &bcm6856_fxs_fops);
	fxs->cdev.owner = THIS_MODULE;
	cdev_set_parent(&fxs->cdev, &fxs->cdev_kobj);
	ret = cdev_add(&fxs->cdev, fxs->devt, 1);
	kobject_put(&fxs->cdev_kobj);
	if (ret)
		goto err_unreg_chrdev;

	fxs->fxs_class = class_create("fxs");
	if (IS_ERR(fxs->fxs_class)) {
		ret = PTR_ERR(fxs->fxs_class);
		fxs->fxs_class = NULL;
		goto err_del_cdev;
	}

	fxs->fxs_dev = device_create_with_groups(fxs->fxs_class, &spi->dev,
						 fxs->devt, fxs,
						 bcm6856_fxs_groups, "fxs0");
	if (IS_ERR(fxs->fxs_dev)) {
		ret = PTR_ERR(fxs->fxs_dev);
		fxs->fxs_dev = NULL;
		goto err_destroy_class;
	}

	/* Step 7: Optional ALSA PCM sound card */
	ret = bcm6856_fxs_alsa_init(fxs);
	if (ret) {
		dev_err(&spi->dev, "ALSA registration failed: %d\n", ret);
		goto err_destroy_dev;
	}

	/* Step 8: LED trigger "fxs0" (green:voip1 on GPIO 2) */
#if IS_ENABLED(CONFIG_LEDS_TRIGGERS)
	led_trigger_register_simple("fxs0", &fxs->led_trig);
	bcm6856_fxs_update_led(fxs);
#endif

	schedule_delayed_work(&fxs->poll_work,
			      msecs_to_jiffies(BCM6856_FXS_POLL_INTERVAL_MS));

	dev_info(&spi->dev,
		 "BCM6856 zero-blob FXS ready (/dev/fxs0, %s, CS%u ISI, IRQ=%d, TX=%u RX=%u, VBAT=%d mV)\n",
		 si3219x_part_name(fxs->chip_part),
		 spi_get_chipselect(spi, 0), fxs->irq,
		 fxs->tx_slot_bit, fxs->rx_slot_bit, fxs->last_vbat_mv);
	return 0;

err_destroy_dev:
	device_destroy(fxs->fxs_class, fxs->devt);
err_destroy_class:
	class_destroy(fxs->fxs_class);
err_del_cdev:
	cdev_del(&fxs->cdev);
err_unreg_chrdev:
	unregister_chrdev_region(fxs->devt, 1);
err_slic_down:
	si3219x_power_down(fxs);
err_reset_low:
	if (fxs->reset_gpio)
		gpiod_set_value_cansleep(fxs->reset_gpio, 1);
err_free_rings:
	bcm6856_pcm_free_rings(fxs);
err_put:
	spi_set_drvdata(spi, NULL);
	kref_put(&fxs->kref, bcm6856_fxs_kref_release);
	return ret;
}

static void bcm6856_fxs_remove(struct spi_device *spi)
{
	struct bcm6856_fxs *fxs = spi_get_drvdata(spi);

	if (!fxs)
		return;

	WRITE_ONCE(fxs->shutting_down, true);
	wake_up_interruptible_all(&fxs->rx_wait);
	wake_up_interruptible_all(&fxs->tx_wait);

	cancel_delayed_work_sync(&fxs->poll_work);

#if IS_ENABLED(CONFIG_LEDS_TRIGGERS)
	if (fxs->led_trig) {
		led_trigger_event(fxs->led_trig, LED_OFF);
		led_trigger_unregister_simple(fxs->led_trig);
		fxs->led_trig = NULL;
	}
#endif

	if (fxs->fxs_dev) {
		device_destroy(fxs->fxs_class, fxs->devt);
		fxs->fxs_dev = NULL;
	}
	if (fxs->fxs_class) {
		class_destroy(fxs->fxs_class);
		fxs->fxs_class = NULL;
	}
	cdev_del(&fxs->cdev);
	unregister_chrdev_region(fxs->devt, 1);

	/* Stop PCM DMA, synchronize IRQ, and discharge SLIC BEFORE ALSA/ring teardown */
	si3219x_power_down(fxs);
	bcm6856_fxs_alsa_exit(fxs);
	bcm6856_pcm_free_rings(fxs);

	spi_set_drvdata(spi, NULL);
	kref_put(&fxs->kref, bcm6856_fxs_kref_release);
}

static void bcm6856_fxs_shutdown(struct spi_device *spi)
{
	struct bcm6856_fxs *fxs = spi_get_drvdata(spi);

	if (!fxs)
		return;

	WRITE_ONCE(fxs->shutting_down, true);
	cancel_delayed_work_sync(&fxs->poll_work);
	si3219x_power_down(fxs);
}

static const struct of_device_id bcm6856_fxs_of_match[] = {
	{ .compatible = "brcm,bcm6856-fxs" },
	{ .compatible = "silabs,si32192" },
	{ /* sentinel */ }
};
MODULE_DEVICE_TABLE(of, bcm6856_fxs_of_match);

static const struct spi_device_id bcm6856_fxs_spi_ids[] = {
	{ "bcm6856-fxs", 0 },
	{ "si32192", 0 },
	{ /* sentinel */ }
};
MODULE_DEVICE_TABLE(spi, bcm6856_fxs_spi_ids);

static struct spi_driver bcm6856_fxs_driver = {
	.probe    = bcm6856_fxs_probe,
	.remove   = bcm6856_fxs_remove,
	.shutdown = bcm6856_fxs_shutdown,
	.id_table = bcm6856_fxs_spi_ids,
	.driver   = {
		.name                = BCM6856_FXS_DRV_NAME,
		.of_match_table      = bcm6856_fxs_of_match,
		.suppress_bind_attrs = true,
	},
};

module_spi_driver(bcm6856_fxs_driver);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Broadcom BCM685xx OpenWrt Contributors");
MODULE_DESCRIPTION("Broadcom BCM685xx / Si32192-FM1 zero-blob FXS/POTS driver");
