// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Clean-room BCM6856 (TEWA-1108V) Runner Core 0 Host-Bridge Microprogram.
 *
 * 100% pure source written against the silicon-verified GEN4 (v41) ISA
 * specification (../rnr_isa_spec.md) and exact BCM6856 XRDP/DSPTCHR/BBH_TX
 * hardware contracts. ZERO proprietary blobs, ZERO placeholder TODO NOPs.
 *
 * Vectors & Entry Points (100% compatible with Core 0 RNR_CNTXT):
 *   0x000 (byte 0x0000): vec_boot      -> boot_init (loads globals r1..r7, sleeps)
 *   0x003 (byte 0x000c): vec_trap      -> trap_handler (saves/restores r0..r31)
 *   0x055 (byte 0x0154): rx_entry      -> Thread 0 RX ingress -> 0x82c00800 ring
 *   0x0c2 (byte 0x0308): tx_entry      -> Thread 1 TX 0x82c00050/0xdc -> BBH_TX
 *
 * RNR_CNTXT (0x82c18000, 16 threads x 96 B, offset = thr*0x60 + (reg-8)*4):
 *   Thr 0 r9  (+0x04): (RX_FLOW_TABLE_ADDR << 16) | 0  (0x04000000)
 *   Thr 0 r10 (+0x08): 0x00000012 (BB_ID_DISPATCHER_REORDER = 18)
 *   Thr 0 r11 (+0x0c): 0x00000000 (reorder flags)
 *   Thr 0 r16 (+0x20): 0x01540140 (entry byte PC 0x0154 | PD table 0x0140)
 *   Thr 0 r17 (+0x24): 0x00000800 (RX ring pointer = 0x82c00800)
 *   Thr 1 r8  (+0x60): 0x00000050 (TX BBH header slot = 0x82c00050)
 *   Thr 1 r9  (+0x64): 0x000000dc (TX egress word = 0x82c000dc)
 *   Thr 1 r16 (+0x80): 0x03080000 (entry byte PC 0x0308)
 */

/* Core 0 Data SRAM map (offsets relative to RNR_MEM 0x82c00000) */
.equ SBPM_NULL,           0x3fff
.equ GLOBALS_BASE,        0x0060  /* BE32 r1=1 @ +0x04, r2..r7 @ +0x08..+0x1f */
.equ RX_IRQ_ITR_VAL_OFF,  0x0100  /* 8B-aligned BE32 0x00000001 -> UBUS_SLV_ITR */
.equ RX_IRQ_ENABLE_OFF,   0x0108  /* BE32: 1=assert GIC_SPI 128 on host RX */
.equ TX_RING_MODE_OFF,    0x010c  /* BE32: 1=64-slot TX ring @ 0x0c00, 0=legacy 0x50 */
.equ TX_RING_CONS_OFF,    0x0110  /* BE32: Thr 1 TX ring consumer byte offset */
.equ TX_SEQ_CTR_OFF,      0x0180  /* BBH_TX HW completion byte counters [0..5] */
.equ HOST_TX_CNT_OFF,     0x0188  /* Thread 1 Host TX byte counters [0..5] */
.equ FP_TX_CNT_OFF,       0x0190  /* Thread 0 Fastpath TX byte counters [0..5] */
.equ TRAP_SAVE_OFF,       0x01c0  /* 128 B frame for r0..r31 */
.equ RX_RING_BYTES,       0x0400  /* 64 entries x 16 B (wraps 0x0c00 -> 0x0800) */
.equ RX_RING_ENTRY_SIZE,  0x0010
.equ HOST_TX_RING_BASE,   0x0c00  /* 64 entries x 16 B (0x0c00..0x0fff) */
.equ HOST_TX_RING_MASK,   0x03f0
.equ WAN_TX_SEQ_CTR_OFF,  0x1a00  /* BBH_TX_WAN HW completion seq [0..39] */
.equ WAN_HOST_TX_CNT_OFF, 0x1a80  /* per-T-CONT host TX seq [0..39] */
.equ WAN_FP_TX_CNT_OFF,   0x1ab0  /* per-T-CONT fastpath TX seq [0..39] */

/* -------------------------------------------------------------------------
 * Vector Table (words 0x000..0x005, 2 architectural delay slots each)
 * ------------------------------------------------------------------------- */
.org 0x000
vec_boot:
	jmp	boot_init
	.nop	2

.org 0x003
vec_trap:
	jmp	trap_handler
	.nop	2

/* -------------------------------------------------------------------------
 * Boot Global Register Init (word 0x006, byte 0x0018)
 * Loads global r1..r7 from RNR_MEM[0x64..0x7f] and enters thread scheduler.
 * ------------------------------------------------------------------------- */
.org 0x006
boot_init:
	ld.w	r1, [GLOBALS_BASE + 0x04]
	ld.d	r2, [GLOBALS_BASE + 0x08]
	ctx_sleep 0, 0
	ld.d	r4, [GLOBALS_BASE + 0x10]	/* delay slot 1 */
	ld.d	r6, [GLOBALS_BASE + 0x18]	/* delay slot 2 */

/* -------------------------------------------------------------------------
 * Helper Subroutine: sbpm_free_bn (word 0x00b)
 *   In : r19[13:0] = SBPM first_bn, r8 = task/source tag
 *   Frees SBPM buffer chain via BB_ID_SBPM (48) unless BN == 0x3fff.
 * ------------------------------------------------------------------------- */
sbpm_free_bn:
	ext	r13, r19, 14, 0, 0
	movi	r12, SBPM_NULL
	cmp	r13, r12
	beq.0	sbpm_free_ret
	ins	r13, r8, 6, 0, 14
	movi	r12, 0
	ret.yield
	movi	r8, BB_ID_SBPM			/* delay slot 1 */
	bb_msg	r0, r8, r12, b14=0, b13=1, cmd=0x06 /* delay slot 2 */
sbpm_free_ret:
	ret
	.nop	2

/* -------------------------------------------------------------------------
 * Trap / Debug Save-Restore Handler (word 0x01a, byte 0x0068)
 * ------------------------------------------------------------------------- */
.org 0x01a
trap_handler:
	st.w	r0,  [TRAP_SAVE_OFF + 0x00]
	st.w	r1,  [TRAP_SAVE_OFF + 0x04]
	st.d	r2,  [TRAP_SAVE_OFF + 0x08]
	st.d	r4,  [TRAP_SAVE_OFF + 0x10]
	st.d	r6,  [TRAP_SAVE_OFF + 0x18]
	st.d	r8,  [TRAP_SAVE_OFF + 0x20]
	st.d	r10, [TRAP_SAVE_OFF + 0x28]
	st.d	r12, [TRAP_SAVE_OFF + 0x30]
	st.d	r14, [TRAP_SAVE_OFF + 0x38]
	st.d	r16, [TRAP_SAVE_OFF + 0x40]
	st.d	r18, [TRAP_SAVE_OFF + 0x48]
	st.d	r20, [TRAP_SAVE_OFF + 0x50]
	st.d	r22, [TRAP_SAVE_OFF + 0x58]
	st.d	r24, [TRAP_SAVE_OFF + 0x60]
	st.d	r26, [TRAP_SAVE_OFF + 0x68]
	st.d	r28, [TRAP_SAVE_OFF + 0x70]
	st.d	r30, [TRAP_SAVE_OFF + 0x78]
	rd_sr	0x800082
	io_cfg	r0, 0x0000
	ld.w	r0,  [TRAP_SAVE_OFF + 0x00]
	ld.w	r1,  [TRAP_SAVE_OFF + 0x04]
	ld.d	r2,  [TRAP_SAVE_OFF + 0x08]
	ld.d	r4,  [TRAP_SAVE_OFF + 0x10]
	ld.d	r6,  [TRAP_SAVE_OFF + 0x18]
	ld.d	r8,  [TRAP_SAVE_OFF + 0x20]
	ld.d	r10, [TRAP_SAVE_OFF + 0x28]
	ld.d	r12, [TRAP_SAVE_OFF + 0x30]
	ld.d	r14, [TRAP_SAVE_OFF + 0x38]
	ld.d	r16, [TRAP_SAVE_OFF + 0x40]
	ld.d	r18, [TRAP_SAVE_OFF + 0x48]
	ld.d	r20, [TRAP_SAVE_OFF + 0x50]
	ld.d	r22, [TRAP_SAVE_OFF + 0x58]
	ld.d	r24, [TRAP_SAVE_OFF + 0x60]
	ld.d	r26, [TRAP_SAVE_OFF + 0x68]
	ld.d	r28, [TRAP_SAVE_OFF + 0x70]
	ld.d	r30, [TRAP_SAVE_OFF + 0x78]
	trap_ret
	.nop	2

/* -------------------------------------------------------------------------
 * Thread 0 — RX Host-Bridge Handler (word 0x055, byte 0x0154)
 *
 * DSPTCHR Ingress PD at [r16[15:0]] (0x0140, 16 B BE):
 *   W0 (r14): header / flags
 *   W1 (r15): bits [13:0] = packet_len, bits [31:22] = reorder_id (10b)
 *   W2 (r18): bit 31 = error, bits [26:18] = rx_flow_id (9b)
 *   W3 (r19): bits [17:0] = first_bn
 *
 * Host RX Ring Entry at [r17] (0x82c00800..0x82c00bff, 64 x 16 B BE):
 *   W0 ([r17+0]): bits [31:14] = first_bn (18b)
 *   W1 ([r17+4]): bits [15:2]  = packet_len (14b) — WRITTEN LAST!
 *   W2 ([r17+8]): bit 31 = valid, bits [29:25] = src_port (5b)
 *   W3 ([r17+12]): 0
 * ------------------------------------------------------------------------- */
.org 0x055
rx_entry:
	movi	r4, 1
	ld.d	r18, [r16 + 8]			/* W2 (r18), W3 (r19 = first_bn) */
	ld.d	r14, [r16]			/* W0 (r14), W1 (r15 = len|reorder) */
	ext	r8, r18, 9, 18, 0		/* rx_flow_id (9b) */
	bset.2	r18, 31, rx_drop_err		/* error bit -> drop & free SBPM */
	ext	r24, r15, 10, 22, 0		/* delay 1: reorder_id (10b) */
	shli	r20, r8, 1			/* delay 2: rx_flow_id * 2 */

	/* Lookup rx_flow_table high byte at [0x0400 + rx_flow_id*2]
	 * Runner GEN4 AGU has a 2-cycle base-register hazard after ALU write! */
	addi	r14, r20, 0x0400
	movi	r22, 0				/* AGU delay 1 */
	movi	r23, 0				/* AGU delay 2 */
	ld.b	r20, [r14]			/* byte[7:3] = src_port (0..6), bit1 = exception */

	/* Build 16-byte BE RX ring descriptor (W0=r8, W1=r13, W2=r22, W3=r23) */
	movi	r8, 0				/* SRAM load-use delay for r20 */
	movi	r13, 0
	/* WAN PLOAM (W1[21]==1) or RX_FLOW exception (OMCI, bit1==1): force src_port=6 */
	bset.0	r15, 21, rx_wan_port6
	bclr.0	r20, 1,  rx_port_ok
rx_wan_port6:
	movi	r12, 6
	ins	r20, r12, 5, 0, 3		/* r20[7:3] = 6 (pon0), preserve r20[1] */
rx_port_ok:
	ins	r22, r4, 1, 0, 31		/* W2[31]    = valid */
	ins	r22, r20, 5, 3, 25		/* W2[29:25] = src_port (from byte[7:3]) */
	bset.0	r18, 26, rx_lan_w3		/* LAN (W2[26]==1) -> W3 = 0 */
	ins	r23, r4,  1, 0,  31		/* W3[31]    = 1 (is_wan_meta) */
	ins	r23, r15, 1, 21, 27		/* W3[27]    = W1[21] (ploam) */
	ins	r23, r18, 8, 18, 18		/* W3[25:18] = wan_flow (0..255) */
	ins	r23, r20, 1, 1,  0		/* W3[0]     = exception (OMCI) */
rx_lan_w3:
	ins	r8, r19, 18, 0, 14		/* W0[31:14] = first_bn */
	ins	r13, r15, 14, 0, 2		/* W1[15:2]  = packet_len */

rx_wait_slot:
	ld.w	r21, [r17 + 4]
	nop					/* 1-cycle SRAM load-use delay */
	cbnz.0	r21, rx_ring_full, f20=1

	/* Publish descriptor: W2:W3, W0, then non-zero W1 last */
	st.d	r22, [r17 + 8]
	st.w	r8,  [r17 + 0]
	st.w	r13, [r17 + 4]

	/* Advance ring pointer mod 0x400: 0x0c00 & ~0x0400 = 0x0800 */
	movi	r8, RX_RING_BYTES
	addi	r17, r17, RX_RING_ENTRY_SIZE
	andn	r17, r17, r8

	/* Assert UBUS_SLV_ITR (0x82d9808c) bit 0 -> GIC_SPI 128 (non-blocking) */
	ld.w	r8, [RX_IRQ_ENABLE_OFF]
	nop
	cbz.0	r8, rx_dsptchr_done
	movi	r8, RX_IRQ_ITR_VAL_OFF
	movi.hi.z r12, 0x82d9
	movi.lo	r12, 0x808c
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x00
	nop
	nop

rx_dsptchr_done:
	/* Return DSPTCHR credit (cmd=0x09) and reorder completion (cmd=0x08) */
	ins	r10, r9, 8, 0, 6		/* thread_num -> r10[13:6] */
	bb_msg	r0, r10, r0, b14=0, b13=0, cmd=0x09
	movi	r14, 0
	ins	r14, r11, 9, 0, 7		/* DSPTCHR reorder release flags */
	ins	r18, r4, 1, 0, 31		/* done bit */
	ins	r15, r20, 7, 3, 14		/* ingress port/meta (from byte[7:3]) */
	ins	r10, r24, 10, 0, 6		/* reorder_id -> r10[15:6] */
	ctx_sleep rx_entry, 7
	bb_msg	r18, r10, r14, b14=1, b13=0, cmd=0x08 /* delay slot 1 */
	nop					/* delay slot 2 */

rx_ring_full:
	movi	r21, 2
	ctx_sleep rx_wait_slot, 6
	io_cfg	r21, 0x2e02			/* delay slot 1: reschedule timer */
	nop					/* delay slot 2 */

rx_drop_err:
	addi	r14, r20, 0x0400
	nop					/* AGU delay 1 */
	nop					/* AGU delay 2 */
	ld.b	r20, [r14]
	nop					/* SRAM load-use delay */
	call	sbpm_free_bn
	movi	r8, BB_ID_DISPATCHER_REORDER	/* delay slot 1 */
	nop					/* delay slot 2 */
	jmp.0	rx_dsptchr_done

/* -------------------------------------------------------------------------
 * Thread 1 — TX Host-Bridge Handler (word 0x0c2, byte 0x0308)
 *
 * Trigger: ARM64 writes RNR_REGS[0].CFG_CPU_WAKEUP (0x82d00004) = 1.
 * Expected RNR_CNTXT[1]: r8 = 0x0050 (TX PD), r9 = 0x00dc (BBH_TX dest).
 * Note: BBH_TX hardware updates egress completion counters at 0x82c00180+port.
 * ------------------------------------------------------------------------- */
.org 0x0c2
tx_entry:
	ld.w	r10, [TX_RING_MODE_OFF]
	nop
	cbnz.0	r10, tx_ring_drain
	ld.d	r14, [r8]			/* legacy: r14 = W0, r15 = W1 */
	ld.d	r12, [r8 + 8]			/* legacy: r12 = W2, r13 = W3 */
	ld.w	r10, [r9]			/* legacy: r10 = 0x20 + (port << 6) */
	nop					/* 1-cycle SRAM load-use delay for r10 */
	bb_msg	r12, r10, r14, b14=1, b13=0, cmd=0x01
	ctx_sleep tx_entry, 7
	st.w	r0, [r8 + 4]			/* delay slot 1: clear TX W1 (len=0) */
	nop					/* delay slot 2 */

/* -------------------------------------------------------------------------
 * Thread 1 — 64-Slot Host TX Ring Drainer (0x0c00..0x0fff, 16 B BE/slot)
 *   Slot layout:
 *     +0x00: W1 (0x80000000|len for FPM DDR TX, or |nblk<<14 for SBPM) - LAST!
 *     +0x04: egress dest (0x20 + (port << 6))
 *     +0x08: W2 (0 for FPM DDR TX, or 0x40000000|last_bn for SBPM)
 *     +0x0c: W3 (fpm_bn for FPM DDR TX, or 0x40000000|first_bn for SBPM)
 *   Drains ALL queued TX PDs per wakeup with zero ARM64 spin-wait.
 * ------------------------------------------------------------------------- */
tx_ring_drain:
	cbnz.0	r18, tx_ring_loop
	movi	r18, HOST_TX_RING_BASE
	nop					/* AGU delay 1 */
	nop					/* AGU delay 2 */

tx_ring_loop:
	ld.w	r15, [r18 + 0]			/* W1 (non-zero = ready) */
	nop					/* 1-cycle SRAM load-use */
	cbz.0	r15, tx_ring_sleep
	ld.w	r10, [r18 + 4]			/* egress: 0x20|(port<<6) or 0x2e|(tcont_q<<6) */
	nop
	ext	r20, r10, 6, 0, 0		/* bb_id (0x20 LAN / 0x2e WAN PON) */
	cmpi	r20, 0x2e
	beq.0	tx_ring_wan_start
	ext	r19, r10, 3, 6, 0		/* r19 = LAN port_id (0..5) */
	movi	r24, 0x8000			/* bounded wait if link drops (~650 us) */

tx_ring_pace:
	movi	r20, TX_SEQ_CTR_OFF
	movi	r21, HOST_TX_CNT_OFF
	movi	r22, FP_TX_CNT_OFF
	add	r20, r20, r19
	add	r21, r21, r19
	add	r22, r22, r19
	nop
	nop
	ld.b	r20, [r20]
	ld.b	r23, [r21]
	ld.b	r22, [r22]
	nop
	add	r14, r23, r22
	sub	r14, r14, r20
	andi	r14, r14, 0xff
	nop					/* 1-cycle ALU->bset hazard */
	bset.0	r14, 7, tx_ring_resync
	cmpi	r14, 6
	blo.0	tx_ring_send

	cbz.0	r24, tx_ring_sleep		/* link-down guard -> wakeable mode 7 */
	subi	r24, r24, 1
	call	tx_pace_yield			/* 2 delay slots -> PC_RET = jmp */
	nop
	nop
	jmp.0	tx_ring_pace

tx_ring_wan_start:
	ext	r19, r10, 6, 6, 0		/* r19 = tcont_q (0..39) */
	movi	r24, 0x8000

tx_ring_wan_pace:
	movi	r20, WAN_TX_SEQ_CTR_OFF
	movi	r21, WAN_HOST_TX_CNT_OFF
	movi	r22, WAN_FP_TX_CNT_OFF
	add	r20, r20, r19
	add	r21, r21, r19
	add	r22, r22, r19
	nop
	nop
	ld.b	r20, [r20]			/* wan hw_seq */
	ld.b	r23, [r21]			/* wan host_cnt (r21 keeps ptr) */
	ld.b	r22, [r22]			/* wan fp_cnt */
	nop
	add	r14, r23, r22
	sub	r14, r14, r20
	andi	r14, r14, 0xff
	nop					/* 1-cycle ALU->bset hazard */
	bset.0	r14, 7, tx_ring_resync
	cmpi	r14, 6
	blo.0	tx_ring_send

	cbz.0	r24, tx_ring_sleep
	subi	r24, r24, 1
	call	tx_pace_yield
	nop
	nop
	jmp.0	tx_ring_wan_pace

tx_ring_resync:
	sub	r23, r20, r22
	andi	r23, r23, 0xff

tx_ring_send:
	addi	r23, r23, 1
	andi	r23, r23, 0xff
	st.b	r23, [r21]
	ld.d	r12, [r18 + 8]			/* W2 (r12), W3 (r13) */
	movi	r14, 0				/* W0 = 0 */
	bb_msg	r12, r10, r14, b14=1, b13=0, cmd=0x01
	st.w	r0,  [r18 + 0]			/* release slot to Linux */
	addi	r18, r18, 16
	movi	r14, HOST_TX_RING_MASK
	and	r18, r18, r14
	movi	r14, HOST_TX_RING_BASE
	or	r18, r18, r14
	st.w	r18, [TX_RING_CONS_OFF]		/* AGU delay 1 + telemetry */
	nop					/* AGU delay 2 */
	jmp.0	tx_ring_loop

tx_pace_yield:
	ret.yield
	.nop	2

tx_ring_sleep:
	ctx_sleep tx_entry, 7
	.nop	2
