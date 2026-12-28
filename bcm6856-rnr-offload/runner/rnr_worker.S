// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Clean-room BCM68560_B1 Runner GEN4 (v41) Production Packet-Plane Microcode
 * for Coprocessor Cores 1..7 (100% real packet-driven, ZERO 250ms timer loops!).
 *
 * Every active specialist core is woken directly by real network packets (from
 * Core 0 hardware dma_wr -> CFG_CPU_WAKEUP or Linux xmit/RX packet arrival):
 *
 *   Role 1 (tx_qos_engine): Dedicated Host TX & 8-Queue Hybrid SP/WRR + HW CNPL trTCM
 *                           policing engine (0x82e4c300), offloaded off Core 0.
 *   Role 2 (l7_dpi)       : First-packet 240B L7 DPI engine parsing real TLS
 *                           ClientHello SNI, HTTP Host, DNS QNAME, QUIC v1/v2,
 *                           SSH & STUN/BitTorrent + 16-rule suffix matcher +
 *                           16-entry live domain audit ring.
 *   Role 3 (rx_dma_engine): Zero-poll Host RX SBPM->DDR hardware linearizer
 *                           walking SBPM_NEXT (0x82d99024) in Runner hardware,
 *                           DMA-copying PSRAM chains into 64x2KiB DDR buffers,
 *                           freeing SBPM via BB_ID_SBPM, and raising GIC_SPI 128.
 *   Role 4 (hash_l2_fdb)  : Packet-driven hardware HASH (0x82e20800) 2,112-entry
 *                           L2 FDB learning, port-move & MAC anti-spoof engine.
 *   Role 5 (dos_shield)   : Wire-speed 14-check hardware DoS & anomaly shield
 *                           (Land, Blat, Xmas, Null, SYN+FIN/RST, Bad Frag/IHL,
 *                           Ping-of-Death, Smurf/Fraggle, Bogon, 32-slot SYN/Scan).
 *   Role 6 (m2u_tunnel)   : IPTV multicast subscriber matcher + IGMP/VXLAN(4789)/
 *                           GRE(47)/MAP-T(41) tunnel classification engine.
 *   Role 7 (pktgen_bench) : On-demand Core 7 wire-speed RFC2544 BBH_TX hardware
 *                           packet generator + Silicon ALU & dual-stack NATC bench.
 *   Role 8 (selftest)     : Deterministic ALU + EXT/INS/FFS + SRAM proof.
 *
 * RNR_CNTXT[c] Thread 0 setup:
 *   Thr 0 r16 (+0x20): 0x00800000 (entry byte PC = 0x0080, word 0x20)
 */

/* Common Private Mailbox Header (0x0000..0x007f) */
.equ MB_MAGIC,        0x0000
.equ MB_PKTS,         0x0004
.equ MB_OPS,          0x0008
.equ MB_FAULTS,       0x000c
.equ MB_ROLE,         0x0010
.equ MB_STAT0,        0x0014
.equ MB_STAT1,        0x0018
.equ MB_STAT2,        0x001c
.equ MB_STAT3,        0x0020
.equ MB_STAT4,        0x0024
.equ MB_STAT5,        0x0028
.equ MB_STAT6,        0x002c
.equ MB_STAT7,        0x0030
.equ MB_STAT8,        0x0034
.equ MB_STAT9,        0x0038
.equ MB_DONE_SEQ,     0x003c
.equ MB_CFG0,         0x0040
.equ MB_CFG1,         0x0044
.equ MB_CFG2,         0x0048
.equ MB_CFG3,         0x004c
.equ MB_CFG4,         0x0050
.equ MB_PROBE_TAG,    0x0054
.equ MB_DMA_SCR0,     0x0058	/* 8B-aligned DMA scratch */
.equ MB_DMA_SCR1,     0x0060	/* 8B-aligned DMA scratch */
.equ MB_DMA_SCR2,     0x0068	/* 8B-aligned DMA scratch */
.equ MB_DMA_SCR3,     0x0070	/* 8B-aligned DMA scratch */
.equ MB_WAKE_ONE,     0x0078	/* 8B-aligned BE32 = 1 for UBUS_SLV_ITR */

/* Role 1 (tx_qos_engine + Fastpath 6x32-Slot Burst Pacer) private SRAM map */
.equ TX_HOST_CNT,     0x0080	/* 8B per-port host TX seq (mirrored to Core 0 0x188) */
.equ TX_C0_SNAP,      0x0088	/* 24B read from Core 0 0x82c00180 (seq/host/fp) */
.equ TX_Q_CONS,       0x00a0	/* 8 x BE32 consumer byte offsets for Q0..Q7 (0x00a0..0x00bf) */
.equ TX_Q_PKTS,       0x00c0	/* 8 x BE32 hardware TX packet counters Q0..Q7 (0x00c0..0x00df) */
.equ TX_RED_PROD,     0x00e0	/* BE32 producer idx 0..31 into TX_RED_FREE_RING */
.equ TX_SP_RAW,       0x00e4	/* raw TX_Q_QUANTA[q] byte (bit7=SP, [6:0]=quantum) */
.equ TX_SP_STREAK,    0x00e8	/* bounded consecutive SP preemption counter (< 8) */
.equ TX_DID_WORK,     0x00ec	/* scratch */
.equ TX_HAD_BLOCKED,  0x00f0	/* 1 if any port/queue deferred on busy egress port */
.equ TX_BLOCK_BUDGET, 0x00f4	/* bounded retry counter for deferred queues/SBPM free */
.equ TX_Q_QUANTA,     0x00f8	/* 8 x u8 programmable SP/WRR quanta Q0..Q7 (bit7=SP, [6:0]=pkts) */
.equ FP_C1_HEAD,      0x0100	/* 8B (7B used): per-port consumer idx (0..255) -> C0 0x1110 */
.equ FP_C1_TX_CNT,    0x0108	/* 8B (7B used): per-port fastpath TX seq -> C0 0x0190 */
.equ FP_C1_FREE_HEAD, 0x0110	/* 8B (7B used): per-port SBPM free ring head (0..255) */
.equ FP_C1_FREE_TAIL, 0x0118	/* 8B (7B used): per-port SBPM free ring tail (0..255) */
.equ FP_C1_STAT_FREED,0x0120	/* 8B: [+0]=BE32 freed count -> C0 0x0310 */
.equ FP_C1_DIRTY,     0x0128	/* 4B: 1 if HEAD/TX_CNT/FREED changed this pass */
.equ FP_C1_INITED,    0x012c	/* 4B: 1 after initial sync of FP_TX_CNT & FREED from C0 */
.equ FP_C1_FREE_RING, 0x0200	/* 7 ports x 8 slots x 4B = 224B (0x0200..0x02df) */
.equ TX_C1_WAN_SEQ,   0x0300	/* 48B: DMA-read from Core 0 0x82c01a00 (40B WAN_TX_SEQ_CTR) */
.equ TX_C1_PON_CFG,   0x0330	/* 16B: DMA-read from Core 0 0x82c01a40 (PON_TX_CFG) */
.equ TX_C1_WAN_HCNT,  0x0340	/* 48B: per-T-CONT host TX seq -> Core 0 0x82c01a80 */
.equ TX_C1_WAN_FPCNT, 0x0370	/* 48B: per-T-CONT fastpath TX seq -> Core 0 0x82c01ab0 */
.equ TX_C1_WAN_DIRTY, 0x03a0	/* 4B: 1 if TX_C1_WAN_FPCNT changed this pass */
.equ TX_C1_CUR_TCONT, 0x03a4	/* 4B: scratch current tcont_q (0..39) */
.equ CNPL_PORT_G,     0x0400	/* 7 x BE32 per-port CNPL GREEN pkt counters */
.equ CNPL_PORT_Y,     0x0420	/* 7 x BE32 per-port CNPL YELLOW pkt counters */
.equ CNPL_PORT_R,     0x0440	/* 7 x BE32 per-port CNPL RED-drop pkt counters */
.equ TX_RED_RING,     0x0600	/* 32 x 8B: [+0]=0x80000000|fpm_idx, [+4]=len */
.equ TX_Q0_BASE,      0x0800	/* Q0..Q7: 8 x (32 x 16B = 512B) = 4,096B (0x0800..0x17ff) */
.equ TX_Q1_BASE,      0x0a00	/* Q1: Elephant / CDN Bulk (DSCP AF11=10) */
.equ TX_Q2_BASE,      0x0c00	/* Q2: Default / Normal (DSCP BE=0) */
.equ TX_Q3_BASE,      0x0e00	/* Q3: Web Balanced (DSCP AF21=18) */
.equ TX_Q4_BASE,      0x1000	/* Q4: Video / Web Fast (DSCP AF31=26) */
.equ TX_Q5_BASE,      0x1200	/* Q5: Interactive / Remote (DSCP AF41=34) */
.equ TX_Q6_BASE,      0x1400	/* Q6: Games / Voice / ACK (DSCP EF=46) */
.equ TX_Q7_BASE,      0x1600	/* Q7: Control / DNS / ICMP / OMCI / OAM (DSCP CS6=48, Highest) */
.equ TX_Q_MASK,       0x01f0	/* 32 slots x 16B = 0x200 mask */
.equ FP_C1_TXQ_BASE,  0x2000	/* 7 ports x 64 slots x 16B = 7,168B (0x2000..0x3bff) */

/* Role 2 (l7_dpi: lean 8 KiB ring first-packet 240B L7 DPI & domain audit) private SRAM map */
.equ DPI_CONS_IDX,    0x0080	/* 0..31 consumer into coherent DDR ring */
.equ DPI_AUDIT_HEAD,  0x0084	/* 0..15 rolling index into DPI_AUDIT_RING */
.equ DPI_HOST_LEN,    0x0088	/* extracted hostname length */
.equ DPI_L7_TYPE,     0x008c	/* 1=TLS_SNI, 2=HTTP, 3=DNS, 4=QUIC, 5=SSH, 6=P2P */
.equ DPI_HOST_TMP,    0x0090	/* 64B extracted lowercase ASCII hostname */
.equ DPI_PKT_BUF,     0x0100	/* 256B 8B-aligned: +0..15 meta, +16..255 payload */
.equ DPI_PAY_BASE,    0x0110	/* DPI_PKT_BUF + 16 */
.equ DPI_RULES_TBL,   0x0200	/* 16 x 64B rules: +0=valid, +1=len, +2..3=hits, +4..63=pat */
.equ DPI_AUDIT_RING,  0x0600	/* 16 x 64B live audit entries */

/* Role 3 (rx_dma_engine: Q0 + sole SBPM_NEXT owner) & Role 9 (rx_dma_rss: Q1 zero-MMIO DMA) */
.equ RXD_IN_CONS,     0x0080	/* 0..127 consumer into RXD_IN_RING (C3) or C7_JOB_RING (C7) */
.equ RXD_OUT_PROD,    0x0084	/* 0..127 producer into RXD_COMP_RING */
.equ RXD_CUR_BN,      0x0088
.equ RXD_CUR_REM,     0x008c
.equ RXD_CUR_DDR,     0x0090
.equ RXD_CUR_BLKS,    0x0094
.equ RXD_CUR_SLOT,    0x0098
.equ RXD_CUR_LEN,     0x009c
.equ RXD_CUR_W2,      0x00a0
.equ RXD_IRQ_BATCH,   0x00a4	/* 8-packet hardware IRQ coalescing counter */
.equ RXD_C7_TAIL,     0x00a8	/* Core 3 -> Core 7 C7_JOB_RING producer (0..127) */
.equ RXD_Q1_CONS,     0x00ac	/* Core 3 Q1 ingress ring consumer (0..63) */
.equ RXD_WAKE_ZERO,   0x00b0	/* 8B-aligned BE32 = 0 for peer CFG_CPU_WAKEUP */
.equ RXD_WAKE_TWO,    0x00b8	/* 8B-aligned BE32 = 2 for UBUS_SLV_ITR BIT(1) */
.equ RXD_C7_RD_BUF,   0x00c0	/* 8B-aligned 4B sync readback of Core 7 slot+44 */
.equ RXD_DID_WORK,    0x00c8	/* 1 if Q0 or Q1 made progress in current round */
.equ RXD_CUR_W3,      0x00cc	/* preserved W3 WAN metadata word */
.equ RXD_C7_JOB_BUF,  0x0100	/* 48B 8B-aligned pre-walked BN job descriptor -> Core 7 */
.equ RXD_Q0_BN_LIST,  0x0140	/* 32B 8B-aligned pre-walked BN list (16 x BE16) for Core 3 Q0 */
.equ SBPM_RECLAIM_LIST, 0x0400	/* Role 10: up to 128 x BE32 SBPM first_bn to free */
.equ RXD_COMP_RING,   0x0800	/* 128 x 16B BE -> ARM64 NAPI (0x0800..0x0fff) */
.equ RXD_BLK_A,       0x1000	/* 128B 8B-aligned PSRAM DMA double-buffer A */
.equ RXD_BLK_B,       0x1080	/* 128B 8B-aligned PSRAM DMA double-buffer B */
.equ RXD_IN_RING,     0x1200	/* C3 Q0: 64x16B (0x1200..0x15ff); C7: 128x64B (0x1200..0x31ff) */
.equ RXD_Q1_IN_RING,  0x1600	/* C3 Q1: 64x16B (0x1600..0x19ff, ZERO HOL vs Q0!) */

/* Role 4 (hash_l2_fdb) private SRAM map */
.equ FDB_CONS_IDX,    0x0080	/* 0..63 consumer into FDB_IN_RING */
.equ FDB_NEXT_SLOT,   0x0084	/* 0..47 round-robin CAM slot */
.equ FDB_CAM_USED,    0x0088	/* 0..48 active CAM slots */
.equ FDB_HASH_K0,     0x0090	/* 8B-aligned Key0 word 0 (ek0) */
.equ FDB_HASH_K1,     0x0098	/* 8B-aligned Key0 word 1 (ek1) */
.equ FDB_HASH_OP,     0x00a0	/* 8B-aligned OP word */
.equ FDB_HASH_ADDR,   0x00a8	/* 8B-aligned ADDR word */
.equ FDB_HASH_VLID,   0x00b0	/* 8B-aligned VLID word */
.equ FDB_HASH_IO,     0x00b8	/* 8B-aligned STAT/RSLT readback */
.equ FDB_CUR_META,    0x00c0
.equ FDB_CUR_SMAC_HI, 0x00c4
.equ FDB_CUR_SMAC_LO, 0x00c8
.equ FDB_HASH_M0,     0x00d0	/* 8B-aligned Key1 word 0 (em0) */
.equ FDB_HASH_M1,     0x00d8	/* 8B-aligned Key1 word 1 (em1) */
.equ FDB_MIRROR_TBL,  0x0200	/* 48 x 16B learned MAC mirror */
.equ FDB_IN_RING,     0x0800	/* 64 x 16B <- Core 0 */

/* Role 5 (dos_shield) private SRAM map */
.equ DOS_CONS_IDX,    0x0080	/* 0..31 consumer into DOS_IN_RING */
.equ DOS_LAST_ALERT,  0x0090	/* 16B: +0=code, +4=sip, +8=dip, +12=(sport<<16)|dport */
.equ DOS_SCAN_TBL,    0x0200	/* 32 x 16B source-IP SYN/Scan tracker */
.equ DOS_IN_RING,     0x0800	/* 32 x 64B <- Core 0 */

/* Role 6 (m2u_tunnel) private SRAM map */
.equ M2U_CONS_IDX,    0x0080	/* 0..31 consumer into M2U_IN_RING */
.equ M2U_LAST_INFO,   0x0090	/* 16B: +0=grp_ip, +4=vni, +8=proto, +12=src_port */
.equ M2U_SUB_TBL,     0x0200	/* 16 x 16B subscribers: +0=(v<<31)|(p<<24), +4=grp, +8..13=mac */
.equ M2U_IN_RING,     0x0800	/* 32 x 64B <- Core 0 */

/* Role 7 (pktgen_bench) & Role 8 (selftest) private SRAM map */
.equ PG_HOST_CNT,     0x0080	/* 8B mirrored to Core 0 0x82c00188 */
.equ PG_C0_SNAP,      0x0088	/* 24B read from Core 0 0x82c00180 */
.equ BENCH_KEY_SLOTS, 0x0100	/* 2 x 48B NATC keys */
.equ BENCH_KEY_STRIDE,48
.equ BENCH_NATC_OUT,  0x0180	/* 32B NATC output */
.equ SELFTEST_SLOT,   0x01c0

/* -------------------------------------------------------------------------
 * Boot Vector (word 0x000, byte 0x0000)
 * ------------------------------------------------------------------------- */
.org 0x000
vec_boot:
	ctx_sleep 0, 0
	.nop	2

/* -------------------------------------------------------------------------
 * Thread 0 Entry Dispatch (word 0x020, byte 0x0080)
 * ------------------------------------------------------------------------- */
.org 0x020
worker_entry:
	ld.w	r8, [MB_ROLE]
	nop
	cmpi	r8, 1
	beq.0	role_tx_qos
	cmpi	r8, 2
	beq.0	role_l7_dpi
	cmpi	r8, 3
	beq.0	role_rx_dma
	cmpi	r8, 4
	beq.0	role_hash_fdb
	cmpi	r8, 5
	beq.0	role_dos_shield
	cmpi	r8, 6
	beq.0	role_m2u_tunnel
	cmpi	r8, 7
	beq.0	role_pktgen_bench
	cmpi	r8, 8
	beq.0	role_selftest
	cmpi	r8, 9
	beq.0	role_rx_rss
	cmpi	r8, 10
	beq.0	role_sbpm_reclaim
	.nop	2
	ctx_sleep 0x0080, 7
	.nop	2

worker_yield_helper:
	ret.yield
	.nop	2

/* Role 10: sbpm_reclaim — Safely free up to 128 stranded SBPM first_bn chains
 * via hardware BB_ID_SBPM cmd=0x06 during Core 3 / Core 7 detach (zero MMIO race). */
role_sbpm_reclaim:
	ld.w	r18, [MB_CFG0]			/* count (0..128) */
	movi	r19, SBPM_RECLAIM_LIST
	cbz.0	r18, sbpm_rec_done
	cmpi	r18, 129
	blo.0	sbpm_rec_loop
	movi	r18, 128
sbpm_rec_loop:
	ld.w	r13, [r19]
	addi	r19, r19, 4
	movi	r8,  0x3fff
	and	r13, r13, r8
	cmp	r13, r8
	beq.0	sbpm_rec_next
	movi	r8,  BB_ID_DISPATCHER_REORDER
	ins	r13, r8, 6, 0, 14
	movi	r12, 0
	movi	r8,  BB_ID_SBPM
	bb_msg	r0,  r8, r12, b14=0, b13=1, cmd=0x06
sbpm_rec_next:
	subi	r18, r18, 1
	cbnz.0	r18, sbpm_rec_loop
sbpm_rec_done:
	ld.w	r8,  [MB_DONE_SEQ]
	nop
	addi	r8,  r8, 1
	st.w	r8,  [MB_DONE_SEQ]
	ctx_sleep 0x0080, 7
	.nop	2

/* Role 1 Shared Helper: Hardware CNPL trTCM Policer (0x82e4c300)
 *   In : r28 = port_id (0..6), r23 = pkt_len (14b)
 *   Out: r9 = color (0=RED, 1=YELLOW, 2=GREEN); updates MB_STAT4/5 & CNPL_PORT_G/Y
 *        (caller updates MB_STAT6 / MB_FAULTS / CNPL_PORT_R when RED drop commits)
 *   Preserves: r10, r12, r13, r14, r15, r18..r27 */
txq_cnpl_police_hw:
	movi.hi.z r8, 0x8000			/* CNPL_CMD_PL_POLICE (2 << 30) */
	addi	r9, r28, 1			/* pol_idx = 1 + port_id */
	ins	r8, r9, 8, 0, 20
	ins	r8, r23, 14, 0, 4
	st.w	r8, [MB_DMA_SCR0]

	movi	r8, MB_DMA_SCR0
	movi.hi.z r30, 0x82e4
	movi.lo   r30, 0xc300			/* CNPL_SW_CMD */
	movi	r31, 0
	dma_wr.imm r8, r30, mode=1, len=4, flags=0x17
	nop
	nop

	movi	r29, 32
cnpl_hw_wait:
	movi	r8, MB_DMA_SCR1
	movi.hi.z r30, 0x82e4
	movi.lo   r30, 0xc304			/* CNPL_SW_STAT */
	movi	r31, 0
	dma_rd.imm r8, r30, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r9, [MB_DMA_SCR1]
	nop
	andi	r9, r9, 0x02
	cbz.0	r9, cnpl_hw_rslt
	subi	r29, r29, 1
	cbnz.0	r29, cnpl_hw_wait
	movi	r9, 2				/* timeout -> fail-open GREEN */
	ret
	.nop	2

cnpl_hw_rslt:
	movi	r8, MB_DMA_SCR2
	movi.hi.z r30, 0x82e4
	movi.lo   r30, 0xc310			/* CNPL_SW_PL_RSLT */
	movi	r31, 0
	dma_rd.imm r8, r30, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r9, [MB_DMA_SCR2]
	nop
	ext	r9, r9, 2, 30, 0		/* color: 0=RED, 1=YELLOW, 2=GREEN */
	cbz.0	r9, cnpl_hw_ret			/* RED: caller commits drop & counters */
	cmpi	r9, 1
	beq.0	cnpl_hw_yellow
	ld.w	r8, [MB_STAT4]
	shli	r30, r28, 2
	addi	r30, r30, CNPL_PORT_G
	addi	r8, r8, 1
	st.w	r8, [MB_STAT4]
	ld.w	r11, [r30]
	nop
	addi	r11, r11, 1
	st.w	r11, [r30]
	jmp.0	cnpl_hw_ret

cnpl_hw_yellow:
	ld.w	r8, [MB_STAT5]
	shli	r30, r28, 2
	movi	r11, CNPL_PORT_Y
	add	r30, r30, r11
	addi	r8, r8, 1
	st.w	r8, [MB_STAT5]
	ld.w	r11, [r30]
	nop
	addi	r11, r11, 1
	st.w	r11, [r30]

cnpl_hw_ret:
	ret
	.nop	2

/* =========================================================================
 * ROLE 1: tx_qos_engine — Dedicated Host TX + 8-Queue Hybrid SP/WRR + HW CNPL trTCM
 *   Q7 (Highest) -> Q0 (Lowest), 1:1 aligned with 802.1p / Linux tc / QUEUE_ROLES
 *   TX_Q_PKTS[0..7] (0x00c0..0x00df) = exact per-queue transmitted packets Q0..Q7
 *   TX_Q_QUANTA[0..7] (0x00f8..0x00ff) = programmable per-queue quanta (bit7=SP, [6:0]=pkts)
 *   MB_CFG0 = CNPL active port bitmask (bits 0..5)
 *   MB_STAT0..3 = 4-tier rollup (Q7+Q6, Q5+Q4, Q3+Q2, Q1+Q0)
 *   MB_STAT4/5/6 = CNPL GREEN / YELLOW / RED-drop packets
 *   MB_STAT7/8 = TX bytes (lo32 / hi32)
 *   MB_STAT9 = max observed BBH_TX in-flight depth
 * ========================================================================= */
role_tx_qos:
	movi.hi.z r24, 0x4243			/* "BCM6" */
	movi.lo   r24, 0x4d36
	st.w	r24, [MB_MAGIC]
	movi	r8, 4096
	st.w	r8, [TX_BLOCK_BUDGET]
	st.w	r0, [TX_SP_STREAK]

	/* Seed default smart_default quanta [1,2,6,8,12,20,SP32,SP32] if host left 0 */
	ld.w	r8, [TX_Q_QUANTA]
	ld.w	r9, [TX_Q_QUANTA + 4]
	nop					/* 1-cycle SRAM load-use delay for r9 */
	or	r8, r8, r9
	cbnz.0	r8, txq_quanta_ready
	movi.hi.z r8, 0x0102
	movi.lo   r8, 0x0608
	movi.hi.z r9, 0x0c14
	movi.lo   r9, 0xa0a0
	st.w	r8, [TX_Q_QUANTA]
	st.w	r9, [TX_Q_QUANTA + 4]
txq_quanta_ready:

	/* One-time sync of Core 0 FP_TX_CNT (0x0190) & FP_STAT_FREED (0x0310) */
	ld.w	r8, [FP_C1_INITED]
	nop
	cbnz.0	r8, txq_outer
	movi	r8, TX_C0_SNAP
	movi.hi.z r26, 0x82c0
	movi.lo   r26, 0x0180
	movi	r27, 0
	dma_rd.imm r8, r26, mode=1, len=24, flags=0x07
	nop
	nop
	ld.d	r12, [TX_C0_SNAP + 16]		/* 8B FP_TX_CNT[0..7] */
	nop
	st.d	r12, [FP_C1_TX_CNT]
	movi	r8, FP_C1_STAT_FREED
	movi.hi.z r26, 0x82c0
	movi.lo   r26, 0x0310
	movi	r27, 0
	dma_rd.imm r8, r26, mode=1, len=4, flags=0x07
	nop
	nop
	/* Sync PON WAN per-T-CONT host/fp seq counters + PON_TX_CFG from Core 0 */
	movi	r8, TX_C1_PON_CFG
	movi.hi.z r26, 0x82c0
	movi.lo   r26, 0x1a40
	movi	r27, 0
	dma_rd.imm r8, r26, mode=1, len=16, flags=0x07
	nop
	nop
	movi	r8, TX_C1_WAN_HCNT
	movi.hi.z r26, 0x82c0
	movi.lo   r26, 0x1a80
	movi	r27, 0
	dma_rd.imm r8, r26, mode=1, len=48, flags=0x07
	nop
	nop
	movi	r8, TX_C1_WAN_FPCNT
	movi.hi.z r26, 0x82c0
	movi.lo   r26, 0x1ab0
	movi	r27, 0
	dma_rd.imm r8, r26, mode=1, len=48, flags=0x07
	nop
	nop
	st.w	r0, [TX_C1_WAN_DIRTY]
	movi	r8, 1
	st.w	r8, [FP_C1_INITED]

txq_outer:
	st.w	r0, [TX_DID_WORK]
	st.w	r0, [TX_HAD_BLOCKED]

	/* =================================================================
	 * Phase 1: Per-Port 64-Slot Fastpath Burst Pacer & SBPM Freer (0..6)
	 *   Single 8B DMA read refreshes ALL 6 LAN ports' BBH_TX hw_seq;
	 *   when PON is configured (PON_TX_CFG[3] != 0), also refresh 40B WAN_TX_SEQ_CTR!
	 * ================================================================= */
	movi	r8, TX_C0_SNAP
	movi.hi.z r26, 0x82c0
	movi.lo   r26, 0x0180
	movi	r27, 0
	dma_rd.imm r8, r26, mode=1, len=8, flags=0x07
	nop
	nop
	movi	r8, TX_C1_PON_CFG
	movi.hi.z r26, 0x82c0
	movi.lo   r26, 0x1a40
	movi	r27, 0
	dma_rd.imm r8, r26, mode=1, len=16, flags=0x07
	nop
	nop
	ld.b	r8, [TX_C1_PON_CFG + 3]		/* mac_mode: 0=PON off, 1..4=active */
	nop
	cbz.0	r8, fp_c1_wan_seq_done
	movi	r8, TX_C1_WAN_SEQ
	movi.hi.z r26, 0x82c0
	movi.lo   r26, 0x1a00
	movi	r27, 0
	dma_rd.imm r8, r26, mode=1, len=48, flags=0x07
	nop
	nop
fp_c1_wan_seq_done:

	movi	r18, 0				/* port = 0..5 LAN, 6 PON WAN */
fp_c1_port:
	/* 1. Drain completed SBPM chains in FP_C1_FREE_RING[port] */
	movi	r8,  TX_C0_SNAP
	movi	r14, FP_C1_FREE_HEAD
	movi	r21, FP_C1_FREE_TAIL
	add	r8,  r8,  r18
	add	r14, r14, r18
	add	r21, r21, r18
	ld.b	r27, [r8]			/* LAN hw_seq */
	nop
	ld.b	r10, [r14]			/* free_head */
	ld.b	r26, [r21]			/* free_tail */
	nop
fp_c1_drain_loop:
	sub	r8,  r26, r10
	andi	r8,  r8,  0xff
	cbz.0	r8,  fp_c1_drain_done

	movi	r12, 0
	ins	r12, r18, 3, 0, 5
	ins	r12, r10, 3, 0, 2
	movi	r13, FP_C1_FREE_RING
	add	r12, r12, r13
	nop
	nop
	ld.w	r13, [r12]
	nop

	cmpi	r18, 6
	bne.0	fp_c1_drain_chk_seq
	ext	r8,  r13, 6, 24, 0		/* entry tcont_q (0..39) */
	movi	r12, TX_C1_WAN_SEQ
	add	r12, r12, r8
	nop
	nop
	ld.b	r27, [r12]			/* WAN hw_seq[entry_tcont_q] */
	nop
fp_c1_drain_chk_seq:
	ext	r8,  r13, 8, 16, 0		/* done_seq */
	sub	r12, r27, r8
	andi	r12, r12, 0x80
	cbnz.0	r12, fp_c1_drain_done

	ext	r13, r13, 14, 0, 0		/* bn0_first */
	movi	r8,  BB_ID_DISPATCHER_REORDER
	ins	r13, r8,  6,  0, 14
	movi	r12, 0
	movi	r8,  BB_ID_SBPM
	bb_msg	r0,  r8,  r12, b14=0, b13=1, cmd=0x06

	addi	r10, r10, 1
	andi	r10, r10, 0xff
	st.b	r10, [r14]
	ld.w	r8,  [FP_C1_STAT_FREED]
	ld.w	r9,  [FP_C1_DIRTY]
	movi	r12, 1
	addi	r8,  r8,  1
	addi	r9,  r9,  1
	st.w	r8,  [FP_C1_STAT_FREED]
	st.w	r9,  [FP_C1_DIRTY]
	st.w	r12, [TX_DID_WORK]
	jmp.0	fp_c1_drain_loop

fp_c1_drain_done:
	sub	r26, r26, r10
	andi	r26, r26, 0xff			/* r26 = in_free */
	cbz.0	r26, fp_c1_chk_q
	movi	r8,  1
	st.w	r8,  [TX_HAD_BLOCKED]		/* keep polling until all SBPM freed */

fp_c1_chk_q:
	movi	r25, 6				/* burst budget: up to 6 pkts/port/pass */

fp_c1_emit_loop:
	movi	r14, FP_C1_HEAD
	add	r14, r14, r18
	nop
	nop
	ld.b	r10, [r14]			/* head (0..255) */
	movi	r22, FP_C1_TXQ_BASE
	ins	r22, r18, 3, 0, 10		/* port << 10 (64 slots/port) */
	ins	r22, r10, 6, 0, 4		/* (head & 63) << 4 */
	nop
	nop
	ld.w	r15, [r22 + 12]			/* W1 (Beat 1 LAST word; 0 == empty) */
	nop
	cbz.0	r15, fp_c1_next_port

	/* Zero-torn-read double guard: verify Beat 0 (W2 @ +0, W3 @ +4) also landed! */
	ld.w	r12, [r22 + 0]
	ld.w	r13, [r22 + 4]
	nop
	cbz.0	r12, fp_c1_port_busy
	cbz.0	r13, fp_c1_port_busy

	/* Check FP_C1_FREE_RING headroom (r26 < 6) */
	cmpi	r26, 6
	bhs.0	fp_c1_port_busy

	/* Check BBH_TX headroom: in_flight = (host_cnt + fp_cnt - hw_seq) & 0xff < 5 */
	cmpi	r18, 6
	beq.0	fp_c1_wan_chk
	movi	r12, TX_HOST_CNT
	movi	r13, FP_C1_TX_CNT
	add	r12, r12, r18
	add	r13, r13, r18
	nop
	nop
	ld.b	r19, [r12]			/* host_cnt */
	ld.b	r20, [r13]			/* fp_cnt */
	nop
	add	r8,  r19, r20
	sub	r8,  r8,  r27			/* hw_seq */
	andi	r8,  r8,  0xff
	nop					/* 1-cycle ALU->bset hazard */
	bset.0	r8,  7,   fp_c1_resync		/* hw ahead -> self-heal */
	cmpi	r8,  5
	bhs.0	fp_c1_port_busy
	jmp.0	fp_c1_do_emit

fp_c1_resync:
	sub	r20, r27, r19
	andi	r20, r20, 0xff

fp_c1_do_emit:
	/* Phase 1 Fastpath Hardware CNPL trTCM Policing (zero-overhead skip if mask bit=0) */
	ld.w	r8,  [MB_CFG0]
	movi	r9,  1
	shl	r9,  r9,  r18
	and	r8,  r8,  r9
	cbz.0	r8,  fp_c1_do_emit_go
	mov	r28, r18
	ext	r23, r15, 14, 0, 0		/* pkt_len */
	call	txq_cnpl_police_hw
	nop
	nop
	cbz.0	r9,  fp_c1_red_drop

fp_c1_do_emit_go:
	/* Pop committed W2 (+0) & W3 (+4) and zero ALL 3 non-zero words before release */
	ld.w	r12, [r22 + 0]
	ld.w	r13, [r22 + 4]
	st.w	r0,  [r22 + 0]
	st.w	r0,  [r22 + 4]
	st.w	r0,  [r22 + 12]
	addi	r10, r10, 1
	andi	r10, r10, 0xff
	st.b	r10, [r14]			/* commit FP_C1_HEAD[port]++ */

	/* Transmit to BBH_TX_LAN (r14:r15 = 0:W1, r12:r13 = W2:W3, r10 = egress) */
	movi	r14, 0
	movi	r10, 0x20
	ins	r10, r18, 4, 0, 6
	bb_msg	r12, r10, r14, b14=1, b13=0, cmd=0x01

	/* Commit FP_C1_TX_CNT[port]++ & record bn0 in FP_C1_FREE_RING */
	movi	r14, FP_C1_TX_CNT
	movi	r21, FP_C1_FREE_TAIL
	add	r14, r14, r18
	add	r21, r21, r18
	addi	r20, r20, 1
	andi	r20, r20, 0xff
	ld.b	r10, [r21]
	st.b	r20, [r14]

	add	r8,  r20, r19			/* done_seq = host_cnt + fp_cnt */
	ext	r12, r13, 14, 0, 0		/* bn0_first from W3[13:0] */
	ins	r12, r8,  8,  0, 16		/* (done_seq << 16) | bn0_first */
	jmp.0	fp_c1_push_free

fp_c1_red_drop:
	/* Fastpath CNPL RED drop: pop slot, free SBPM chain via BB_ID_SBPM, account per-port R */
	ld.w	r13, [r22 + 4]			/* W3 (bit30=1, bn0 in [13:0]) */
	st.w	r0,  [r22 + 0]
	st.w	r0,  [r22 + 4]
	st.w	r0,  [r22 + 8]
	st.w	r0,  [r22 + 12]
	addi	r10, r10, 1
	andi	r10, r10, 0xff
	st.b	r10, [r14]			/* commit FP_C1_HEAD[port]++ */

	ext	r29, r13, 14, 0, 0		/* bn0_first */
	movi	r8,  BB_ID_DISPATCHER_REORDER
	ins	r29, r8,  6,  0, 14
	movi	r28, 0
	movi	r8,  BB_ID_SBPM
	bb_msg	r0,  r8,  r28, b14=0, b13=1, cmd=0x06

	ld.w	r8,  [MB_STAT6]
	ld.w	r9,  [MB_FAULTS]
	shli	r30, r18, 2
	movi	r11, CNPL_PORT_R
	add	r30, r30, r11
	addi	r8,  r8,  1
	addi	r9,  r9,  1
	st.w	r8,  [MB_STAT6]
	st.w	r9,  [MB_FAULTS]
	ld.w	r11, [r30]
	ld.w	r8,  [FP_C1_STAT_FREED]
	ld.w	r9,  [FP_C1_DIRTY]
	movi	r12, 1
	addi	r11, r11, 1
	addi	r8,  r8,  1
	addi	r9,  r9,  1
	st.w	r11, [r30]
	st.w	r8,  [FP_C1_STAT_FREED]
	st.w	r9,  [FP_C1_DIRTY]
	st.w	r12, [TX_DID_WORK]
	subi	r25, r25, 1
	cbnz.0	r25, fp_c1_emit_loop
	jmp.0	fp_c1_next_port

fp_c1_wan_chk:
	ld.w	r24, [r22 + 8]			/* W0_meta = tcont_q (0..39) */
	nop
	andi	r24, r24, 0x3f
	cmpi	r24, 40
	blo.0	fp_c1_wan_q_ok
	movi	r24, 0
fp_c1_wan_q_ok:
	movi	r8,  TX_C1_WAN_SEQ
	movi	r12, TX_C1_WAN_HCNT
	movi	r13, TX_C1_WAN_FPCNT
	add	r8,  r8,  r24
	add	r12, r12, r24
	add	r13, r13, r24
	nop
	nop
	ld.b	r27, [r8]			/* wan hw_seq */
	ld.b	r19, [r12]			/* wan host_cnt */
	ld.b	r20, [r13]			/* wan fp_cnt */
	nop
	add	r8,  r19, r20
	sub	r8,  r8,  r27
	andi	r8,  r8,  0xff
	nop
	bset.0	r8,  7,   fp_c1_wan_resync
	cmpi	r8,  5
	bhs.0	fp_c1_port_busy
	jmp.0	fp_c1_wan_emit

fp_c1_wan_resync:
	sub	r20, r27, r19
	andi	r20, r20, 0xff

fp_c1_wan_emit:
	/* Phase 1 WAN Fastpath Hardware CNPL trTCM Policing (port 6 = pon0) */
	ld.w	r8,  [MB_CFG0]
	movi	r9,  1
	shl	r9,  r9,  r18
	and	r8,  r8,  r9
	cbz.0	r8,  fp_c1_wan_emit_go
	mov	r28, r18
	ext	r23, r15, 14, 0, 0		/* pkt_len */
	call	txq_cnpl_police_hw
	nop
	nop
	cbz.0	r9,  fp_c1_red_drop

fp_c1_wan_emit_go:
	ld.w	r12, [r22 + 0]			/* W2 (bit30=1, bit26=0, wan_flow<<18, bn1) */
	ld.w	r13, [r22 + 4]			/* W3 (bit30=1, sop<<18, bn0) */
	st.w	r0,  [r22 + 0]
	st.w	r0,  [r22 + 4]
	st.w	r0,  [r22 + 8]
	st.w	r0,  [r22 + 12]
	addi	r10, r10, 1
	andi	r10, r10, 0xff
	st.b	r10, [r14]			/* commit FP_C1_HEAD[6]++ */

	/* Transmit directly to BBH_TX_WAN (0x2e | (tcont_q << 6)) */
	movi	r14, 0
	movi	r10, 0x2e
	ins	r10, r24, 6, 0, 6
	bb_msg	r12, r10, r14, b14=1, b13=0, cmd=0x01

	/* Commit TX_C1_WAN_FPCNT[tcont_q]++ & mirror FP_C1_TX_CNT[6]++ */
	movi	r14, TX_C1_WAN_FPCNT
	add	r14, r14, r24
	movi	r21, FP_C1_FREE_TAIL + 6
	addi	r20, r20, 1
	andi	r20, r20, 0xff
	ld.b	r10, [r21]
	st.b	r20, [r14]
	ld.b	r8,  [FP_C1_TX_CNT + 6]
	movi	r12, 1
	addi	r8,  r8,  1
	st.b	r8,  [FP_C1_TX_CNT + 6]
	st.w	r12, [TX_C1_WAN_DIRTY]

	add	r8,  r20, r19			/* done_seq */
	ext	r12, r13, 14, 0, 0		/* bn0_first */
	ins	r12, r8,  8,  0, 16		/* [23:16] = done_seq */
	ins	r12, r24, 6,  0, 24		/* [29:24] = tcont_q */

fp_c1_push_free:
	movi	r14, 0
	ins	r14, r18, 3, 0, 5
	ins	r14, r10, 3, 0, 2
	movi	r8,  FP_C1_FREE_RING
	add	r14, r14, r8
	addi	r10, r10, 1
	andi	r10, r10, 0xff
	st.w	r12, [r14]
	st.b	r10, [r21]

	/* Update Core 1 telemetry & flags */
	ld.w	r8,  [MB_PKTS]
	ld.w	r9,  [MB_OPS]
	ld.w	r14, [FP_C1_DIRTY]
	movi	r12, 1
	addi	r8,  r8,  1
	addi	r9,  r9,  1
	addi	r14, r14, 1
	st.w	r8,  [MB_PKTS]
	st.w	r9,  [MB_OPS]
	st.w	r14, [FP_C1_DIRTY]
	st.w	r12, [TX_DID_WORK]
	st.w	r12, [TX_HAD_BLOCKED]

	addi	r26, r26, 1
	subi	r25, r25, 1
	cbnz.0	r25, fp_c1_emit_loop
	jmp.0	fp_c1_next_port

fp_c1_port_busy:
	movi	r8,  1
	st.w	r8,  [TX_HAD_BLOCKED]

fp_c1_next_port:
	addi	r18, r18, 1
	cmpi	r18, 7
	blo.0	fp_c1_port

	/* Batched writeback: mirror HEAD/TX_CNT/FREED (+ WAN_FP_TX_CNT) to Core 0 */
	ld.w	r8, [FP_C1_DIRTY]
	ld.w	r9, [TX_DID_WORK]
	cbz.0	r8, fp_c1_sync_done
	cbz.0	r9, fp_c1_do_sync		/* idle pass -> flush exact counters! */
	cmpi	r8, 8
	blo.0	fp_c1_sync_done
fp_c1_do_sync:
	st.w	r0,  [FP_C1_DIRTY]
	movi	r8,  FP_C1_HEAD
	movi.hi.z r26, 0x82c0
	movi.lo   r26, 0x1110
	movi	r27, 0
	dma_wr.imm r8, r26, mode=1, len=8, flags=0x00
	movi	r8,  FP_C1_TX_CNT
	movi.hi.z r26, 0x82c0
	movi.lo   r26, 0x0190
	movi	r27, 0
	dma_wr.imm r8, r26, mode=1, len=8, flags=0x00
	ld.w	r9,  [TX_C1_WAN_DIRTY]
	nop
	cbz.0	r9,  fp_c1_sync_freed
	st.w	r0,  [TX_C1_WAN_DIRTY]
	movi	r8,  TX_C1_WAN_FPCNT
	movi.hi.z r26, 0x82c0
	movi.lo   r26, 0x1ab0
	movi	r27, 0
	dma_wr.imm r8, r26, mode=1, len=48, flags=0x00
fp_c1_sync_freed:
	movi	r8,  FP_C1_STAT_FREED
	movi.hi.z r26, 0x82c0
	movi.lo   r26, 0x0310
	movi	r27, 0
	dma_wr.imm r8, r26, mode=1, len=4, flags=0x17
	nop
	nop
fp_c1_sync_done:

	/* Phase 2: Host TX 8-Queue Hybrid SP/WRR (Q7 highest -> Q0 lowest) + HW CNPL trTCM */
	movi	r18, 7				/* start at Q7 (Control/DNS/ICMP) down to Q0 (BT/P2P) */

txq_next_queue:
	/* Load programmable hardware quantum from TX_Q_QUANTA[q] (bit7=SP, bits[6:0]=pkts) */
	movi	r14, TX_Q_QUANTA
	add	r14, r14, r18
	nop
	nop
	ld.b	r19, [r14]
	nop
	st.w	r19, [TX_SP_RAW]		/* preserve raw byte with bit7=SP intact */
	andi	r19, r19, 0x7f
	cbnz.0	r19, txq_q_ok
	movi	r19, 1				/* safety floor: never 0 */
txq_q_ok:
	/* Load consumer pointer for queue r18 (0..7) */
	shli	r14, r18, 2
	addi	r14, r14, TX_Q_CONS
	nop
	nop
	ld.w	r20, [r14]			/* r20 = cons byte offset */
	nop
	cbnz.0	r20, txq_cons_ready
	/* First use: initialize consumer to base = 0x0800 + (q << 9) */
	shli	r20, r18, 9
	addi	r20, r20, TX_Q0_BASE
	st.w	r20, [r14]
txq_cons_ready:
	mov	r21, r19			/* r21 = remaining budget for this queue */

txq_slot_loop:
	/* Read slot W1 at [r20 + 0]; 0 == empty */
	nop
	nop
	ld.w	r15, [r20 + 0]
	nop
	cbz.0	r15, txq_queue_done

	ld.w	r10, [r20 + 4]			/* egress: 0x20|(port<<6) or 0x2e|(tcont_q<<6) */
	ld.d	r12, [r20 + 8]			/* W2 (r12), W3 (r13) */
	ext	r23, r15, 14, 0, 0		/* r23 = pkt_len */
	ext	r24, r10, 6, 0, 0		/* r24 = bb_id (0x20 LAN / 0x2e WAN PON) */
	cmpi	r24, 0x2e
	beq.0	txq_slot_wan
	ext	r22, r10, 3, 6, 0		/* r22 = LAN port_id (0..5) */
	jmp.0	txq_chk_cnpl
txq_slot_wan:
	movi	r22, 6				/* port 6 = pon0 (CNPL policer 7) */
	ext	r8,  r10, 6, 6, 0		/* tcont_q (0..39) */
	cmpi	r8,  40
	blo.0	txq_wan_q_ok
	movi	r8,  0
txq_wan_q_ok:
	st.w	r8,  [TX_C1_CUR_TCONT]
	/* R-NETDEV-01: isolate PON Q7 control (OMCI/OAM/MPCP) from CNPL data shaping */
	cmpi	r18, 7
	beq.0	txq_pace_start

txq_chk_cnpl:
	/* Check hardware CNPL trTCM policer bitmask for port_id (0..6) */
	ld.w	r8, [MB_CFG0]
	movi	r9, 1
	shl	r9, r9, r22
	and	r8, r8, r9
	cbz.0	r8, txq_pace_start

	mov	r28, r22
	call	txq_cnpl_police_hw
	nop
	nop
	cbnz.0	r9, txq_pace_start

txq_cnpl_red_drop:
	/* Hardware RED drop: release SBPM or enqueue FPM token to TX_RED_RING (0 leaks!) */
	bset.0	r13, 30, txq_red_free_sbpm

	/* FPM token drop: verify TX_RED_RING[prod] is empty before pushing (no overwrite!) */
	ld.w	r25, [TX_RED_PROD]
	movi	r26, TX_RED_RING
	shli	r27, r25, 3			/* prod * 8 */
	add	r26, r26, r27
	nop
	nop
	ld.w	r9,  [r26 + 0]
	nop
	cbnz.0	r9,  txq_defer_queue

	ld.w	r8, [MB_STAT6]
	ld.w	r9, [MB_FAULTS]
	shli	r30, r22, 2
	movi	r11, CNPL_PORT_R
	add	r30, r30, r11
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT6]
	st.w	r9, [MB_FAULTS]
	ld.w	r11, [r30]
	nop
	addi	r11, r11, 1
	st.w	r11, [r30]

	movi.hi.z r8, 0x8000
	ins	r8, r13, 16, 0, 0
	addi	r25, r25, 1
	andi	r25, r25, 31
	st.w	r25, [TX_RED_PROD]
	st.w	r23, [r26 + 4]
	st.w	r8,  [r26 + 0]
	jmp.0	txq_slot_advance

txq_red_free_sbpm:
	ld.w	r8, [MB_STAT6]
	ld.w	r9, [MB_FAULTS]
	shli	r30, r22, 2
	movi	r11, CNPL_PORT_R
	add	r30, r30, r11
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT6]
	st.w	r9, [MB_FAULTS]
	ld.w	r11, [r30]
	nop
	addi	r11, r11, 1
	st.w	r11, [r30]
	/* SBPM buffer drop: free immediately via BB_ID_SBPM cmd=0x06 */
	ext	r29, r13, 14, 0, 0
	movi	r8, BB_ID_DISPATCHER_REORDER
	ins	r29, r8, 6, 0, 14
	movi	r28, 0
	movi	r8, BB_ID_SBPM
	bb_msg	r0, r8, r28, b14=0, b13=1, cmd=0x06
	jmp.0	txq_slot_advance

txq_pace_start:
	/* Non-blocking pace BBH_TX PD FIFO (<5 in-flight): yield max 8 tries then
	 * defer to next priority queue so a slow 100M port NEVER blocks Q7/Q6! */
	cmpi	r22, 6
	beq.0	txq_wan_pace_start
	movi	r25, 8
txq_pace_loop:
	movi	r8, TX_C0_SNAP
	movi.hi.z r26, 0x82c0
	movi.lo   r26, 0x0180			/* Core 0 TX_SEQ_CTR (8B) */
	movi	r27, 0
	dma_rd.imm r8, r26, mode=1, len=8, flags=0x07
	nop
	nop

	movi	r26, TX_C0_SNAP			/* +0..5 = hw_seq */
	movi	r27, TX_HOST_CNT		/* Core 1 authoritative host_cnt */
	movi	r28, FP_C1_TX_CNT		/* Core 1 authoritative fp_cnt */
	add	r26, r26, r22
	add	r27, r27, r22
	add	r28, r28, r22
	nop
	nop
	ld.b	r26, [r26]			/* hw_seq */
	ld.b	r29, [r27]			/* host_cnt (r27 keeps ptr!) */
	ld.b	r28, [r28]			/* fp_cnt */
	nop
	add	r9, r29, r28
	sub	r9, r9, r26
	andi	r9, r9, 0xff			/* in_flight */
	nop					/* 1-cycle ALU->bset hazard */
	/* Defense-in-depth self-heal: in_flight >= 128 means hw_seq is ahead of host_cnt! */
	bset.0	r9, 7, txq_resync_cnt
	/* Track max in_flight watermark in MB_STAT9 */
	ld.w	r8, [MB_STAT9]
	nop
	cmp	r8, r9
	bhs.0	txq_chk_room
	st.w	r9, [MB_STAT9]
txq_chk_room:
	cmpi	r9, 5
	blo.0	txq_emit

	cbz.0	r25, txq_defer_queue		/* slow port busy -> serve Q7..Q0 first! */
	subi	r25, r25, 1
	call	worker_yield_helper
	nop
	nop
	jmp.0	txq_pace_loop

txq_wan_pace_start:
	movi	r25, 8
txq_wan_pace_loop:
	movi	r8, TX_C1_WAN_SEQ
	movi.hi.z r26, 0x82c0
	movi.lo   r26, 0x1a00			/* Core 0 WAN_TX_SEQ_CTR (48B) */
	movi	r27, 0
	dma_rd.imm r8, r26, mode=1, len=48, flags=0x07
	nop
	nop

	ld.w	r24, [TX_C1_CUR_TCONT]
	movi	r26, TX_C1_WAN_SEQ
	movi	r27, TX_C1_WAN_HCNT
	movi	r28, TX_C1_WAN_FPCNT
	add	r26, r26, r24
	add	r27, r27, r24
	add	r28, r28, r24
	nop
	nop
	ld.b	r26, [r26]			/* wan hw_seq */
	ld.b	r29, [r27]			/* wan host_cnt (r27 keeps ptr!) */
	ld.b	r28, [r28]			/* wan fp_cnt */
	nop
	add	r9, r29, r28
	sub	r9, r9, r26
	andi	r9, r9, 0xff
	nop
	bset.0	r9, 7, txq_wan_resync
	ld.w	r8, [MB_STAT9]
	nop
	cmp	r8, r9
	bhs.0	txq_wan_chk_room
	st.w	r9, [MB_STAT9]
txq_wan_chk_room:
	cmpi	r9, 5
	blo.0	txq_wan_emit

	cbz.0	r25, txq_defer_queue
	subi	r25, r25, 1
	call	worker_yield_helper
	nop
	nop
	jmp.0	txq_wan_pace_loop

txq_wan_resync:
	sub	r29, r26, r28
	andi	r29, r29, 0xff
	ld.w	r8, [MB_FAULTS]
	nop
	addi	r8, r8, 1
	st.w	r8, [MB_FAULTS]

txq_wan_emit:
	addi	r29, r29, 1
	andi	r29, r29, 0xff
	st.b	r29, [r27]
	ld.b	r8,  [TX_HOST_CNT + 6]
	nop
	addi	r8,  r8,  1
	st.b	r8,  [TX_HOST_CNT + 6]
	movi	r8, TX_C1_WAN_HCNT
	movi.hi.z r26, 0x82c0
	movi.lo   r26, 0x1a80
	movi	r27, 0
	dma_wr.imm r8, r26, mode=1, len=48, flags=0x00
	movi	r8, TX_HOST_CNT
	movi.hi.z r26, 0x82c0
	movi.lo   r26, 0x0188
	movi	r27, 0
	dma_wr.imm r8, r26, mode=1, len=8, flags=0x17
	nop
	nop
	movi	r14, 0
	bb_msg	r12, r10, r14, b14=1, b13=0, cmd=0x01
	jmp.0	txq_emit_stats

txq_defer_queue:
	movi	r8, 1
	st.w	r8, [TX_HAD_BLOCKED]
	jmp.0	txq_queue_done

txq_resync_cnt:
	sub	r29, r26, r28
	andi	r29, r29, 0xff
	ld.w	r8, [MB_FAULTS]
	nop
	addi	r8, r8, 1
	st.w	r8, [MB_FAULTS]

txq_emit:
	/* Commit TX_HOST_CNT[port]++ locally and mirror 8B to Core 0 0x82c00188 */
	addi	r29, r29, 1
	andi	r29, r29, 0xff
	st.b	r29, [r27]
	movi	r8, TX_HOST_CNT
	movi.hi.z r26, 0x82c0
	movi.lo   r26, 0x0188
	movi	r27, 0
	dma_wr.imm r8, r26, mode=1, len=8, flags=0x17
	nop
	nop

	/* Transmit directly to BB_ID_TX_LAN (r14:r15 = W0:W1, r12:r13 = W2:W3, r10 = egress) */
	movi	r14, 0
	bb_msg	r12, r10, r14, b14=1, b13=0, cmd=0x01

txq_emit_stats:

	/* Update real packet, exact 8-queue (TX_Q_PKTS), 4-tier rollup & 64-bit byte telemetry */
	ld.w	r8, [MB_PKTS]
	ld.w	r9, [MB_OPS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_PKTS]
	st.w	r9, [MB_OPS]

	shli	r26, r18, 2
	addi	r26, r26, TX_Q_PKTS		/* TX_Q_PKTS[q] (0x00c0 + q*4) */
	ld.w	r28, [MB_STAT7]			/* tx_bytes_lo (also AGU delay 1) */
	ld.w	r29, [MB_STAT8]			/* tx_bytes_hi (also AGU delay 2) */
	ld.w	r8, [r26]
	add	r28, r28, r23
	cmp	r28, r23
	bhs.0	txq_no_carry			/* new_lo >= added -> no 32b wrap */
	addi	r29, r29, 1
txq_no_carry:
	addi	r8, r8, 1
	st.w	r8, [r26]
	st.w	r28, [MB_STAT7]
	st.w	r29, [MB_STAT8]

	/* Maintain 4-tier legacy rollup in MB_STAT0..3 (Q7+Q6, Q5+Q4, Q3+Q2, Q1+Q0) */
	movi	r26, 7
	sub	r26, r26, r18
	lsri	r26, r26, 1
	shli	r26, r26, 2
	addi	r26, r26, MB_STAT0
	nop
	nop
	ld.w	r8, [r26]
	nop
	addi	r8, r8, 1
	st.w	r8, [r26]

txq_slot_advance:
	/* Mark genuine forward progress only when slot is actually transmitted/dropped */
	movi	r8, 1
	st.w	r8, [TX_DID_WORK]
	/* Release slot W1=0 back to ARM64 and advance consumer within 512B ring */
	st.w	r0, [r20 + 0]
	addi	r20, r20, 16
	movi	r8, TX_Q_MASK
	and	r20, r20, r8
	shli	r9, r18, 9
	addi	r9, r9, TX_Q0_BASE
	or	r20, r20, r9

	shli	r14, r18, 2
	addi	r14, r14, TX_Q_CONS
	subi	r21, r21, 1
	nop
	st.w	r20, [r14]
	cbnz.0	r21, txq_slot_loop

txq_queue_done:
	cbz.0	r18, txq_all_queues_done
	/* True hardware Strict Priority preemption (TX_Q_QUANTA[q] bit7 == 1):
	 * if an SP queue transmitted >=1 pkt (r21 < r19), immediately return to
	 * txq_outer (Phase 1 SBPM freer + Q7) up to 8 consecutive times before
	 * yielding once to lower queues for starvation protection. */
	ld.w	r8, [TX_SP_RAW]
	ld.w	r9, [TX_SP_STREAK]
	nop					/* 1-cycle load-use delay for r9 */
	bclr.0	r8, 7, txq_step_down
	cmp	r21, r19
	beq.0	txq_step_down			/* 0 pkts sent (empty/deferred) -> step down */
	cmpi	r9, 8
	bhs.0	txq_sp_yield_down
	addi	r9, r9, 1
	st.w	r9, [TX_SP_STREAK]
	movi	r8, 4096
	st.w	r8, [TX_BLOCK_BUDGET]
	jmp.0	txq_outer

txq_sp_yield_down:
	st.w	r0, [TX_SP_STREAK]

txq_step_down:
	subi	r18, r18, 1
	jmp.0	txq_next_queue

txq_all_queues_done:
	st.w	r0, [TX_SP_STREAK]
	ld.w	r8, [TX_DID_WORK]
	nop
	cbz.0	r8, txq_chk_blocked
	movi	r8, 4096
	st.w	r8, [TX_BLOCK_BUDGET]
	jmp.0	txq_outer

txq_chk_blocked:
	ld.w	r8, [TX_HAD_BLOCKED]
	ld.w	r9, [TX_BLOCK_BUDGET]
	cbz.0	r8, txq_sleep_now
	cbz.0	r9, txq_sleep_now
	subi	r9, r9, 1
	st.w	r9, [TX_BLOCK_BUDGET]
	call	worker_yield_helper
	nop
	nop
	jmp.0	txq_outer

txq_sleep_now:
	ctx_sleep 0x0080, 7
	.nop	2

/* =========================================================================
 * ROLE 2: l7_dpi — First-Packet 240B L7 DPI & Live Domain Audit Engine
 *   MB_CFG0 = physical DDR base of 32 x 256B ring
 *   MB_CFG1 = ARM64 producer index (monotonic wrapping u32)
 *   MB_STAT0=tls_sni, STAT1=http_host, STAT2=dns_qname, STAT3=quic,
 *   STAT4=ssh, STAT5=p2p_stun, STAT6=fakeip_l7, STAT7=rule_hits,
 *   STAT8=audit_writes, STAT9=bytes_inspected
 * ========================================================================= */
role_l7_dpi:
	movi.hi.z r24, 0x4243
	movi.lo   r24, 0x4d36
	st.w	r24, [MB_MAGIC]
	movi	r17, DPI_PAY_BASE		/* r17 (never PC reg r16!) = 0x0110 */

	ld.w	r18, [MB_CFG0]			/* DDR ring phys base */
	nop
	cbz.0	r18, dpi_sleep

dpi_poll_ring:
	ld.w	r19, [DPI_CONS_IDX]
	ld.w	r20, [MB_CFG1]			/* producer */
	nop
	cmp	r19, r20
	beq.0	dpi_sleep

	/* Clamp ring overrun if producer outran 32-slot DDR ring */
	sub	r8, r20, r19
	cmpi	r8, 33
	blo.0	dpi_no_overrun
	subi	r19, r20, 32
	st.w	r19, [DPI_CONS_IDX]
	ld.w	r9, [MB_FAULTS]
	nop
	addi	r9, r9, 1
	st.w	r9, [MB_FAULTS]
dpi_no_overrun:

	/* Compute DDR slot addr = base + ((cons & 31) << 8) and DMA-read 256B */
	andi	r8, r19, 31
	shli	r8, r8, 8
	add	r26, r18, r8
	movi	r27, 0
	movi	r8, DPI_PKT_BUF
	dma_rd.imm r8, r26, mode=1, len=128, flags=0x07
	nop
	nop
	addi	r26, r26, 128
	movi	r8, DPI_PKT_BUF + 128
	dma_rd.imm r8, r26, mode=1, len=128, flags=0x07
	nop
	nop

	/* Advance consumer immediately */
	addi	r19, r19, 1
	st.w	r19, [DPI_CONS_IDX]

	/* Read 16B metadata header from DPI_PKT_BUF */
	ld.w	r21, [DPI_PKT_BUF + 0]		/* (src_port<<24)|(proto<<16)|pay_len */
	ld.w	r22, [DPI_PKT_BUF + 8]		/* daddr4 */
	ld.h	r23, [DPI_PKT_BUF + 12]		/* sport */
	ld.h	r24, [DPI_PKT_BUF + 14]		/* dport */

	ext	r25, r21, 8, 16, 0		/* r25 = ip_proto (6=TCP, 17=UDP) */
	ext	r26, r21, 16, 0, 0		/* r26 = pay_len (capped 240) */
	cmpi	r26, 241
	blo.0	dpi_len_ok
	movi	r26, 240
dpi_len_ok:
	/* Update MB_PKTS & MB_STAT9 (bytes_inspected) */
	ld.w	r8, [MB_PKTS]
	ld.w	r9, [MB_STAT9]
	addi	r8, r8, 1
	add	r9, r9, r26
	st.w	r8, [MB_PKTS]
	st.w	r9, [MB_STAT9]

	/* Check Fake-IP 198.18.0.0/15 on daddr4 */
	ext	r8, r22, 15, 17, 0
	movi	r9, 0x6309
	cmp	r8, r9
	bne.0	dpi_reset_parse
	ld.w	r8, [MB_STAT6]
	nop
	addi	r8, r8, 1
	st.w	r8, [MB_STAT6]

dpi_reset_parse:
	st.w	r0, [DPI_HOST_LEN]
	st.w	r0, [DPI_L7_TYPE]
	cmpi	r26, 4
	blo.0	dpi_poll_ring

	cmpi	r25, 17				/* UDP */
	beq.0	dpi_udp_parse
	cmpi	r25, 6				/* TCP */
	bne.0	dpi_poll_ring

	/* --- TCP Parsers: TLS ClientHello SNI, HTTP Host, SSH, BitTorrent --- */
	ld.w	r8, [DPI_PAY_BASE + 0]		/* first 4 payload bytes */
	ld.b	r9, [DPI_PAY_BASE + 5]		/* handshake type if TLS */

	/* 1) Check SSH- ("SSH-" = 0x5353482d) */
	movi.hi.z r10, 0x5353
	movi.lo   r10, 0x482d
	cmp	r8, r10
	bne.0	dpi_chk_bt_tcp
	ld.w	r10, [MB_STAT4]
	movi	r11, 5				/* type=SSH */
	addi	r10, r10, 1
	st.w	r10, [MB_STAT4]
	st.w	r11, [DPI_L7_TYPE]
	/* Copy up to 24 bytes of SSH banner to DPI_HOST_TMP */
	movi	r28, DPI_PAY_BASE
	movi	r29, DPI_HOST_TMP
	movi	r30, 0
dpi_ssh_cp:
	cmp	r30, r26
	bhs.0	dpi_ssh_done
	cmpi	r30, 24
	bhs.0	dpi_ssh_done
	ld.b	r12, [r28]
	addi	r28, r28, 1
	cmpi	r12, 0x20
	blo.0	dpi_ssh_done
	st.b	r12, [r29]
	addi	r29, r29, 1
	addi	r30, r30, 1
	jmp.0	dpi_ssh_cp
dpi_ssh_done:
	st.w	r30, [DPI_HOST_LEN]
	jmp.0	dpi_commit_audit

dpi_chk_bt_tcp:
	/* 2) Check BitTorrent ("\x13Bit" = 0x13426974) */
	movi.hi.z r10, 0x1342
	movi.lo   r10, 0x6974
	cmp	r8, r10
	bne.0	dpi_chk_tls
	ld.w	r10, [MB_STAT5]
	movi	r11, 6				/* type=P2P */
	addi	r10, r10, 1
	st.w	r10, [MB_STAT5]
	st.w	r11, [DPI_L7_TYPE]
	jmp.0	dpi_commit_audit

dpi_chk_tls:
	/* 3) TLS ClientHello SNI: b0=0x16, b1=0x03, b2<=0x04, b5=0x01, len>=48 */
	ext	r10, r8, 16, 16, 0		/* (b0<<8)|b1 */
	movi	r11, 0x1603
	cmp	r10, r11
	bne.0	dpi_chk_http
	cmpi	r9, 1				/* HandshakeType ClientHello */
	bne.0	dpi_chk_http
	cmpi	r26, 48
	blo.0	dpi_chk_http

	/* Walk ClientHello using byte-exact 0x30 [r28] (0x32 masks rB[2:0]!).
	 * pos = 43 (sess_id_len) */
	movi	r27, 43
	ld.b	r12, [DPI_PAY_BASE + 43]
	nop
	addi	r27, r27, 1
	add	r27, r27, r12			/* pos = 44 + sess_id_len */
	addi	r10, r27, 2
	cmp	r26, r10
	blo.0	dpi_poll_ring

	/* cs_len = be16(DPI_PAY_BASE + pos) */
	call	dpi_rd_u16
	nop
	nop
	add	r27, r27, r12			/* skip cipher_suites */
	addi	r10, r27, 1
	cmp	r26, r10
	blo.0	dpi_poll_ring

	/* comp_len = u8(DPI_PAY_BASE + pos) */
	add	r28, r17, r27
	addi	r27, r27, 1
	nop
	ld.b	r12, [r28]
	nop
	add	r27, r27, r12			/* skip compression_methods */
	addi	r10, r27, 2
	cmp	r26, r10
	blo.0	dpi_poll_ring

	/* ext_tot = be16(DPI_PAY_BASE + pos) */
	call	dpi_rd_u16
	nop
	nop
	add	r31, r27, r12			/* r31 = ext_end */
	cmp	r31, r26
	blo.0	dpi_tls_ext_go
	mov	r31, r26			/* clamp to pay_len */
dpi_tls_ext_go:
	movi	r30, 16				/* max 16 extensions */

dpi_tls_ext_loop:
	addi	r10, r27, 4
	cmp	r31, r10
	blo.0	dpi_poll_ring
	call	dpi_rd_u16			/* r12 = ext_type, r27 += 2 */
	nop
	nop
	mov	r15, r12
	call	dpi_rd_u16			/* r12 = ext_len, r27 += 2 */
	nop
	nop

	cbz.0	r15, dpi_tls_found_sni		/* ext_type == 0x0000 (SNI)! */
	add	r27, r27, r12
	subi	r30, r30, 1
	cbnz.0	r30, dpi_tls_ext_loop
	jmp.0	dpi_poll_ring

dpi_tls_found_sni:
	/* SNI ext: +0..1 list_len, +2 name_type(0), +3..4 name_len, +5.. name */
	addi	r10, r27, 5
	cmp	r26, r10
	blo.0	dpi_poll_ring
	addi	r27, r27, 2			/* skip list_len */
	add	r28, r17, r27
	addi	r27, r27, 1
	nop
	ld.b	r12, [r28]			/* name_type */
	nop
	cbnz.0	r12, dpi_poll_ring
	call	dpi_rd_u16			/* r12 = sni_len, r27 = start of SNI ASCII */
	nop
	nop
	mov	r13, r12
	cbz.0	r13, dpi_poll_ring
	add	r10, r27, r13
	cmp	r26, r10
	blo.0	dpi_tls_clamp_sni
	jmp.0	dpi_tls_sni_cap
dpi_tls_clamp_sni:
	sub	r13, r26, r27
dpi_tls_sni_cap:
	cmpi	r13, 47
	blo.0	dpi_tls_cp_prep
	movi	r13, 47
dpi_tls_cp_prep:
	add	r28, r17, r27
	movi	r29, DPI_HOST_TMP
	movi	r30, 0
dpi_tls_cp:
	cmp	r30, r13
	bhs.0	dpi_tls_done
	ld.b	r12, [r28]
	addi	r28, r28, 1
	cmpi	r12, 0x41			/* 'A' */
	blo.0	dpi_tls_st
	cmpi	r12, 0x5b			/* 'Z'+1 */
	bhs.0	dpi_tls_st
	addi	r12, r12, 0x20			/* tolower */
dpi_tls_st:
	st.b	r12, [r29]
	addi	r29, r29, 1
	addi	r30, r30, 1
	jmp.0	dpi_tls_cp
dpi_tls_done:
	st.w	r30, [DPI_HOST_LEN]
	movi	r11, 1				/* type = TLS_SNI */
	st.w	r11, [DPI_L7_TYPE]
	ld.w	r10, [MB_STAT0]
	nop
	addi	r10, r10, 1
	st.w	r10, [MB_STAT0]
	jmp.0	dpi_match_rules

dpi_chk_http:
	/* 4) HTTP Host: check GET /POST/HEAD/PUT /CONN */
	movi.hi.z r10, 0x4745			/* "GET " */
	movi.lo   r10, 0x5420
	cmp	r8, r10
	beq.0	dpi_http_scan
	movi.hi.z r10, 0x504f			/* "POST" */
	movi.lo   r10, 0x5354
	cmp	r8, r10
	beq.0	dpi_http_scan
	movi.hi.z r10, 0x4845			/* "HEAD" */
	movi.lo   r10, 0x4144
	cmp	r8, r10
	beq.0	dpi_http_scan
	movi.hi.z r10, 0x434f			/* "CONN" */
	movi.lo   r10, 0x4e4e
	cmp	r8, r10
	bne.0	dpi_poll_ring

dpi_http_scan:
	/* Scan pay[8..pay_len-7] for "\nHost:" / "\nhost:" via byte-exact 0x30 [rB] */
	movi	r27, 8
	subi	r31, r26, 7
	cmp	r31, r27
	blo.0	dpi_poll_ring
	add	r28, r17, r27
	nop
	nop
dpi_http_loop:
	ld.b	r12, [r28]
	addi	r27, r27, 1
	addi	r28, r28, 1
	cmpi	r12, 0x0a			/* '\n' */
	beq.0	dpi_http_chk_host
	cmp	r27, r31
	blo.0	dpi_http_loop
	jmp.0	dpi_poll_ring

dpi_http_chk_host:
	mov	r29, r28
	nop
	nop
	ld.b	r12, [r29]
	addi	r29, r29, 1
	ori	r12, r12, 0x20			/* 'h' */
	cmpi	r12, 0x68
	bne.0	dpi_http_resume
	ld.b	r12, [r29]
	addi	r29, r29, 1
	ori	r12, r12, 0x20			/* 'o' */
	cmpi	r12, 0x6f
	bne.0	dpi_http_resume
	ld.b	r12, [r29]
	addi	r29, r29, 1
	ori	r12, r12, 0x20			/* 's' */
	cmpi	r12, 0x73
	bne.0	dpi_http_resume
	ld.b	r12, [r29]
	addi	r29, r29, 1
	ori	r12, r12, 0x20			/* 't' */
	cmpi	r12, 0x74
	bne.0	dpi_http_resume
	ld.b	r12, [r29]
	addi	r29, r29, 1
	cmpi	r12, 0x3a			/* ':' */
	beq.0	dpi_http_extract
dpi_http_resume:
	cmp	r27, r31
	blo.0	dpi_http_loop
	jmp.0	dpi_poll_ring

dpi_http_extract:
	addi	r27, r27, 5			/* past "Host:" (r27 already past '\n') */
	mov	r28, r29			/* skip leading space if present */
	nop
	nop
	ld.b	r12, [r28]
	nop
	cmpi	r12, 0x20
	bne.0	dpi_http_cp_go
	addi	r27, r27, 1
	addi	r28, r28, 1
dpi_http_cp_go:
	movi	r29, DPI_HOST_TMP
	movi	r30, 0
dpi_http_cp:
	cmp	r27, r26
	bhs.0	dpi_http_done
	cmpi	r30, 47
	bhs.0	dpi_http_done
	ld.b	r12, [r28]
	addi	r28, r28, 1
	addi	r27, r27, 1
	cmpi	r12, 0x0d			/* '\r' */
	beq.0	dpi_http_done
	cmpi	r12, 0x0a			/* '\n' */
	beq.0	dpi_http_done
	cmpi	r12, 0x3a			/* ':' port */
	beq.0	dpi_http_done
	cmpi	r12, 0x20
	beq.0	dpi_http_done
	cmpi	r12, 0x41
	blo.0	dpi_http_st
	cmpi	r12, 0x5b
	bhs.0	dpi_http_st
	addi	r12, r12, 0x20
dpi_http_st:
	st.b	r12, [r29]
	addi	r29, r29, 1
	addi	r30, r30, 1
	jmp.0	dpi_http_cp
dpi_http_done:
	cbz.0	r30, dpi_poll_ring
	st.w	r30, [DPI_HOST_LEN]
	movi	r11, 2				/* type = HTTP_HOST */
	st.w	r11, [DPI_L7_TYPE]
	ld.w	r10, [MB_STAT1]
	nop
	addi	r10, r10, 1
	st.w	r10, [MB_STAT1]
	jmp.0	dpi_match_rules

	/* --- UDP Parsers: DNS QNAME (:53), QUIC v1/v2 (:443), STUN/DHT --- */
dpi_udp_parse:
	cmpi	r24, 53				/* dport == 53 */
	beq.0	dpi_dns_parse
	cmpi	r23, 53				/* sport == 53 */
	beq.0	dpi_dns_parse

	/* Check QUIC Long Header (dport/sport == 443, (b0 & 0xc0) == 0xc0) */
	movi	r10, 443
	cmp	r24, r10
	beq.0	dpi_chk_quic
	cmp	r23, r10
	bne.0	dpi_chk_udp_p2p
dpi_chk_quic:
	cmpi	r26, 8
	blo.0	dpi_poll_ring
	ld.b	r8, [DPI_PAY_BASE + 0]
	nop
	andi	r8, r8, 0xc0
	cmpi	r8, 0xc0
	bne.0	dpi_poll_ring
	/* Check QUIC version at bytes 1..4 == 0x00000001 (v1) or 0x6b3343cf (v2) */
	ld.b	r12, [DPI_PAY_BASE + 1]
	ld.b	r13, [DPI_PAY_BASE + 2]
	ld.b	r14, [DPI_PAY_BASE + 3]
	ld.b	r15, [DPI_PAY_BASE + 4]
	shli	r12, r12, 24
	shli	r13, r13, 16
	shli	r14, r14, 8
	or	r12, r12, r13
	or	r14, r14, r15
	or	r12, r12, r14
	cmpi	r12, 1
	beq.0	dpi_quic_hit
	movi.hi.z r10, 0x6b33
	movi.lo   r10, 0x43cf
	cmp	r12, r10
	bne.0	dpi_poll_ring
dpi_quic_hit:
	ld.w	r10, [MB_STAT3]
	movi	r11, 4				/* type = QUIC */
	addi	r10, r10, 1
	st.w	r10, [MB_STAT3]
	st.w	r11, [DPI_L7_TYPE]
	/* Write literal "quic-udp443" (11B) to DPI_HOST_TMP */
	movi.hi.z r8, 0x7175			/* "quic" */
	movi.lo   r8, 0x6963
	st.w	r8, [DPI_HOST_TMP + 0]
	movi.hi.z r8, 0x2d75			/* "-udp" */
	movi.lo   r8, 0x6470
	st.w	r8, [DPI_HOST_TMP + 4]
	movi.hi.z r8, 0x3434			/* "443\0" */
	movi.lo   r8, 0x3300
	st.w	r8, [DPI_HOST_TMP + 8]
	movi	r8, 11
	st.w	r8, [DPI_HOST_LEN]
	jmp.0	dpi_commit_audit

dpi_chk_udp_p2p:
	/* Check STUN magic cookie 0x2112a442 at [4..7] or BitTorrent DHT "d1:a" at [0..3] */
	cmpi	r26, 12
	blo.0	dpi_poll_ring
	ld.w	r8, [DPI_PAY_BASE + 0]
	ld.w	r9, [DPI_PAY_BASE + 4]
	movi.hi.z r10, 0x2112
	movi.lo   r10, 0xa442
	cmp	r9, r10
	beq.0	dpi_p2p_hit
	movi.hi.z r10, 0x6431			/* "d1:a" */
	movi.lo   r10, 0x3a61
	cmp	r8, r10
	bne.0	dpi_poll_ring
dpi_p2p_hit:
	ld.w	r10, [MB_STAT5]
	movi	r11, 6				/* type = P2P/STUN */
	addi	r10, r10, 1
	st.w	r10, [MB_STAT5]
	st.w	r11, [DPI_L7_TYPE]
	jmp.0	dpi_commit_audit

dpi_dns_parse:
	/* DNS QNAME decoder starting at payload[12] */
	cmpi	r26, 16
	blo.0	dpi_poll_ring
	movi	r27, 12				/* cursor in payload */
	movi	r29, DPI_HOST_TMP		/* output cursor */
	movi	r30, 0				/* output len */
	movi	r31, 8				/* max 8 labels */

dpi_dns_lbl:
	cmp	r27, r26
	bhs.0	dpi_dns_done
	add	r28, r17, r27
	nop
	nop
	ld.b	r13, [r28]			/* label len */
	addi	r27, r27, 1
	cbz.0	r13, dpi_dns_done
	cmpi	r13, 64
	bhs.0	dpi_dns_done			/* compression ptr or invalid */

	/* Insert '.' if not first label */
	cbz.0	r30, dpi_dns_cp_lbl
	cmpi	r30, 47
	bhs.0	dpi_dns_done
	movi	r12, 0x2e			/* '.' */
	st.b	r12, [r29]
	addi	r29, r29, 1
	addi	r30, r30, 1

dpi_dns_cp_lbl:
	add	r28, r17, r27
	nop
	nop
dpi_dns_ch:
	cbz.0	r13, dpi_dns_lbl_next
	cmp	r27, r26
	bhs.0	dpi_dns_done
	cmpi	r30, 47
	bhs.0	dpi_dns_done
	ld.b	r12, [r28]
	addi	r28, r28, 1
	addi	r27, r27, 1
	subi	r13, r13, 1
	cmpi	r12, 0x41
	blo.0	dpi_dns_st
	cmpi	r12, 0x5b
	bhs.0	dpi_dns_st
	addi	r12, r12, 0x20
dpi_dns_st:
	st.b	r12, [r29]
	addi	r29, r29, 1
	addi	r30, r30, 1
	jmp.0	dpi_dns_ch

dpi_dns_lbl_next:
	subi	r31, r31, 1
	cbnz.0	r31, dpi_dns_lbl

dpi_dns_done:
	cbz.0	r30, dpi_poll_ring
	st.w	r30, [DPI_HOST_LEN]
	movi	r11, 3				/* type = DNS_QNAME */
	st.w	r11, [DPI_L7_TYPE]
	ld.w	r10, [MB_STAT2]
	nop
	addi	r10, r10, 1
	st.w	r10, [MB_STAT2]

/* Match extracted hostname against 16 dot-boundary suffix rules in DPI_RULES_TBL */
dpi_match_rules:
	ld.w	r26, [DPI_HOST_LEN]
	movi	r27, DPI_RULES_TBL
	movi	r31, 16
	cbz.0	r26, dpi_commit_audit

dpi_rule_loop:
	ld.b	r12, [r27 + 0]			/* valid */
	ld.b	r13, [r27 + 1]			/* rule_len */
	cbz.0	r12, dpi_rule_next
	cbz.0	r13, dpi_rule_next
	cmp	r26, r13
	blo.0	dpi_rule_next

	/* Dot-boundary check if host_len > rule_len */
	sub	r14, r26, r13			/* off = host_len - rule_len */
	cbz.0	r14, dpi_rule_cmp_prep
	addi	r28, r14, DPI_HOST_TMP - 1
	nop
	nop
	ld.b	r15, [r28]
	nop
	cmpi	r15, 0x2e			/* '.' */
	bne.0	dpi_rule_next

dpi_rule_cmp_prep:
	addi	r28, r14, DPI_HOST_TMP
	addi	r29, r27, 4
	mov	r30, r13
	nop
dpi_rule_cmp:
	ld.b	r12, [r28]
	ld.b	r15, [r29]
	addi	r28, r28, 1
	addi	r29, r29, 1
	cmp	r12, r15
	bne.0	dpi_rule_next
	subi	r30, r30, 1
	cbnz.0	r30, dpi_rule_cmp

	/* Rule Matched! Increment rule hits + MB_STAT7 + MB_OPS */
	ld.h	r12, [r27 + 2]
	ld.w	r13, [MB_STAT7]
	addi	r12, r12, 1
	addi	r13, r13, 1
	st.h	r12, [r27 + 2]
	st.w	r13, [MB_STAT7]
	jmp.0	dpi_commit_audit

dpi_rule_next:
	addi	r27, r27, 64
	subi	r31, r31, 1
	cbnz.0	r31, dpi_rule_loop

/* Commit real L7 classification + hostname into 16-entry rolling DPI_AUDIT_RING */
dpi_commit_audit:
	ld.w	r8, [MB_OPS]
	ld.w	r9, [MB_STAT8]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_OPS]
	st.w	r9, [MB_STAT8]

	ld.w	r26, [DPI_AUDIT_HEAD]
	andi	r27, r26, 15
	shli	r27, r27, 6			/* slot * 64 */
	addi	r27, r27, DPI_AUDIT_RING
	addi	r26, r26, 1
	st.w	r26, [DPI_AUDIT_HEAD]

	ld.w	r12, [DPI_PKT_BUF + 4]		/* saddr4 */
	ld.w	r13, [DPI_PKT_BUF + 8]		/* daddr4 */
	ld.h	r14, [DPI_PKT_BUF + 14]		/* dport */
	ld.w	r15, [DPI_L7_TYPE]
	ld.w	r25, [DPI_HOST_LEN]
	st.w	r9,  [r27 + 0]			/* monotonic audit seq */
	st.w	r12, [r27 + 4]
	st.w	r13, [r27 + 8]
	st.h	r14, [r27 + 12]
	st.b	r15, [r27 + 14]
	st.b	r25, [r27 + 15]

	/* Copy 48B (12 x 4B words) from DPI_HOST_TMP -> audit entry +16..63 */
	movi	r28, DPI_HOST_TMP
	addi	r29, r27, 16
	movi	r30, 12
	nop
dpi_aud_cp:
	ld.w	r12, [r28]
	addi	r28, r28, 4
	st.w	r12, [r29]
	addi	r29, r29, 4
	subi	r30, r30, 1
	cbnz.0	r30, dpi_aud_cp

	/* Zero DPI_HOST_TMP (12 words) for next packet cleanliness */
	movi	r28, DPI_HOST_TMP
	movi	r30, 12
	nop
dpi_clr_tmp:
	st.w	r0, [r28]
	addi	r28, r28, 4
	subi	r30, r30, 1
	cbnz.0	r30, dpi_clr_tmp

	jmp.0	dpi_poll_ring
	.nop	2

dpi_sleep:
	ctx_sleep 0x0080, 7
	.nop	2

/* Leaf helper for Role 2 TLS ClientHello parser:
 * Reads BE16 at DPI_PAY_BASE (r17) + r27 using byte-exact 0x30 [r28],
 * returns value in r12 and advances r27 += 2. Clobbers: r12, r13, r28. */
dpi_rd_u16:
	add	r28, r17, r27
	addi	r27, r27, 2
	nop
	ld.b	r12, [r28]
	addi	r28, r28, 1
	nop
	nop
	ld.b	r13, [r28]
	shli	r12, r12, 8
	or	r12, r12, r13
	ret
	.nop	2

/* =========================================================================
 * ROLE 3 & ROLE 9: rx_dma_engine (Core 3 Q0 / CPU0) & rx_dma_rss (Core 7 Q1 / CPU1)
 *   128-Slot Pipelined Double-Buffered RX DMA Engine
 *   MB_CFG0 = DDR phys base of 128 x 2048B cacheable RX buffers (256 KiB)
 *   MB_CFG1 = UBUS_SLV_ITR bitmask (1 = BIT(0) GIC_SPI 128, 2 = BIT(1) GIC_SPI 129)
 *   MB_STAT0=rx_pkts, STAT1=sbpm_blocks, STAT2=sbpm_freed, STAT3=rx_bytes,
 *   STAT4=comp_full_waits, STAT5=sbpm_next_err, STAT6=irqs_fired, STAT7=max_chain
 * ========================================================================= */
role_rx_dma:
	movi.hi.z r24, 0x4243
	movi.lo   r24, 0x4d36
	st.w	r24, [MB_MAGIC]
	movi	r8, 1
	st.w	r8, [MB_WAKE_ONE]
	st.w	r0, [RXD_WAKE_ZERO]
	movi	r8, 2
	st.w	r8, [RXD_WAKE_TWO]

	ld.w	r18, [MB_CFG0]			/* DDR base pa */
	nop
	cbz.0	r18, rxd_sleep

rxd_poll_in:
	st.w	r0, [RXD_DID_WORK]

	/* 1. Non-blocking check Q1 ingress ring (0x1600..0x19ff, 64 slots) -> Core 7 (CPU 1)
	 *    NEVER blocked when Q0 (CPU 0) completion ring is full! */
	ld.w	r19, [RXD_Q1_CONS]
	shli	r20, r19, 4			/* q1_cons * 16 */
	addi	r20, r20, RXD_Q1_IN_RING
	nop
	nop
	ld.w	r15, [r20 + 12]			/* W1 = (len << 2), written LAST */
	nop
	cbz.0	r15, rxd_try_q0
	ld.w	r23, [r20 + 4]			/* W2 = (1<<31)|(src_port<<25) */
	nop
	bset.0	r23, 31, rxd_q1_dispatch

rxd_try_q0:
	/* 2. Non-blocking check Q0 ingress ring (0x1200..0x15ff, 64 slots) -> CPU 0
	 *    NEVER blocked when Q1 (Core 7 / CPU 1) job ring is full! */
	ld.w	r19, [RXD_IN_CONS]
	shli	r20, r19, 4			/* q0_cons * 16 */
	addi	r20, r20, RXD_IN_RING
	nop
	nop
	ld.w	r15, [r20 + 12]			/* W1 = (len << 2), written LAST */
	nop
	cbz.0	r15, rxd_round_done
	ld.w	r23, [r20 + 4]			/* W2 = (1<<31)|(src_port<<25) */
	nop
	bclr.0	r23, 31, rxd_round_done

	/* Non-blocking check Q0 completion slot [out_prod] is free (W1 == 0) */
	ld.w	r21, [RXD_OUT_PROD]
	shli	r22, r21, 4
	addi	r22, r22, RXD_COMP_RING
	nop
	nop
	ld.w	r8, [r22 + 4]
	nop
	cbz.0	r8, rxd_got_comp

	/* Q0 completion ring full: poke CPU 0 IRQ, do NOT stall Q1 if Q1 made work! */
	ld.w	r8, [MB_STAT4]
	st.w	r0, [RXD_IRQ_BATCH]
	addi	r8, r8, 1
	st.w	r8, [MB_STAT4]
	movi	r8, MB_WAKE_ONE
	movi.hi.z r12, 0x82d9
	movi.lo   r12, 0x808c
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x00

rxd_round_done:
	ld.w	r8, [RXD_DID_WORK]
	nop
	cbnz.0	r8, rxd_poll_in
	jmp.0	rxd_flush_sleep

rxd_got_comp:
	/* Pop Q0 ingress PD and immediately release slot back to Core 0 */
	ld.w	r14, [r20 + 0]			/* W0[31:14] = first_bn */
	ld.w	r12, [r20 + 8]			/* W3 = WAN metadata (0 for LAN) */
	st.w	r0,  [r20 + 4]
	st.w	r0,  [r20 + 8]
	st.w	r0,  [r20 + 12]
	addi	r19, r19, 1
	andi	r19, r19, 63
	st.w	r19, [RXD_IN_CONS]
	movi	r8, 1
	st.w	r8, [RXD_DID_WORK]
	st.w	r12, [RXD_CUR_W3]

	ext	r24, r14, 14, 14, 0		/* r24 = first_bn = (W0 >> 14) & 0x3fff */
	ext	r25, r15, 14, 2, 0		/* r25 = pkt_len (14b) */
	st.w	r24, [RXD_CUR_BN]		/* preserve first_bn for SBPM_FREE! */
	st.w	r21, [RXD_CUR_SLOT]
	st.w	r25, [RXD_CUR_LEN]
	st.w	r23, [RXD_CUR_W2]
	st.h	r24, [RXD_Q0_BN_LIST + 0]	/* bn[0] = first_bn */
	movi	r29, 1				/* nblk = 1 */
	cmpi	r25, 111
	blo.0	rxd_q0_dma_go			/* <=110B fits in 1 block: ZERO SBPM_NEXT! */
	subi	r25, r25, 110			/* rem = pkt_len - 110 */
	mov	r30, r24			/* r30 = cur_bn */
	movi	r28, RXD_Q0_BN_LIST + 2		/* exact write ptr for bn[1..] */

rxd_chain_loop:
	/* Phase 1: Pre-walk entire SBPM chain BEFORE any PSRAM/DDR DMA
	 * (identical to silicon-proven rxd_q1_walk: ZERO SBPM_NEXT pipeline lag!) */
	st.w	r30, [MB_DMA_SCR0]
	movi	r8, MB_DMA_SCR0
	movi.hi.z r12, 0x82d9
	movi.lo   r12, 0x9024
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop

	movi	r31, 64
rxd_next_wait:
	movi	r8, MB_DMA_SCR1
	movi.hi.z r12, 0x82d9
	movi.lo   r12, 0x9028
	movi	r13, 0
	dma_rd.imm r8, r12, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r9, [MB_DMA_SCR1]
	nop
	bclr.0	r9, 31, rxd_next_retry		/* RDY bit 31 */
	bset.0	r9, 30, rxd_next_retry		/* BUSY bit 30 */
	jmp.0	rxd_next_got
rxd_next_retry:
	subi	r31, r31, 1
	cbnz.0	r31, rxd_next_wait
	jmp.0	rxd_chain_err

rxd_next_got:
	bclr.0	r9, 0, rxd_chain_err		/* ACK bit 0 */
	bset.0	r9, 15, rxd_chain_err		/* EOC bit 15 */
	ext	r30, r9, 14, 1, 0		/* next_bn = (v >> 1) & 0x3fff */
	nop
	st.h	r30, [r28]			/* store bn[nblk] into local SRAM list */
	addi	r28, r28, 2
	addi	r29, r29, 1
	cmpi	r25, 129
	blo.0	rxd_q0_dma_go
	subi	r25, r25, 128
	cmpi	r29, 16
	blo.0	rxd_chain_loop

rxd_chain_err:
	st.w	r9, [MB_STAT8]
	st.w	r25, [MB_STAT9]
	ld.w	r8, [MB_STAT5]
	ld.w	r9, [MB_FAULTS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT5]
	st.w	r9, [MB_FAULTS]
	/* Still free SBPM chain to guarantee ZERO leaks! */
	ld.w	r13, [RXD_CUR_BN]
	movi	r8, BB_ID_DISPATCHER_REORDER
	ins	r13, r8, 6, 0, 14
	movi	r12, 0
	movi	r8, BB_ID_SBPM
	bb_msg	r0, r8, r12, b14=0, b13=1, cmd=0x06
	jmp.0	rxd_poll_in

rxd_q0_dma_go:
	/* Phase 2: Pure double-buffered PSRAM -> Cacheable DDR3 DMA
	 * (identical to silicon-proven Core 7 r7_got_comp / r7_blk_loop!) */
	st.w	r29, [RXD_CUR_BLKS]
	shli	r26, r21, 11
	add	r26, r18, r26			/* r26 = ddr_pa */
	movi	r27, 0

	/* Block 0: Sync PSRAM DMA read 128B (sop=0) -> RXD_BLK_A (0x1000) */
	movi	r8, RXD_BLK_A
	dma_rd.imm r8, r24, mode=2, len=128, flags=0x07
	nop
	nop

	/* Defensive nblk bounds check (1..16) so r29 can never underflow */
	cbz.0	r29, rxd_free_and_pub
	cmpi	r29, 17
	bhs.0	rxd_free_and_pub
	movi	r8, RXD_BLK_A + 16
	nop					/* 2-insn separation from bhs.0 -> sync dma_wr */
	dma_wr.imm r8, r26, mode=1, len=112, flags=0x17
	nop
	nop
	cmpi	r29, 2
	blo.0	rxd_free_and_pub
	addi	r26, r26, 112			/* next DDR addr (16B aligned) */
	movi	r31, RXD_Q0_BN_LIST + 2		/* ptr to bn[1] */
	subi	r29, r29, 1			/* remaining blocks = nblk - 1 */
	movi	r28, RXD_BLK_B
	nop

rxd_q0_blk_loop:
	ld.h	r30, [r31]
	addi	r31, r31, 2
	mov	r8, r28
	dma_rd.imm r8, r30, mode=2, len=128, flags=0x07
	nop
	nop

	mov	r8, r28
	movi	r27, 0
	dma_wr.imm r8, r26, mode=1, len=128, flags=0x17
	nop
	nop
	subi	r29, r29, 1
	cbz.0	r29, rxd_free_and_pub
	addi	r26, r26, 128
	xori	r28, r28, 0x80			/* alternate RXD_BLK_A / RXD_BLK_B */
	jmp.0	rxd_q0_blk_loop

rxd_free_and_pub:
	/* Free entire SBPM chain in Runner hardware (ZERO ARM64 SBPM_FREE MMIO!) */
	ld.w	r13, [RXD_CUR_BN]
	movi	r8, BB_ID_DISPATCHER_REORDER
	ins	r13, r8, 6, 0, 14
	movi	r12, 0
	movi	r8, BB_ID_SBPM
	bb_msg	r0, r8, r12, b14=0, b13=1, cmd=0x06

	/* Publish DDR completion descriptor to RXD_COMP_RING[slot] */
	ld.w	r21, [RXD_CUR_SLOT]
	ld.w	r25, [RXD_CUR_LEN]
	ld.w	r23, [RXD_CUR_W2]
	ld.w	r12, [RXD_CUR_W3]
	ld.w	r29, [RXD_CUR_BLKS]
	shli	r22, r21, 4
	addi	r22, r22, RXD_COMP_RING
	shli	r15, r25, 2			/* W1 = len << 2 */
	ori	r15, r15, 1			/* bit0 = 1 marks DDR completion valid */
	st.w	r23, [r22 + 8]
	st.w	r12, [r22 + 12]
	st.w	r21, [r22 + 0]			/* W0 = ddr_slot_idx */
	st.w	r15, [r22 + 4]			/* publish W1 LAST */

	addi	r21, r21, 1
	andi	r21, r21, 127
	st.w	r21, [RXD_OUT_PROD]

	/* Update real hardware DMA stats */
	ld.w	r8, [MB_PKTS]
	ld.w	r9, [MB_STAT0]
	ld.w	r10, [MB_STAT1]
	ld.w	r11, [MB_STAT2]
	addi	r8, r8, 1
	addi	r9, r9, 1
	add	r10, r10, r29
	addi	r11, r11, 1
	st.w	r8, [MB_PKTS]
	st.w	r10, [MB_OPS]
	st.w	r9, [MB_STAT0]
	st.w	r10, [MB_STAT1]
	st.w	r11, [MB_STAT2]

	ld.w	r8, [MB_STAT3]
	ld.w	r10, [MB_STAT7]
	add	r8, r8, r25
	st.w	r8, [MB_STAT3]
	cmp	r10, r29
	bhs.0	rxd_chk_irq
	st.w	r29, [MB_STAT7]

rxd_chk_irq:
	/* 8-packet hardware IRQ coalescing (flushed immediately before sleep!) */
	ld.w	r8, [RXD_IRQ_BATCH]
	nop
	addi	r8, r8, 1
	cmpi	r8, 8
	blo.0	rxd_defer_irq
	st.w	r0, [RXD_IRQ_BATCH]
	ld.w	r9, [MB_STAT6]
	movi	r8, MB_WAKE_ONE
	movi.hi.z r12, 0x82d9
	movi.lo   r12, 0x808c
	movi	r13, 0
	addi	r9, r9, 1
	st.w	r9, [MB_STAT6]
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x00
	jmp.0	rxd_poll_in

rxd_defer_irq:
	st.w	r8, [RXD_IRQ_BATCH]
	jmp.0	rxd_poll_in

rxd_flush_sleep:
	/* Flush any pending coalesced IRQ before sleeping -> ZERO tail latency! */
	ld.w	r8, [RXD_IRQ_BATCH]
	nop
	cbz.0	r8, rxd_sleep
	st.w	r0, [RXD_IRQ_BATCH]
	ld.w	r9, [MB_STAT6]
	movi	r8, MB_WAKE_ONE
	movi.hi.z r12, 0x82d9
	movi.lo   r12, 0x808c
	movi	r13, 0
	addi	r9, r9, 1
	st.w	r9, [MB_STAT6]
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x00

rxd_sleep:
	ctx_sleep 0x0080, 7
	.nop	2

/* -------------------------------------------------------------------------
 * Core 3 -> Core 7 Pre-Walked SBPM Chain Dispatcher (ZERO SBPM_NEXT RACE!)
 * Inputs: r19=RXD_IN_CONS, r20=in_slot_ptr, r15=W1 (len<<2), r23=W2 (bit30=1)
 * Core 7 job slot @ 0x82ce1200 + (c7_tail << 6) (128 x 64B, 40B written):
 *   +0: W2 (bit31=1, bit30=0, src_port)
 *   +4..+35: bn[0..15] (16 x BE16 SBPM block numbers)
 *   +36: W1_owner = (nblk << 16) | (pkt_len << 2) | 1 (written LAST!)
 * ------------------------------------------------------------------------- */
rxd_q1_dispatch:
	ld.w	r21, [RXD_C7_TAIL]
	movi.hi.z r26, 0x82ce
	movi.lo   r26, 0x1200
	shli	r27, r21, 6			/* c7_tail * 64 */
	add	r26, r26, r27			/* r26 = Core 7 job slot base */
	/* Non-blocking check Core 7 slot+44 free (ZERO HOL-blocking vs Q0!) */
	addi	r12, r26, 44
	movi	r13, 0
	movi	r8,  RXD_C7_RD_BUF
	dma_rd.imm r8, r12, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r8, [RXD_C7_RD_BUF]
	nop
	cbz.0	r8, rxd_q1_got_slot

	/* Core 7 job ring busy: wake Core 7 + poke CPU 1 IRQ, immediately try Q0! */
	movi	r8, RXD_WAKE_ZERO
	movi.hi.z r12, 0x82d0
	movi.lo   r12, 0x7004
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x00
	movi	r8, RXD_WAKE_TWO
	movi.hi.z r12, 0x82d9
	movi.lo   r12, 0x808c
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x00
	jmp.0	rxd_try_q0

rxd_q1_got_slot:
	/* Pop Q1 ingress PD and immediately release slot back to Core 0 */
	ld.w	r14, [r20 + 0]			/* W0[31:14] = first_bn */
	ld.w	r12, [r20 + 8]			/* W3 = WAN metadata (0 for LAN) */
	st.w	r0,  [r20 + 4]
	st.w	r0,  [r20 + 8]
	st.w	r0,  [r20 + 12]
	addi	r19, r19, 1
	andi	r19, r19, 63
	st.w	r19, [RXD_Q1_CONS]
	movi	r8, 1
	st.w	r8, [RXD_DID_WORK]
	st.w	r12, [RXD_C7_JOB_BUF + 40]	/* pass W3 WAN metadata -> Core 7 */

	ext	r24, r14, 14, 14, 0		/* r24 = first_bn */
	ext	r25, r15, 14, 2, 0		/* r25 = pkt_len (14b) */
	st.w	r24, [RXD_CUR_BN]
	st.w	r25, [RXD_CUR_LEN]
	/* Clear bit 30 in W2 so Core 7 gets clean W2 */
	ins	r23, r0, 1, 0, 30
	st.w	r23, [RXD_C7_JOB_BUF + 0]
	st.h	r24, [RXD_C7_JOB_BUF + 4]	/* bn[0] = first_bn */
	movi	r29, 1				/* nblk = 1 */
	cmpi	r25, 111
	blo.0	rxd_q1_emit			/* <=110B fits in 1 block: ZERO SBPM_NEXT! */
	subi	r25, r25, 110			/* rem = pkt_len - 110 */
	mov	r30, r24			/* r30 = cur_bn */
	movi	r28, RXD_C7_JOB_BUF + 6		/* exact write ptr for bn[1..] */

rxd_q1_walk:
	st.w	r30, [MB_DMA_SCR0]
	movi	r8, MB_DMA_SCR0
	movi.hi.z r12, 0x82d9
	movi.lo   r12, 0x9024
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop

	movi	r31, 64
rxd_q1_nwait:
	movi	r8, MB_DMA_SCR1
	movi.hi.z r12, 0x82d9
	movi.lo   r12, 0x9028
	movi	r13, 0
	dma_rd.imm r8, r12, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r9, [MB_DMA_SCR1]
	nop
	bclr.0	r9, 31, rxd_q1_nretry
	bset.0	r9, 30, rxd_q1_nretry
	jmp.0	rxd_q1_ngot
rxd_q1_nretry:
	subi	r31, r31, 1
	cbnz.0	r31, rxd_q1_nwait
	jmp.0	rxd_chain_err

rxd_q1_ngot:
	bclr.0	r9, 0, rxd_chain_err
	bset.0	r9, 15, rxd_chain_err
	ext	r30, r9, 14, 1, 0		/* next_bn */
	nop
	st.h	r30, [r28]			/* exact 0x34 [r28] -> bn[nblk] */
	addi	r28, r28, 2
	addi	r29, r29, 1
	cmpi	r25, 129
	blo.0	rxd_q1_emit
	subi	r25, r25, 128
	cmpi	r29, 16
	blo.0	rxd_q1_walk
	jmp.0	rxd_chain_err

rxd_q1_emit:
	ld.w	r25, [RXD_CUR_LEN]
	nop
	shli	r15, r25, 2
	ins	r15, r29, 5, 0, 16		/* (nblk << 16) | (pkt_len << 2) */
	ori	r15, r15, 1			/* bit0 = valid owner */
	st.w	r0,  [RXD_C7_JOB_BUF + 36]
	st.w	r15, [RXD_C7_JOB_BUF + 44]	/* written LAST */

	/* Async 48B DMA write -> Core 7 C7_JOB_RING[c7_tail] + wake Core 7 */
	mov	r12, r26
	movi	r13, 0
	movi	r8,  RXD_C7_JOB_BUF
	dma_wr.imm r8, r12, mode=1, len=48, flags=0x00

	addi	r21, r21, 1
	andi	r21, r21, 127
	st.w	r21, [RXD_C7_TAIL]

	movi	r8, RXD_WAKE_ZERO
	movi.hi.z r12, 0x82d0
	movi.lo   r12, 0x7004
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x00

	ld.w	r8, [MB_STAT9]
	nop
	addi	r8, r8, 1
	st.w	r8, [MB_STAT9]
	jmp.0	rxd_try_q0

/* =========================================================================
 * ROLE 9: rx_dma_rss (Core 7 Q1 / CPU1) — Zero-SBPM-MMIO Pipelined RX DMA
 *   Receives pre-walked BN chains from Core 3 in C7_JOB_RING (0x1200, 128x64B),
 *   executes 100% pure double-buffered PSRAM->Cacheable DDR3 DMA with ZERO
 *   SBPM_NEXT contention, frees SBPM via BB_ID_SBPM, and raises GIC_SPI 129!
 * ========================================================================= */
role_rx_rss:
	movi.hi.z r24, 0x4243
	movi.lo   r24, 0x4d36
	st.w	r24, [MB_MAGIC]
	movi	r8, 2				/* UBUS_SLV_ITR BIT(1) -> GIC_SPI 129 */
	st.w	r8, [MB_WAKE_ONE]
	st.w	r0, [RXD_WAKE_ZERO]

	ld.w	r18, [MB_CFG0]			/* Core 7 256 KiB Cacheable DDR base pa */
	nop
	cbz.0	r18, r7_sleep

r7_poll_in:
	ld.w	r19, [RXD_IN_CONS]
	shli	r20, r19, 6			/* cons * 64 (64B-aligned!) */
	addi	r20, r20, RXD_IN_RING
	nop
	nop
	ld.w	r15, [r20 + 44]			/* W1_owner = (nblk<<16)|(len<<2)|1 (LAST) */
	nop
	cbz.0	r15, r7_flush_sleep
	ld.w	r23, [r20 + 0]			/* W2 = (1<<31)|(src_port<<25) */
	ld.w	r12, [r20 + 40]			/* W3 = WAN metadata (0 for LAN) */
	nop
	bclr.0	r23, 31, r7_flush_sleep
	st.w	r12, [RXD_CUR_W3]

	/* Check completion slot [out_prod] is free (W1 == 0) */
	ld.w	r21, [RXD_OUT_PROD]
	shli	r22, r21, 4
	addi	r22, r22, RXD_COMP_RING
	movi	r25, 32
	nop
r7_wait_comp:
	ld.w	r8, [r22 + 4]
	nop
	cbz.0	r8, r7_got_comp
	cbz.0	r25, r7_comp_full
	subi	r25, r25, 1
	call	worker_yield_helper
	nop
	nop
	jmp.0	r7_wait_comp

r7_comp_full:
	ld.w	r8, [MB_STAT4]
	st.w	r0, [RXD_IRQ_BATCH]
	addi	r8, r8, 1
	st.w	r8, [MB_STAT4]
	movi	r8, MB_WAKE_ONE
	movi.hi.z r12, 0x82d9
	movi.lo   r12, 0x808c
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x00
	jmp.0	r7_sleep

r7_got_comp:
	ext	r25, r15, 14, 2, 0		/* r25 = pkt_len */
	ext	r29, r15, 5, 16, 0		/* r29 = nblk (1..16) */
	ld.h	r24, [r20 + 4]			/* r24 = bn[0] (first_bn) */
	st.w	r21, [RXD_CUR_SLOT]
	st.w	r25, [RXD_CUR_LEN]
	st.w	r23, [RXD_CUR_W2]
	st.w	r24, [RXD_CUR_BN]
	st.w	r29, [RXD_CUR_BLKS]

	/* Compute DDR buffer addr = base + (slot << 11) (2048B aligned) */
	shli	r26, r21, 11
	add	r26, r18, r26			/* r26 = ddr_pa */
	movi	r27, 0

	/* Block 0: Sync PSRAM DMA read 128B (sop=0) -> RXD_BLK_A */
	movi	r8, RXD_BLK_A
	dma_rd.imm r8, r24, mode=2, len=128, flags=0x07
	nop
	nop

	/* Defensive nblk bounds check (1..16) so r29 can never underflow */
	cbz.0	r29, r7_free_and_pub
	cmpi	r29, 17
	bhs.0	r7_free_and_pub
	movi	r8, RXD_BLK_A + 16
	nop					/* 2-insn separation from bhs.0 -> sync dma_wr */
	dma_wr.imm r8, r26, mode=1, len=112, flags=0x17
	nop
	nop
	cmpi	r29, 2
	blo.0	r7_free_and_pub
	addi	r26, r26, 112
	addi	r31, r20, 6			/* exact ptr to bn[1] */
	subi	r29, r29, 1			/* remaining blocks = nblk - 1 */
	movi	r28, RXD_BLK_B
	nop

r7_blk_loop:
	ld.h	r30, [r31]			/* 1-cycle local SRAM load of bn[i]! */
	addi	r31, r31, 2
	mov	r8,  r28
	dma_rd.imm r8, r30, mode=2, len=128, flags=0x07
	nop
	nop

	mov	r8,  r28
	movi	r27, 0
	dma_wr.imm r8, r26, mode=1, len=128, flags=0x17
	nop
	nop
	subi	r29, r29, 1
	cbz.0	r29, r7_free_and_pub
	addi	r26, r26, 128
	xori	r28, r28, 0x80			/* alternate RXD_BLK_A / RXD_BLK_B */
	jmp.0	r7_blk_loop

r7_free_and_pub:
	/* Release C7_JOB_RING slot back to Core 3 AFTER reading all bn[i] */
	st.w	r0, [r20 + 0]
	st.w	r0, [r20 + 40]
	st.w	r0, [r20 + 44]
	addi	r19, r19, 1
	andi	r19, r19, 127
	st.w	r19, [RXD_IN_CONS]

	/* Free entire SBPM chain via BB_ID_SBPM (hardware multi-core safe!) */
	ld.w	r13, [RXD_CUR_BN]
	movi	r8, BB_ID_DISPATCHER_REORDER
	ins	r13, r8, 6, 0, 14
	movi	r12, 0
	movi	r8, BB_ID_SBPM
	bb_msg	r0, r8, r12, b14=0, b13=1, cmd=0x06

	/* Publish DDR completion descriptor to Core 7 RXD_COMP_RING[slot] */
	ld.w	r21, [RXD_CUR_SLOT]
	ld.w	r25, [RXD_CUR_LEN]
	ld.w	r23, [RXD_CUR_W2]
	ld.w	r12, [RXD_CUR_W3]
	ld.w	r29, [RXD_CUR_BLKS]
	shli	r22, r21, 4
	addi	r22, r22, RXD_COMP_RING
	shli	r15, r25, 2
	ori	r15, r15, 1
	st.w	r23, [r22 + 8]
	st.w	r12, [r22 + 12]
	st.w	r21, [r22 + 0]
	st.w	r15, [r22 + 4]

	addi	r21, r21, 1
	andi	r21, r21, 127
	st.w	r21, [RXD_OUT_PROD]

	/* Update real Core 7 hardware DMA stats */
	ld.w	r8, [MB_PKTS]
	ld.w	r9, [MB_STAT0]
	ld.w	r10, [MB_STAT1]
	ld.w	r11, [MB_STAT2]
	addi	r8, r8, 1
	addi	r9, r9, 1
	add	r10, r10, r29
	addi	r11, r11, 1
	st.w	r8, [MB_PKTS]
	st.w	r10, [MB_OPS]
	st.w	r9, [MB_STAT0]
	st.w	r10, [MB_STAT1]
	st.w	r11, [MB_STAT2]

	ld.w	r8, [MB_STAT3]
	ld.w	r10, [MB_STAT7]
	add	r8, r8, r25
	st.w	r8, [MB_STAT3]
	cmp	r10, r29
	bhs.0	r7_chk_irq
	st.w	r29, [MB_STAT7]

r7_chk_irq:
	/* 8-packet hardware IRQ coalescing on GIC_SPI 129 (CPU 1) + wake Core 3 */
	ld.w	r8, [RXD_IRQ_BATCH]
	nop
	addi	r8, r8, 1
	cmpi	r8, 8
	blo.0	r7_defer_irq
	st.w	r0, [RXD_IRQ_BATCH]
	ld.w	r9, [MB_STAT6]
	movi	r8, MB_WAKE_ONE
	movi.hi.z r12, 0x82d9
	movi.lo   r12, 0x808c
	movi	r13, 0
	addi	r9, r9, 1
	st.w	r9, [MB_STAT6]
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x00
	movi	r8, RXD_WAKE_ZERO
	movi.hi.z r12, 0x82d0
	movi.lo   r12, 0x3004
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x00
	jmp.0	r7_poll_in

r7_defer_irq:
	st.w	r8, [RXD_IRQ_BATCH]
	jmp.0	r7_poll_in

r7_flush_sleep:
	ld.w	r8, [RXD_IRQ_BATCH]
	nop
	cbz.0	r8, r7_sleep
	st.w	r0, [RXD_IRQ_BATCH]
	ld.w	r9, [MB_STAT6]
	movi	r8, MB_WAKE_ONE
	movi.hi.z r12, 0x82d9
	movi.lo   r12, 0x808c
	movi	r13, 0
	addi	r9, r9, 1
	st.w	r9, [MB_STAT6]
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x00
	movi	r8, RXD_WAKE_ZERO
	movi.hi.z r12, 0x82d0
	movi.lo   r12, 0x3004
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x00

r7_sleep:
	ctx_sleep 0x0080, 7
	.nop	2

/* =========================================================================
 * ROLE 4: hash_l2_fdb — Packet-Driven Hardware HASH (0x82e20800) L2 FDB Engine
 *   MB_CFG0 = spoof_lock (1=increment spoof alert on port move)
 *   MB_STAT0=fdb_hits, STAT1=fdb_learned, STAT2=mac_moves, STAT3=spoof_alerts,
 *   STAT4=bcast_pkts, STAT5=mcast_pkts, STAT6=cam_used, STAT7=ucast_pkts
 * ========================================================================= */
role_hash_fdb:
	movi.hi.z r24, 0x4243
	movi.lo   r24, 0x4d36
	st.w	r24, [MB_MAGIC]

fdb_poll_ring:
	ld.w	r18, [FDB_CONS_IDX]
	shli	r19, r18, 4			/* cons * 16 */
	addi	r19, r19, FDB_IN_RING
	nop
	nop
	ld.w	r20, [r19 + 0]			/* (1<<31)|(port<<24)|(vid<<12)|len */
	nop
	bclr.0	r20, 31, fdb_sleep

	/* Read DMAC+SMAC and release ring slot immediately (with torn-overwrite guard) */
	ld.w	r21, [r19 + 4]			/* DMAC[0..3] */
	ld.w	r22, [r19 + 8]			/* (DMAC[4..5]<<16)|SMAC[0..1] */
	ld.w	r23, [r19 + 12]			/* SMAC[2..5] */
	ld.w	r8,  [r19 + 0]
	ld.w	r9,  [r19 + 8]
	st.w	r0,  [r19 + 0]
	addi	r18, r18, 1
	andi	r18, r18, 63
	st.w	r18, [FDB_CONS_IDX]
	cmp	r8, r20
	bne.0	fdb_poll_ring
	cmp	r9, r22
	bne.0	fdb_poll_ring

	/* Increment real packet counter */
	ld.w	r8, [MB_PKTS]
	nop
	addi	r8, r8, 1
	st.w	r8, [MB_PKTS]

	/* Classify DMAC: broadcast / multicast / unicast */
	movi.hi.z r8, 0xffff
	movi.lo   r8, 0xffff
	cmp	r21, r8
	bne.0	fdb_chk_mcast
	ext	r9, r22, 16, 16, 0
	movi	r10, 0xffff
	cmp	r9, r10
	bne.0	fdb_chk_mcast
	ld.w	r8, [MB_STAT4]			/* broadcast */
	nop
	addi	r8, r8, 1
	st.w	r8, [MB_STAT4]
	jmp.0	fdb_smac_check

fdb_chk_mcast:
	bclr.0	r21, 24, fdb_is_ucast		/* DMAC[0] bit 0 = bit 24 of BE32 */
	ld.w	r8, [MB_STAT5]			/* multicast */
	nop
	addi	r8, r8, 1
	st.w	r8, [MB_STAT5]
	jmp.0	fdb_smac_check

fdb_is_ucast:
	ld.w	r8, [MB_STAT7]			/* unicast */
	nop
	addi	r8, r8, 1
	st.w	r8, [MB_STAT7]

fdb_smac_check:
	/* Reject multicast or all-zero SMAC from FDB learning */
	ext	r24, r22, 16, 0, 0		/* r24 = SMAC[0..1] */
	nop					/* 1-cycle ext(0xAC)->bset(0x0A) hazard */
	bset.0	r24, 8, fdb_poll_ring		/* SMAC[0] bit0 = bit8 of SMAC[0..1] */
	or	r8, r24, r23
	cbz.0	r8, fdb_poll_ring

	st.w	r20, [FDB_CUR_META]
	st.w	r24, [FDB_CUR_SMAC_HI]
	st.w	r23, [FDB_CUR_SMAC_LO]

	/* Encode 60-bit (VID<<48)|SMAC + tbl_id(1) -> (ek0, ek1) */
	ext	r25, r20, 12, 12, 0		/* VID (12b) */
	shli	r26, r25, 16
	or	r26, r26, r24			/* raw60_hi = (VID<<16)|SMAC[0..1] */
	shli	r28, r26, 3
	ext	r8,  r23, 3, 29, 0
	or	r28, r28, r8			/* ek0 */
	shli	r29, r23, 3
	ori	r29, r29, 1			/* ek1 (tbl_id = 1) */
	st.w	r28, [FDB_HASH_K0]
	st.w	r29, [FDB_HASH_K1]

	/* Execute REAL Hardware HASH CAM Search via 32-bit APB 0x82e20820/24 & 0x82e20800 */
	movi	r8, FDB_HASH_K0
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0820
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop
	movi	r8, FDB_HASH_K1
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0824
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop

	movi	r8, 2				/* HASH_CAM_CMD_SEARCH */
	st.w	r8, [FDB_HASH_OP]
	movi	r8, FDB_HASH_OP
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0800
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop

	movi	r31, 32
fdb_srch_wait:
	movi	r8, FDB_HASH_IO
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0804			/* OP_DONE */
	movi	r13, 0
	dma_rd.imm r8, r12, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r9, [FDB_HASH_IO]
	nop
	andi	r9, r9, 1
	cbnz.0	r9, fdb_srch_rslt
	subi	r31, r31, 1
	cbnz.0	r31, fdb_srch_wait

fdb_srch_rslt:
	movi	r8, FDB_HASH_IO
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0818			/* RSLT */
	movi	r13, 0
	dma_rd.imm r8, r12, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r8, [MB_OPS]
	ld.w	r9, [FDB_HASH_IO]
	addi	r8, r8, 1
	st.w	r8, [MB_OPS]
	bclr.0	r9, 0, fdb_learn_new		/* match == 0 -> learn new MAC in HW HASH! */

	/* HASH HIT! Check slot < 48 in FDB_MIRROR_TBL */
	ld.w	r8, [MB_STAT0]
	ext	r30, r9, 6, 4, 0		/* matched CAM slot */
	addi	r8, r8, 1
	st.w	r8, [MB_STAT0]
	cmpi	r30, 48
	bhs.0	fdb_poll_ring

	shli	r31, r30, 4			/* slot * 16 */
	addi	r31, r31, FDB_MIRROR_TBL
	nop
	nop
	ld.w	r12, [r31 + 0]			/* (valid<<31)|(old_port<<24)|(vid<<12)|moves */
	ld.w	r13, [r31 + 12]			/* hits */
	addi	r13, r13, 1
	st.w	r13, [r31 + 12]

	ext	r14, r12, 5, 24, 0		/* old_port */
	ext	r15, r20, 5, 24, 0		/* new_port */
	cmp	r14, r15
	beq.0	fdb_poll_ring

	/* Port move detected! Update port, increment mac_moves, check spoof_lock */
	ins	r12, r15, 5, 0, 24
	ext	r8, r12, 12, 0, 0		/* moves */
	addi	r8, r8, 1
	ins	r12, r8, 12, 0, 0
	st.w	r12, [r31 + 0]
	ld.w	r8, [MB_STAT2]
	ld.w	r9, [MB_CFG0]			/* spoof_lock */
	addi	r8, r8, 1
	st.w	r8, [MB_STAT2]
	cbz.0	r9, fdb_poll_ring
	ld.w	r8, [MB_STAT3]
	nop
	addi	r8, r8, 1
	st.w	r8, [MB_STAT3]
	jmp.0	fdb_poll_ring

fdb_learn_new:
	/* Allocate CAM slot 0..47 round-robin and write REAL HW HASH CAM Key0 + Key1! */
	ld.w	r30, [FDB_NEXT_SLOT]
	nop
	addi	r8, r30, 1
	cmpi	r8, 48
	blo.0	fdb_slot_wrap_ok
	movi	r8, 0
fdb_slot_wrap_ok:
	st.w	r8, [FDB_NEXT_SLOT]

	/* Inverted mask: em0 = 0x7fffffff ^ ek0, em1 = 0xffffffff ^ ek1 */
	movi.hi.z r8, 0x7fff
	movi.lo   r8, 0xffff
	xor	r26, r8, r28
	movi.hi.z r8, 0xffff
	movi.lo   r8, 0xffff
	xor	r27, r8, r29
	st.w	r26, [FDB_HASH_M0]
	st.w	r27, [FDB_HASH_M1]

	/* Atomic HW HASH CAM eviction & install:
	 *   1) Invalidate slot FIRST (VLID_IN = 0, ADDR = (slot<<1)|0, OP = WRITE)
	 *   2) Write Key1 inverted mask (ADDR = (slot<<1)|1, em0/em1, OP = WRITE)
	 *   3) Write Key0 + VLID_IN = 1 LAST (ADDR = (slot<<1)|0, ek0/ek1, OP = WRITE) */
	st.w	r0, [FDB_HASH_VLID]
	movi	r8, FDB_HASH_VLID
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x080c
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop
	shli	r8, r30, 1
	st.w	r8, [FDB_HASH_ADDR]
	movi	r8, FDB_HASH_ADDR
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0808
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop
	movi	r8, 1				/* HASH_CAM_CMD_WRITE */
	st.w	r8, [FDB_HASH_OP]
	movi	r8, FDB_HASH_OP
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0800
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop
	movi	r31, 32
fdb_inv_wait:
	movi	r8, FDB_HASH_IO
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0804
	movi	r13, 0
	dma_rd.imm r8, r12, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r9, [FDB_HASH_IO]
	nop
	andi	r9, r9, 1
	cbnz.0	r9, fdb_wr1_go
	subi	r31, r31, 1
	cbnz.0	r31, fdb_inv_wait
fdb_wr1_go:

	/* Step 2: Write Key1 (inverted mask) while slot is invalid */
	shli	r8, r30, 1
	ori	r8, r8, 1
	st.w	r8, [FDB_HASH_ADDR]
	movi	r8, FDB_HASH_ADDR
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0808
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop
	movi	r8, FDB_HASH_M0
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0820
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop
	movi	r8, FDB_HASH_M1
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0824
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop
	movi	r8, FDB_HASH_OP
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0800
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop
	movi	r31, 32
fdb_wr1_wait:
	movi	r8, FDB_HASH_IO
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0804
	movi	r13, 0
	dma_rd.imm r8, r12, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r9, [FDB_HASH_IO]
	nop
	andi	r9, r9, 1
	cbnz.0	r9, fdb_wr0_go
	subi	r31, r31, 1
	cbnz.0	r31, fdb_wr1_wait
fdb_wr0_go:

	/* Step 3: Write Key0 + VLID_IN = 1 LAST so slot activates atomically */
	movi	r8, 1
	st.w	r8, [FDB_HASH_VLID]
	movi	r8, FDB_HASH_VLID
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x080c
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop
	shli	r8, r30, 1
	st.w	r8, [FDB_HASH_ADDR]
	movi	r8, FDB_HASH_ADDR
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0808
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop
	movi	r8, FDB_HASH_K0
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0820
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop
	movi	r8, FDB_HASH_K1
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0824
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop
	movi	r8, FDB_HASH_OP
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0800
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop
	movi	r31, 32
fdb_wr0_wait:
	movi	r8, FDB_HASH_IO
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0804
	movi	r13, 0
	dma_rd.imm r8, r12, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r9, [FDB_HASH_IO]
	nop
	andi	r9, r9, 1
	cbnz.0	r9, fdb_wr1_done
	subi	r31, r31, 1
	cbnz.0	r31, fdb_wr0_wait
fdb_wr1_done:

	/* Record learned MAC in FDB_MIRROR_TBL[slot] */
	shli	r31, r30, 4
	addi	r31, r31, FDB_MIRROR_TBL
	ld.w	r20, [FDB_CUR_META]
	ld.w	r24, [FDB_CUR_SMAC_HI]
	ld.w	r23, [FDB_CUR_SMAC_LO]
	movi.hi.z r8, 0x8000
	ext	r9, r20, 5, 24, 0		/* port */
	ext	r10, r20, 12, 12, 0		/* vid */
	ins	r8, r9, 5, 0, 24
	ins	r8, r10, 12, 0, 12
	st.w	r8,  [r31 + 0]
	st.h	r24, [r31 + 4]
	ext	r12, r23, 16, 16, 0
	st.h	r12, [r31 + 6]
	st.h	r23, [r31 + 8]
	st.h	r0,  [r31 + 10]
	movi	r8, 1
	st.w	r8,  [r31 + 12]

	/* Update learned count and cam_used watermark */
	ld.w	r8, [MB_STAT1]
	ld.w	r9, [FDB_CAM_USED]
	addi	r8, r8, 1
	st.w	r8, [MB_STAT1]
	cmpi	r9, 48
	bhs.0	fdb_poll_ring
	addi	r9, r9, 1
	st.w	r9, [FDB_CAM_USED]
	st.w	r9, [MB_STAT6]
	jmp.0	fdb_poll_ring
	.nop	2

fdb_sleep:
	ctx_sleep 0x0080, 7
	.nop	2

/* =========================================================================
 * ROLE 5: dos_shield — Wire-Speed 14-Check Hardware DoS & Anomaly Shield
 *   MB_CFG0 = SYN flood threshold per IP bucket (default 128)
 *   MB_STAT0=syn_seen, STAT1=land_blat, STAT2=xmas_null, STAT3=syn_fin_rst,
 *   STAT4=bad_frag_ihl, STAT5=icmp_pod, STAT6=bogon_src, STAT7=scan_alerts,
 *   STAT8=smurf_fraggle, STAT9=ipv6_anom
 * ========================================================================= */
role_dos_shield:
	movi.hi.z r24, 0x4243
	movi.lo   r24, 0x4d36
	st.w	r24, [MB_MAGIC]

dos_poll_ring:
	ld.w	r18, [DOS_CONS_IDX]
	shli	r19, r18, 6			/* cons * 64 */
	addi	r19, r19, DOS_IN_RING
	nop
	nop
	ld.w	r20, [r19 + 0]			/* (1<<31)|(src_port<<24)|pkt_len */
	nop
	bclr.0	r20, 31, dos_sleep

	ld.w	r21, [r19 + 4]			/* (in_ext<<16)|inner_et */
	addi	r22, r19, 8			/* r22 = ptr to 56B L3+L4 header */
	ext	r23, r20, 12, 0, 0		/* pkt_len */
	ext	r24, r21, 16, 0, 0		/* ethertype */

	ld.w	r8, [MB_PKTS]
	ld.w	r9, [MB_OPS]
	addi	r8, r8, 1
	addi	r9, r9, 14			/* 14-point hardware check matrix */
	st.w	r8, [MB_PKTS]
	st.w	r9, [MB_OPS]

	/* Periodic aging/decay of DOS_SCAN_TBL: halve 1 bucket every 32 pkts */
	andi	r10, r8, 0x1f
	cbnz.0	r10, dos_skip_decay
	ext	r10, r8, 5, 5, 0		/* bucket = (pkts >> 5) & 31 */
	shli	r10, r10, 4			/* bucket * 16 */
	addi	r10, r10, DOS_SCAN_TBL
	nop
	nop
	ld.w	r11, [r10 + 4]			/* syn_cnt */
	ld.w	r12, [r10 + 12]			/* distinct_dports */
	nop
	lsri	r11, r11, 1
	lsri	r12, r12, 1
	st.w	r11, [r10 + 4]
	st.w	r12, [r10 + 12]
	cbnz.0	r11, dos_skip_decay
	st.w	r0,  [r10 + 0]			/* clear expired sip */
	st.w	r0,  [r10 + 12]
dos_skip_decay:

	/* Compute available L3+L4 bytes = pkt_len - (14 + in_ext) in r14 */
	ext	r14, r21, 16, 16, 0		/* in_ext */
	addi	r14, r14, 14			/* l2_len */
	cmp	r23, r14
	blo.0	dos_slot_done
	sub	r14, r23, r14			/* r14 = l3_avail */

	/* Dispatch IPv4 (0x0800) vs IPv6 (0x86dd) */
	movi	r8, 0x0800
	cmp	r24, r8
	beq.0	dos_ipv4
	movi	r8, 0x86dd
	cmp	r24, r8
	bne.0	dos_slot_done

	/* IPv6 Anomaly Check: require >=40B L3, check Hop-Limit == 0 or RH0 */
	cmpi	r14, 40
	blo.0	dos_slot_done
	ld.b	r8, [r22 + 6]			/* nexthdr */
	ld.b	r9, [r22 + 7]			/* hop_limit */
	nop					/* 1-cycle SRAM load-use delay for r9 */
	cbz.0	r9, dos_v6_hit
	cmpi	r8, 43				/* IPv6 Routing Header */
	bne.0	dos_slot_done
	cmpi	r14, 43
	blo.0	dos_slot_done
	ld.b	r10, [r22 + 42]			/* routing_type */
	nop
	cbnz.0	r10, dos_slot_done
dos_v6_hit:
	ld.w	r8, [MB_STAT9]
	ld.w	r9, [MB_FAULTS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT9]
	st.w	r9, [MB_FAULTS]
	movi	r8, 9
	st.w	r8, [DOS_LAST_ALERT + 0]
	jmp.0	dos_slot_done

dos_ipv4:
	cmpi	r14, 20
	blo.0	dos_slot_done
	ld.b	r8,  [r22 + 0]			/* ver_ihl */
	ld.h	r9,  [r22 + 2]			/* ip_tot_len */
	ld.h	r10, [r22 + 6]			/* flags_frag */
	ld.b	r25, [r22 + 9]			/* ip_proto */
	ld.w	r26, [r22 + 12]			/* saddr4 */
	ld.w	r27, [r22 + 16]			/* daddr4 */

	/* Check 1: IPv4 version == 4, Bad IHL (<5) or truncated IPv4 tot_len (<20 or <ihl*4) */
	ext	r12, r8, 4, 4, 0
	cmpi	r12, 4
	bne.0	dos_bad_frag
	andi	r11, r8, 0x0f
	cmpi	r11, 5
	blo.0	dos_bad_frag
	shli	r15, r11, 2			/* r15 = ihl_bytes (20..60) */
	cmp	r9, r15
	blo.0	dos_bad_frag

	/* Check 2: Tiny / overlapping fragment (frag_off == 1 or MF && ip_len < 60) */
	movi	r12, 0x1fff
	and	r13, r10, r12			/* frag_off */
	cmpi	r13, 1
	beq.0	dos_bad_frag
	bclr.0	r10, 13, dos_chk_land		/* MF bit 13 */
	cmpi	r9, 60
	blo.0	dos_bad_frag
	jmp.0	dos_chk_land

dos_bad_frag:
	ld.w	r8, [MB_STAT4]
	ld.w	r9, [MB_FAULTS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT4]
	st.w	r9, [MB_FAULTS]
	movi	r8, 4
	st.w	r8,  [DOS_LAST_ALERT + 0]
	st.w	r26, [DOS_LAST_ALERT + 4]
	st.w	r27, [DOS_LAST_ALERT + 8]
	jmp.0	dos_slot_done

dos_chk_land:
	/* Check 3: Land Attack (saddr == daddr && saddr != 0) */
	cbz.0	r26, dos_chk_bogon
	cmp	r26, r27
	bne.0	dos_chk_bogon
	ld.w	r8, [MB_STAT1]
	ld.w	r9, [MB_FAULTS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT1]
	st.w	r9, [MB_FAULTS]
	movi	r8, 1				/* Land */
	st.w	r8,  [DOS_LAST_ALERT + 0]
	st.w	r26, [DOS_LAST_ALERT + 4]
	st.w	r27, [DOS_LAST_ALERT + 8]
	jmp.0	dos_slot_done

dos_chk_bogon:
	/* Check 4: Martian / Bogon source (127.0.0.0/8 or >=224.0.0.0/4) */
	ext	r12, r26, 8, 24, 0		/* saddr[0] */
	cmpi	r12, 127
	beq.0	dos_bogon_hit
	cmpi	r12, 224
	blo.0	dos_chk_proto
dos_bogon_hit:
	ld.w	r8, [MB_STAT6]
	ld.w	r9, [MB_FAULTS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT6]
	st.w	r9, [MB_FAULTS]
	movi	r8, 6
	st.w	r8,  [DOS_LAST_ALERT + 0]
	st.w	r26, [DOS_LAST_ALERT + 4]
	st.w	r27, [DOS_LAST_ALERT + 8]
	jmp.0	dos_slot_done

dos_chk_proto:
	cmpi	r25, 6				/* TCP */
	beq.0	dos_tcp
	cmpi	r25, 1				/* ICMP */
	beq.0	dos_icmp
	cmpi	r25, 17				/* UDP */
	beq.0	dos_udp
	jmp.0	dos_slot_done

dos_tcp:
	/* Only parse L4 on non-fragmented (frag_off == 0) with full TCP flags in 56B snapshot */
	cbnz.0	r13, dos_slot_done
	addi	r8, r15, 14			/* ihl_bytes + 14B (covers TCP flags @ +13) */
	cmpi	r8, 57
	bhs.0	dos_slot_done
	cmp	r9, r8
	blo.0	dos_slot_done
	cmp	r14, r8
	blo.0	dos_slot_done
	add	r8, r22, r15			/* l4_ptr = r22 + ihl*4 (exact 0x30 [rB]) */
	addi	r12, r8, 2			/* dport ptr */
	addi	r30, r8, 13			/* tcp_flags ptr */
	ld.h	r28, [r8]			/* sport */
	ld.h	r29, [r12]			/* dport */
	ld.b	r30, [r30]			/* tcp_flags */
	nop

	/* Check 5: Blat Attack (sport == dport && sport < 1024) */
	cmp	r28, r29
	bne.0	dos_tcp_flags
	movi	r8, 1024
	cmp	r28, r8
	bhs.0	dos_tcp_flags
	ld.w	r8, [MB_STAT1]
	ld.w	r9, [MB_FAULTS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT1]
	st.w	r9, [MB_FAULTS]
	movi	r8, 11				/* Blat */
	st.w	r8,  [DOS_LAST_ALERT + 0]
	st.w	r26, [DOS_LAST_ALERT + 4]
	st.w	r27, [DOS_LAST_ALERT + 8]
	jmp.0	dos_slot_done

dos_tcp_flags:
	/* Check 6: TCP Null scan (flags & 0x3f == 0) */
	andi	r8, r30, 0x3f
	cbz.0	r8, dos_xmas_null_hit
	/* Check 7: TCP Xmas scan (FIN|PSH|URG = 0x29 all set) */
	andi	r9, r30, 0x29
	cmpi	r9, 0x29
	beq.0	dos_xmas_null_hit

	/* Check 8: TCP SYN+FIN (0x03) or SYN+RST (0x06) */
	andi	r9, r30, 0x03
	cmpi	r9, 0x03
	beq.0	dos_syn_illegal
	andi	r9, r30, 0x06
	cmpi	r9, 0x06
	beq.0	dos_syn_illegal

	/* Check 9: Pure TCP SYN -> Track in 32-slot SYN/Port-Scan Table! */
	andi	r9, r30, 0x12			/* SYN|ACK */
	cmpi	r9, 0x02			/* pure SYN */
	bne.0	dos_slot_done

	ld.w	r8, [MB_STAT0]
	nop
	addi	r8, r8, 1
	st.w	r8, [MB_STAT0]

	/* Hash saddr4 -> bucket 0..31 */
	ext	r8, r26, 5, 0, 0
	ext	r9, r26, 5, 8, 0
	xor	r8, r8, r9
	andi	r8, r8, 31
	shli	r31, r8, 4
	addi	r31, r31, DOS_SCAN_TBL
	nop
	nop
	ld.w	r12, [r31 + 0]			/* tracked sip */
	ld.w	r13, [r31 + 4]			/* syn_cnt */
	ld.w	r14, [r31 + 8]			/* last_dport */
	ld.w	r15, [r31 + 12]			/* distinct_dports */
	cmp	r12, r26
	beq.0	dos_scan_same
	st.w	r26, [r31 + 0]
	movi	r13, 1
	movi	r15, 1
	st.w	r13, [r31 + 4]
	st.w	r29, [r31 + 8]
	st.w	r15, [r31 + 12]
	jmp.0	dos_slot_done

dos_scan_same:
	addi	r13, r13, 1
	cmp	r14, r29
	beq.0	dos_scan_chk_thr
	addi	r15, r15, 1
	st.w	r29, [r31 + 8]
	st.w	r15, [r31 + 12]
dos_scan_chk_thr:
	st.w	r13, [r31 + 4]
	ld.w	r8, [MB_CFG0]			/* syn threshold */
	nop
	cbnz.0	r8, dos_thr_ok
	movi	r8, 128
dos_thr_ok:
	cmp	r13, r8
	bhs.0	dos_scan_alert
	cmpi	r15, 16				/* >=16 distinct dest ports from 1 IP! */
	blo.0	dos_slot_done
dos_scan_alert:
	ld.w	r8, [MB_STAT7]
	ld.w	r9, [MB_FAULTS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT7]
	st.w	r9, [MB_FAULTS]
	movi	r8, 7
	st.w	r8,  [DOS_LAST_ALERT + 0]
	st.w	r26, [DOS_LAST_ALERT + 4]
	st.w	r27, [DOS_LAST_ALERT + 8]
	shli	r8, r28, 16
	or	r8, r8, r29
	st.w	r8,  [DOS_LAST_ALERT + 12]
	jmp.0	dos_slot_done

dos_xmas_null_hit:
	ld.w	r8, [MB_STAT2]
	ld.w	r9, [MB_FAULTS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT2]
	st.w	r9, [MB_FAULTS]
	movi	r8, 2
	st.w	r8,  [DOS_LAST_ALERT + 0]
	st.w	r26, [DOS_LAST_ALERT + 4]
	st.w	r27, [DOS_LAST_ALERT + 8]
	jmp.0	dos_slot_done

dos_syn_illegal:
	ld.w	r8, [MB_STAT3]
	ld.w	r9, [MB_FAULTS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT3]
	st.w	r9, [MB_FAULTS]
	movi	r8, 3
	st.w	r8,  [DOS_LAST_ALERT + 0]
	st.w	r26, [DOS_LAST_ALERT + 4]
	st.w	r27, [DOS_LAST_ALERT + 8]
	jmp.0	dos_slot_done

dos_icmp:
	/* Check 10: ICMP Fragment OR Ping-of-Death (ip_tot_len > 1500) */
	movi	r8, 0x3fff
	and	r8, r10, r8
	cbnz.0	r8, dos_icmp_hit
	movi	r8, 1500
	cmp	r8, r9
	blo.0	dos_icmp_hit
	/* Check 11: Smurf Directed Broadcast ICMP (daddr & 0xff == 0xff) */
	andi	r8, r27, 0xff
	cmpi	r8, 0xff
	bne.0	dos_slot_done
	ld.w	r8, [MB_STAT8]
	ld.w	r9, [MB_FAULTS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT8]
	st.w	r9, [MB_FAULTS]
	movi	r8, 8
	st.w	r8,  [DOS_LAST_ALERT + 0]
	st.w	r26, [DOS_LAST_ALERT + 4]
	st.w	r27, [DOS_LAST_ALERT + 8]
	jmp.0	dos_slot_done

dos_icmp_hit:
	ld.w	r8, [MB_STAT5]
	ld.w	r9, [MB_FAULTS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT5]
	st.w	r9, [MB_FAULTS]
	movi	r8, 5
	st.w	r8,  [DOS_LAST_ALERT + 0]
	st.w	r26, [DOS_LAST_ALERT + 4]
	st.w	r27, [DOS_LAST_ALERT + 8]
	jmp.0	dos_slot_done

dos_udp:
	cbnz.0	r13, dos_slot_done
	addi	r8, r15, 8			/* ihl_bytes + 8B UDP hdr */
	cmpi	r8, 57
	bhs.0	dos_slot_done
	cmp	r9, r8
	blo.0	dos_slot_done
	cmp	r14, r8
	blo.0	dos_slot_done
	add	r8, r22, r15			/* l4_ptr = r22 + ihl*4 (exact 0x30 [rB]) */
	addi	r12, r8, 2			/* dport ptr */
	nop
	ld.h	r28, [r8]			/* sport */
	ld.h	r29, [r12]			/* dport */
	nop
	/* Check 12: UDP Fraggle (broadcast echo/chargen port 7/19) */
	andi	r8, r27, 0xff
	cmpi	r8, 0xff
	bne.0	dos_slot_done
	cmpi	r29, 7
	beq.0	dos_udp_hit
	cmpi	r29, 19
	bne.0	dos_slot_done
dos_udp_hit:
	ld.w	r8, [MB_STAT8]
	ld.w	r9, [MB_FAULTS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT8]
	st.w	r9, [MB_FAULTS]
	movi	r8, 8
	st.w	r8,  [DOS_LAST_ALERT + 0]
	st.w	r26, [DOS_LAST_ALERT + 4]
	st.w	r27, [DOS_LAST_ALERT + 8]

dos_slot_done:
	st.w	r0, [r19 + 0]
	addi	r18, r18, 1
	andi	r18, r18, 31
	st.w	r18, [DOS_CONS_IDX]
	jmp.0	dos_poll_ring
	.nop	2

dos_sleep:
	ctx_sleep 0x0080, 7
	.nop	2

/* =========================================================================
 * ROLE 6: m2u_tunnel — IPTV Multicast-to-Unicast & VXLAN/GRE/MAP-T Engine
 *   MB_CFG0 = subscriber count (0..16)
 *   MB_STAT0=mcast_rx, STAT1=m2u_matched_replicas, STAT2=igmp_seen,
 *   STAT3=vxlan_pkts, STAT4=gre_pkts, STAT5=mapt_6in4, STAT6=mcast_v6,
 *   STAT7=last_vni, STAT8=tunnel_bytes
 * ========================================================================= */
role_m2u_tunnel:
	movi.hi.z r24, 0x4243
	movi.lo   r24, 0x4d36
	st.w	r24, [MB_MAGIC]

m2u_poll_ring:
	ld.w	r18, [M2U_CONS_IDX]
	shli	r19, r18, 6
	addi	r19, r19, M2U_IN_RING
	nop
	nop
	ld.w	r20, [r19 + 0]			/* (1<<31)|(src_port<<24)|len */
	nop
	bclr.0	r20, 31, m2u_sleep

	ld.w	r21, [r19 + 4]			/* (in_ext<<16)|inner_et */
	addi	r22, r19, 8			/* L3 header */
	ext	r23, r20, 12, 0, 0		/* pkt_len */
	ext	r24, r21, 16, 0, 0		/* ethertype */
	ext	r25, r20, 5, 24, 0		/* src_port */

	ld.w	r8, [MB_PKTS]
	ld.w	r9, [MB_STAT8]
	addi	r8, r8, 1
	add	r9, r9, r23
	st.w	r8, [MB_PKTS]
	st.w	r9, [MB_STAT8]

	movi	r8, 0x86dd
	cmp	r24, r8
	bne.0	m2u_chk_v4
	ld.w	r8, [MB_STAT6]			/* IPv6 multicast (MLD/ND/SSDPv6) */
	ld.w	r9, [MB_OPS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT6]
	st.w	r9, [MB_OPS]
	jmp.0	m2u_slot_done

m2u_chk_v4:
	movi	r8, 0x0800
	cmp	r24, r8
	bne.0	m2u_slot_done

	ext	r14, r21, 16, 16, 0		/* in_ext */
	addi	r14, r14, 14			/* l2_len */
	cmp	r23, r14
	blo.0	m2u_slot_done
	sub	r14, r23, r14			/* r14 = l3_avail */
	cmpi	r14, 20
	blo.0	m2u_slot_done

	ld.b	r15, [r22 + 0]			/* ver_ihl */
	ld.b	r26, [r22 + 9]			/* IPv4 proto */
	ld.w	r27, [r22 + 16]			/* daddr4 */
	andi	r15, r15, 0x0f			/* ihl words */
	cmpi	r15, 5
	blo.0	m2u_slot_done
	shli	r15, r15, 2			/* r15 = ihl_bytes */
	st.w	r26, [M2U_LAST_INFO + 8]
	st.w	r25, [M2U_LAST_INFO + 12]

	/* IGMP (proto 2) */
	cmpi	r26, 2
	bne.0	m2u_chk_gre
	ld.w	r8, [MB_STAT2]
	ld.w	r9, [MB_OPS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT2]
	st.w	r9, [MB_OPS]
	st.w	r27, [M2U_LAST_INFO + 0]
	jmp.0	m2u_slot_done

m2u_chk_gre:
	cmpi	r26, 47				/* GRE */
	bne.0	m2u_chk_6in4
	ld.w	r8, [MB_STAT4]
	ld.w	r9, [MB_OPS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT4]
	st.w	r9, [MB_OPS]
	jmp.0	m2u_slot_done

m2u_chk_6in4:
	cmpi	r26, 41				/* IPv6-in-IPv4 / MAP-T */
	bne.0	m2u_chk_udp
	ld.w	r8, [MB_STAT5]
	ld.w	r9, [MB_OPS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT5]
	st.w	r9, [MB_OPS]
	jmp.0	m2u_slot_done

m2u_chk_udp:
	cmpi	r26, 17
	bne.0	m2u_chk_mcast_ip
	addi	r8, r15, 16			/* ihl_bytes + 8B UDP + 8B VXLAN hdr */
	cmpi	r8, 57
	bhs.0	m2u_chk_mcast_ip
	cmp	r14, r8
	blo.0	m2u_chk_mcast_ip
	add	r10, r22, r15			/* l4_ptr = r22 + ihl*4 */
	addi	r12, r10, 2			/* UDP dport ptr */
	addi	r13, r10, 12			/* VXLAN VNI ptr (UDP+8 + VXLAN+4) */
	nop
	ld.h	r28, [r12]			/* UDP dport */
	movi	r8, 4789			/* VXLAN */
	cmp	r28, r8
	bne.0	m2u_chk_mcast_ip
	/* Extract 24-bit VXLAN VNI at L3 + ihl*4 + 12 */
	ld.w	r29, [r13]
	ld.w	r8, [MB_STAT3]
	ld.w	r9, [MB_OPS]
	ext	r29, r29, 24, 8, 0		/* VNI[23:0] */
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT3]
	st.w	r9, [MB_OPS]
	st.w	r29, [MB_STAT7]
	st.w	r29, [M2U_LAST_INFO + 4]
	jmp.0	m2u_slot_done

m2u_chk_mcast_ip:
	/* Check IPv4 multicast 224.0.0.0/4: top nibble == 0xe */
	ext	r8, r27, 4, 28, 0
	cmpi	r8, 0x0e
	bne.0	m2u_slot_done
	ld.w	r8, [MB_STAT0]
	ld.w	r9, [MB_OPS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT0]
	st.w	r9, [MB_OPS]
	st.w	r27, [M2U_LAST_INFO + 0]

	/* Match against 16 IPTV M2U subscribers in M2U_SUB_TBL */
	movi	r29, M2U_SUB_TBL
	movi	r30, 16
	movi	r31, 0				/* matched replica count */
m2u_sub_loop:
	ld.w	r12, [r29 + 0]			/* (valid<<31)|(port<<24) */
	ld.w	r13, [r29 + 4]			/* subscribed group IPv4 */
	bclr.0	r12, 31, m2u_sub_next
	cmp	r13, r27
	bne.0	m2u_sub_next
	ext	r14, r12, 5, 24, 0		/* subscriber port */
	cmp	r14, r25			/* skip split-horizon same port */
	beq.0	m2u_sub_next
	addi	r31, r31, 1
m2u_sub_next:
	addi	r29, r29, 16
	subi	r30, r30, 1
	cbnz.0	r30, m2u_sub_loop

	cbz.0	r31, m2u_slot_done
	ld.w	r8, [MB_STAT1]
	nop
	add	r8, r8, r31
	st.w	r8, [MB_STAT1]

m2u_slot_done:
	st.w	r0, [r19 + 0]
	addi	r18, r18, 1
	andi	r18, r18, 31
	st.w	r18, [M2U_CONS_IDX]
	jmp.0	m2u_poll_ring
	.nop	2

m2u_sleep:
	ctx_sleep 0x0080, 7
	.nop	2

/* =========================================================================
 * ROLE 7: pktgen_bench — On-Demand Core 7 Wire-Speed RFC2544 BBH_TX Packet
 *         Generator & Silicon ALU + Dual-Stack NATC Benchmark
 *   MB_CFG0 == 0: ALU MIPS (524,288 ops)
 *   MB_CFG0 == 1: Dual-Stack NATC 0x48 Benchmark (MB_CFG1 pairs)
 *   MB_CFG0 == 2: Real Wire-Speed RFC2544 BBH_TX Generator!
 *       MB_CFG1 = packet count N (e.g., 4096..65535)
 *       MB_CFG2 = egress word (0x20 + port<<6)
 *       MB_CFG3 = W1 = 0xa0000000 | len (last=1, fpm_free_dis=1 -> ZERO FPM leak!)
 *       MB_CFG4 = W3 = fpm_idx (single pre-built RFC2544 Ethernet/UDP frame!)
 * ========================================================================= */
role_pktgen_bench:
	ld.w	r8, [MB_CFG0]
	nop
	cmpi	r8, 2
	beq.0	pg_wirespeed_tx
	cmpi	r8, 1
	beq.0	pg_natc_bench

	/* Mode 0: 65,536 x 8 = 524,288 real ALU/Bitfield/Rotate/FFS ops */
	movi.hi.z r14, 0x0001
	movi.lo   r14, 0x0000
	movi.hi.z r18, 0x1357
	movi.lo   r18, 0x9bdf
	movi.hi.z r19, 0x2468
	movi.lo   r19, 0xace0
pg_alu_loop:
	xor	r18, r18, r19
	add	r19, r19, r18
	rori	r18, r18, 7
	ext	r20, r19, 8, 8, 0
	ins	r18, r20, 8, 0, 16
	ffs	r21, r18
	add	r19, r19, r21
	subi	r14, r14, 1
	cbnz.0	r14, pg_alu_loop

	movi.hi.z r14, 0x0008
	movi.lo   r14, 0x0000			/* 524,288 ops */
	st.w	r14, [MB_STAT0]
	st.w	r19, [MB_STAT1]
	st.w	r18, [MB_STAT2]
	ld.w	r8, [MB_OPS]
	nop
	add	r8, r8, r14
	st.w	r8, [MB_OPS]
	jmp.0	pg_done_bench

pg_natc_bench:
	ld.w	r14, [MB_CFG3]
	nop
	cbnz.0	r14, pg_natc_ready
	movi	r14, 0x0100
	movi.hi	r14, 0x0001
	io_cfg	r14, 0x2402
	io_cfg	r14, 0x2602
	movi	r14, 1
	st.w	r14, [MB_CFG3]
pg_natc_ready:
	ld.w	r15, [MB_CFG1]			/* pairs */
	movi	r18, 0				/* v4 hits */
	movi	r19, 0				/* v6 hits */
	movi	r20, 0				/* faults */
	movi	r21, BENCH_NATC_OUT
	movi	r22, 0
	movi	r25, BENCH_KEY_SLOTS
	movi	r26, BENCH_KEY_SLOTS + BENCH_KEY_STRIDE
	cbz.0	r15, pg_done_bench
	.nop	2				/* silicon hazard: separate .0 branch from sync NATC */
pg_natc_loop:
	natc_lkp.sync r25, r21
	nop
	nop
	ld.w	r22, [BENCH_NATC_OUT + 0]
	nop
	bset.0	r22, 30, pg_v4_ok
	addi	r20, r20, 1
	jmp.0	pg_do_v6
pg_v4_ok:
	addi	r18, r18, 1
pg_do_v6:
	natc_lkp32.sync r26, r21
	nop
	nop
	ld.w	r22, [BENCH_NATC_OUT + 0]
	nop
	bset.0	r22, 30, pg_v6_ok
	addi	r20, r20, 1
	jmp.0	pg_natc_next
pg_v6_ok:
	addi	r19, r19, 1
pg_natc_next:
	subi	r15, r15, 1
	cbnz.0	r15, pg_natc_loop

	st.w	r18, [MB_STAT3]			/* v4 hits */
	st.w	r19, [MB_STAT4]			/* v6 hits */
	st.w	r22, [MB_STAT5]			/* last natc_ctrl */
	st.w	r20, [MB_FAULTS]
	ld.w	r8, [MB_OPS]
	add	r9, r18, r19
	add	r8, r8, r9
	st.w	r8, [MB_OPS]
	jmp.0	pg_done_bench

pg_wirespeed_tx:
	/* Real Wire-Speed RFC2544 BBH_TX Burst Generator (0% ARM CPU, 0 FPM leak!) */
	ld.w	r18, [MB_CFG1]			/* N packets */
	ld.w	r10, [MB_CFG2]			/* egress word: 0x20 + (port << 6) */
	ld.w	r15, [MB_CFG3]			/* W1 = 0xa0000000 | len (fpm_free_dis=1) */
	ld.w	r13, [MB_CFG4]			/* W3 = fpm_idx */
	movi	r12, 0				/* W2 = 0 */
	movi	r14, 0				/* W0 = 0 */
	ext	r22, r10, 3, 6, 0		/* port_id */
	ext	r23, r15, 14, 0, 0		/* len */
	movi	r24, 0				/* sent counter */
	cbz.0	r18, pg_done_bench

pg_tx_loop:
	movi	r25, 0x4000			/* bounded link-down guard */
pg_tx_pace:
	movi	r8, PG_C0_SNAP
	movi.hi.z r26, 0x82c0
	movi.lo   r26, 0x0180
	movi	r27, 0
	dma_rd.imm r8, r26, mode=1, len=24, flags=0x07
	nop
	nop

	movi	r26, PG_C0_SNAP
	movi	r27, PG_HOST_CNT
	movi	r28, PG_C0_SNAP + 16
	add	r26, r26, r22
	add	r27, r27, r22
	add	r28, r28, r22
	nop
	nop
	ld.b	r26, [r26]			/* hw_seq */
	ld.b	r29, [r27]			/* host_cnt */
	ld.b	r28, [r28]			/* fp_cnt */
	nop
	add	r9, r29, r28
	sub	r9, r9, r26
	andi	r9, r9, 0xff
	nop					/* 1-cycle ALU->bset hazard */
	bset.0	r9, 7, pg_tx_resync
	cmpi	r9, 5
	blo.0	pg_tx_fire
	cbz.0	r25, pg_tx_finish		/* link down -> clean exit */
	subi	r25, r25, 1
	call	worker_yield_helper
	nop
	nop
	jmp.0	pg_tx_pace

pg_tx_resync:
	sub	r29, r26, r28
	andi	r29, r29, 0xff

pg_tx_fire:
	addi	r29, r29, 1
	andi	r29, r29, 0xff
	st.b	r29, [r27]
	movi	r8, PG_HOST_CNT
	movi.hi.z r26, 0x82c0
	movi.lo   r26, 0x0188
	movi	r27, 0
	dma_wr.imm r8, r26, mode=1, len=8, flags=0x17
	nop
	nop

	bb_msg	r12, r10, r14, b14=1, b13=0, cmd=0x01
	addi	r24, r24, 1
	subi	r18, r18, 1
	cbnz.0	r18, pg_tx_loop

pg_tx_finish:
	st.w	r24, [MB_STAT6]			/* real RFC2544 frames sent */
	mul	r9, r24, r23
	st.w	r9,  [MB_STAT7]			/* bytes sent */
	ld.w	r8, [MB_PKTS]
	nop
	add	r8, r8, r24
	st.w	r8, [MB_PKTS]

pg_done_bench:
	movi.hi.z r24, 0x4245			/* "BENC" */
	movi.lo   r24, 0x4e43
	st.w	r24, [MB_MAGIC]
	ld.w	r8, [MB_DONE_SEQ]
	nop
	addi	r8, r8, 1
	st.w	r8, [MB_DONE_SEQ]
	ctx_sleep 0x0080, 7
	.nop	2

/* =========================================================================
 * ROLE 8: selftest — Deterministic ALU + EXT + INS + FFS + SRAM Proof
 * Golden checksum = 0x8835888b -> MB_MAGIC = 0x50415353 ("PASS")
 * ========================================================================= */
role_selftest:
	movi.hi.z r14, 0x1234
	movi.lo   r14, 0x5678
	movi.hi.z r15, 0x9abc
	movi.lo   r15, 0xdef0
	xor	r18, r14, r15			/* 0x88888888 */
	add	r19, r14, r15			/* 0xacf13568 */
	ext	r20, r19, 8, 8, 0		/* 0x00000035 */
	ins	r18, r20, 8, 0, 16		/* 0x88358888 */
	ffs	r21, r18			/* 0x00000003 */
	add	r12, r18, r21			/* 0x8835888b */
	st.w	r12, [SELFTEST_SLOT]
	movi.hi.z r23, 0x8835
	movi.lo   r23, 0x888b
	.nop	2
	ld.w	r22, [SELFTEST_SLOT]
	.nop	2
	cmp	r22, r23
	bne.0	st_fail
	st.w	r22, [MB_STAT0]
	movi.hi.z r24, 0x5041			/* "PASS" */
	movi.lo   r24, 0x5353
	st.w	r24, [MB_MAGIC]
	ld.w	r8, [MB_DONE_SEQ]
	nop
	addi	r8, r8, 1
	st.w	r8, [MB_DONE_SEQ]
	ctx_sleep 0x0080, 7
	.nop	2

st_fail:
	st.w	r22, [MB_STAT0]
	movi.hi.z r24, 0x4641			/* "FAIL" */
	movi.lo   r24, 0x494c
	st.w	r24, [MB_MAGIC]
	ld.w	r8, [MB_FAULTS]
	ld.w	r9, [MB_DONE_SEQ]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_FAULTS]
	st.w	r9, [MB_DONE_SEQ]
	ctx_sleep 0x0080, 7
	.nop	2
