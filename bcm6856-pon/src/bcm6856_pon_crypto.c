/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * bcm6856_pon_crypto.c - Pure-source C11 cryptographic & framing primitives.
 *
 * Implements ITU-T I.363.5 AAL5 CRC-32, FIPS 197 AES-128 ECB, RFC 4493
 * AES-128-CMAC, FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA-256, and RFC 1321 MD5
 * with zero external crypto library dependencies.
 */

#define _GNU_SOURCE
#include "bcm6856_pon_crypto.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* ==================== ITU-T I.363.5 / G.988 AAL5 CRC-32 ==================== */

uint32_t pon_aal5_crc32(const uint8_t *buf, size_t len)
{
	uint32_t crc = 0xFFFFFFFFu;
	size_t i;

	for (i = 0; i < len; i++) {
		int bit;
		crc ^= ((uint32_t)buf[i] << 24);
		for (bit = 0; bit < 8; bit++) {
			if (crc & 0x80000000u)
				crc = (crc << 1) ^ 0x04C11DB7u;
			else
				crc <<= 1;
		}
	}
	return ~crc;
}

/* ==================== FIPS 197 AES-128 Forward Cipher ==================== */

static const uint8_t aes_sbox[256] = {
	0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
	0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
	0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
	0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
	0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc,
	0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
	0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a,
	0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
	0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
	0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
	0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b,
	0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
	0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85,
	0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
	0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
	0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
	0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17,
	0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
	0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88,
	0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
	0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
	0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
	0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9,
	0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
	0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6,
	0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
	0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
	0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
	0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94,
	0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
	0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68,
	0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
};

static const uint8_t aes_rcon[10] = {
	0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
};

static inline uint8_t aes_xtime(uint8_t x)
{
	return (uint8_t)((x << 1) ^ ((x & 0x80u) ? 0x1bu : 0x00u));
}

static void aes128_expand_key(const uint8_t key[16], uint8_t rk[176])
{
	size_t i;

	memcpy(rk, key, 16);
	for (i = 16; i < 176; i += 4) {
		uint8_t t[4];
		memcpy(t, &rk[i - 4], 4);
		if ((i & 15u) == 0) {
			uint8_t tmp = t[0];
			t[0] = (uint8_t)(aes_sbox[t[1]] ^ aes_rcon[(i / 16u) - 1u]);
			t[1] = aes_sbox[t[2]];
			t[2] = aes_sbox[t[3]];
			t[3] = aes_sbox[tmp];
		}
		rk[i + 0] = (uint8_t)(rk[i - 16] ^ t[0]);
		rk[i + 1] = (uint8_t)(rk[i - 15] ^ t[1]);
		rk[i + 2] = (uint8_t)(rk[i - 14] ^ t[2]);
		rk[i + 3] = (uint8_t)(rk[i - 13] ^ t[3]);
	}
}

static void aes128_encrypt_rk(const uint8_t rk[176], const uint8_t in[16],
			      uint8_t out[16])
{
	uint8_t s[16];
	int r, i;

	for (i = 0; i < 16; i++)
		s[i] = (uint8_t)(in[i] ^ rk[i]);

	for (r = 1; r <= 10; r++) {
		uint8_t t[16];
		const uint8_t *k = &rk[r * 16];

		/* SubBytes + ShiftRows */
		t[0]  = aes_sbox[s[0]];  t[1]  = aes_sbox[s[5]];
		t[2]  = aes_sbox[s[10]]; t[3]  = aes_sbox[s[15]];
		t[4]  = aes_sbox[s[4]];  t[5]  = aes_sbox[s[9]];
		t[6]  = aes_sbox[s[14]]; t[7]  = aes_sbox[s[3]];
		t[8]  = aes_sbox[s[8]];  t[9]  = aes_sbox[s[13]];
		t[10] = aes_sbox[s[2]];  t[11] = aes_sbox[s[7]];
		t[12] = aes_sbox[s[12]]; t[13] = aes_sbox[s[1]];
		t[14] = aes_sbox[s[6]];  t[15] = aes_sbox[s[11]];

		if (r < 10) {
			/* MixColumns + AddRoundKey */
			for (i = 0; i < 16; i += 4) {
				uint8_t a = t[i + 0], b = t[i + 1];
				uint8_t c = t[i + 2], d = t[i + 3];
				uint8_t e = (uint8_t)(a ^ b ^ c ^ d);
				s[i + 0] = (uint8_t)(a ^ e ^ aes_xtime((uint8_t)(a ^ b)) ^ k[i + 0]);
				s[i + 1] = (uint8_t)(b ^ e ^ aes_xtime((uint8_t)(b ^ c)) ^ k[i + 1]);
				s[i + 2] = (uint8_t)(c ^ e ^ aes_xtime((uint8_t)(c ^ d)) ^ k[i + 2]);
				s[i + 3] = (uint8_t)(d ^ e ^ aes_xtime((uint8_t)(d ^ a)) ^ k[i + 3]);
			}
		} else {
			for (i = 0; i < 16; i++)
				s[i] = (uint8_t)(t[i] ^ k[i]);
		}
	}
	memcpy(out, s, 16);
}

void pon_aes128_encrypt_block(const uint8_t key[16], const uint8_t in[16],
			      uint8_t out[16])
{
	uint8_t rk[176];

	aes128_expand_key(key, rk);
	aes128_encrypt_rk(rk, in, out);
	memset(rk, 0, sizeof(rk));
}

void pon_aes128_ecb_encrypt(const uint8_t key[16], const uint8_t *in,
			    uint8_t *out, size_t len)
{
	uint8_t rk[176];
	size_t off;

	aes128_expand_key(key, rk);
	for (off = 0; off + 16 <= len; off += 16)
		aes128_encrypt_rk(rk, in + off, out + off);
	memset(rk, 0, sizeof(rk));
}

/* ==================== RFC 4493 AES-128-CMAC ==================== */

static void cmac_leftshift_1(const uint8_t in[16], uint8_t out[16])
{
	uint8_t carry = 0;
	int i;

	for (i = 15; i >= 0; i--) {
		uint8_t next_carry = (uint8_t)((in[i] & 0x80u) ? 1u : 0u);
		out[i] = (uint8_t)((in[i] << 1) | carry);
		carry = next_carry;
	}
}

void pon_aes128_cmac(const uint8_t key[16], const uint8_t *msg, size_t len,
		     uint8_t mac[16])
{
	uint8_t rk[176];
	uint8_t zero[16] = { 0 };
	uint8_t L[16], K1[16], K2[16];
	uint8_t X[16] = { 0 }, Y[16], M_last[16];
	size_t n_blocks, i, j;
	bool complete;

	aes128_expand_key(key, rk);
	aes128_encrypt_rk(rk, zero, L);

	cmac_leftshift_1(L, K1);
	if (L[0] & 0x80u)
		K1[15] ^= 0x87u;

	cmac_leftshift_1(K1, K2);
	if (K1[0] & 0x80u)
		K2[15] ^= 0x87u;

	n_blocks = (len + 15u) / 16u;
	if (n_blocks == 0) {
		n_blocks = 1;
		complete = false;
	} else {
		complete = ((len % 16u) == 0);
	}

	if (complete) {
		const uint8_t *last = msg + (n_blocks - 1u) * 16u;
		for (j = 0; j < 16; j++)
			M_last[j] = (uint8_t)(last[j] ^ K1[j]);
	} else {
		size_t rem = len % 16u;
		uint8_t padded[16] = { 0 };
		if (rem > 0 && msg)
			memcpy(padded, msg + (n_blocks - 1u) * 16u, rem);
		padded[rem] = 0x80u;
		for (j = 0; j < 16; j++)
			M_last[j] = (uint8_t)(padded[j] ^ K2[j]);
	}

	for (i = 0; i + 1u < n_blocks; i++) {
		const uint8_t *blk = msg + i * 16u;
		for (j = 0; j < 16; j++)
			Y[j] = (uint8_t)(X[j] ^ blk[j]);
		aes128_encrypt_rk(rk, Y, X);
	}

	for (j = 0; j < 16; j++)
		Y[j] = (uint8_t)(X[j] ^ M_last[j]);
	aes128_encrypt_rk(rk, Y, mac);

	memset(rk, 0, sizeof(rk));
	memset(L, 0, sizeof(L));
	memset(K1, 0, sizeof(K1));
	memset(K2, 0, sizeof(K2));
}

/* ==================== FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA-256 ==================== */

static const uint32_t sha256_k[64] = {
	0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
	0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
	0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
	0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
	0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
	0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
	0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
	0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
	0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
	0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
	0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
	0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
	0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
	0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
	0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
	0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t rotr32(uint32_t x, unsigned int n)
{
	return (x >> n) | (x << (32u - n));
}

struct sha256_ctx {
	uint32_t state[8];
	uint64_t bitlen;
	uint8_t buf[64];
	size_t buflen;
};

static void sha256_init(struct sha256_ctx *ctx)
{
	ctx->state[0] = 0x6a09e667u;
	ctx->state[1] = 0xbb67ae85u;
	ctx->state[2] = 0x3c6ef372u;
	ctx->state[3] = 0xa54ff53au;
	ctx->state[4] = 0x510e527fu;
	ctx->state[5] = 0x9b05688cu;
	ctx->state[6] = 0x1f83d9abu;
	ctx->state[7] = 0x5be0cd19u;
	ctx->bitlen = 0;
	ctx->buflen = 0;
}

static void sha256_compress(struct sha256_ctx *ctx, const uint8_t blk[64])
{
	uint32_t w[64];
	uint32_t a, b, c, d, e, f, g, h;
	int i;

	for (i = 0; i < 16; i++)
		w[i] = pon_get_be32(&blk[i * 4]);
	for (i = 16; i < 64; i++) {
		uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
		uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}

	a = ctx->state[0]; b = ctx->state[1]; c = ctx->state[2]; d = ctx->state[3];
	e = ctx->state[4]; f = ctx->state[5]; g = ctx->state[6]; h = ctx->state[7];

	for (i = 0; i < 64; i++) {
		uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
		uint32_t ch = (e & f) ^ ((~e) & g);
		uint32_t temp1 = h + S1 + ch + sha256_k[i] + w[i];
		uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
		uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
		uint32_t temp2 = S0 + maj;

		h = g; g = f; f = e; e = d + temp1;
		d = c; c = b; b = a; a = temp1 + temp2;
	}

	ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
	ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_update(struct sha256_ctx *ctx, const uint8_t *data, size_t len)
{
	size_t i = 0;

	if (!data || len == 0)
		return;
	ctx->bitlen += (uint64_t)len * 8ULL;

	if (ctx->buflen > 0) {
		size_t take = 64u - ctx->buflen;
		if (take > len)
			take = len;
		memcpy(ctx->buf + ctx->buflen, data, take);
		ctx->buflen += take;
		i += take;
		if (ctx->buflen == 64u) {
			sha256_compress(ctx, ctx->buf);
			ctx->buflen = 0;
		}
	}

	while (i + 64u <= len) {
		sha256_compress(ctx, data + i);
		i += 64u;
	}
	if (i < len) {
		ctx->buflen = len - i;
		memcpy(ctx->buf, data + i, ctx->buflen);
	}
}

static void sha256_final(struct sha256_ctx *ctx, uint8_t out[32])
{
	int i;

	ctx->buf[ctx->buflen++] = 0x80u;
	if (ctx->buflen > 56u) {
		memset(ctx->buf + ctx->buflen, 0, 64u - ctx->buflen);
		sha256_compress(ctx, ctx->buf);
		ctx->buflen = 0;
	}
	memset(ctx->buf + ctx->buflen, 0, 56u - ctx->buflen);
	for (i = 0; i < 8; i++)
		ctx->buf[56 + i] = (uint8_t)(ctx->bitlen >> (56 - i * 8));
	sha256_compress(ctx, ctx->buf);

	for (i = 0; i < 8; i++)
		pon_put_be32(&out[i * 4], ctx->state[i]);
	memset(ctx, 0, sizeof(*ctx));
}

void pon_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
	struct sha256_ctx ctx;

	sha256_init(&ctx);
	sha256_update(&ctx, data, len);
	sha256_final(&ctx, out);
}

void pon_hmac_sha256(const uint8_t *key, size_t key_len,
		     const uint8_t *data, size_t data_len, uint8_t out[32])
{
	uint8_t kblk[64] = { 0 };
	uint8_t ipad[64], opad[64], inner[32];
	struct sha256_ctx ctx;
	size_t i;

	if (key_len > 64u) {
		pon_sha256(key, key_len, kblk);
	} else if (key && key_len > 0) {
		memcpy(kblk, key, key_len);
	}

	for (i = 0; i < 64u; i++) {
		ipad[i] = (uint8_t)(kblk[i] ^ 0x36u);
		opad[i] = (uint8_t)(kblk[i] ^ 0x5cu);
	}

	sha256_init(&ctx);
	sha256_update(&ctx, ipad, 64u);
	sha256_update(&ctx, data, data_len);
	sha256_final(&ctx, inner);

	sha256_init(&ctx);
	sha256_update(&ctx, opad, 64u);
	sha256_update(&ctx, inner, 32u);
	sha256_final(&ctx, out);

	memset(kblk, 0, sizeof(kblk));
	memset(ipad, 0, sizeof(ipad));
	memset(opad, 0, sizeof(opad));
	memset(inner, 0, sizeof(inner));
}

/* ==================== RFC 1321 MD5 (for Huawei 0xE7) ==================== */

static const uint32_t md5_k[64] = {
	0xd76aa478u, 0xe8c7b756u, 0x242070dbu, 0xc1bdceeeu,
	0xf57c0fafu, 0x4787c62au, 0xa8304613u, 0xfd469501u,
	0x698098d8u, 0x8b44f7afu, 0xffff5bb1u, 0x895cd7beu,
	0x6b901122u, 0xfd987193u, 0xa679438eu, 0x49b40821u,
	0xf61e2562u, 0xc040b340u, 0x265e5a51u, 0xe9b6c7aau,
	0xd62f105du, 0x02441453u, 0xd8a1e681u, 0xe7d3fbc8u,
	0x21e1cde6u, 0xc33707d6u, 0xf4d50d87u, 0x455a14edu,
	0xa9e3e905u, 0xfcefa3f8u, 0x676f02d9u, 0x8d2a4c8au,
	0xfffa3942u, 0x8771f681u, 0x6d9d6122u, 0xfde5380cu,
	0xa4beea44u, 0x4bdecfa9u, 0xf6bb4b60u, 0xbebfbc70u,
	0x289b7ec6u, 0xeaa127fau, 0xd4ef3085u, 0x04881d05u,
	0xd9d4d039u, 0xe6db99e5u, 0x1fa27cf8u, 0xc4ac5665u,
	0xf4292244u, 0x432aff97u, 0xab9423a7u, 0xfc93a039u,
	0x655b59c3u, 0x8f0ccc92u, 0xffeff47du, 0x85845dd1u,
	0x6fa87e4fu, 0xfe2ce6e0u, 0xa3014314u, 0x4e0811a1u,
	0xf7537e82u, 0xbd3af235u, 0x2ad7d2bbu, 0xeb86d391u
};

static const uint8_t md5_s[64] = {
	7, 12, 17, 22,  7, 12, 17, 22,  7, 12, 17, 22,  7, 12, 17, 22,
	5,  9, 14, 20,  5,  9, 14, 20,  5,  9, 14, 20,  5,  9, 14, 20,
	4, 11, 16, 23,  4, 11, 16, 23,  4, 11, 16, 23,  4, 11, 16, 23,
	6, 10, 15, 21,  6, 10, 15, 21,  6, 10, 15, 21,  6, 10, 15, 21
};

static inline uint32_t rotl32(uint32_t x, unsigned int n)
{
	return (x << n) | (x >> (32u - n));
}

static inline uint32_t get_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void put_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xFFu);
	p[1] = (uint8_t)((v >> 8) & 0xFFu);
	p[2] = (uint8_t)((v >> 16) & 0xFFu);
	p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void md5_compress(uint32_t st[4], const uint8_t blk[64])
{
	uint32_t M[16];
	uint32_t A = st[0], B = st[1], C = st[2], D = st[3];
	unsigned int i;

	for (i = 0; i < 16; i++)
		M[i] = get_le32(&blk[i * 4]);

	for (i = 0; i < 64; i++) {
		uint32_t F, g;
		if (i < 16) {
			F = (B & C) | ((~B) & D);
			g = i;
		} else if (i < 32) {
			F = (D & B) | ((~D) & C);
			g = (5u * i + 1u) & 15u;
		} else if (i < 48) {
			F = B ^ C ^ D;
			g = (3u * i + 5u) & 15u;
		} else {
			F = C ^ (B | (~D));
			g = (7u * i) & 15u;
		}
		F += A + md5_k[i] + M[g];
		A = D;
		D = C;
		C = B;
		B = B + rotl32(F, md5_s[i]);
	}

	st[0] += A; st[1] += B; st[2] += C; st[3] += D;
}

void pon_md5(const uint8_t *data, size_t len, uint8_t out[16])
{
	uint32_t st[4] = { 0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u };
	uint8_t blk[64];
	uint64_t bitlen = (uint64_t)len * 8ULL;
	size_t off = 0, rem;

	while (off + 64u <= len) {
		md5_compress(st, data + off);
		off += 64u;
	}

	rem = len - off;
	memset(blk, 0, sizeof(blk));
	if (rem > 0 && data)
		memcpy(blk, data + off, rem);
	blk[rem++] = 0x80u;
	if (rem > 56u) {
		md5_compress(st, blk);
		memset(blk, 0, sizeof(blk));
	}
	put_le32(&blk[56], (uint32_t)(bitlen & 0xFFFFFFFFu));
	put_le32(&blk[60], (uint32_t)(bitlen >> 32));
	md5_compress(st, blk);

	put_le32(&out[0], st[0]);
	put_le32(&out[4], st[1]);
	put_le32(&out[8], st[2]);
	put_le32(&out[12], st[3]);
}

/* ==================== Utility Helpers ==================== */

bool pon_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len)
{
	uint8_t diff = 0;
	size_t i;

	for (i = 0; i < len; i++)
		diff |= (uint8_t)(a[i] ^ b[i]);
	return diff == 0;
}

int pon_hex_nibble(char c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

bool pon_decode_hex(const char *hex, uint8_t *out, size_t out_len)
{
	size_t i;

	if (!hex || !out || strlen(hex) != out_len * 2u)
		return false;
	for (i = 0; i < out_len; i++) {
		int hi = pon_hex_nibble(hex[i * 2u]);
		int lo = pon_hex_nibble(hex[i * 2u + 1u]);
		if (hi < 0 || lo < 0)
			return false;
		out[i] = (uint8_t)((hi << 4) | lo);
	}
	return true;
}

void pon_random_bytes(uint8_t *buf, size_t len)
{
	size_t got = 0;
	int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);

	if (fd >= 0) {
		while (got < len) {
			ssize_t n = read(fd, buf + got, len - got);
			if (n < 0) {
				if (errno == EINTR)
					continue;
				break;
			}
			if (n == 0)
				break;
			got += (size_t)n;
		}
		close(fd);
	}
	if (got < len) {
		struct timespec ts;
		uint64_t seed;
		static uint64_t ctr = 0;

		clock_gettime(CLOCK_MONOTONIC, &ts);
		seed = ((uint64_t)ts.tv_sec << 32) ^ (uint64_t)ts.tv_nsec ^
		       ((uint64_t)getpid() << 16) ^ (++ctr);
		while (got < len) {
			seed ^= seed >> 12;
			seed ^= seed << 25;
			seed ^= seed >> 27;
			buf[got++] = (uint8_t)((seed * 0x2545F4914F6CDD1DULL) >> 56);
		}
	}
}

/* ==================== RFC / FIPS / ITU Self-Test Vectors ==================== */

bool pon_crypto_selftest(struct pon_crypto_selftest_res *res)
{
	struct pon_crypto_selftest_res r = { 0 };

	/* 1. ITU-T I.363.5 / G.988 AAL5 CRC-32: "123456789" -> 0xFC891918 */
	{
		static const uint8_t msg[9] = "123456789";
		r.aal5_crc32 = (pon_aal5_crc32(msg, 9) == 0xFC891918u);
	}

	/* 2. FIPS 197 Appendix C.1 AES-128 ECB */
	{
		static const uint8_t key[16] = {
			0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
			0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
		};
		static const uint8_t pt[16] = {
			0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
			0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff
		};
		static const uint8_t exp_ct[16] = {
			0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
			0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a
		};
		uint8_t ct[16];
		pon_aes128_encrypt_block(key, pt, ct);
		r.aes128_ecb = (memcmp(ct, exp_ct, 16) == 0);
	}

	/* 3. RFC 4493 Appendix A AES-128-CMAC (all 4 test vectors: 0, 16, 40, 64B) */
	{
		static const uint8_t key[16] = {
			0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
			0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
		};
		static const uint8_t msg[64] = {
			0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
			0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
			0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c,
			0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
			0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11,
			0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef,
			0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17,
			0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10
		};
		static const uint8_t e0[16] = {
			0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28,
			0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75, 0x67, 0x46
		};
		static const uint8_t e16[16] = {
			0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44,
			0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a, 0x28, 0x7c
		};
		static const uint8_t e40[16] = {
			0xdf, 0xa6, 0x67, 0x47, 0xde, 0x9a, 0xe6, 0x30,
			0x30, 0xca, 0x32, 0x61, 0x14, 0x97, 0xc8, 0x27
		};
		static const uint8_t e64[16] = {
			0x51, 0xf0, 0xbe, 0xbf, 0x7e, 0x3b, 0x9d, 0x92,
			0xfc, 0x49, 0x74, 0x17, 0x79, 0x36, 0x3c, 0xfe
		};
		uint8_t t0[16], t16[16], t40[16], t64[16];
		pon_aes128_cmac(key, msg, 0, t0);
		pon_aes128_cmac(key, msg, 16, t16);
		pon_aes128_cmac(key, msg, 40, t40);
		pon_aes128_cmac(key, msg, 64, t64);
		r.aes128_cmac = (memcmp(t0, e0, 16) == 0 &&
				 memcmp(t16, e16, 16) == 0 &&
				 memcmp(t40, e40, 16) == 0 &&
				 memcmp(t64, e64, 16) == 0);
	}

	/* 4. FIPS 180-4 SHA-256 ("abc") */
	{
		static const uint8_t exp[32] = {
			0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
			0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
			0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
			0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
		};
		uint8_t d[32];
		pon_sha256((const uint8_t *)"abc", 3, d);
		r.sha256 = (memcmp(d, exp, 32) == 0);
	}

	/* 5. RFC 4231 HMAC-SHA-256 Test Cases 1 & 2 */
	{
		uint8_t k1[20];
		static const uint8_t e1[32] = {
			0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53,
			0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b, 0xf1, 0x2b,
			0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7,
			0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7
		};
		static const uint8_t e2[32] = {
			0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e,
			0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
			0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83,
			0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43
		};
		uint8_t out1[32], out2[32];
		memset(k1, 0x0bu, sizeof(k1));
		pon_hmac_sha256(k1, 20, (const uint8_t *)"Hi There", 8, out1);
		pon_hmac_sha256((const uint8_t *)"Jefe", 4,
				(const uint8_t *)"what do ya want for nothing?", 28, out2);
		r.hmac_sha256 = (memcmp(out1, e1, 32) == 0 &&
				 memcmp(out2, e2, 32) == 0);
	}

	/* 6. RFC 1321 MD5 ("", "abc") */
	{
		static const uint8_t e0[16] = {
			0xd4, 0x1d, 0x8c, 0xd9, 0x8f, 0x00, 0xb2, 0x04,
			0xe9, 0x80, 0x09, 0x98, 0xec, 0xf8, 0x42, 0x7e
		};
		static const uint8_t eabc[16] = {
			0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0,
			0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1, 0x7f, 0x72
		};
		uint8_t d0[16], dabc[16];
		pon_md5((const uint8_t *)"", 0, d0);
		pon_md5((const uint8_t *)"abc", 3, dabc);
		r.md5 = (memcmp(d0, e0, 16) == 0 && memcmp(dabc, eabc, 16) == 0);
	}

	r.passed = r.aal5_crc32 && r.aes128_ecb && r.aes128_cmac &&
		   r.sha256 && r.hmac_sha256 && r.md5;
	if (res)
		*res = r;
	return r.passed;
}
