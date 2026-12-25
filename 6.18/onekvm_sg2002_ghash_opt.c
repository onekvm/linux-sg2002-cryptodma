// SPDX-License-Identifier: GPL-2.0-only
/*
 * SG2002 GHASH. For each 64-bit input word, use nine 6-bit rows and
 * two 5-bit rows. Split the first eight rows of both words (16 KiB)
 * from the final three (4 KiB) to avoid rounding 20 KiB up to 32 KiB.
 */

#include <crypto/algapi.h>
#include <crypto/gf128mul.h>
#include <crypto/ghash.h>
#include <crypto/internal/hash.h>
#include <linux/crypto.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/unaligned.h>

struct sg2002_ghash_row {
	__be64 a[64];
	__be64 b[64];
};

struct sg2002_ghash_main {
	struct sg2002_ghash_row rows[2][8];
};

struct sg2002_ghash_tail_rows {
	struct sg2002_ghash_row wide;
	struct {
		__be64 a[32];
		__be64 b[32];
	} narrow[2];
};

struct sg2002_ghash_tail {
	struct sg2002_ghash_tail_rows rows[2];
};

struct sg2002_ghash_ctx {
	struct sg2002_ghash_main *main;
	struct sg2002_ghash_tail *tail;
};

struct sg2002_ghash_desc_ctx {
	u8 buffer[GHASH_BLOCK_SIZE];
	unsigned int bytes;
};

static int sg2002_ghash_init_tfm(struct crypto_shash *tfm)
{
	struct sg2002_ghash_ctx *ctx = crypto_shash_ctx(tfm);

	ctx->main = kvzalloc(sizeof(*ctx->main), GFP_KERNEL);
	if (!ctx->main)
		return -ENOMEM;
	ctx->tail = kzalloc(sizeof(*ctx->tail), GFP_KERNEL);
	if (!ctx->tail) {
		kvfree(ctx->main);
		return -ENOMEM;
	}
	return 0;
}

static void sg2002_ghash_exit_tfm(struct crypto_shash *tfm)
{
	struct sg2002_ghash_ctx *ctx = crypto_shash_ctx(tfm);

	kvfree_sensitive(ctx->main, sizeof(*ctx->main));
	kfree_sensitive(ctx->tail);
}

/* A cloned transform can be rekeyed or freed independently. */
static int sg2002_ghash_clone_tfm(struct crypto_shash *dst,
				  struct crypto_shash *src)
{
	const struct sg2002_ghash_ctx *old = crypto_shash_ctx(src);
	struct sg2002_ghash_ctx *ctx = crypto_shash_ctx(dst);

	ctx->main = kmemdup(old->main, sizeof(*ctx->main), GFP_ATOMIC);
	if (!ctx->main)
		return -ENOMEM;
	ctx->tail = kmemdup(old->tail, sizeof(*ctx->tail), GFP_ATOMIC);
	if (!ctx->tail) {
		kfree_sensitive(ctx->main);
		return -ENOMEM;
	}
	return 0;
}

/* Same bit order as gf128mul_init_4k_lle(). Advance power once
 * for each bit, overwriting all entries even on a TLS key update.
 */
static void sg2002_ghash_set_row(__be64 *a, __be64 *b, unsigned int count,
				 be128 *power)
{
	unsigned int j, k;

	a[0] = 0;
	b[0] = 0;
	for (j = count / 2; j; j >>= 1) {
		a[j] = power->a;
		b[j] = power->b;
		gf128mul_x_lle(power, power);
	}
	for (j = 2; j < count; j <<= 1) {
		for (k = 1; k < j; k++) {
			a[j + k] = a[j] ^ a[k];
			b[j + k] = b[j] ^ b[k];
		}
	}
}

static int sg2002_ghash_setkey(struct crypto_shash *tfm, const u8 *key,
			       unsigned int keylen)
{
	struct sg2002_ghash_ctx *ctx = crypto_shash_ctx(tfm);
	unsigned int side, i;
	be128 power;

	if (keylen != GHASH_BLOCK_SIZE)
		return -EINVAL;
	memcpy(&power, key, sizeof(power));
	for (side = 0; side < 2; side++) {
		struct sg2002_ghash_row *row = ctx->main->rows[side];
		struct sg2002_ghash_tail_rows *tail = &ctx->tail->rows[side];

		for (i = 0; i < ARRAY_SIZE(ctx->main->rows[side]); i++)
			sg2002_ghash_set_row(row[i].a, row[i].b, ARRAY_SIZE(row[i].a), &power);
		sg2002_ghash_set_row(tail->wide.a, tail->wide.b,
				     ARRAY_SIZE(tail->wide.a), &power);
		for (i = 0; i < ARRAY_SIZE(tail->narrow); i++)
			sg2002_ghash_set_row(tail->narrow[i].a, tail->narrow[i].b,
					     ARRAY_SIZE(tail->narrow[i].a), &power);
	}
	memzero_explicit(&power, sizeof(power));
	return 0;
}

/* Also handles buffered data spanning scatterlist entries. */
static void sg2002_ghash_multiply(u8 *value, const struct sg2002_ghash_ctx *ctx)
{
	be128 result = {};
	unsigned int side, i, pos;

	for (side = 0; side < 2; side++) {
		const struct sg2002_ghash_row *row = ctx->main->rows[side];
		const struct sg2002_ghash_tail_rows *tail = &ctx->tail->rows[side];
		u64 word = get_unaligned_be64(value + 8 * side);

		for (i = 0; i < ARRAY_SIZE(ctx->main->rows[side]); i++) {
			pos = (word >> (58 - 6 * i)) & 63;
			result.a ^= row[i].a[pos];
			result.b ^= row[i].b[pos];
		}
		pos = (word >> 10) & 63;
		result.a ^= tail->wide.a[pos];
		result.b ^= tail->wide.b[pos];
		for (i = 0; i < ARRAY_SIZE(tail->narrow); i++) {
			pos = (word >> (5 - 5 * i)) & 31;
			result.a ^= tail->narrow[i].a[pos];
			result.b ^= tail->narrow[i].b[pos];
		}
	}
	memcpy(value, &result, sizeof(result));
}

static int sg2002_ghash_init(struct shash_desc *desc)
{
	struct sg2002_ghash_desc_ctx *dctx = shash_desc_ctx(desc);

	memset(dctx, 0, sizeof(*dctx));
	return 0;
}

#if defined(CONFIG_RISCV) && defined(CONFIG_64BIT) && defined(CONFIG_ARCH_SOPHGO) && \
	!defined(CONFIG_CPU_BIG_ENDIAN)
#define SG2002_C906_GHASH
static bool sg2002_c906 __ro_after_init;

/*
 * Use the midpoint of each group of rows to fit signed 12-bit load
 * offsets. Keep four independent addresses in flight on the C906.
 * The second load for each address can overwrite its base register.
 */
#define SG2002_EXTRACT(reg, word, bit, width) \
	"th.extu " #reg ", %[" #word "], (" #bit " + " #width " - 1), (" #bit ")\n\t"

#define SG2002_LOOKUP4(word, base, bit) \
	SG2002_EXTRACT(t0, word, bit, 6) \
	SG2002_EXTRACT(t1, word, bit - 6, 6) \
	SG2002_EXTRACT(t2, word, bit - 12, 6) \
	SG2002_EXTRACT(t3, word, bit - 18, 6) \
	"th.addsl t0, %[" #base "], t0, 3\n\t" \
	"th.addsl t1, %[" #base "], t1, 3\n\t" \
	"th.addsl t2, %[" #base "], t2, 3\n\t" \
	"th.addsl t3, %[" #base "], t3, 3\n\t" \
	"ld t4, -2048(t0)\n\t" \
	"ld t5, -1024(t1)\n\t" \
	"ld t6, 0(t2)\n\t" \
	"ld a2, 1024(t3)\n\t" \
	"ld t0, -1536(t0)\n\t" \
	"xor %[a], %[a], t4\n\t" \
	"ld t1, -512(t1)\n\t" \
	"xor %[a], %[a], t5\n\t" \
	"ld t2, 512(t2)\n\t" \
	"xor %[a], %[a], t6\n\t" \
	"ld t3, 1536(t3)\n\t" \
	"xor %[a], %[a], a2\n\t" \
	"xor %[b], %[b], t0\n\t" \
	"xor %[b], %[b], t1\n\t" \
	"xor %[b], %[b], t2\n\t" \
	"xor %[b], %[b], t3\n\t"

/* The final 16 bits index one 1024-byte row and two 512-byte rows. */
#define SG2002_GHASH_TAIL(word, start) \
	SG2002_EXTRACT(t0, word, 10, 6) \
	SG2002_EXTRACT(t1, word, 5, 5) \
	SG2002_EXTRACT(t2, word, 0, 5) \
	"th.addsl t0, %[tail], t0, 3\n\t" \
	"th.addsl t1, %[tail], t1, 3\n\t" \
	"th.addsl t2, %[tail], t2, 3\n\t" \
	"ld t4, (" #start ")(t0)\n\t" \
	"ld t5, (" #start " + 1024)(t1)\n\t" \
	"ld t6, (" #start " + 1536)(t2)\n\t" \
	"ld t0, (" #start " + 512)(t0)\n\t" \
	"xor %[a], %[a], t4\n\t" \
	"ld t1, (" #start " + 1280)(t1)\n\t" \
	"xor %[a], %[a], t5\n\t" \
	"ld t2, (" #start " + 1792)(t2)\n\t" \
	"xor %[a], %[a], t6\n\t" \
	"xor %[b], %[b], t0\n\t" \
	"xor %[b], %[b], t1\n\t" \
	"xor %[b], %[b], t2\n\t"

static void sg2002_c906_blocks(u8 *dst, const u8 *src, unsigned int len,
				const struct sg2002_ghash_ctx *ctx)
{
	u64 a = get_unaligned((const u64 *)dst);
	u64 b = get_unaligned((const u64 *)(dst + 8));

	static_assert(sizeof(*ctx->main) == 16384);
	static_assert(sizeof(ctx->main->rows[0][0]) == 1024);
	static_assert(sizeof(*ctx->tail) == 4096);
	static_assert(offsetof(struct sg2002_ghash_tail_rows, narrow) == 1024);
	static_assert(sizeof(ctx->tail->rows[0].narrow[0]) == 512);
	do {
		u64 x, y;

		if (IS_ALIGNED((unsigned long)src, sizeof(u64))) {
			x = a ^ *(const u64 *)src;
			y = b ^ *(const u64 *)(src + 8);
		} else {
			x = a ^ get_unaligned((const u64 *)src);
			y = b ^ get_unaligned((const u64 *)(src + 8));
		}
		asm(".option push\n\t"
		    ".option arch, +xtheadbb, +xtheadba\n\t"
		    "th.rev %[x], %[x]\n\t"
		    "th.rev %[y], %[y]\n\t"
		    "li %[a], 0\n\t"
		    "li %[b], 0\n\t"
		    SG2002_LOOKUP4(x, w0, 58)
		    SG2002_LOOKUP4(x, n0, 34)
		    SG2002_GHASH_TAIL(x, -2048)
		    SG2002_LOOKUP4(y, w1, 58)
		    SG2002_LOOKUP4(y, n1, 34)
		    SG2002_GHASH_TAIL(y, 0)
		    ".option pop\n\t"
		    : [a] "=&r" (a), [b] "=&r" (b), [x] "+&r" (x), [y] "+&r" (y)
		    : [w0] "r" (&ctx->main->rows[0][2]),
		      [n0] "r" (&ctx->main->rows[0][6]),
		      [w1] "r" (&ctx->main->rows[1][2]),
		      [n1] "r" (&ctx->main->rows[1][6]),
		      [tail] "r" (&ctx->tail->rows[1]),
		      "m" (*ctx->main), "m" (*ctx->tail)
		    : "t0", "t1", "t2", "t3", "t4", "t5", "t6", "a2");
		src += GHASH_BLOCK_SIZE;
		len -= GHASH_BLOCK_SIZE;
	} while (len);

	put_unaligned(a, (u64 *)dst);
	put_unaligned(b, (u64 *)(dst + 8));
}
#undef SG2002_GHASH_TAIL
#undef SG2002_LOOKUP4
#undef SG2002_EXTRACT
#endif

static void sg2002_ghash_blocks(u8 *dst, const u8 *src, unsigned int len,
				const struct sg2002_ghash_ctx *ctx)
{
#ifdef SG2002_C906_GHASH
	if (sg2002_c906) {
		sg2002_c906_blocks(dst, src, len, ctx);
		return;
	}
#endif
	while (len) {
		crypto_xor(dst, src, GHASH_BLOCK_SIZE);
		sg2002_ghash_multiply(dst, ctx);
		src += GHASH_BLOCK_SIZE;
		len -= GHASH_BLOCK_SIZE;
	}
}

static void sg2002_ghash_buffered(u8 *buffer,
				  const struct sg2002_ghash_ctx *ctx)
{
	/* This block was already XORed into the accumulator in fragments. */
	static const u8 zero[GHASH_BLOCK_SIZE] __aligned(8);

	sg2002_ghash_blocks(buffer, zero, sizeof(zero), ctx);
}

static int sg2002_ghash_update(struct shash_desc *desc, const u8 *src,
			       unsigned int srclen)
{
	struct sg2002_ghash_desc_ctx *dctx = shash_desc_ctx(desc);
	const struct sg2002_ghash_ctx *ctx = crypto_shash_ctx(desc->tfm);
	u8 *dst = dctx->buffer;

	if (dctx->bytes) {
		unsigned int count = min(srclen, dctx->bytes);
		u8 *position = dst + (GHASH_BLOCK_SIZE - dctx->bytes);

		dctx->bytes -= count;
		srclen -= count;
		while (count--)
			*position++ ^= *src++;
		if (!dctx->bytes)
			sg2002_ghash_buffered(dst, ctx);
	}

	if (srclen >= GHASH_BLOCK_SIZE) {
		unsigned int len = round_down(srclen, GHASH_BLOCK_SIZE);

		sg2002_ghash_blocks(dst, src, len, ctx);
		src += len;
		srclen -= len;
	}

	if (srclen) {
		dctx->bytes = GHASH_BLOCK_SIZE - srclen;
		while (srclen--)
			*dst++ ^= *src++;
	}
	return 0;
}

static int sg2002_ghash_final(struct shash_desc *desc, u8 *output)
{
	struct sg2002_ghash_desc_ctx *dctx = shash_desc_ctx(desc);
	const struct sg2002_ghash_ctx *ctx = crypto_shash_ctx(desc->tfm);

	if (dctx->bytes)
		sg2002_ghash_buffered(dctx->buffer, ctx);
	dctx->bytes = 0;
	memcpy(output, dctx->buffer, GHASH_BLOCK_SIZE);
	return 0;
}

static struct shash_alg sg2002_ghash_alg = {
	.digestsize = GHASH_DIGEST_SIZE,
	.init = sg2002_ghash_init,
	.update = sg2002_ghash_update,
	.final = sg2002_ghash_final,
	.setkey = sg2002_ghash_setkey,
	.descsize = sizeof(struct sg2002_ghash_desc_ctx),
	.init_tfm = sg2002_ghash_init_tfm,
	.exit_tfm = sg2002_ghash_exit_tfm,
	.clone_tfm = sg2002_ghash_clone_tfm,
	.base = {
		.cra_name = "ghash",
		.cra_driver_name = "ghash-sg2002-cryptodma",
		.cra_priority = 300,
		.cra_blocksize = GHASH_BLOCK_SIZE,
		.cra_ctxsize = sizeof(struct sg2002_ghash_ctx),
		.cra_module = THIS_MODULE,
	},
};

static int __init sg2002_ghash_module_init(void)
{
#ifdef SG2002_C906_GHASH
	struct device_node *cpu = of_get_cpu_node(0, NULL);

	sg2002_c906 = cpu && of_device_is_compatible(cpu, "thead,c906");
	of_node_put(cpu);
#endif
	return crypto_register_shash(&sg2002_ghash_alg);
}

static void __exit sg2002_ghash_module_exit(void)
{
	crypto_unregister_shash(&sg2002_ghash_alg);
}

module_init(sg2002_ghash_module_init);
module_exit(sg2002_ghash_module_exit);

MODULE_DESCRIPTION("SG2002 RV64 20 KiB positional GHASH");
MODULE_AUTHOR("OneKVM");
MODULE_LICENSE("GPL");
