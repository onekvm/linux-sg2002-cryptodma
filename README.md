# linux-sg2002-cryptodma

English | [简体中文](README.zh-CN.md)

Linux kernel modules providing optimized SG2002 GHASH and OneKVM AES-GCM
offload support.

Sources are split by kernel series under `5.10/`, `5.15/`, and `6.18/`.
Linux 5.15 is not a symlink of 5.10: 5.10 still uses the public cipher API
and `<asm/unaligned.h>`, batches CTR through `cvitek_spacc_aes_ctr_encrypt_sg`,
and can register a fallback SPACC platform device. 5.15 uses
`crypto/internal/cipher.h` and `MODULE_IMPORT_NS(CRYPTO_INTERNAL)` (identifier
form), and may batch keystream through `cvitek_spacc_aes_ecb_encrypt`. 6.18
moves unaligned helpers to `<linux/unaligned.h>`, uses `noop_llseek`, imports
the namespace as a string, and batches CTR like 5.10.

AES-GCM is registered by these offload modules, not by `cvitek-spacc`. The
userspace ioctl ABI (`/dev/onekvm-crypto-offload`) is the same across trees.
When the C906L GHASH shared memory at `0x8FFE0000` is ready, batch tags can
be computed there, with Linux GHASH as fallback.

## Payload alignment on 6.18

Single-request GCM stages the payload at `ALIGN(aad_len, AES_BLOCK_SIZE)`
within the input buffer. Keep the authenticated AAD length unchanged: the gap
is internal staging, not protocol padding. Common 12/20-byte RTP headers must
not leave the payload unaligned for the SPACC SG copy and GHASH paths. The
existing extra AES block covers the alignment gap, and clearing includes it.
Batch staging already aligns each payload independently of its AAD length.

## 6.18 AES-CM transmit batches

`0xb7/0x07` completes CTR and HMAC-SHA1 in per-session kernel staging,
authenticating the RTP header, ciphertext and big-endian ROC before one copy of
the complete packet and tag to userspace. Ciphertext is not read back from the
user destination. CTR staging stays AES-block aligned and SPACC retains distinct
coherent DMA input/output buffers. Errors still report the completed prefix;
callers may transmit output only after the entire batch succeeds.

## Concurrent H.265 on 6.18

On SG2002, in-place CryptoDMA reads/writes can hard-lock the machine during
continuous H.265 encoding. Lower request rates, coherent memory alone and PIO
command publication do not eliminate the fault. The kernel CTR API uses distinct
coherent input/output buffers, retaining caller-visible in-place semantics; the
physical-address entry point also uses this staging path. SHA-1 shares the
engine lock, and both HMAC-SHA1 digests execute through CryptoDMA.

`cvitek_spacc_concurrent_h265_ready()` accepts only the validated, immutable
profile: coherent buffers, read burst 16, write burst 6 and 1 microsecond polling.
The offload module additionally requires `ctr_chain=0` and `rtos_ghash=0` before
advertising `ONEKVM_CRYPTO_CAP_H265_SAFE`. GCM then uses hardware CTR with Linux
GHASH. Algorithm support alone does not establish concurrency safety. Extensions
use Core's shared-memory crypto service, which checks this capability.

Buffer isolation passed same-boot positive/negative controls and a negative
control matching its additional clearing work. These isolate the in-place DMA
path; the chip's internal bus deadlock state has not been directly observed.

## Build

The build produces:

- `onekvm_sg2002_ghash_opt.ko`
- `onekvm_crypto_offload.ko`

```sh
make -C /path/to/linux \
    M="$PWD/5.10" \
    ARCH=riscv \
    CROSS_COMPILE=riscv64-linux-gnu- \
    modules

make -C /path/to/linux \
    M="$PWD/5.15" \
    ARCH=riscv \
    CROSS_COMPILE=riscv64-linux-gnu- \
    modules

make -C /path/to/linux \
    M="$PWD/6.18" \
    ARCH=riscv \
    CROSS_COMPILE=riscv64-linux-gnu- \
    modules
```

The target kernel must provide `cvitek_spacc_kernel_api_ready` and
`cvitek_spacc_aes_ctr_encrypt_sg`. 5.15 also uses
`cvitek_spacc_aes_ecb_encrypt` for batched keystream generation.

## License

GPL-2.0-only. See the SPDX identifiers in the source files under `5.10/`,
`5.15/`, or `6.18/`.
