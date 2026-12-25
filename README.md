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

## kTLS transmission on 6.18

When built against a kernel with `CONFIG_TLS` and `<crypto/cvitek-spacc.h>`,
the offload module registers `ctr(onekvm)` under the driver name
`ctr-sg2002-tls` when both conditions hold.

- SPACC passes the H.265 concurrency checks below and exports
  `cvitek_spacc_aes_ctr_encrypt_tls`.
- `ghash-sg2002-cryptodma` is registered, `ctr_chain=0` and `rtos_ghash=0`.

The matching OneKVM kernel prefers `gcm(onekvm)` only for AES-GCM TLS
transmission. The Linux GCM template handles authentication. SPACC encrypts
complete counter blocks. Ordinary `ctr(aes)` selection and the ioctl ABI stay
unchanged. Receive, handshake and SRTP processing use their own paths.
Open a new connection after loading the driver because existing connections
keep their algorithm instances.

The load-time `ktls_dma_min` threshold defaults to 65 CTR bytes, including
the 16-byte GCM tag mask block (at least five AES blocks in total).
Requests below the threshold, above 32 KiB or unable to sleep use
synchronous software CTR before any DMA submission.
Hardware errors propagate to the caller to avoid retrying a modified buffer.
Compare `ktls_dma_calls`, `ktls_sw_calls` and `ktls_errors` under
`/sys/class/misc/onekvm-crypto-offload/` before and after a transfer.
These count CTR requests to this provider, including calls during key setup.
The kernel's `TlsTxSw` only confirms use of the kTLS software record layer.

GHASH allocates a 16 KiB main table and a 4 KiB tail table per transform.
Nine 6-bit and two 5-bit indexes cover each 64-bit input word. Key setup
builds the rows directly. Clones have independent copies and release clears
both tables. On little-endian RV64 Sophgo kernels, a CPU compatible with
`thead,c906` uses XTheadBb and XTheadBa for interleaved lookups, including
blocks assembled across fragments and final partial blocks. Other CPUs use
C. Both paths use data-dependent table lookups. Deployments requiring a
constant-time implementation should use a different GHASH provider.

Exercise unaligned, fragmented and cross-page data, counter carry,
concurrent connections, independent key updates and both clone release
orders. Check decrypted bytes and authentication against an independent
implementation.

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
DMA input and output buffers. Errors still report the completed prefix.
Callers may transmit output only after the entire batch succeeds.

## Concurrent H.265 on 6.18

On SG2002, in-place CryptoDMA reads/writes can hard-lock the machine during
continuous H.265 encoding. Lower request rates, coherent memory alone and PIO
command publication do not eliminate the fault. The kernel CTR API uses distinct
DMA input and output buffers, retaining caller-visible in-place semantics. The
physical-address entry point also uses this staging path. SHA-1 shares the
engine lock, and both HMAC-SHA1 digests execute through CryptoDMA.

The kTLS-capable SPACC driver requires `coherent_buffers=1`,
`ctr_explicit_counters=1`, `read_burst=16`, `write_burst=6` and
`poll_interval_us=1` for `cvitek_spacc_concurrent_h265_ready()`.
With `cached_data=1`, the driver uses separate cached DMA allocations
and synchronizes CPU and device ownership under the engine lock.
Always submit complete counter blocks. Native CTR can lose the low IV word.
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
