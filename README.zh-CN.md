# linux-sg2002-cryptodma

[English](README.md) | 简体中文

为 SG2002 提供低开销 GHASH，以及 OneKVM AES-GCM 用户态 TX offload 的树外
内核模块。

源码按内核系列放在 `5.10/`、`5.15/` 和 `6.18/`。5.15 **不能**软链到 5.10：
5.10 仍用公开的 cipher API 和 `<asm/unaligned.h>`，batch 走
`cvitek_spacc_aes_ctr_encrypt_sg`，并在 SPACC 未就绪时注册 platform 设备；
5.15 需要 `crypto/internal/cipher.h` 以及标识符形式的
`MODULE_IMPORT_NS(CRYPTO_INTERNAL)`，batch keystream 可以走
`cvitek_spacc_aes_ecb_encrypt`；6.18 改用 `<linux/unaligned.h>`、
`noop_llseek`、字符串形式的 namespace import，batch 与 5.10 一样走 CTR。

AES-GCM 由本仓库的 offload 模块注册，不放进 `cvitek-spacc`。
`/dev/onekvm-crypto-offload` 的 ioctl ABI 在三棵树上保持一致。C906L GHASH
共享内存（`0x8FFE0000`）就绪时，batch tag 可以交给 C906L，否则回退到 Linux
GHASH。

## 6.18 与 H.265 并发

SG2002 在持续 H.265 编码时，CryptoDMA 的原地读写路径可造成整机硬锁。
降低请求频率、使用 coherent 内存或改为 PIO 发布命令均不足以消除故障。
内核 CTR 接口使用独立的 coherent 输入、输出缓冲；调用方仍可原地操作，
物理地址入口也必须经过该 staging 路径。SHA-1 保持在同一引擎锁下执行，
HMAC-SHA1 的内外摘要都使用 CryptoDMA。

`cvitek_spacc_concurrent_h265_ready()` 仅接受已验证且加载后不可修改的配置：
coherent 缓冲、read burst 16、write burst 6、轮询间隔 1 µs。offload 模块
还要求 `ctr_chain=0`、`rtos_ghash=0` 才上报 `ONEKVM_CRYPTO_CAP_H265_SAFE`。
GCM 在此配置下使用硬件 CTR 与 Linux GHASH。其他配置不因支持算法就自动获得
并发能力；扩展由 Core 的共享内存 crypto 服务检查该能力，不直接访问设备。

地址隔离已通过同次启动的正反对照，以及匹配额外清零开销的反向对照；
这些结果定位到原地 DMA 路径，尚未直接观测芯片内部的总线锁死状态。

## 编译

产物：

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

目标内核必须导出 `cvitek_spacc_kernel_api_ready` 和
`cvitek_spacc_aes_ctr_encrypt_sg`。5.15 的 batch keystream 还使用
`cvitek_spacc_aes_ecb_encrypt`。

## 许可证

GPL-2.0-only，详见 `5.10/`、`5.15/` 或 `6.18/` 源文件中的 SPDX 标识。
