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

## 6.18 kTLS 发送

针对开启 `CONFIG_TLS` 且提供 `<crypto/cvitek-spacc.h>` 的内核构建后，
offload 模块在下列条件同时满足时注册
`ctr(onekvm)`，驱动名为 `ctr-sg2002-tls`。

- SPACC 通过下文的 H.265 并发检查，并导出 `cvitek_spacc_aes_ctr_encrypt_tls`。
- `ghash-sg2002-cryptodma` 已注册，`ctr_chain=0` 且 `rtos_ghash=0`。

匹配的 OneKVM 内核仅对 AES-GCM 的 TLS 发送优先选用 `gcm(onekvm)`。
Linux GCM 模板负责认证，SPACC 加密完整的计数器块。此接口保持通用
`ctr(aes)` 的选择规则和既有 ioctl ABI。接收、握手和 SRTP 使用各自的路径。
已有连接保留自己的算法实例，加载驱动后需新建连接。

`ktls_dma_min` 是加载时设置的 CTR 字节下限，默认 65。长度包括 GCM 的
16 字节标签掩码块，从第 5 个 AES 块起使用 DMA。低于下限、超过 32 KiB
或不允许睡眠的请求在提交前交给同步软件 CTR。硬件错误向调用方返回，
避免重复处理已修改的缓冲区。
观察 `/sys/class/misc/onekvm-crypto-offload/` 下 `ktls_dma_calls`、
`ktls_sw_calls` 和 `ktls_errors` 的差值。它们计数的是该提供者的 CTR
请求，建钥也会产生调用。内核的 `TlsTxSw` 只说明启用了 kTLS 软件记录层。

GHASH 为每个变换实例分配 16 KiB 主表和 4 KiB 尾表。每个 64 位输入字用
九个 6 位索引和两个 5 位索引覆盖。设钥时直接构造各行，克隆时独立复制，
释放时清零。小端 RV64 Sophgo 内核在 CPU 兼容串为 `thead,c906` 时使用
XTheadBb 和 XTheadBa 交错查表，跨分段拼出的块和尾块复用同一路径。
其他 CPU 使用 C 实现。两条路径的查表地址都与数据有关。需要恒定时间实现的
部署应选用其他 GHASH 提供者。

验证须覆盖非对齐地址、分段、跨页、计数器进位、
多连接、独立换钥和两种克隆释放顺序，并与独立实现逐字节核对解密内容和认证结果。

## 6.18 载荷对齐

单包 GCM 将载荷放在输入缓冲区的 `ALIGN(aad_len, AES_BLOCK_SIZE)` 偏移处。
AAD 的认证长度保持原值，间隙只用于内部 staging，不是协议填充。常见的
12/20 字节 RTP 头不能让载荷在 SPACC SG 复制和 GHASH 路径中失去对齐。
现有额外一个 AES 块的分配足以容纳间隙，清零范围也覆盖间隙。
批量路径已将各包载荷与 AAD 分开对齐。

## 6.18 AES-CM 批量发送

`0xb7/0x07` 在每个 session 的内核 staging 中完成 CTR 和 HMAC-SHA1，认证输入为
RTP header、密文与大端 ROC，再一次复制包和 tag 到用户输出。密文不再先复制到
用户态后读回认证。CTR 载荷暂存仍按 AES 块对齐，底层 SPACC 仍使用独立的 DMA
输入、输出缓冲。调用方的缓冲拼接不启用物理原地 DMA。错误仍返回完成前缀计数，调用者
只能在整批成功后发送结果。

## 6.18 与 H.265 并发

SG2002 在持续 H.265 编码时，CryptoDMA 的原地读写路径可造成整机硬锁。
降低请求频率、使用 coherent 内存或改为 PIO 发布命令均不足以消除故障。
内核 CTR 接口使用独立的 DMA 输入、输出缓冲。调用方仍可原地操作，
物理地址入口也必须经过该 staging 路径。SHA-1 保持在同一引擎锁下执行，
HMAC-SHA1 的内外摘要都使用 CryptoDMA。

支持 kTLS 的 SPACC 驱动在 `cvitek_spacc_concurrent_h265_ready()` 中要求
`coherent_buffers=1`、`ctr_explicit_counters=1`、`read_burst=16`、
`write_burst=6` 和 `poll_interval_us=1`。启用 `cached_data=1` 时，
驱动使用独立的带缓存 DMA 缓冲，在引擎锁内同步 CPU 和设备的所有权。
原生 CTR 可能丢失 IV 的低位字，必须提交完整的计数器块。offload 模块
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
