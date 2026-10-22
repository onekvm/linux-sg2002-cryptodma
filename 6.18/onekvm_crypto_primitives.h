/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef ONEKVM_CRYPTO_PRIMITIVES_H
#define ONEKVM_CRYPTO_PRIMITIVES_H
#include <linux/types.h>
#include <linux/ioctl.h>

#define ONEKVM_CRYPTO_PRIMITIVE_CTR 1u
#define ONEKVM_CRYPTO_PRIMITIVE_HMAC_SHA1 2u
#define ONEKVM_CRYPTO_PRIMITIVE_AES_CM 3u /* 16-byte AES key || 20-byte HMAC key */
#define ONEKVM_CRYPTO_CAP_CTR (1u << 0)
#define ONEKVM_CRYPTO_CAP_HMAC_SHA1 (1u << 1)
/* Set only after concurrent H.265 encoding and crypto stress validation. */
#define ONEKVM_CRYPTO_CAP_H265_SAFE (1u << 2)
#define ONEKVM_CRYPTO_CAP_AES_CM_BATCH (1u << 3)
struct onekvm_crypto_primitive_key {
	__u32 version;
	__u32 algorithm;
	__u32 key_size;
	__u32 reserved;
	__u8 key[64];
};
struct onekvm_crypto_primitive_request {
	__u32 version;
	__u32 flags;
	__aligned_u64 src;
	__aligned_u64 dst;
	__u32 size;
	__u32 capacity;
	__u8 iv[16];
};
struct onekvm_crypto_cm_request {
    __u32 version, flags;
    __aligned_u64 src, dst;
    __u32 size, capacity, header_size, roc;
    __u8 iv[16];
    __u32 tag_size, reserved;
};
struct onekvm_crypto_cm_batch {
    __u32 version, flags, count, completed;
    __aligned_u64 requests;
};
#define ONEKVM_CRYPTO_GET_CAPS _IOR(0xb7, 0x04, __u32)
#define ONEKVM_CRYPTO_PRIMITIVE_SET_KEY _IOW(0xb7, 0x05, struct onekvm_crypto_primitive_key)
#define ONEKVM_CRYPTO_PRIMITIVE_RUN _IOWR(0xb7, 0x06, struct onekvm_crypto_primitive_request)
#define ONEKVM_CRYPTO_CM_BATCH _IOWR(0xb7, 0x07, struct onekvm_crypto_cm_batch)
#endif
