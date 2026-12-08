/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 WishKnish Corp. */
/* Knish.IO Crypto Core quick start in C: seal and open a message with ML-KEM-1024, then sign and
 * verify it with ML-DSA-87. Build: cc quickstart.c -I<pkg>/include -L<pkg>/lib -lkcore */
#include <kcore.h>

#include <stdio.h>
#include <string.h>

int main(void) {
    static uint8_t pk[KCORE_MLKEM1024_PK], sk[KCORE_MLKEM1024_SK];
    static uint8_t dpk[KCORE_MLDSA87_PK], dsk[KCORE_MLDSA87_SK], sig[KCORE_MLDSA87_SIG];
    const uint8_t msg[] = "hello, post-quantum world";
    const uint8_t aad[] = "message-type: greeting";
    uint8_t sealed[sizeof msg + KCORE_MLKEM1024_SEAL_OVERHEAD];
    uint8_t opened[sizeof msg];

    /* Recipient: a key pair. Sender: seal to the public key. Recipient: open with the secret key. */
    if (kcore_mlkem1024_generate(pk, sk) != 0) return 1;
    if (kcore_mlkem1024_seal(pk, aad, sizeof aad, msg, sizeof msg, sealed) != 0) return 1;
    if (kcore_mlkem1024_open(sk, aad, sizeof aad, sealed, sizeof sealed, opened) != 0) return 1;
    if (memcmp(opened, msg, sizeof msg) != 0) return 1;

    /* Signer: a key pair and a signature. Anyone with the public key: verify. */
    if (kcore_mldsa87_generate(dpk, dsk) != 0) return 1;
    if (kcore_mldsa87_sign_hedged(dsk, msg, sizeof msg, NULL, 0, sig) != 0) return 1;
    if (kcore_mldsa87_verify(dpk, msg, sizeof msg, NULL, 0, sig) != 0) return 1;

    puts("ok");
    return 0;
}
