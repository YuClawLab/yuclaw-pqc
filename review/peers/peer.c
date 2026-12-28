// SPDX-License-Identifier: MPL-2.0

// Test-only adapter for mldsa-native's portable multilevel example.
// Public fixture seeds and its test RNG must never enter an application.
#include <stdint.h>
#include <stdio.h>
#include "mldsa_native_all.h"
#include "test_only_rng/notrandombytes.h"
#define RUN(L) case L: { \
 uint8_t pk[MLDSA##L##_PUBLICKEYBYTES], sk[MLDSA##L##_SECRETKEYBYTES]; \
 uint8_t sig[MLDSA##L##_BYTES]; \
 if (fread(sig,1,sizeof sig,stdin)!=sizeof sig) return 2; \
 size_t n=fread(msg,1,sizeof msg,stdin); \
 if (!feof(stdin)||ferror(stdin)) return 3; \
 if (mldsa##L##_keypair_internal(pk,sk,seed)) return 4; \
 if (mldsa##L##_verify(sig,msg,n,ctx,c,pk)) return 5; \
 if (mldsa##L##_signature(sig,msg,n,ctx,c,sk)) return 6; \
 if (fwrite(pk,1,sizeof pk,stdout)!=sizeof pk || fwrite(sig,1,sizeof sig,stdout)!=sizeof sig) return 7; \
 return 0; }
int main(void){
 uint8_t seed[32],ctx[255],msg[65538];
 int level=getchar(),len=getchar();
 if (len<0) return 1;
 size_t c=(size_t)len;
 if (fread(seed,1,32,stdin)!=32 || fread(ctx,1,c,stdin)!=c) return 1;
 randombytes_reset();
 switch(level){ RUN(44) RUN(65) RUN(87) default: return 1; }
}
