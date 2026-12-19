#include <openssl/evp.h>

#define LEGACY_DIGEST "md5"
#define RSA_BITS 1024

static const char *cipher_name = "des-ede3-cbc";
extern const char *config_digest;

const EVP_MD *pick(void) { return EVP_sha256(); } /* expect: SHA-256 */

const EVP_MD *legacy(void) { return EVP_get_digestbyname(LEGACY_DIGEST); } /* expect: MD5 */

const EVP_CIPHER *old(void) { return EVP_get_cipherbyname(cipher_name); } /* expect: 3DES-168/CBC */

int gen(EVP_PKEY_CTX *ctx) { return EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, RSA_BITS); } /* expect: RSA-1024 */

const EVP_MD *by_name(const char *n) { return EVP_get_digestbyname(n); }

const EVP_MD *report(void) { return by_name("sha1"); } /* expect: SHA-1 */

const EVP_MD *configured(void) { return EVP_get_digestbyname(config_digest); } /* unresolved */

static const char *usage = "call EVP_md5() only for legacy checks";

int retries = 3; /* was EVP_des_ede3_cbc() before the review */
