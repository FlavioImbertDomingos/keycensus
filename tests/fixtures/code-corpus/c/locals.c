#include <openssl/evp.h>
#include <openssl/sha.h>

unsigned char *one_shot(const unsigned char *d, size_t n, unsigned char *md)
{
    return SHA256(d, n, md); /* expect: SHA-256 */
}

const EVP_MD *pick(int legacy)
{
    const char *name = "sha256";
    if (legacy)
        name = "sha1";
    return EVP_get_digestbyname(name); /* expect: SHA-256, SHA-1 */
}
