#include <stdlib.h>
#include <openssl/conf.h>
#include <openssl/evp.h>

extern const char *rotation[];

const EVP_MD *from_env(void) { return EVP_get_digestbyname(getenv("DIGEST")); } /* unresolved origin: configuration */

const EVP_MD *from_conf(CONF *cnf) {
    const char *digest = NCONF_get_string(cnf, "crypto", "digest");
    return EVP_get_digestbyname(digest); /* unresolved origin: configuration */
}

const EVP_MD *from_list(void) { return EVP_get_digestbyname(rotation[1]); } /* unresolved */
