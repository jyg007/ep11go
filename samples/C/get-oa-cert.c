#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>

#include <openssl/x509.h>

#include <ep11/ep11.h>
#include <ep11/ep11adm.h>

#define QUERY_SIZE     4096
#define RESPONSE_SIZE  1048576

static int save_file(const char *name,
                     const unsigned char *data,
                     size_t len)
{
    FILE *f = fopen(name, "wb");

    if (!f) {
        perror(name);
        return -1;
    }

    if (fwrite(data, 1, len, f) != len) {
        perror("fwrite");
        fclose(f);
        return -1;
    }

    if (fclose(f) != 0) {
        perror("fclose");
        return -1;
    }

    printf("Saved %s (%zu bytes)\n", name, len);
    return 0;
}

static int parse_number(const char *s, unsigned int *value)
{
    char *end;
    unsigned long n;

    errno = 0;
    n = strtoul(s, &end, 0);

    if (errno || end == s || *end != '\0' ||
        n > UINT32_MAX)
        return -1;

    *value = (unsigned int)n;
    return 0;
}

int main(int argc, char **argv)
{
    unsigned int adapter;
    unsigned int domain;

    struct XCP_Module module;
    target_t target = XCP_TGT_INIT;

    unsigned char query[QUERY_SIZE];
    unsigned char response[RESPONSE_SIZE];
    unsigned char response2[65536];

    size_t response_len = sizeof(response);
    size_t response2_len = sizeof(response2);

    struct XCPadmresp rb = XCP_ADMRESP_INIT0;

    CK_RV rv = CKR_OK;

    long query_len;
    long rc;

    int ret;

    if (argc != 3) {
        fprintf(stderr,
                "Usage: %s <adapter> <domain>\n",
                argv[0]);
        return 1;
    }

    if (parse_number(argv[1], &adapter) != 0 ||
        parse_number(argv[2], &domain) != 0 ||
        domain >= 256) {

        fprintf(stderr, "Invalid adapter or domain\n");
        return 1;
    }

    printf("Crypto Express adapter: %u\n", adapter);
    printf("Domain: %u\n", domain);

    /*
     * Initialize EP11 host library.
     */
    ret = m_init();

    if (ret != 0) {
        fprintf(stderr, "m_init failed: %d\n", ret);
        return 1;
    }

    /*
     * Configure the target APQN.
     */
    memset(&module, 0, sizeof(module));

    module.version = XCP_MOD_VERSION;
    module.module_nr = adapter;

    module.flags = XCP_MFL_MODULE | XCP_MFL_PROBE;

    module.domainmask[domain / 8] =
        (unsigned char)(0x80 >> (domain % 8));

    /*
     * Register the module.
     */
    ret = m_add_module(&module, &target);

    if (ret != 0) {
        fprintf(stderr,
                "m_add_module failed: %d\n",
                ret);
        return 1;
    }

    printf("Target: 0x%016llx\n",
           (unsigned long long)target);

    /*
     * Construct OA certificate query.
     */
	unsigned char cert_index[4] = {
	    0x00, 0x00, 0x00, 0x01
	};
 
	query_len = xcpa_queryblock(
	    query,
	    sizeof(query),
	    XCP_ADMQ_DEVICE_CERT,
	    target,
	    cert_index,
	    sizeof(cert_index)
	);

    if (query_len <= 0) {
        fprintf(stderr,
                "xcpa_queryblock failed: %ld\n",
                query_len);
        return 1;
    }

    printf("Query block length: %ld\n", query_len);

    /*
     * Execute read-only administrative query.
     */
    rc = xcpa_admin_call(
        response,
        &response_len,
        response2,
        &response2_len,
        query,
        (size_t)query_len,
        NULL,
        0,
        target,
        "OA certificate query",
        &rb,
        &rv,
        CKR_OK
    );

    if (rc < 0) {
        fprintf(stderr,
                "xcpa_admin_call failed: %ld\n",
                rc);

        fprintf(stderr,
                "PKCS11 RV: 0x%lx\n",
                (unsigned long)rv);

        fprintf(stderr,
                "EP11 reason: %u\n",
                rb.reason);

        return 1;
    }

    printf("Response length: %zu\n", response_len);
    printf("Payload length: %zu\n", rb.pllen);

    if (rb.payload == NULL || rb.pllen == 0) {
        fprintf(stderr, "No certificate payload returned\n");
        return 1;
    }

    /*
     * Check whether the payload contains exactly
     * one DER-encoded X.509 certificate.
     */
    const unsigned char *p = rb.payload;

    X509 *cert = d2i_X509(
        NULL,
        &p,
        (long)rb.pllen
    );

    if (cert != NULL &&
        (size_t)(p - rb.payload) == rb.pllen) {

        printf("Valid DER X.509 certificate\n");

        if (save_file(
                "oa-cert.der",
                rb.payload,
                rb.pllen) != 0) {
            X509_free(cert);
            return 1;
        }

        X509_free(cert);

    } else {

        if (cert != NULL)
            X509_free(cert);

        printf("Payload is not a single DER X.509 certificate\n");
        printf("Saving raw payload for inspection\n");

        if (save_file(
                "oa-response.bin",
                rb.payload,
                rb.pllen) != 0)
            return 1;
    }

    printf("OA certificate query completed\n");

    return 0;
}
