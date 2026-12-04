#include <stdio.h>
#include <stdint.h>
#include <string.h>

#include <ep11/ep11.h>
#include <ep11/ep11adm.h>

#define BUFFER_SIZE 8192
#define SIGNATURE_SIZE 4627

struct dil_test {
    const char *name;
    unsigned char oid[11];
};

/*
 * DER OID contents, without ASN.1 tag and length.
 */
static const struct dil_test tests[] = {
    {
        "Dilithium R2-44",
        {0x2b,0x06,0x01,0x04,0x01,0x02,0x82,0x0b,0x01,0x05,0x04}
    },
    {
        "Dilithium R2-65",
        {0x2b,0x06,0x01,0x04,0x01,0x02,0x82,0x0b,0x01,0x06,0x05}
    },
    {
        "Dilithium R2-87",
        {0x2b,0x06,0x01,0x04,0x01,0x02,0x82,0x0b,0x01,0x08,0x07}
    },
    {
        "Dilithium R3-87",
        {0x2b,0x06,0x01,0x04,0x01,0x02,0x82,0x0b,0x07,0x08,0x07}
    }
};

static void test_variant(const struct dil_test *test)
{
    unsigned char der[BUFFER_SIZE] = {0};
    unsigned char ski[32] = {0};
    unsigned char signature[SIGNATURE_SIZE] = {0};

    const unsigned char *parsed_ski = NULL;
    const unsigned char *parsed_sig = NULL;
    const unsigned char *hoid = NULL;
    const unsigned char *soid = NULL;

    size_t skilen = 0;
    size_t siglen = 0;
    size_t hoidlen = 0;
    size_t soidlen = 0;

    CK_MECHANISM signmech = {
        CKM_IBM_DILITHIUM, NULL, 0
    };

    CK_MECHANISM hashmech = {
        CKM_SHA256, NULL, 0
    };

    CK_MECHANISM parsed_signmech = {0};
    CK_MECHANISM parsed_hashmech = {0};

    long rc;

    printf("\n====================================\n");
    printf("%s\n", test->name);
    printf("====================================\n");

    /*
     * Generate IBM's default Dilithium SignerInfo.
     */
    rc = xcp_signerinfo(
        der,
        sizeof(der),
        ski,
        sizeof(ski),
        signature,
        sizeof(signature),
        &signmech,
        &hashmech
    );

    if (rc <= 0) {
        printf("Writer failed: 0x%lx\n",
               (unsigned long)rc);
        return;
    }

    size_t der_len = (size_t)rc;

    /*
     * Locate the signatureAlgorithm OID.
     * All tested OIDs have the same encoded length.
     */
    static const unsigned char reference_oid[] = {
        0x06, 0x0b,
        0x2b,0x06,0x01,0x04,0x01,0x02,
        0x82,0x0b,0x01,0x08,0x07
    };

    int found = 0;

    for (size_t i = 0;
         i + sizeof(reference_oid) <= der_len;
         i++) {

        if (memcmp(
                der + i,
                reference_oid,
                sizeof(reference_oid)
            ) == 0) {

            memcpy(
                der + i + 2,
                test->oid,
                sizeof(test->oid)
            );

            found = 1;
            break;
        }
    }

    if (!found) {
        printf("Reference Dilithium OID not found\n");
        return;
    }

    printf("DER length: %zu\n", der_len);

    printf("Signature OID bytes: ");
    for (size_t i = 0; i < sizeof(test->oid); i++)
        printf("%02x", test->oid[i]);
    printf("\n");

    /*
     * Parse using IBM's own parser.
     */
    rc = xcp_signerinfo_read(
        der,
        der_len,
        &parsed_ski,
        &skilen,
        &parsed_sig,
        &siglen,
        &hoid,
        &hoidlen,
        &soid,
        &soidlen,
        &parsed_signmech,
        &parsed_hashmech
    );

    printf("Parser return: %ld (0x%lx)\n",
           rc, (unsigned long)rc);

    if (rc > 0) {
        printf("PARSING SUCCESS\n");

        printf("Signature mechanism: 0x%lx\n",
               (unsigned long)parsed_signmech.mechanism);

        printf("Hash mechanism: 0x%lx\n",
               (unsigned long)parsed_hashmech.mechanism);

        printf("Signature length: %zu\n", siglen);
    } else {
        printf("PARSING FAILED\n");
    }
}

int main(void)
{
    size_t count = sizeof(tests) / sizeof(tests[0]);

    for (size_t i = 0; i < count; i++)
        test_variant(&tests[i]);

    return 0;
}
