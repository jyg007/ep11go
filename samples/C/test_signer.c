
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <inttypes.h>
#include <ep11/ep11.h>
#include <ep11/ep11adm.h>

static void print_hex(const char *label,
                      const unsigned char *data,
                      size_t len)
{
    size_t i;

    printf("%s (%zu bytes):\n", label, len);

    for (i = 0; i < len; i++) {
        printf("%02x", data[i]);

        if ((i + 1) % 32 == 0)
            printf("\n");
    }

    if (len % 32 != 0)
        printf("\n");
}

static unsigned char *read_file(const char *filename,
                                size_t *length)
{
    FILE *f;
    unsigned char *buffer;
    long size;

    f = fopen(filename, "rb");
    if (f == NULL) {
        perror("fopen");
        return NULL;
    }

    if (fseek(f, 0, SEEK_END) != 0) {
        perror("fseek");
        fclose(f);
        return NULL;
    }

    size = ftell(f);
    if (size <= 0) {
        fprintf(stderr, "Invalid or empty input file\n");
        fclose(f);
        return NULL;
    }

    rewind(f);

    buffer = malloc((size_t)size);
    if (buffer == NULL) {
        perror("malloc");
        fclose(f);
        return NULL;
    }

    if (fread(buffer, 1, (size_t)size, f) != (size_t)size) {
        fprintf(stderr, "Cannot read complete input file\n");
        free(buffer);
        fclose(f);
        return NULL;
    }

    fclose(f);

    *length = (size_t)size;
    return buffer;
}

int main(int argc, char **argv)
{
    unsigned char *der;
    size_t der_len;

    const unsigned char *ski = NULL;
    size_t ski_len = 0;

    const unsigned char *sig = NULL;
    size_t sig_len = 0;

    const unsigned char *hoid = NULL;
    size_t hoid_len = 0;

    const unsigned char *soid = NULL;
    size_t soid_len = 0;

    CK_MECHANISM signmech = {0};
    CK_MECHANISM hashmech = {0};

    long rc;

    if (argc != 2) {
        fprintf(stderr,
                "Usage: %s signerinfo.der\n",
                argv[0]);
        return 1;
    }

    der = read_file(argv[1], &der_len);
    if (der == NULL)
        return 1;

    printf("====================================\n");
    printf("EP11 SignerInfo diagnostic\n");
    printf("====================================\n");

    printf("DER length: %zu bytes\n", der_len);

    print_hex("DER header", der,
              der_len < 64 ? der_len : 64);

    printf("\nCalling xcp_signerinfo_read()...\n\n");

    rc = xcp_signerinfo_read(
        der,
        der_len,
        &ski,
        &ski_len,
        &sig,
        &sig_len,
        &hoid,
        &hoid_len,
        &soid,
        &soid_len,
        &signmech,
        &hashmech
    );

    printf("Return code: %ld (0x%lx)\n",
           rc, (unsigned long)rc);

    if (rc < 0) {
        printf("\nSignerInfo parsing FAILED\n");
        free(der);
        return 2;
    }

    printf("\nSignerInfo parsing SUCCEEDED\n\n");

    print_hex("Subject Key Identifier", ski, ski_len);

    printf("\n");
    print_hex("Signature", sig, sig_len);

    printf("\n");
    print_hex("Hash Algorithm OID encoding", hoid, hoid_len);

    printf("\n");
    print_hex("Signature Algorithm OID encoding", soid, soid_len);

    printf("\n====================================\n");
    printf("PKCS#11 mechanisms\n");
    printf("====================================\n");

    printf("Signature mechanism: 0x%lx\n",
           (unsigned long)signmech.mechanism);

    printf("Hash mechanism:      0x%lx\n",
           (unsigned long)hashmech.mechanism);

    printf("Signature parameter length: %lu\n",
           (unsigned long)signmech.ulParameterLen);

    printf("Hash parameter length:      %lu\n",
           (unsigned long)hashmech.ulParameterLen);

    printf("\nDiagnostic completed.\n");

    free(der);
    return 0;
}

