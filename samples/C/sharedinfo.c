#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <ep11/ep11.h>
#include <ep11/ep11adm.h>

int main(void)
{
    unsigned char ukm[40];

    // Test UKM: 00 01 02 ... 27
    for (int i = 0; i < 40; i++)
        ukm[i] = (unsigned char)i;

    // Query required output size
    long len = xcp_rcptinfo_sharedinfo(
        NULL, 0,
        ukm, sizeof(ukm),
        0, 0
    );

    if (len <= 0) {
        fprintf(stderr, "SharedInfo size query failed: %ld\n", len);
        return 1;
    }

    unsigned char *sharedinfo = malloc((size_t)len);

    if (!sharedinfo) {
        perror("malloc");
        return 1;
    }

    long rc = xcp_rcptinfo_sharedinfo(
        sharedinfo, (size_t)len,
        ukm, sizeof(ukm),
        0, 0
    );

    if (rc <= 0 || rc > len) {
        fprintf(stderr, "SharedInfo generation failed: %ld\n", rc);
        free(sharedinfo);
        return 1;
    }

    printf("SharedInfo DER (%ld bytes):\n", rc);

    for (long i = 0; i < rc; i++) {
        printf("%02x", sharedinfo[i]);
    }

    printf("\n");

    FILE *f = fopen("sharedinfo.der", "wb");

    if (!f) {
        perror("fopen");
        free(sharedinfo);
        return 1;
    }

    if (fwrite(sharedinfo, 1, (size_t)rc, f) != (size_t)rc) {
        perror("fwrite");
        fclose(f);
        free(sharedinfo);
        return 1;
    }

    fclose(f);
    free(sharedinfo);

    return 0;
}
