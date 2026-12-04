/*----------------------------------------------------------------------
 * admin_replace.c
 *
 * Sample: replace (transition) a DOMAIN administrator certificate on an EP11
 * domain with XCP_ADM_DOM_ADMIN_REPLACE.
 *
 * The old administrator authorises the change by signing the command block:
 *
 *   payload   = xcpa_certreplace(old SKI, new certificate)
 *               SEQUENCE { OCTET STRING ski, OCTET STRING cert }
 *   cmd block = xcpa_cmdblock(XCP_ADM_DOM_ADMIN_REPLACE, payload)
 *   signature = RSA PKCS#1 v1.5 / SHA-256 over the cmd block, made with the
 *               OLD admin private key, wrapped by xcp_signerinfo()
 *   m_admin(cmd, signature)
 *
 * The SKI of the old admin is SHA-256 over the DER PKCS#1 RSAPublicKey of its
 * key (same computation as ep11go GenerateSignatures); it is derived from the
 * private key, so you do not have to pass it.
 *
 * If the domain requires more than one signature (sign threshold > 1), this
 * sample is not enough: every required admin has to sign the same command block.
 *
 * Build (on a host that has libep11, e.g. s390x):
 *   gcc -Wall -o admin_replace admin_replace.c -I/usr/include/ep11 \
 *       -l:libep11.a -lcrypto
 *
 * Usage:
 *   admin_replace -a <adapter> [-C <control-domain>] -D <domain> \
 *                 -k old_admin_key.pem -c new_cert.der
 *
 * -D is the domain whose administrator is replaced (the "target" domain).
 * -C is the CONTROL domain: the domain of the adapter through which the
 *    commands are sent (m_add_module() domain mask). It may differ from -D.
 *    If -C is omitted it defaults to -D.
 *
 * Without -c, the certificate embedded in admin_cert.h is used as new cert.
 * Keep the private key file readable only by you (chmod 600).
 *----------------------------------------------------------------------*/

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/sha.h>

#include "ep11.h"
#include "ep11adm.h"

#include "admin_cert.h"   /* admin_cert_der[], admin_cert_der_len */

#define MAX_CERT_SIZE  8192
#define CMD_SIZE       (MAX_CERT_SIZE + 512)
#define RSP_SIZE       (MAX_CERT_SIZE * 2)
#define SIG_MAX        1024     /* SignerInfo for up to RSA-4096 */

static void usage(const char *prog)
{
    fprintf(stderr,
            "usage: %s -a <adapter> [-C <control-domain>] -D <domain> "
            "-k <old_admin_key.pem> [-c <new_cert.der>] [-n]\n"
            "  -n  diagnostic: send the command WITHOUT signature\n"
            "  -F  experimental flat layout (SKI and cert as separate OCTET STRINGs);\n"
            "      default: libep11 layout (xcpa_cmdblock + xcpa_certreplace)\n"
            "  -l  control experiment: send DOM_ADMIN_LOGIN of the -c certificate,\n"
            "      unsigned (would ADD that admin if the HSM accepted it)\n",
            prog);
}

static void print_hex(const char *label, const unsigned char *p, size_t len)
{
    size_t i;

    printf("%s (%zu bytes): ", label, len);
    for (i = 0; i < len; i++)
        printf("%02x", p[i]);
    printf("\n");
}

/* old admin SKI = SHA-256( DER PKCS#1 RSAPublicKey ) */
static int compute_ski(EVP_PKEY *pkey, unsigned char ski[SHA256_DIGEST_LENGTH])
{
    unsigned char *der = NULL;
    int len = i2d_PublicKey(pkey, &der);   /* RSA: PKCS#1 RSAPublicKey */

    if (len <= 0)
        return -1;
    SHA256(der, (size_t)len, ski);
    OPENSSL_free(der);
    return 0;
}

/* RSA PKCS#1 v1.5 + SHA-256 signature over data */
static int sign_sha256_rsa(EVP_PKEY *pkey, const unsigned char *data,
                           size_t dlen, unsigned char *sig, size_t *siglen)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = 0;

    if (ctx == NULL)
        return -1;
    if (EVP_DigestSignInit(ctx, NULL, EVP_sha256(), NULL, pkey) == 1 &&
        EVP_DigestSign(ctx, sig, siglen, data, dlen) == 1)
        ok = 1;
    EVP_MD_CTX_free(ctx);
    return ok ? 0 : -1;
}

/* append one DER TLV (short/0x81/0x82 length forms), returns bytes written */
static size_t put_tlv(unsigned char *out, unsigned char tag,
                      const unsigned char *v, size_t vlen)
{
    size_t n = 0;

    out[n++] = tag;
    if (vlen < 128) {
        out[n++] = (unsigned char)vlen;
    } else if (vlen < 256) {
        out[n++] = 0x81;
        out[n++] = (unsigned char)vlen;
    } else {
        out[n++] = 0x82;
        out[n++] = (unsigned char)(vlen >> 8);
        out[n++] = (unsigned char)(vlen & 0xff);
    }
    memcpy(out + n, v, vlen);
    return n + vlen;
}

/* Flat layout, as in grp11 AdminReplaceBlock:
 *   SEQUENCE { OCTET fn(4), OCTET domain(8), OCTET moduleId(16), OCTET tctr(16),
 *              OCTET prevAdminSKI, OCTET newAdminCert }
 * domain = (domain << 32) | domain instance, big-endian.
 * Returns the DER length, or -1 if out is too small. */
static long build_flat_replace(unsigned char *out, size_t outlen,
                               unsigned int fn, uint32_t domain,
                               uint32_t dominst,
                               const unsigned char *modid, size_t modid_len,
                               const unsigned char *tctr,
                               const unsigned char *ski, size_t ski_len,
                               const unsigned char *cert, size_t cert_len)
{
    static unsigned char body[CMD_SIZE];
    unsigned char fnb[4], domb[8];
    size_t n = 0;
    int k;

    if (modid_len + ski_len + cert_len + 64 > sizeof(body) ||
        modid_len + ski_len + cert_len + 64 > outlen)
        return -1;

    for (k = 0; k < 4; k++)
        fnb[k] = (unsigned char)(fn >> (24 - 8 * k));
    for (k = 0; k < 4; k++) {
        domb[k] = (unsigned char)(domain >> (24 - 8 * k));
        domb[4 + k] = (unsigned char)(dominst >> (24 - 8 * k));
    }

    n += put_tlv(body + n, 0x04, fnb, sizeof(fnb));
    n += put_tlv(body + n, 0x04, domb, sizeof(domb));
    n += put_tlv(body + n, 0x04, modid, modid_len);
    n += put_tlv(body + n, 0x04, tctr, XCP_ADMCTR_BYTES);
    n += put_tlv(body + n, 0x04, ski, ski_len);
    n += put_tlv(body + n, 0x04, cert, cert_len);

    return (long)put_tlv(out, 0x30, body, n);
}

int main(int argc, char **argv)
{
    long adapter = -1, domain = -1, control = -1;
    const char *key_file = NULL, *cert_file = NULL;
    const unsigned char *new_cert = admin_cert_der;
    size_t new_cert_len = admin_cert_der_len;
    unsigned char cert_buf[MAX_CERT_SIZE];

    struct XCP_Module module = { .version = XCP_MOD_VERSION };
    target_t target = XCP_TGT_INIT;
    int module_added = 0, lib_inited = 0;

    struct XCPadmresp state, rb;
    unsigned char tctr[XCP_ADMCTR_BYTES];
    unsigned char payload[MAX_CERT_SIZE + 128];
    unsigned char cmd[CMD_SIZE];
    unsigned char rsp[RSP_SIZE];
    size_t rsplen = sizeof(rsp);
    unsigned char ski[SHA256_DIGEST_LENGTH];
    unsigned char rawsig[512];             /* RSA-4096 max */
    size_t rawsiglen = sizeof(rawsig);
    unsigned char sigs[SIG_MAX];
    CK_MECHANISM sigmech = { CKM_SHA256_RSA_PKCS, NULL, 0 };
    CK_MECHANISM hashmech = { CKM_SHA256, NULL, 0 };
    long payload_len, cmd_len, sigs_len;
    EVP_PKEY *pkey = NULL;
    CK_RV rc, rv = CKR_OK;
    int opt, i, ret = 1, no_sig = 0, flat = 0, login_test = 0;

    while ((opt = getopt(argc, argv, "a:C:D:k:c:nFlh")) != -1) {
        switch (opt) {
        case 'n': no_sig = 1; break;
        case 'l': login_test = 1; break;
        case 'F': flat = 1; break;
        case 'a': adapter = strtol(optarg, NULL, 0); break;
        case 'C': control = strtol(optarg, NULL, 0); break;
        case 'D': domain = strtol(optarg, NULL, 0); break;
        case 'k': key_file = optarg; break;
        case 'c': cert_file = optarg; break;
        default:  usage(argv[0]); return 2;
        }
    }
    if (login_test)
        no_sig = 1;                 /* diagnostic only: never signed */
    if (control < 0)
        control = domain;           /* default: control domain == target domain */
    if (adapter < 0 || domain < 0 || domain > 255 || control > 255 ||
        key_file == NULL) {
        usage(argv[0]);
        return 2;
    }

    if (cert_file != NULL) {
        FILE *f = fopen(cert_file, "rb");

        if (f == NULL) {
            perror(cert_file);
            return 2;
        }
        new_cert_len = fread(cert_buf, 1, sizeof(cert_buf), f);
        fclose(f);
        if (new_cert_len == 0 || new_cert_len == sizeof(cert_buf)) {
            fprintf(stderr, "certificate file empty or too large\n");
            return 2;
        }
        new_cert = cert_buf;
    }

    /* old admin private key (PEM, no passphrase prompt callback: unencrypted) */
    {
        FILE *f = fopen(key_file, "r");

        if (f == NULL) {
            perror(key_file);
            return 2;
        }
        pkey = PEM_read_PrivateKey(f, NULL, NULL, NULL);
        fclose(f);
        if (pkey == NULL || EVP_PKEY_base_id(pkey) != EVP_PKEY_RSA) {
            fprintf(stderr, "%s: not a readable unencrypted RSA private key\n",
                    key_file);
            EVP_PKEY_free(pkey);
            return 2;
        }
    }
    if (compute_ski(pkey, ski) != 0) {
        fprintf(stderr, "cannot compute SKI of old admin key\n");
        goto out;
    }
    print_hex("old admin SKI", ski, sizeof(ski));

    /* 1. target for adapter/domain */
    if (m_init() < 0) {
        fprintf(stderr, "m_init failed\n");
        goto out;
    }
    lib_inited = 1;

    module.flags = XCP_MFL_MODULE | XCP_MFL_PROBE;
    module.module_nr = (uint32_t)adapter;
    /* the module/target is addressed through the CONTROL domain ... */
    XCPTGTMASK_SET_DOM(module.domainmask, control);
    if (m_add_module(&module, &target) != 0) {
        fprintf(stderr, "m_add_module failed for adapter %ld control domain "
                "%ld\n", adapter, control);
        goto out;
    }
    module_added = 1;

    /* 2. current module id, domain instance and transaction counter of the
     *    TARGET domain. The query is sent through the control-domain target
     *    (m_admin target), the target domain goes into the query itself as
     *    domain << 32 (same as ep11go AdminQuery()). xcpa_state() is not used:
     *    it only gets the target token and cannot name a different domain. */
    {
        unsigned char q[256];
        long qlen = xcpa_queryblock(q, sizeof(q), XCP_ADMQ_DOMADMIN,
                                    (uint64_t)domain << 32, NULL, 0);

        if (qlen < 0) {
            fprintf(stderr, "xcpa_queryblock failed: %ld\n", qlen);
            goto out;
        }
        rc = m_admin(rsp, &rsplen, NULL, NULL, q, (size_t)qlen, NULL, 0,
                     target);
        if (rc != CKR_OK) {
            fprintf(stderr, "domain admin query failed (outer rc=0x%lx)\n",
                    (unsigned long)rc);
            goto out;
        }
        memset(&state, 0, sizeof(state));
        if (xcpa_internal_rv(rsp, rsplen, &state, &rv) < 0 || rv != CKR_OK) {
            fprintf(stderr, "domain admin query rejected: rv=0x%lx "
                    "reason=%u\n", (unsigned long)rv, state.reason);
            goto out;
        }
    }

    print_hex("domain admin query: module id", state.module, sizeof(state.module));
    printf("domain admin query: domain=%u instance=0x%08x\n", state.domain,
           state.domainInst);
    print_hex("domain admin query: current tctr", state.tctr, XCP_ADMCTR_BYTES);
    if (state.payload != NULL)
        print_hex("domain admin query: registered admin SKIs", state.payload,
                  state.pllen);
    else
        printf("domain admin query: no administrators registered\n");

    /* 3. next transaction counter = current + 1 (128-bit big-endian) */
    memcpy(tctr, state.tctr, XCP_ADMCTR_BYTES);
    for (i = XCP_ADMCTR_BYTES - 1; i >= 0; i--) {
        if (++tctr[i] != 0)
            break;
    }

    /* 4. payload: SEQUENCE { OCTET STRING old SKI, OCTET STRING new cert } */
    payload_len = xcpa_certreplace(payload, sizeof(payload), ski, sizeof(ski),
                                   new_cert, new_cert_len);
    if (payload_len < 0) {
        fprintf(stderr, "xcpa_certreplace failed: %ld\n", payload_len);
        goto out;
    }

    /* 5. command block */
    memset(&rb, 0, sizeof(rb));
    rb.domain = (uint32_t)domain;
    rb.domainInst = state.domainInst;
    memcpy(rb.module, state.module, sizeof(rb.module));
    memcpy(rb.modNr, state.modNr, sizeof(rb.modNr));
    memcpy(rb.modInst, state.modInst, sizeof(rb.modInst));

    if (flat) {
        cmd_len = build_flat_replace(cmd, sizeof(cmd),
                                     XCP_ADM_DOM_ADMIN_REPLACE,
                                     rb.domain, rb.domainInst,
                                     rb.module, sizeof(rb.module), tctr,
                                     ski, sizeof(ski), new_cert, new_cert_len);
        if (cmd_len < 0) {
            fprintf(stderr, "build_flat_replace failed\n");
            goto out;
        }
        printf("layout: flat (6 elements)\n");
    } else if (login_test) {
        /* control experiment: same certificate, same code path, but as a
         * plain XCP_ADM_DOM_ADMIN_LOGIN (payload = DER certificate) */
        cmd_len = xcpa_cmdblock(cmd, sizeof(cmd), XCP_ADM_DOM_ADMIN_LOGIN,
                                &rb, tctr, new_cert, new_cert_len);
        if (cmd_len < 0) {
            fprintf(stderr, "xcpa_cmdblock failed: %ld\n", cmd_len);
            goto out;
        }
        printf("layout: DOM_ADMIN_LOGIN control experiment (unsigned)\n");
    } else {
        cmd_len = xcpa_cmdblock(cmd, sizeof(cmd), XCP_ADM_DOM_ADMIN_REPLACE,
                                &rb, tctr, payload, (size_t)payload_len);
        if (cmd_len < 0) {
            fprintf(stderr, "xcpa_cmdblock failed: %ld\n", cmd_len);
            goto out;
        }
        printf("layout: libep11 nested (5 elements)\n");
    }
    print_hex("cmd", cmd, (size_t)cmd_len);

    /* 6. signature by the old admin, wrapped into a SignerInfo */
    if (sign_sha256_rsa(pkey, cmd, (size_t)cmd_len, rawsig, &rawsiglen) != 0) {
        fprintf(stderr, "signing failed\n");
        goto out;
    }
    sigs_len = xcp_signerinfo(sigs, sizeof(sigs), ski, sizeof(ski),
                              rawsig, rawsiglen, &sigmech, &hashmech);
    if (sigs_len < 0) {
        fprintf(stderr, "xcp_signerinfo failed: %ld\n", sigs_len);
        goto out;
    }

    print_hex("raw signature", rawsig, rawsiglen);
    print_hex("signerinfo", sigs, (size_t)sigs_len);

    /* 7. send with signature and decode the HSM's own return value */
    rsplen = sizeof(rsp);            /* in/out length: reset after the query */
    if (no_sig)                      /* -n: diagnostic, send without signature */
        rc = m_admin(rsp, &rsplen, NULL, NULL, cmd, (size_t)cmd_len,
                     NULL, 0, target);
    else
        rc = m_admin(rsp, &rsplen, NULL, NULL, cmd, (size_t)cmd_len,
                     sigs, (size_t)sigs_len, target);
    if (rc != CKR_OK) {
        fprintf(stderr, "m_admin failed (outer rc=0x%lx)\n", (unsigned long)rc);
        goto out;
    }
    memset(&rb, 0, sizeof(rb));
    if (xcpa_internal_rv(rsp, rsplen, &rb, &rv) < 0) {
        fprintf(stderr, "malformed admin response\n");
        goto out;
    }
    if (rv != CKR_OK) {
        fprintf(stderr, "XCP_ADM_DOM_ADMIN_REPLACE rejected: rv=0x%lx "
                "reason=%u\n", (unsigned long)rv, rb.reason);
        /* e.g. XCP_RSC_TCTR_VALUE, XCP_RSC_CERT_FMT, signature/threshold errors */
        goto out;
    }
    printf("domain admin replace accepted\n");

    /* 8. show the resulting domain admin list */
    {
        unsigned char q[512];
        long qlen = xcpa_queryblock(q, sizeof(q), XCP_ADMQ_DOMADMIN,
                                    (uint64_t)domain << 32, NULL, 0);

        rsplen = sizeof(rsp);
        if (qlen >= 0 &&
            m_admin(rsp, &rsplen, NULL, NULL, q, (size_t)qlen, NULL, 0,
                    target) == CKR_OK) {
            memset(&rb, 0, sizeof(rb));
            if (xcpa_internal_rv(rsp, rsplen, &rb, &rv) >= 0 &&
                rv == CKR_OK && rb.payload != NULL)
                print_hex("registered domain admin list (DER)", rb.payload,
                          rb.pllen);
        }
    }
    ret = 0;

out:
    if (module_added)
        m_rm_module(&module, target);
    if (lib_inited)
        m_shutdown();
    EVP_PKEY_free(pkey);
    return ret;
}
