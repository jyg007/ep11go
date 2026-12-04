/*----------------------------------------------------------------------
 * admin_login.c
 *
 * Sample: register an administrator certificate on an EP11 card or domain
 * with the XCP_ADM_ADMIN_LOGIN / XCP_ADM_DOM_ADMIN_LOGIN admin command.
 *
 * Flow (same as ep11go.s390/ep11 AdminCommand() and the grp11 test code):
 *   1. m_init() + m_add_module()      -> target for adapter/domain
 *   2. xcpa_state()                   -> module id + current transaction ctr
 *   3. tctr = tctr + 1                -> must be strictly greater than current
 *   4. xcpa_cmdblock(LOGIN, cert)     -> admin command block (payload = DER cert)
 *   5. m_admin(cmd, no signature)     -> the first admin login needs no signature
 *   6. xcpa_internal_rv()             -> decode the HSM's own return value
 *   7. xcpa_queryblock(ADMQ_ADMIN)    -> list the registered admin SKIs
 *
 * Notes:
 *   - The first admin on a fresh (zeroized / imprint-mode) card or domain can
 *     be added unsigned. Once admins exist, further logins have to be signed
 *     by an already registered admin; this sample does not do that.
 *   - Use -d to log in a domain admin (XCP_ADM_DOM_ADMIN_LOGIN) instead of a
 *     card admin (XCP_ADM_ADMIN_LOGIN).
 *   - Authentication/signing is out of scope here: nothing secret is used.
 *     The certificate is public data.
 *
 * Build:
 *   gcc -Wall -o admin_login admin_login.c -I/usr/include/ep11 -l:libep11.a
 *   (or link with -lep11 if you have the shared library)
 *
 * Usage:
 *   ./admin_login -a <adapter> -D <domain> [-c cert.der] [-d]
 *
 * Without -c, the embedded certificate in admin_cert.h is used.
 *----------------------------------------------------------------------*/

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <inttypes.h>

//#include "pkcs11.h"
#include "ep11.h"
#include "ep11adm.h"

#include "admin_cert.h"   /* admin_cert_der[], admin_cert_der_len */

#define MAX_CERT_SIZE  8192
#define CMD_SIZE       (MAX_CERT_SIZE + 512)
#define RSP_SIZE       (MAX_CERT_SIZE * 2)

static void usage(const char *prog)
{
    fprintf(stderr,
            "usage: %s -a <adapter> -D <domain> [-c cert.der] [-d]\n"
            "  -a  adapter (card) number\n"
            "  -D  domain number\n"
            "  -c  DER certificate file (default: embedded admin_cert.h)\n"
            "  -d  log in a *domain* administrator instead of a card admin\n",
            prog);
}

/* print the SKI list returned by an XCP_ADMQ_ADMIN / XCP_ADMQ_DOMADMIN query */
static void print_payload_hex(const char *label, const unsigned char *p,
                              size_t len)
{
    size_t i;

    printf("%s (%zu bytes):\n", label, len);
    for (i = 0; i < len; i++)
        printf("%02x%s", p[i], (i % 32 == 31 || i + 1 == len) ? "\n" : "");
}

/* send one built block to the HSM and decode the inner return value */
static int run_admin(const unsigned char *blk, size_t blklen, target_t target,
                     struct XCPadmresp *out, CK_RV *inner_rv)
{
    static unsigned char rsp[RSP_SIZE];
    size_t rsplen = sizeof(rsp);
    CK_RV rc;
    long l;

    memset(out, 0, sizeof(*out));
    *inner_rv = CKR_OK;

    /* no signatures: sigs = NULL, slen = 0 */
    rc = m_admin(rsp, &rsplen, NULL, NULL, blk, blklen, NULL, 0, target);
    if (rc != CKR_OK) {
        fprintf(stderr, "m_admin failed (outer rc=0x%lx)\n", (unsigned long)rc);
        return -1;
    }

    l = xcpa_internal_rv(rsp, rsplen, out, inner_rv);
    if (l < 0) {
        fprintf(stderr, "malformed admin response (xcpa_internal_rv=%ld)\n", l);
        return -1;
    }

    /* the payload points into rsp[], which is static: stays valid */
    return 0;
}

int main(int argc, char **argv)
{
    long adapter = -1, domain = -1;
    int dom_admin = 0;
    const char *cert_file = NULL;
    const unsigned char *cert = admin_cert_der;
    size_t cert_len = admin_cert_der_len;
    unsigned char cert_buf[MAX_CERT_SIZE];

    struct XCP_Module module = { .version = XCP_MOD_VERSION };
    target_t target = XCP_TGT_INIT;

    struct XCPadmresp state, rb;
    unsigned char tctr[XCP_ADMCTR_BYTES];
    unsigned char cmd[CMD_SIZE];
    long cmd_len;
    CK_RV rv;
    unsigned int login_fn, query_fn, state_flags;
    int opt, i, rc = 1;

    while ((opt = getopt(argc, argv, "a:D:c:dh")) != -1) {
        switch (opt) {
        case 'a': adapter = strtol(optarg, NULL, 0); break;
        case 'D': domain = strtol(optarg, NULL, 0); break;
        case 'c': cert_file = optarg; break;
        case 'd': dom_admin = 1; break;
        default:  usage(argv[0]); return 2;
        }
    }
    if (adapter < 0 || domain < 0 || domain > 255) {
        usage(argv[0]);
        return 2;
    }

    if (cert_file != NULL) {
        FILE *f = fopen(cert_file, "rb");

        if (f == NULL) {
            perror(cert_file);
            return 2;
        }
        cert_len = fread(cert_buf, 1, sizeof(cert_buf), f);
        fclose(f);
        if (cert_len == 0 || cert_len == sizeof(cert_buf)) {
            fprintf(stderr, "certificate file empty or too large\n");
            return 2;
        }
        cert = cert_buf;
    }

    login_fn    = dom_admin ? XCP_ADM_DOM_ADMIN_LOGIN : XCP_ADM_ADMIN_LOGIN;
    query_fn    = dom_admin ? XCP_ADMQ_DOMADMIN       : XCP_ADMQ_ADMIN;
    state_flags = dom_admin ? XCP_ADMFL_DOMAIN        : 0;

    /* 1. library init and target for adapter/domain */
    if (m_init() < 0) {
        fprintf(stderr, "m_init failed\n");
        return 1;
    }

    module.flags    = XCP_MFL_MODULE | XCP_MFL_PROBE;
    module.module_nr = (uint32_t)adapter;
    XCPTGTMASK_SET_DOM(module.domainmask, domain);
    if (m_add_module(&module, &target) != 0) {
        fprintf(stderr, "m_add_module failed for adapter %ld domain %ld\n",
                adapter, domain);
        goto out_shutdown;
    }

    /* 2. current module id and transaction counter */
    memset(&state, 0, sizeof(state));
    state.domain = (uint32_t)domain;
    if (xcpa_state(&state, target, state_flags) < 0) {
        fprintf(stderr, "xcpa_state failed\n");
        goto out_rm;
    }

    /* 3. next transaction counter = current + 1 (128-bit big-endian) */
    memcpy(tctr, state.tctr, XCP_ADMCTR_BYTES);
    for (i = XCP_ADMCTR_BYTES - 1; i >= 0; i--) {
        if (++tctr[i] != 0)
            break;
    }

    /* 4. build the login command block, payload = DER certificate */
    memset(&rb, 0, sizeof(rb));
    rb.domain = dom_admin ? (uint32_t)domain : 0;   /* card commands: domain 0 */
    memcpy(rb.module, state.module, sizeof(rb.module));
    memcpy(rb.modNr, state.modNr, sizeof(rb.modNr));
    memcpy(rb.modInst, state.modInst, sizeof(rb.modInst));
    rb.domainInst = state.domainInst;

    cmd_len = xcpa_cmdblock(cmd, sizeof(cmd), login_fn, &rb, tctr,
                            cert, cert_len);
    if (cmd_len < 0) {
        fprintf(stderr, "xcpa_cmdblock failed: %ld\n", cmd_len);
        goto out_rm;
    }

    printf("cmd (%ld bytes): ", cmd_len);
    for (long i = 0; i < cmd_len; i++)
        printf("%02x", cmd[i]);
    printf("\n");


    /* 5 + 6. send and decode */
    if (run_admin(cmd, (size_t)cmd_len, target, &rb, &rv) != 0)
        goto out_rm;

    if (rv != CKR_OK) {
        fprintf(stderr, "%s rejected by HSM: rv=0x%lx reason=%u\n",
                dom_admin ? "XCP_ADM_DOM_ADMIN_LOGIN" : "XCP_ADM_ADMIN_LOGIN",
                (unsigned long)rv, rb.reason);
        /* XCP_RSC_CERT_FMT, XCP_RSC_ADMINLIST_FULL, XCP_RSC_TCTR_VALUE, ... */
        goto out_rm;
    }
    printf("admin login accepted\n");

    /* 7. read back the registered admin list */
    {
        unsigned char q[512];
        long qlen = xcpa_queryblock(q, sizeof(q), query_fn,
                                    (uint64_t)domain, NULL, 0);

        if (qlen < 0) {
            fprintf(stderr, "xcpa_queryblock failed: %ld\n", qlen);
            goto out_rm;
        }
        if (run_admin(q, (size_t)qlen, target, &rb, &rv) == 0 &&
            rv == CKR_OK && rb.payload != NULL)
            print_payload_hex("registered admin list (DER)", rb.payload,
                              rb.pllen);
    }

    rc = 0;

out_rm:
    m_rm_module(NULL, target);
out_shutdown:
    m_shutdown();
    return rc;
}

