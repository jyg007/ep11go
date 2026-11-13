/*----------------------------------------------------------------------
 * admin_login.c
 *
 * Sample: register (LOGIN) or revoke (LOGOUT) an administrator on an EP11
 * card or domain using the XCP_ADM_[DOM_]ADMIN_LOGIN / _LOGOUT admin commands.
 *
 * Flow:
 *   1. m_init() + m_add_module()   -> target for adapter/domain
 *   2. xcpa_state()                -> module id + current transaction counter
 *   3. tctr = current + 1          -> must be greater than the current one
 *   4. xcpa_cmdblock(fn, payload)  -> LOGIN : payload = DER X.509 certificate
 *                                     LOGOUT: payload = raw SKI bytes
 *   5. m_admin() without signature -> only works while no signature is required
 *                                     (e.g. first admin on an imprint-mode
 *                                     card/domain); otherwise the command has
 *                                     to be signed by registered admin(s).
 *   6. xcpa_internal_rv()          -> decode the HSM's own return value
 *   7. xcpa_queryblock(ADMQ_*)     -> print the registered admin list
 *
 * Build (on a host that has libep11, e.g. s390x):
 *   gcc -Wall -o admin_login admin_login.c -I/usr/include/ep11 -l:libep11.a
 *
 * Usage:
 *   admin_login -a <adapter> -D <domain> [-d] login  [cert.der]
 *   admin_login -a <adapter> -D <domain> [-d] logout <ski-hex>
 *   admin_login -a <adapter> -D <domain> [-d] list
 *
 *   -d  act on domain administrators instead of card administrators
 *   <ski-hex> is the Subject Key Identifier as hex, ':' and spaces allowed,
 *   e.g. E6:CA:8A:BA:A5:3A:AA:C8:56:C9:8E:D8:7B:BB:09:25:34:6B:C3:E1
 *----------------------------------------------------------------------*/

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <ctype.h>
#include <unistd.h>

//#include "pkcs11.h"
#include "ep11.h"
#include "ep11adm.h"

#include "admin_cert.h"   /* admin_cert_der[], admin_cert_der_len */

#define MAX_CERT_SIZE  8192
#define MAX_SKI_SIZE   64
#define CMD_SIZE       (MAX_CERT_SIZE + 512)
#define RSP_SIZE       (MAX_CERT_SIZE * 2)

static void usage(const char *prog)
{
    fprintf(stderr,
            "usage: %s -a <adapter> -D <domain> [-d] login  [cert.der]\n"
            "       %s -a <adapter> -D <domain> [-d] logout <ski-hex>\n"
            "       %s -a <adapter> -D <domain> [-d] list\n"
            "  -d  domain administrators instead of card administrators\n"
            "  login without a file uses the certificate embedded in admin_cert.h\n",
            prog, prog, prog);
}

static void print_hex(const char *label, const unsigned char *p, size_t len)
{
    size_t i;

    printf("%s (%zu bytes): ", label, len);
    for (i = 0; i < len; i++)
        printf("%02x", p[i]);
    printf("\n");
}

/* Parse "E6:CA:8A..." / "e6ca8a..." / "e6 ca 8a" into bytes.
 * Returns number of bytes, or -1 on error. */
static int parse_hex(const char *s, unsigned char *out, size_t outmax)
{
    size_t n = 0;
    int hi = -1;

    for (; *s != '\0'; s++) {
        int v;

        if (*s == ':' || isspace((unsigned char)*s))
            continue;
        if (!isxdigit((unsigned char)*s))
            return -1;
        v = isdigit((unsigned char)*s) ? *s - '0'
                                       : (tolower((unsigned char)*s) - 'a' + 10);
        if (hi < 0) {
            hi = v;
        } else {
            if (n >= outmax)
                return -1;
            out[n++] = (unsigned char)((hi << 4) | v);
            hi = -1;
        }
    }
    return (hi < 0 && n > 0) ? (int)n : -1;
}

/* send a built block (no signatures) and decode the inner return value */
static int run_admin(const unsigned char *blk, size_t blklen, target_t target,
                     struct XCPadmresp *out, CK_RV *inner_rv)
{
    static unsigned char rsp[RSP_SIZE];   /* out->payload points into this */
    size_t rsplen = sizeof(rsp);
    CK_RV rc;

    memset(out, 0, sizeof(*out));
    *inner_rv = CKR_OK;

    rc = m_admin(rsp, &rsplen, NULL, NULL, blk, blklen, NULL, 0, target);
    if (rc != CKR_OK) {
        fprintf(stderr, "m_admin failed (outer rc=0x%lx)\n", (unsigned long)rc);
        return -1;
    }
    if (xcpa_internal_rv(rsp, rsplen, out, inner_rv) < 0) {
        fprintf(stderr, "malformed admin response\n");
        return -1;
    }
    return 0;
}

/* query and print the registered admin list */
static int list_admins(target_t target, unsigned int query_fn, uint32_t domain)
{
    unsigned char q[512];
    struct XCPadmresp rb;
    CK_RV rv;
    long qlen = xcpa_queryblock(q, sizeof(q), query_fn, (uint64_t)domain,
                                NULL, 0);

    if (qlen < 0) {
        fprintf(stderr, "xcpa_queryblock failed: %ld\n", qlen);
        return -1;
    }
    if (run_admin(q, (size_t)qlen, target, &rb, &rv) != 0)
        return -1;
    if (rv != CKR_OK) {
        fprintf(stderr, "admin query failed: rv=0x%lx reason=%u\n",
                (unsigned long)rv, rb.reason);
        return -1;
    }
    if (rb.payload != NULL)
        print_hex("registered admin list (DER)", rb.payload, rb.pllen);
    else
        printf("no administrators registered\n");
    return 0;
}

int main(int argc, char **argv)
{
    long adapter = -1, domain = -1;
    int dom_admin = 0, opt, i, rc = 1;
    const char *action;

    struct XCP_Module module = { .version = XCP_MOD_VERSION };
    target_t target = XCP_TGT_INIT;

    struct XCPadmresp state, rb;
    unsigned char tctr[XCP_ADMCTR_BYTES];
    unsigned char cmd[CMD_SIZE];
    unsigned char cert_buf[MAX_CERT_SIZE];
    unsigned char ski[MAX_SKI_SIZE];
    const unsigned char *payload = NULL;
    size_t payload_len = 0;
    long cmd_len;
    CK_RV rv;
    unsigned int fn = 0, query_fn, state_flags;
    int module_added = 0, lib_inited = 0;

    while ((opt = getopt(argc, argv, "a:D:dh")) != -1) {
        switch (opt) {
        case 'a': adapter = strtol(optarg, NULL, 0); break;
        case 'D': domain = strtol(optarg, NULL, 0); break;
        case 'd': dom_admin = 1; break;
        default:  usage(argv[0]); return 2;
        }
    }
    if (adapter < 0 || domain < 0 || domain > 255 || optind >= argc) {
        usage(argv[0]);
        return 2;
    }

    action = argv[optind++];
    query_fn    = dom_admin ? XCP_ADMQ_DOMADMIN : XCP_ADMQ_ADMIN;
    state_flags = dom_admin ? XCP_ADMFL_DOMAIN  : 0;

    if (strcmp(action, "login") == 0) {
        fn = dom_admin ? XCP_ADM_DOM_ADMIN_LOGIN : XCP_ADM_ADMIN_LOGIN;
        payload = admin_cert_der;
        payload_len = admin_cert_der_len;

        if (optind < argc) {
            FILE *f = fopen(argv[optind], "rb");

            if (f == NULL) {
                perror(argv[optind]);
                return 2;
            }
            payload_len = fread(cert_buf, 1, sizeof(cert_buf), f);
            fclose(f);
            if (payload_len == 0 || payload_len == sizeof(cert_buf)) {
                fprintf(stderr, "certificate file empty or too large\n");
                return 2;
            }
            payload = cert_buf;
        }
    } else if (strcmp(action, "logout") == 0) {
        int n;

        if (optind >= argc) {
            usage(argv[0]);
            return 2;
        }
        fn = dom_admin ? XCP_ADM_DOM_ADMIN_LOGOUT : XCP_ADM_ADMIN_LOGOUT;
        n = parse_hex(argv[optind], ski, sizeof(ski));
        if (n < 0) {
            fprintf(stderr, "invalid SKI hex string\n");
            return 2;
        }
        payload = ski;
        payload_len = (size_t)n;
    } else if (strcmp(action, "list") != 0) {
        usage(argv[0]);
        return 2;
    }

    /* 1. library init and target for adapter/domain */
    if (m_init() < 0) {
        fprintf(stderr, "m_init failed\n");
        return 1;
    }
    lib_inited = 1;

    module.flags = XCP_MFL_MODULE | XCP_MFL_PROBE;
    module.module_nr = (uint32_t)adapter;
    XCPTGTMASK_SET_DOM(module.domainmask, domain);
    if (m_add_module(&module, &target) != 0) {
        fprintf(stderr, "m_add_module failed for adapter %ld domain %ld\n",
                adapter, domain);
        goto out;
    }
    module_added = 1;

    if (fn == 0) {                       /* "list" */
        rc = list_admins(target, query_fn, (uint32_t)domain) == 0 ? 0 : 1;
        goto out;
    }

    /* 2. current module id and transaction counter */
    memset(&state, 0, sizeof(state));
    state.domain = (uint32_t)domain;
    if (xcpa_state(&state, target, state_flags) < 0) {
        fprintf(stderr, "xcpa_state failed\n");
        goto out;
    }

    /* 3. next transaction counter = current + 1 (128-bit big-endian) */
    memcpy(tctr, state.tctr, XCP_ADMCTR_BYTES);
    for (i = XCP_ADMCTR_BYTES - 1; i >= 0; i--) {
        if (++tctr[i] != 0)
            break;
    }

    /* 4. build the command block */
    memset(&rb, 0, sizeof(rb));
    rb.domain = dom_admin ? (uint32_t)domain : 0;   /* card commands: domain 0 */
    rb.domainInst = state.domainInst;
    memcpy(rb.module, state.module, sizeof(rb.module));
    memcpy(rb.modNr, state.modNr, sizeof(rb.modNr));
    memcpy(rb.modInst, state.modInst, sizeof(rb.modInst));

    cmd_len = xcpa_cmdblock(cmd, sizeof(cmd), fn, &rb, tctr,
                            payload, payload_len);
    if (cmd_len < 0) {
        fprintf(stderr, "xcpa_cmdblock failed: %ld\n", cmd_len);
        goto out;
    }
    print_hex("cmd", cmd, (size_t)cmd_len);

    /* 5 + 6. send and decode */
    if (run_admin(cmd, (size_t)cmd_len, target, &rb, &rv) != 0)
        goto out;

    if (rv != CKR_OK) {
        fprintf(stderr, "%s rejected by HSM: rv=0x%lx reason=%u\n", action,
                (unsigned long)rv, rb.reason);
        /* e.g. XCP_RSC_CERT_FMT, XCP_RSC_ADMINLIST_FULL, XCP_RSC_TCTR_VALUE,
         * XCP_RSC_LOGOUT_LAST_ADMIN, XCP_RSC_LOGOUT_NO_SINGLE_SIGN */
        goto out;
    }
    printf("%s accepted\n", action);

    /* 7. show the resulting admin list */
    list_admins(target, query_fn, (uint32_t)domain);
    rc = 0;

out:
    if (module_added)
        m_rm_module(&module, target);
    if (lib_inited)
        m_shutdown();
    return rc;
}
