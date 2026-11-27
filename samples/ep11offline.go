package main

/*
#cgo CFLAGS: -I/usr/include/ep11 -I/usr/include/opencryptoki
#include <stdint.h>
#include <ep11.h>
#include <openssl/evp.h>
#include <stdlib.h>
*/
import "C"

import "github.com/jyg007/ep11go/ep11"

import (
	"encoding/hex"
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"unsafe"
)

func usage() {
	fmt.Fprintf(os.Stderr,
		`usage:
  %s <control-domain> <domain> query <query-type>
  %s <control-domain> <domain> raw <DER-hex>

examples:
  %s 0.45 46 query 3
  %s 0.45 46 raw 3082036c040400000002...

`,
		os.Args[0],
		os.Args[0],
		os.Args[0],
		os.Args[0],
	)
}

func ExtractSKIs(payload []byte) []string {
    const skiSize = 32
    count := len(payload) / skiSize


    skis := make([]string, 0, count)


    for i := 0; i < count; i++ {
        start := i * skiSize
        end := start + skiSize
        skis = append(skis, hex.EncodeToString(payload[start:end]))
    }

    // Optional: handle trailing/partial data
    if len(payload)%skiSize != 0 {
        remainder := payload[count*skiSize:]
        fmt.Printf("Trailing/Partial Data (%d bytes): %x\n", len(remainder), remainder)
    }


    return skis
}

func GetAdminThresholds(data []byte) (uint32, uint32, error) {
    if len(data)%8 != 0 {
        return 0, 0, fmt.Errorf(
            "invalid attribute buffer length: %d",
            len(data),
        )
    }

    var sigThr uint32
    var revThr uint32

    var foundSig bool
    var foundRev bool

    for i := 0; i < len(data); i += 8 {

        index :=
            binary.BigEndian.Uint32(
                data[i : i+4],
            )

        value :=
            binary.BigEndian.Uint32(
                data[i+4 : i+8],
            )

        switch index {

        case uint32(C.XCP_ADMINT_SIGN_THR):
            sigThr = value
            foundSig = true

        case uint32(C.XCP_ADMINT_REVOKE_THR):
            revThr = value
            foundRev = true
        }
    }

    if !foundSig {
        return 0, 0, fmt.Errorf(
            "XCP_ADMINT_SIGN_THR not present",
        )
    }

    if !foundRev {
        return 0, 0, fmt.Errorf(
            "XCP_ADMINT_REVOKE_THR not present",
        )
    }

    return sigThr, revThr, nil
}

func getControlPoints(
	target ep11.Target_t,
	domain uint32,
) ([]byte, error) {

	resp, err := ep11.AdminQuery(
		target,
		domain,
		C.XCP_ADMQ_DOM_CTRLPOINTS,
	)
	if err != nil {
		return nil, fmt.Errorf(
			"Control Points AdminQuery failed: %w",
			err,
		)
	}

	return resp.Response, nil
}

/*
 * queryAdminInfo
 *
 * Performs the same AdminQuery used by _AdminCommand(), then displays
 * the values needed to construct the administrative block.
 *
 * In particular:
 *
 *     Domain
 *     ModuleIdentifier
 *     TransactionCtr
 *     Increment16ByteCounter(TransactionCtr)
 *
 * The CURRENT transaction counter is printed for -Dtke.tctr because
 * our patched TKE increments the counter itself.
 */
func queryAdminInfo(
	target ep11.Target_t,
	domain uint32,
) error {

	resp, err := ep11.AdminQuery(
		target,
		domain,
		C.XCP_ADMQ_DOMADMIN,
	)
	if err != nil {
		return fmt.Errorf("AdminQuery failed: %w", err)
	}

	//nextCtr := ep11.Increment16ByteCounter(resp.TransactionCtr)

	/*
	 * TKE's setters expect Domain and ModuleIdentifier as an
	 * ASN.1 DER OCTET STRING, i.e.:
	 *
	 *     04 <length> <value>
	 *
	 * Both values here are short enough to use the one-byte DER length.
	 */
	derOctetString := func(b []byte) []byte {
		if len(b) >= 128 {
			panic("DER long-form length not implemented")
		}

		out := make([]byte, 2+len(b))
		out[0] = 0x04
		out[1] = byte(len(b))
		copy(out[2:], b)

		return out
	}

	controlPoints, err := getControlPoints(target, domain)
	if err != nil {
		return err
	}

attrsResp, err := ep11.AdminQuery(
    target,
    domain,
    C.XCP_ADMQ_DOM_ATTRS,
)
if err != nil {
    return fmt.Errorf(
        "domain attributes AdminQuery failed: %w",
        err,
    )
}

sigThr, revThr, err :=
    GetAdminThresholds(
        attrsResp.Response,
    )

if err != nil {
    return fmt.Errorf(
        "cannot read domain thresholds: %w",
        err,
    )
}

	domainDER := derOctetString(resp.Domain)
	moduleDER := derOctetString(resp.ModuleIdentifier)

adminresp, err := ep11.AdminQuery(
    target,
    domain,
    C.XCP_ADMQ_DOMADMIN,
)
skis := ExtractSKIs(adminresp.Response)

currentMEK := "0"
pendingMEK := "0"
 
currentResp, err := ep11.AdminQuery(
    target,
    domain,
    C.XCP_ADMQ_WK,
)
 
if err == nil && len(currentResp.Response) > 0 {
    currentMEK = hex.EncodeToString(
        currentResp.Response,
    )
}
 
pendingResp, err := ep11.AdminQuery(
    target,
    domain,
    C.XCP_ADMQ_NEXT_WK,
)
 
if err == nil && len(pendingResp.Response) > 0 {
    pendingMEK = hex.EncodeToString(
        pendingResp.Response,
    )
}
	fmt.Println()
	fmt.Println("EP11 AdminQuery values")
	fmt.Println("----------------------")

	fmt.Printf("Domain raw                    : %x\n", resp.Domain)
//	fmt.Printf("Domain length                 : %d bytes\n", len(resp.Domain))
//	fmt.Printf("Domain DER                    : %x\n", domainDER)

//	fmt.Printf("ModuleIdentifier raw          : %x\n", resp.ModuleIdentifier)
//	fmt.Printf("ModuleIdentifier length       : %d bytes\n", len(resp.ModuleIdentifier))
//	fmt.Printf("ModuleIdentifier DER          : %x\n", moduleDER)

	fmt.Printf("TransactionCtr current        : %x\n", resp.TransactionCtr)
//	fmt.Printf("TransactionCtr next           : %x\n", nextCtr)
	fmt.Printf("ControlPoints raw             : %x\n", controlPoints)
	fmt.Println()

	fmt.Println()
	fmt.Println("Values to use with tkeoffline")
	fmt.Println("-----------------------------")

	fmt.Printf("DOMAIN=%d\n", domain)
	fmt.Printf("ADMINDOMAIN=%x\n", domainDER)
	fmt.Printf("MODULEID=%x\n", moduleDER)
	fmt.Printf("CTRLP=%x\n", controlPoints)
        fmt.Printf("SIGTHR=%d\n", sigThr)
        fmt.Printf("REVTHR=%d\n", revThr)
	fmt.Printf("ALLOWED_SKIS=%s\n", strings.Join(skis, ","))

	// Your patched TKE increments the counter itself,
	// therefore supply the current counter, not nextCtr.
	fmt.Printf("TCTR=%x\n", resp.TransactionCtr)

	fmt.Printf( "MEK=%s %s\n", currentMEK,pendingMEK)


	return nil
}

/*
 * decodeDERHex
 *
 * Accepts:
 *
 *     3082036c...
 *
 * or:
 *
 *     0x3082036c...
 *
 * Whitespace and ':' are ignored, so copied xxd output is also accepted.
 */
func decodeDERHex(s string) ([]byte, error) {

	s = strings.TrimSpace(s)

	if strings.HasPrefix(s, "0x") ||
		strings.HasPrefix(s, "0X") {
		s = s[2:]
	}

	replacer := strings.NewReplacer(
		" ", "",
		"\t", "",
		"\n", "",
		"\r", "",
		":", "",
	)

	s = replacer.Replace(s)

	if s == "" {
		return nil, fmt.Errorf("DER value is empty")
	}

	if len(s)%2 != 0 {
		return nil, fmt.Errorf(
			"DER hex has an odd number of characters (%d)",
			len(s),
		)
	}

	derBytes, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("invalid DER hexadecimal: %w", err)
	}

	return derBytes, nil
}

/*
 * dumpDER
 *
 * For now this validates and displays exactly the byte sequence that
 * would be passed to the low-level EP11 administrative call.
 */
func dumpDER(derBytes []byte) error {

	if len(derBytes) == 0 {
		return fmt.Errorf("empty DER request")
	}

	fmt.Println()
	fmt.Printf("DER length : %d bytes\n", len(derBytes))
	fmt.Printf("DER        : %X\n", derBytes)

	/*
	 * The TKE administrative block we are currently analysing is a DER
	 * SEQUENCE, therefore normally begins with tag 0x30.
	 */
	if derBytes[0] != 0x30 {
		fmt.Printf(
			"WARNING: first byte is %02X, expected 30 for a DER SEQUENCE\n",
			derBytes[0],
		)
	}

	return nil
}

func queryDomainInfo(
    target ep11.Target_t,
    domain uint32,
) error {

    var info C.CK_IBM_DOMAIN_INFO

    infoLen :=
        C.CK_ULONG(unsafe.Sizeof(info))

    rv := C.m_get_xcp_info(
        C.CK_VOID_PTR(
            unsafe.Pointer(&info),
        ),
        &infoLen,
        C.CK_IBM_XCPQ_DOMAIN,
        0,
        C.target_t(target),
    )

    if rv != C.CKR_OK {
        return fmt.Errorf(
            "m_get_xcp_info(CK_IBM_XCPQ_DOMAIN) failed: 0x%x",
            uint64(rv),
        )
    }

    wk := C.GoBytes(
        unsafe.Pointer(&info.wk[0]),
        C.XCP_KEYCSUM_BYTES,
    )

    nextwk := C.GoBytes(
        unsafe.Pointer(&info.nextwk[0]),
        C.XCP_KEYCSUM_BYTES,
    )

    mode := C.GoBytes(
        unsafe.Pointer(&info.mode[0]),
        8,
    )

    /*
     * Build exactly what Java expects in getResponse(0):
     *
     *  0..3   domain
     *  4..35  current WK VP
     * 36..67  pending WK VP
     * 68..71  flags
     * 72..    mode
     */
    response := make([]byte, 0, 80)

    var tmp [4]byte

    binary.BigEndian.PutUint32(
        tmp[:],
        uint32(info.domain),
    )

    response = append(response, tmp[:]...)
    response = append(response, wk...)
    response = append(response, nextwk...)

    binary.BigEndian.PutUint32(
        tmp[:],
        uint32(info.flags),
    )

    response = append(response, tmp[:]...)
    response = append(response, mode...)

    fmt.Printf(
        "Domain info payload HEX : %x\n",
        response,
    )

    return nil
}

type XCPAdminRequest struct {
	FunctionID     []byte
	Domain         []byte
	Administrative []byte
	Signatures     []byte
}

/*
 * executeRawDER
 *
 * IMPORTANT:
 *
 * Do NOT call _AdminCommand() here.
 *
 * _AdminCommand() would create another AdminBlock around derBytes:
 *
 *     AdminBlock{
 *         AdmFunctionId:    ...,
 *         Domain:           ...,
 *         ModuleIdentifier: ...,
 *         TransactionCtr:   ...,
 *         Payload:          derBytes,
 *     }
 */

func executeRawDER(
	target ep11.Target_t,
	domain uint32,
	derBytes []byte,
	signatureBytes []byte,
) error {

	if len(derBytes) == 0 {
		return fmt.Errorf("empty xcpAdminBlk DER")
	}

	/*
	 * Validate the command as an xcpAdminBlk.
	 */
	var block ep11.AdminBlock

	rest, err := asn1.Unmarshal(derBytes, &block)
	if err != nil {
		return fmt.Errorf(
			"cannot decode xcpAdminBlk: %w",
			err,
		)
	}

	if len(rest) != 0 {
		return fmt.Errorf(
			"xcpAdminBlk has %d trailing bytes: %x",
			len(rest),
			rest,
		)
	}

	fmt.Println()
	fmt.Println("xcpAdminBlk")
	fmt.Println("-----------")

	fmt.Printf("Target domain      : %d\n", domain)
	fmt.Printf("DER length         : %d bytes\n", len(derBytes))
//	fmt.Printf("AdmFunctionId      : %x\n", block.AdmFunctionId)
//	fmt.Printf("AdminDomain        : %x\n", block.Domain)
//	fmt.Printf("ModuleIdentifier   : %x\n", block.ModuleIdentifier)
	fmt.Printf("TransactionCtr     : %x\n", block.TransactionCtr)
//	fmt.Printf("Payload length     : %d bytes\n", len(block.Payload))

	fmt.Println()

	if len(signatureBytes) == 0 {
		fmt.Println("Mode                : UNSIGNED")
		fmt.Println("Signatures length   : 0")
	} else {
		fmt.Println("Mode                : SIGNED")
//		fmt.Printf("Signatures length   : %d bytes\n", len(signatureBytes))
//		fmt.Printf("Signatures DER      : %x\n", signatureBytes)
	}

	/*
	 * Exactly what _AdminCommand() eventually does:
	 *
	 * EP11admin(target, derBytes, signatures)
	 */
	response, err := ep11.EP11admin(
		target,
		derBytes,
		signatureBytes,
	)
	if err != nil {
		return fmt.Errorf(
			"EP11admin/m_admin failed: %w",
			err,
		)
	}

	fmt.Println()
	fmt.Println("m_admin succeeded")
//	fmt.Printf("Response length     : %d bytes\n", len(response))
	fmt.Printf("Response DER        : %x\n", response)

	var rspBlock ep11.AdminResponseBlock

	responseRest, err := asn1.Unmarshal(response, &rspBlock)
	if err != nil {
		return fmt.Errorf(
			"response ASN.1 decode failed: %w",
			err,
		)
	}

	fmt.Printf("ResponseCode        : %x\n",
		rspBlock.ResponseCode)

	if len(responseRest) != 0 {
		fmt.Printf("Trailing bytes      : %x\n",
			responseRest)
	}

	return nil
}

func main() {

	if len(os.Args) < 4 {
		usage()
		os.Exit(1)
	}

	controlDomain := os.Args[1]

	domain64, err := strconv.ParseUint(
		os.Args[2],
		10,
		32,
	)
	if err != nil {
		log.Fatalf(
			"invalid domain %q: %v",
			os.Args[2],
			err,
		)
	}

	domain := uint32(domain64)

	action := strings.ToLower(os.Args[3])
	args := os.Args[4:]

	/*
	 * Exactly the same initialization as your ep11admin.
	 */
	target := ep11.HsmInit(controlDomain)

	switch action {

	case "query":
            if len(args) != 0 {
                log.Fatalf(
                    "usage: %s <control-domain> <domain> query",
                    os.Args[0],
                )
            }

            if err := queryAdminInfo(target, domain); err != nil {
               log.Fatal(err)
            }
        case "raw":
        
        	if len(args) < 1 || len(args) > 2 {
        		log.Fatalf(
        			"usage: %s <control-domain> <domain> raw <DER-hex> [signature-hex]",
        			os.Args[0],
        		)
        	}
        
        	derBytes, err := decodeDERHex(args[0])
        	if err != nil {
        		log.Fatalf("invalid command DER: %v", err)
        	}
        
        	var signatureBytes []byte
        
        	if len(args) == 2 {
        		signatureBytes, err = decodeDERHex(args[1])
        		if err != nil {
        			log.Fatalf("invalid signature DER: %v", err)
        		}
        	}
        
        	if err := executeRawDER(
        		target,
        		domain,
        		derBytes,
        		signatureBytes,
        	); err != nil {
        		log.Fatal(err)
        	}

        case "domaininfo":
        
            if len(args) != 0 {
                log.Fatalf(
                    "usage: %s <control-domain> <domain> domaininfo",
                    os.Args[0],
                )
            }
        
            if err := queryDomainInfo(target, domain); err != nil {
                log.Fatal(err)
            }

	default:

		fmt.Fprintf(
			os.Stderr,
			"unknown action %q\n\n",
			action,
		)

		usage()
		os.Exit(1)
	}
}
