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
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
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

	nextCtr := ep11.Increment16ByteCounter(resp.TransactionCtr)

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

	domainDER := derOctetString(resp.Domain)
	moduleDER := derOctetString(resp.ModuleIdentifier)

	fmt.Println()
	fmt.Println("EP11 AdminQuery values")
	fmt.Println("----------------------")

	fmt.Printf("Domain raw                    : %x\n", resp.Domain)
	fmt.Printf("Domain length                 : %d bytes\n", len(resp.Domain))
	fmt.Printf("Domain DER                    : %x\n", domainDER)

	fmt.Printf("ModuleIdentifier raw          : %x\n", resp.ModuleIdentifier)
	fmt.Printf("ModuleIdentifier length       : %d bytes\n", len(resp.ModuleIdentifier))
	fmt.Printf("ModuleIdentifier DER          : %x\n", moduleDER)

	fmt.Printf("TransactionCtr current        : %x\n", resp.TransactionCtr)
	fmt.Printf("TransactionCtr next           : %x\n", nextCtr)

	fmt.Println()
	fmt.Println("Values to use with tkeoffline")
	fmt.Println("-----------------------------")

	fmt.Printf("DOMAIN=%d\n", domain)
	fmt.Printf("ADMINDOMAIN=%x\n", domainDER)
	fmt.Printf("MODULEID=%x\n", moduleDER)

	// Your patched TKE increments the counter itself,
	// therefore supply the current counter, not nextCtr.
	fmt.Printf("TCTR=%x\n", resp.TransactionCtr)

	fmt.Println("------------")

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
	fmt.Printf("AdmFunctionId      : %x\n", block.AdmFunctionId)
	fmt.Printf("AdminDomain        : %x\n", block.Domain)
	fmt.Printf("ModuleIdentifier   : %x\n", block.ModuleIdentifier)
	fmt.Printf("TransactionCtr     : %x\n", block.TransactionCtr)
	fmt.Printf("Payload length     : %d bytes\n", len(block.Payload))

	fmt.Println()

	if len(signatureBytes) == 0 {
		fmt.Println("Mode                : UNSIGNED")
		fmt.Println("Signatures length   : 0")
	} else {
		fmt.Println("Mode                : SIGNED")
		fmt.Printf("Signatures length   : %d bytes\n", len(signatureBytes))
		fmt.Printf("Signatures DER      : %x\n", signatureBytes)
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
	fmt.Printf("Response length     : %d bytes\n", len(response))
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
