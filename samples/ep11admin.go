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
	"fmt"
	"encoding/hex"
	"encoding/binary"
	"os"
	"strings"
	"strconv"
	"log"
        "encoding/asn1"
        "flag"
)

// ExtractSKIs parses a payload of concatenated SHA-256 SKIs
// and returns a slice of hex-encoded SKIs.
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

func adminAttrName(index uint32) string {
    switch index {
    case 1:
        return "XCP_ADMINT_SIGN_THR"
    case 2:
        return "XCP_ADMINT_REVOKE_THR"
    case 3:
        return "XCP_ADMINT_PERMS"
    case 4:
        return "XCP_ADMINT_MODE"
    case 5:
        return "XCP_ADMINT_STD"
    case 6:
        return "XCP_ADMINT_PERMS_EXT01"
    case 7:
        return "XCP_ADMINT_GEN_KTYPES"
    case 8:
        return "XCP_ADMINT_ECC_KTYPES"
    case 9:
        return "XCP_ADMINT_DIL_KTYPES"
    case 10:
        return "XCP_ADMINT_ADM_COMPL"
    default:
        return fmt.Sprintf("UNKNOWN_%d", index)
    }
}

type Permission struct {
        Name  string
        Value uint32
}

func AnalysePermissions(perm uint32) {

        permissions := []Permission{
                // Base permissions
                {"XCP_ADMP_WK_IMPORT", 0x00000001},
                {"XCP_ADMP_WK_EXPORT", 0x00000002},
                {"XCP_ADMP_WK_1PART", 0x00000004},
                {"XCP_ADMP_WK_RANDOM", 0x00000008},
                {"XCP_ADMP_1SIGN", 0x00000010},
                {"XCP_ADMP_CP_1SIGN", 0x00000020},
                {"XCP_ADMP_ZERO_1SIGN", 0x00000040},
                {"XCP_ADMP_NO_DOMAIN_IMPRINT", 0x00000080},
                {"XCP_ADMP_STATE_IMPORT", 0x00000100},
                {"XCP_ADMP_STATE_EXPORT", 0x00000200},
                {"XCP_ADMP_STATE_1PART", 0x00000400},
                {"XCP_ADMP_NO_EPX", 0x00000800},
                {"XCP_ADMP_NO_EPXVM", 0x00001000},
                {"XCP_ADMP_DO_NOT_DISTURB", 0x00002000},

                // Change permissions
                {"XCP_ADMP_CHG_WK_IMPORT", 0x00010000},
                {"XCP_ADMP_CHG_WK_EXPORT", 0x00020000},
                {"XCP_ADMP_CHG_WK_1PART", 0x00040000},
                {"XCP_ADMP_CHG_WK_RANDOM", 0x00080000},
                {"XCP_ADMP_CHG_SIGN_THR", 0x00100000},
                {"XCP_ADMP_CHG_REVOKE_THR", 0x00200000},
                {"XCP_ADMP_CHG_1SIGN", 0x00400000},
                {"XCP_ADMP_CHG_CP_1SIGN", 0x00800000},
                {"XCP_ADMP_CHG_ZERO_1SIGN", 0x01000000},
                {"XCP_ADMP_CHG_ST_IMPORT", 0x02000000},
                {"XCP_ADMP_CHG_ST_EXPORT", 0x04000000},
                {"XCP_ADMP_CHG_ST_1PART", 0x08000000},
                {"XCP_ADMP_CHG_NO_EPX", 0x20000000},
                {"XCP_ADMP_CHG_NO_EPXVM", 0x40000000},
                {"XCP_ADMP_CHG_DO_NOT_DISTURB", 0x80000000},
        }

        var enabled []string

        for _, p := range permissions {
                if perm&p.Value != 0 {
//                      fmt.Printf("✔ %s (0x%08X)\n", p.Name, p.Value)
                        enabled = append(enabled, p.Name)
                }
        }

        // Print all enabled permissions as a single | separated string
        if len(enabled) > 0 {
                fmt.Printf("    %s\n",strings.Join(enabled, " | "))
        }
}

func PrintAdminAttributes(data []byte) {
    if len(data)%8 != 0 {
        fmt.Errorf("invalid attribute buffer length: %d", len(data))
        return
    }

    for i := 0; i < len(data); i += 8 {
        index := binary.BigEndian.Uint32(data[i : i+4])
        value := binary.BigEndian.Uint32(data[i+4 : i+8])

        fmt.Printf("%-25s = 0x%08x (%d)\n",
            adminAttrName(index),
            value,
            value,
        )
        if (index==3) {
                AnalysePermissions(value)
        }
    }

}


func addAdmin( target ep11.Target_t, domain uint32, cert []byte, keys [][]byte,) error {

	resp, err := ep11.AdminCommand(
		target,
		domain,
		C.XCP_ADM_DOM_ADMIN_LOGIN,
		cert,
		keys,
	)
	if err != nil {
		return fmt.Errorf("add administrator failed: %w", err)
	}

	if len(resp.Response)%32 != 0 {
		return fmt.Errorf(
			"invalid administrator-list response length: %d",
			len(resp.Response),
		)
	}

	fmt.Println("Updated administrator list:")

	for _, admin := range ExtractSKIs(resp.Response) {
		fmt.Println(admin)
	}

	return nil
}

func removeAdmin( target ep11.Target_t, domain uint32, ski []byte, keys [][]byte,) error {

	resp, err := ep11.AdminCommand(
		target,
		domain,
		C.XCP_ADM_DOM_ADMIN_LOGOUT,
		ski,
		keys,
	)
	if err != nil {
		return fmt.Errorf("delete administrator failed: %w", err)
	}

	if len(resp.Response)%32 != 0 {
		return fmt.Errorf(
			"invalid administrator-list response length: %d",
			len(resp.Response),
		)
	}

	fmt.Println("Updated administrator list:")

	for _, admin := range ExtractSKIs(resp.Response) {
		fmt.Println(admin)
	}

	return nil
}
 
func listAdmins(target ep11.Target_t, domain uint32) ([]string, error)  {
        // EP11 admin list logic
	resp , err := ep11.AdminQuery(target,domain, C.XCP_ADMQ_DOMADMIN)        
        if err != nil {    
            return nil, err
        }
	return ExtractSKIs(resp.Response),nil
	
}

func setattr(target ep11.Target_t, domain uint32, keyBytes []byte) ( []byte, error)  {
      attrs := []ep11.AdminAttribute{
                {Attribute: C.XCP_ADMINT_SIGN_THR , Value: 1}, 
                {Attribute: C.XCP_ADMINT_REVOKE_THR, Value: 1},
                {Attribute: C.XCP_ADMINT_PERMS, Value: uint32(C.XCP_ADMP_WK_RANDOM | C.XCP_ADMP_WK_IMPORT | C.XCP_ADMP_WK_EXPORT | C.XCP_ADMP_WK_1PART | C.XCP_ADMP_1SIGN | C.XCP_ADMP_CHG_1SIGN | C.XCP_ADMP_CP_1SIGN | C.XCP_ADMP_CHG_SIGN_THR | C.XCP_ADMP_CHG_REVOKE_THR | C.XCP_ADMP_DO_NOT_DISTURB)}, 
        }


        attrsBytes      := ep11.GenerateAttributeBytes(attrs)

        resp , err := ep11.AdminCommand(target,domain, C.XCP_ADM_DOM_SET_ATTR,attrsBytes,[][]byte{keyBytes})        
        if err != nil {    
            return nil, err
        }

        return resp.Response, nil
}


func clearmek(target ep11.Target_t, domain uint32, keyBytes []byte) (  error)  {
 	_  , err := ep11.AdminCommand(target,domain, C.XCP_ADM_CLEAR_WK,nil,[][]byte{keyBytes})        
        if err != nil {    
            return err
        } 
	return nil
}

func genrandommek(target ep11.Target_t, domain uint32, keyBytes []byte) ( []byte, error)  {
 	resp , err := ep11.AdminCommand(target,domain, C.XCP_ADM_GEN_WK,nil,[][]byte{keyBytes})        
        if err != nil {    
            return nil,err
        } 
	return resp.Response,nil
}

func zero(target ep11.Target_t, domain uint32, keyBytes []byte) (  error)  {
 	_ , err := ep11.AdminCommand(target,domain, C.XCP_ADM_DOM_ZEROIZE,nil,[][]byte{keyBytes})        
        if err != nil {    
            return err
        } 
	return nil
}

func commit(target ep11.Target_t, domain uint32, keyBytes []byte) error {
    resp, err := ep11.AdminQuery(target, domain, C.XCP_ADMQ_NEXT_WK)
    if err != nil {
          fmt.Printf("Error reading next MEK pattern: %v\n", err)
          return err
    }

    resp, err = ep11.AdminCommand(target, domain, C.XCP_ADM_COMMIT_WK,resp.Response , [][]byte{keyBytes})
    if err != nil {
        return fmt.Errorf("commit failed: %v", err)
    }

    fmt.Printf("active mkvp %x\n", resp.Response)
    return nil
}

func final(target ep11.Target_t, domain uint32, keyBytes []byte) (  error)  {
       resp, err := ep11.AdminQuery(target, domain, C.XCP_ADMQ_NEXT_WK)
       if err != nil {
             fmt.Printf("Error reading next MEK pattern: %v\n", err)
	     return err
       }
       
 
	mkvp := resp.Response
        resp , err = ep11.AdminCommand(target,domain, C.XCP_ADM_FINALIZE_WK,mkvp[:],nil)        
        if err != nil {    
	    return err
        }
        fmt.Printf("active mkvp %x\n",resp.Response)
	return nil
}

func getattr(target ep11.Target_t, domain uint32) ( []byte, error)  {
        resp , err := ep11.AdminQuery(target,domain, C.XCP_ADMQ_DOM_ATTRS)        
        if err != nil {    
            fmt.Println(err)
            return nil, err
        }

        return resp.Response, nil
}


type replaceAdminPayload struct {
	OldSKI  []byte
	NewCert []byte
}

func replaceAdmin( target ep11.Target_t, domain uint32, oldSKI []byte, newCert []byte, keys [][]byte,) error {

	if len(oldSKI) != 32 {
		return fmt.Errorf(
			"invalid administrator SKI length: %d, expected 32",
			len(oldSKI),
		)
	}

	payload, err := asn1.Marshal(replaceAdminPayload{
		OldSKI:  oldSKI,
		NewCert: newCert,
	})
	if err != nil {
		return fmt.Errorf("cannot encode replace payload: %w", err)
	}

	resp, err := ep11.AdminCommand(
		target,
		domain,
		C.XCP_ADM_DOM_ADMIN_REPLACE,
		payload,
		keys,
	)
	if err != nil {
		return fmt.Errorf("replace failed: %w", err)
	}

	fmt.Println("Updated admin list:")

	admins := ExtractSKIs(resp.Response)

	for _, a := range admins {
		fmt.Println(a)
	}

	return nil
}


// isImprintMode: the domain is in imprint mode as long as no signing
// threshold is set (SIGN_THR == 0).
func isImprintMode(target ep11.Target_t, domain uint32) (bool, error) {
	attrs, err := getattr(target, domain)
	if err != nil {
		return false, err
	}
	for i := 0; i+8 <= len(attrs); i += 8 {
		idx := binary.BigEndian.Uint32(attrs[i : i+4])
		val := binary.BigEndian.Uint32(attrs[i+4 : i+8])
		if idx == C.XCP_ADMINT_SIGN_THR {
			return val == 0, nil
		}
	}
	return false, fmt.Errorf("XCP_ADMINT_SIGN_THR not found in domain attributes")
}


func main() {
        if len(os.Args) < 4 {
                fmt.Fprintf(os.Stderr,
                        "usage: %s <control-domain> <domain> <add|list|del|replace|setattr|getattr|clearmek|genrandommek|zero|final|imprint> [options]\n",
                        os.Args[0],
                )
                os.Exit(1)
        }
        
        controlDomain := os.Args[1]
        
        domain64, err := strconv.ParseUint(os.Args[2], 10, 32)
        if err != nil {
                log.Fatalf("invalid domain: %v", err)
        }
        domain := uint32(domain64)
        
        action := os.Args[3]
        args   := os.Args[4:]
        
        target := ep11.HsmInit(controlDomain)
        
        switch action {
        case "imprint":
                certBytes, err := ep11.LoadCertBytes(args)
                if err != nil {
                        log.Fatal(err)
			return
                }
                if err := addAdmin(target, domain, certBytes,nil); err != nil {
                        log.Fatal(err)
			return
                }
                keyBytes, err := ep11.LoadKeyBytes(args)
                if err != nil {
                        log.Fatal(err)
			return
                }
        
                _, err = setattr(target, domain,keyBytes)
                if err != nil {
                        log.Fatal(err)
			return
                }
        case "add":
        	fs := flag.NewFlagSet("add", flag.ExitOnError)
 
              	certFile := fs.String(
              		"cert-file",
              		"",
              		"administrator certificate",
              	)
               
              	certHex := fs.String(
              		"cert-hex",
              		"",
              		"administrator certificate as hex",
              	)
               
              	keyFile := fs.String(
              		"key-file",
              		"",
              		"administrator signing key",
              	)
               
              	if err := fs.Parse(args); err != nil {
              		log.Fatal(err)
              	}
               
              	//
              	// Preserve LoadCertBytes default behavior.
              	//
              	var certArgs []string
               
              	switch {
              	case *certFile != "":
              		certArgs = []string{"--cert-file", *certFile}
               
              	case *certHex != "":
              		certArgs = []string{"--cert-hex", *certHex}
               
              	default:
              		// Empty args means:
              		// CERTFILE if defined, otherwise DefaultCertHex.
              		certArgs = nil
              	}
               
              	certBytes, err := ep11.LoadCertBytes(certArgs)
              	if err != nil {
              		log.Fatalf("loading administrator certificate: %v", err)
              	}
               
        	imprint, err := isImprintMode(target, domain)
        	if err != nil {
        		log.Fatalf("cannot determine domain mode: %v", err)
        	}
        
        	var keys [][]byte
        
        	if imprint {
        		fmt.Println("Domain in imprint mode: no signature required")
        
        		if *keyFile != "" {
        			fmt.Println("Warning: --key-file ignored in imprint mode")
        		}
        	} else {
        		if *keyFile == "" {
        			log.Fatal("add requires --key-file in non-imprint mode")
        		}
        
        		keyBytes, err := ep11.LoadKeyBytes([]string{
        			"--key-file", *keyFile,
        		})
        		if err != nil {
        			log.Fatalf("loading signing key: %v", err)
        		}
        
        		keys = [][]byte{keyBytes}
        
        		fmt.Printf(
        			"Domain in non-imprint mode: signing with %s\n",
        			*keyFile,
        		)
        	}
        
        	if err := addAdmin(
        		target,
        		domain,
        		certBytes,
        		keys,
        	); err != nil {
        		log.Fatal(err)
        	}        
        case "del":
        	if len(args) < 1 {
        		log.Fatal("usage: del <ski-hex> [--key-file <key.pem>]")
        	}
        
        	// First argument is always the SKI
        	skiBytes, err := hex.DecodeString(strings.TrimSpace(args[0]))
        	if err != nil {
        		log.Fatalf("invalid administrator SKI: %v", err)
        	}
        
        	if len(skiBytes) != 32 {
        		log.Fatalf(
        			"invalid administrator SKI length: %d, expected 32",
        			len(skiBytes),
        		)
        	}
        
        	// Parse options only AFTER the positional SKI
        	fs := flag.NewFlagSet("del", flag.ExitOnError)
        
        	keyFile := fs.String(
        		"key-file",
        		"",
        		"administrator signing key",
        	)
        
        	if err := fs.Parse(args[1:]); err != nil {
        		log.Fatal(err)
        	}
        
        	imprint, err := isImprintMode(target, domain)
        	if err != nil {
        		log.Fatalf("cannot determine domain mode: %v", err)
        	}
        
        	var keys [][]byte
        
        	if imprint {
        		fmt.Println("Domain in imprint mode: no signature required")
        	} else {
        		var keyArgs []string
        
        		if *keyFile != "" {
        			keyArgs = []string{
        				"--key-file", *keyFile,
        			}
        		}
        
        		// If --key-file wasn't given, LoadKeyBytes(nil)
        		// retains your normal default-key behavior.
        		keyBytes, err := ep11.LoadKeyBytes(keyArgs)
        		if err != nil {
        			log.Fatalf(
        				"loading administrator signing key: %v",
        				err,
        			)
        		}
        
        		keys = [][]byte{keyBytes}
        
        		if *keyFile != "" {
        			fmt.Printf(
        				"Domain in non-imprint mode: signing with %s\n",
        				*keyFile,
        			)
        		} else {
        			fmt.Println(
        				"Domain in non-imprint mode: signing with default key",
        			)
        		}
        	}
        
        	if err := removeAdmin(
        		target,
        		domain,
        		skiBytes,
        		keys,
        	); err != nil {
        		log.Fatal(err)
        	} 
        case "list":
                admins, err := listAdmins(target, domain)
                if err != nil {
                        log.Fatal(err)
			return
                }
        
                for _, a := range admins {
                        fmt.Println(a)
                }
 
        case "setattr":
                keyBytes, err := ep11.LoadKeyBytes(args)
                if err != nil {
                        log.Fatal(err)
			return
                }
        
                param, err := setattr(target, domain,keyBytes)
                if err != nil {
                        log.Fatal(err)
			return
                }
                PrintAdminAttributes(param)

        case "getattr":
                param, err := getattr(target, domain)
                if err != nil {
                        log.Fatal(err)
			return
                }
                PrintAdminAttributes(param)

        case "clearmek":
                keyBytes, err := ep11.LoadKeyBytes(args)
                if err != nil {
                        log.Fatal(err)
			return
                }
                err = clearmek(target, domain,keyBytes)
                if err != nil {
                        log.Fatal(err)
			return
                }

        case "genrandommek":
                keyBytes, err := ep11.LoadKeyBytes(args)
                if err != nil {
                        log.Fatal(err)
			return
                }
                mek, err := genrandommek(target, domain,keyBytes)
                if err != nil {
                        log.Fatal(err)
			return
                }
		fmt.Printf("MEK verification pattern     %x\n", mek)

        case "zero":
                keyBytes, err := ep11.LoadKeyBytes(args)
                if err != nil {
                        log.Fatal(err)
			return
                }
                err = zero(target, domain,keyBytes)
                if err != nil {
                        log.Fatal(err)
			return
                }
        case "final":
                keyBytes, err := ep11.LoadKeyBytes(args)
                if err != nil {
                        log.Fatal(err)
			return
                }
                err = final(target, domain,keyBytes)
                if err != nil {
                        log.Fatal(err)
			return
                }
        case "commit":
                keyBytes, err := ep11.LoadKeyBytes(args)
                if err != nil {
                        log.Fatal(err)
			return
                }
                err = commit(target, domain,keyBytes)
                if err != nil {
                        log.Fatal(err)
			return
                }
        case "replace":
        	if len(args) < 1 {
        		log.Fatal(
        			"usage: replace <old-ski-hex> --cert-file <certificate.pem> [--key-file <key.pem>]",
        		)
        	}
        
        	oldSKI, err := hex.DecodeString(strings.TrimSpace(args[0]))
        	if err != nil {
        		log.Fatalf("invalid old SKI: %v", err)
        	}
        
        	if len(oldSKI) != 32 {
        		log.Fatalf(
        			"invalid old SKI length: %d, expected 32",
        			len(oldSKI),
        		)
        	}
        
        	fs := flag.NewFlagSet("replace", flag.ExitOnError)
        
        	certFile := fs.String(
        		"cert-file",
        		"",
        		"replacement administrator certificate",
        	)
        
        	keyFile := fs.String(
        		"key-file",
        		"",
        		"administrator signing key",
        	)
        
        	if err := fs.Parse(args[1:]); err != nil {
        		log.Fatal(err)
        	}
        
        	if *certFile == "" {
        		log.Fatal("replace requires --cert-file")
        	}
        
        	//
        	// Load replacement certificate
        	//
        	certBytes, err := ep11.LoadCertBytes([]string{
        		"--cert-file", *certFile,
        	})
        	if err != nil {
        		log.Fatalf(
        			"loading replacement certificate %s: %v",
        			*certFile,
        			err,
        		)
        	}
        
        	fmt.Printf(
        		"Replacement certificate: %s (%d bytes)\n",
        		*certFile,
        		len(certBytes),
        	)
        
        	//
        	// Determine whether authentication is required
        	//
        	imprint, err := isImprintMode(target, domain)
        	if err != nil {
        		log.Fatalf("cannot determine domain mode: %v", err)
        	}
        
        	var keys [][]byte
        
        	if imprint {
        
        		fmt.Println(
        			"Domain in imprint mode: replace does not require a signature",
        		)
        
        		if *keyFile != "" {
        			fmt.Println(
        				"Warning: --key-file ignored in imprint mode",
        			)
        		}
        
        	} else {
        
        		if *keyFile == "" {
        			log.Fatal(
        				"replace requires --key-file in non-imprint mode",
        			)
        		}
        
        		keyBytes, err := ep11.LoadKeyBytes([]string{
        			"--key-file", *keyFile,
        		})
        		if err != nil {
        			log.Fatalf(
        				"loading signing key %s: %v",
        				*keyFile,
        				err,
        			)
        		}
        
        		keys = [][]byte{keyBytes}
        
        		fmt.Printf(
        			"Domain in non-imprint mode: signing with %s\n",
        			*keyFile,
        		)
        	}
        
        	//
        	// Execute administrator replacement
        	//
        	if err := replaceAdmin(
        		target,
        		domain,
        		oldSKI,
        		certBytes,
        		keys,
        	); err != nil {
        		log.Fatal(err)
        	}
        default:
                log.Fatalf("unknown action: %q (expected add|list|del|setattr|getattr|clearmek|genrandommek|zero|imprint|commit)", action)
        }
}
