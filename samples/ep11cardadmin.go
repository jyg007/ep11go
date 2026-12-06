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
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	//"strconv"
	"log"
	"unsafe"
)

func sessions(target ep11.Target_t) error {

	max, available, err := GetSessionInfo(target)
	if err != nil {
		return err
	}

	fmt.Println("EP11 module session information")
	fmt.Printf("Maximum EP11 sessions   : %d\n", max)
	fmt.Printf("Available EP11 sessions : %d\n", available)

	if available <= max {
		fmt.Printf("Used EP11 sessions      : %d\n",
			max-available)
	}

	return nil
}

func clearSessions(
	target ep11.Target_t,
	keyBytes []byte,
) error {

	_, err := ep11.ModuleAdminCommand(
		target,
		C.XCP_ADM_SESSION_REMOVE,
		nil,
		[][]byte{keyBytes},
	)

	if err != nil {
		return fmt.Errorf(
			"SESSION_REMOVE failed: %w",
			err,
		)
	}

	fmt.Println("EP11 sessions removed")
	return nil
}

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
			//                        fmt.Printf("✔ %s (0x%08X)\n", p.Name, p.Value)
			enabled = append(enabled, p.Name)
		}
	}
	// Print all enabled permissions as a single | separated string
	if len(enabled) > 0 {
		//               fmt.Println("\nAll enabled permissions:")
		fmt.Println(strings.Join(enabled, " | "))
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
		if index == 3 {
			AnalysePermissions(value)
		}
	}

}

func addAdmin(target ep11.Target_t, cert []byte) error {

	resp, err := ep11.ModuleAdminCommand(target, C.XCP_ADM_ADMIN_LOGIN, cert, nil)
	if err != nil {
		fmt.Println(err)
	}
	admins := ExtractSKIs(resp.Response)
	fmt.Println("Upload admin list:")
	for _, a := range admins {
		fmt.Println(a)
	}
	return nil
}

func removeAdmin(target ep11.Target_t, ski []byte) error {
	// EP11 admin remove logic
	resp, err := ep11.ModuleAdminCommand(target, C.XCP_ADM_ADMIN_LOGOUT, ski, nil)
	if err != nil {
		fmt.Println(err)
	}
	admins := ExtractSKIs(resp.Response)
	fmt.Println("Upload admin list:")
	for _, a := range admins {
		fmt.Println(a)
	}
	return nil
}

func listAdmins(target ep11.Target_t) ([]string, error) {
	// EP11 admin list logic
	resp, err := ep11.AdminQuery(target, 0, C.XCP_ADMQ_ADMIN)
	if err != nil {
		return nil, err
	}
	return ExtractSKIs(resp.Response), nil

}

func setattr(target ep11.Target_t, keyBytes []byte) ([]byte, error) {
	attrs := []ep11.AdminAttribute{
		{Attribute: C.XCP_ADMINT_SIGN_THR, Value: 1},
		{Attribute: C.XCP_ADMINT_REVOKE_THR, Value: 1},
		{Attribute: C.XCP_ADMINT_PERMS, Value: uint32(C.XCP_ADMP_1SIGN | C.XCP_ADMP_CHG_SIGN_THR | C.XCP_ADMP_CHG_REVOKE_THR | C.XCP_ADMP_CHG_1SIGN | C.XCP_ADMP_CHG_ZERO_1SIGN | C.XCP_ADMP_CHG_ST_IMPORT | C.XCP_ADMP_CHG_ST_EXPORT | C.XCP_ADMP_CHG_ST_1PART | C.XCP_ADMP_CHG_DO_NOT_DISTURB)},
	}

	attrsBytes := ep11.GenerateAttributeBytes(attrs)

	resp, err := ep11.ModuleAdminCommand(target, C.XCP_ADM_SET_ATTR, attrsBytes, [][]byte{keyBytes})
	if err != nil {
		fmt.Println(err)
		return nil, err
	}

	return resp.Response, nil
}

func getattr(target ep11.Target_t) ([]byte, error) {
	resp, err := ep11.AdminQuery(target, 0, C.XCP_ADMQ_ATTRS)
	if err != nil {
		fmt.Println(err)
		return nil, err
	}

	return resp.Response, nil
}

func zero(target ep11.Target_t, keyBytes []byte) error {
	/*
	   _ , err := ep11.ModuleAdminCommand(target, C.XCP_ADM_ZEROIZE,nil,[][]byte{keyBytes})
	   if err != nil {
	       return err
	   }
	*/
	return nil
}

func GetSessionInfo(target ep11.Target_t) (uint32, uint32, error) {

	var caps C.uint32_t
	capsLen := C.CK_ULONG(C.sizeof_uint32_t)

	rc := C.m_get_xcp_info(
		C.CK_VOID_PTR(unsafe.Pointer(&caps)),
		&capsLen,
		C.CK_IBM_XCPQ_EXT_CAPS,
		0,
		C.target_t(target),
	)

	if rc != C.CKR_OK {
		return 0, 0, fmt.Errorf(
			"EXT_CAPS failed: 0x%x", uint64(rc),
		)
	}

	if capsLen != C.CK_ULONG(C.sizeof_uint32_t) {
		return 0, 0, fmt.Errorf(
			"unexpected EXT_CAPS length: %d", capsLen,
		)
	}

	if caps == 0 {
		return 0, 0, fmt.Errorf(
			"extended capabilities unavailable",
		)
	}

	values := make([]C.uint32_t, int(caps)*2)

	valuesLen := C.CK_ULONG(
		len(values) * int(C.sizeof_uint32_t),
	)

	rc = C.m_get_xcp_info(
		C.CK_VOID_PTR(unsafe.Pointer(&values[0])),
		&valuesLen,
		C.CK_IBM_XCPQ_EXT_CAPLIST,
		0,
		C.target_t(target),
	)

	if rc != C.CKR_OK {
		return 0, 0, fmt.Errorf(
			"EXT_CAPLIST failed: 0x%x", uint64(rc),
		)
	}

	if valuesLen%C.CK_ULONG(2*C.sizeof_uint32_t) != 0 {
		return 0, 0, fmt.Errorf(
			"invalid EXT_CAPLIST length: %d", valuesLen,
		)
	}

	var maxSessions uint32
	var availSessions uint32
	var foundMax, foundAvail bool
	count := int(valuesLen) / int(C.sizeof_uint32_t)

	if count > len(values) {
		return 0, 0, fmt.Errorf(
			"EXT_CAPLIST exceeds allocated buffer",
		)
	}

	for i := 0; i+1 < count; i += 2 {

		switch values[i] {

		case C.CK_IBM_XCPXQ_MAX_SESSIONS:
			maxSessions = uint32(values[i+1])
			foundMax = true

		case C.CK_IBM_XCPXQ_AVAIL_SESSIONS:
			availSessions = uint32(values[i+1])
			foundAvail = true
		}
	}

	if !foundMax || !foundAvail {
		return 0, 0, fmt.Errorf(
			"session capabilities not available",
		)
	}

	return maxSessions, availSessions, nil
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintf(os.Stderr,
			"usage: %s <control-domain> <add|list|remove|setattr|getattr|zero|sessions|clearsessions> [options]\n",
			os.Args[0],
		)
		os.Exit(1)
	}

	controlDomain := os.Args[1]

	action := os.Args[2]
	args := os.Args[3:]

	target := ep11.HsmInit(controlDomain)

	switch action {

	case "add":
		certBytes, err := ep11.LoadCertBytes(args)
		if err != nil {
			log.Fatal(err)
		}

		if err := addAdmin(target, certBytes); err != nil {
			log.Fatal(err)
		}

	case "remove":
		skiBytes, err := ep11.LoadSKIBytes(args)
		if err != nil {
			log.Fatal(err)
		}

		if err := removeAdmin(target, skiBytes); err != nil {
			log.Fatal(err)
		}

	case "list":
		admins, err := listAdmins(target)
		if err != nil {
			log.Fatal(err)
		}

		for _, a := range admins {
			fmt.Println(a)
		}

	case "setattr":
		keyBytes, err := ep11.LoadKeyBytes(args)
		if err != nil {
			log.Fatal(err)
		}

		param, err := setattr(target, keyBytes)
		if err != nil {
			log.Fatal(err)
		}
		PrintAdminAttributes(param)

	case "getattr":
		param, err := getattr(target)
		if err != nil {
			log.Fatal(err)
		}
		PrintAdminAttributes(param)

	case "zero":
		fmt.Printf("Use HMC zeroify action instead\n")
		/*
		   keyBytes, err := ep11.LoadKeyBytes(args)
		   if err != nil {
		           log.Fatal(err)
		   }
		   err = zero(target, keyBytes)
		   if err != nil {
		           log.Fatal(err)
		   }
		*/
	case "sessions":

		if err := sessions(target); err != nil {
			log.Fatal(err)
		}

	case "clearsessions":

		keyBytes, err := ep11.LoadKeyBytes(args)
		if err != nil {
			log.Fatal(err)
		}

		if err := clearSessions(target, keyBytes); err != nil {
			log.Fatal(err)
		}
	default:
		log.Fatalf("unknown action: %q (expected add, list, or remove)", action)
	}
}
