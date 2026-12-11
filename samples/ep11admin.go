// Package main provides ep11admin, a command-line administration tool for
// IBM Crypto Express (CEX) Enterprise PKCS#11 (EP11) cryptographic coprocessor domains.
//
// It supports administrator lifecycle management (imprint, add, del, replace, list),
// domain attribute and permission configuration, and master wrapping key (WK / MEK)
// management (generate, clear, commit, finalize, zeroize, query origins).
package main

/*
#cgo CFLAGS: -I/usr/include/ep11 -I/usr/include/opencryptoki
#include <stdint.h>
#include <ep11.h>
*/
import "C"

import (
	"bufio"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"

	"github.com/jyg007/ep11go/ep11"
)

// ============================================================================
// Types & Constants
// ============================================================================

// replaceAdminPayload defines the ASN.1 structure expected by XCP_ADM_DOM_ADMIN_REPLACE.
type replaceAdminPayload struct {
	OldSKI  []byte
	NewCert []byte
}

// Permission represents a bitmask flag and its human-readable EP11 identifier.
type Permission struct {
	Name  string
	Value uint32
}

// adminPermissions defines the set of all standard and change permissions.
var adminPermissions = []Permission{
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

// adminAttrName maps an EP11 attribute index to its symbolic name.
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

// ============================================================================
// Output & Formatting Helpers
// ============================================================================

// ExtractSKIs parses a payload of concatenated 32-byte SHA-256 Subject Key Identifiers (SKIs).
func ExtractSKIs(payload []byte) []string {
	const skiSize = 32

	count := len(payload) / skiSize
	skis := make([]string, 0, count)

	for i := 0; i < count; i++ {
		start := i * skiSize
		end := start + skiSize
		skis = append(skis, hex.EncodeToString(payload[start:end]))
	}

	if len(payload)%skiSize != 0 {
		remainder := payload[count*skiSize:]
		fmt.Printf("Trailing/Partial Data (%d bytes): %x\n", len(remainder), remainder)
	}

	return skis
}

// AnalysePermissions prints all active bitmask flags for the given permission mask.
func AnalysePermissions(perm uint32) {
	var enabled []string

	for _, p := range adminPermissions {
		if perm&p.Value != 0 {
			enabled = append(enabled, p.Name)
		}
	}

	if len(enabled) > 0 {
		fmt.Printf("    %s\n", strings.Join(enabled, " | "))
	}
}

// PrintAdminAttributes formats and displays binary EP11 domain attributes (pairs of 4-byte index + 4-byte value).
func PrintAdminAttributes(data []byte) {
	if len(data)%8 != 0 {
		fmt.Fprintf(os.Stderr, "invalid attribute buffer length: %d\n", len(data))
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

// ============================================================================
// EP11 Low-Level Wrappers
// ============================================================================

// isImprintMode checks if the domain is in imprint mode (XCP_ADMINT_SIGN_THR == 0).
func isImprintMode(target ep11.Target_t, domain uint32) (bool, error) {
	if os.Getenv("EP11_XPNUM_DEBUG") == "1" {
		reader := bufio.NewReader(os.Stdin)
		for {
			fmt.Print("Is the domain in imprint mode? (y/n): ")
			input, err := reader.ReadString('\n')
			if err != nil {
				return false, fmt.Errorf("reading imprint mode: %w", err)
			}
			switch strings.ToLower(strings.TrimSpace(input)) {
			case "y", "yes":
				return true, nil
			case "n", "no":
				return false, nil
			default:
				fmt.Println("Please enter y or n.")
			}
		}
	}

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

// addAdmin enrols a new administrator certificate.
func addAdmin(target ep11.Target_t, domain uint32, cert []byte, keys [][]byte) error {
	resp, err := ep11.AdminCommand(target, domain, C.XCP_ADM_DOM_ADMIN_LOGIN, cert, keys)
	if err != nil {
		return fmt.Errorf("add administrator failed: %w", err)
	}

	if len(resp.Response)%32 != 0 {
		return fmt.Errorf("invalid administrator-list response length: %d", len(resp.Response))
	}

	fmt.Println("Updated administrator list:")
	for _, admin := range ExtractSKIs(resp.Response) {
		fmt.Println(admin)
	}
	return nil
}

// removeAdmin removes an administrator certificate by its 32-byte SKI.
func removeAdmin(target ep11.Target_t, domain uint32, ski []byte, keys [][]byte) error {
	resp, err := ep11.AdminCommand(target, domain, C.XCP_ADM_DOM_ADMIN_LOGOUT, ski, keys)
	if err != nil {
		return fmt.Errorf("delete administrator failed: %w", err)
	}

	if len(resp.Response)%32 != 0 {
		return fmt.Errorf("invalid administrator-list response length: %d", len(resp.Response))
	}

	fmt.Println("Updated administrator list:")
	for _, admin := range ExtractSKIs(resp.Response) {
		fmt.Println(admin)
	}
	return nil
}

// replaceAdmin atomically replaces an existing administrator with a new certificate.
func replaceAdmin(target ep11.Target_t, domain uint32, oldSKI []byte, newCert []byte, keys [][]byte) error {
	if len(oldSKI) != 32 {
		return fmt.Errorf("invalid administrator SKI length: %d, expected 32", len(oldSKI))
	}

	payload, err := asn1.Marshal(replaceAdminPayload{
		OldSKI:  oldSKI,
		NewCert: newCert,
	})
	if err != nil {
		return fmt.Errorf("cannot encode replace payload: %w", err)
	}

	resp, err := ep11.AdminCommand(target, domain, C.XCP_ADM_DOM_ADMIN_REPLACE, payload, keys)
	if err != nil {
		return fmt.Errorf("replace failed: %w", err)
	}

	fmt.Println("Updated admin list:")
	for _, a := range ExtractSKIs(resp.Response) {
		fmt.Println(a)
	}
	return nil
}

// listAdmins queries the active administrator SKIs enrolled in the domain.
func listAdmins(target ep11.Target_t, domain uint32) ([]string, error) {
	resp, err := ep11.AdminQuery(target, domain, C.XCP_ADMQ_DOMADMIN)
	if err != nil {
		return nil, err
	}
	return ExtractSKIs(resp.Response), nil
}

// getattr queries all domain configuration attributes.
func getattr(target ep11.Target_t, domain uint32) ([]byte, error) {
	resp, err := ep11.AdminQuery(target, domain, C.XCP_ADMQ_DOM_ATTRS)
	if err != nil {
		return nil, err
	}
	return resp.Response, nil
}

// setattr writes standard domain attributes (signing threshold = 1, revoke threshold = 1, standard permissions).
func setattr(target ep11.Target_t, domain uint32, keyBytes []byte) ([]byte, error) {
	attrs := []ep11.AdminAttribute{
		{Attribute: C.XCP_ADMINT_SIGN_THR, Value: 1},
		{Attribute: C.XCP_ADMINT_REVOKE_THR, Value: 1},
		{Attribute: C.XCP_ADMINT_PERMS, Value: uint32(C.XCP_ADMP_WK_RANDOM | C.XCP_ADMP_WK_IMPORT | C.XCP_ADMP_WK_EXPORT | C.XCP_ADMP_WK_1PART | C.XCP_ADMP_1SIGN | C.XCP_ADMP_CHG_1SIGN | C.XCP_ADMP_CP_1SIGN | C.XCP_ADMP_CHG_SIGN_THR | C.XCP_ADMP_CHG_REVOKE_THR | C.XCP_ADMP_DO_NOT_DISTURB)},
	}

	attrsBytes := ep11.GenerateAttributeBytes(attrs)
	resp, err := ep11.AdminCommand(target, domain, C.XCP_ADM_DOM_SET_ATTR, attrsBytes, [][]byte{keyBytes})
	if err != nil {
		return nil, err
	}
	return resp.Response, nil
}

// clearmek clears the uncommitted pending master wrapping key.
func clearmek(target ep11.Target_t, domain uint32, keyBytes []byte) error {
	_, err := ep11.AdminCommand(target, domain, C.XCP_ADM_CLEAR_WK, nil, [][]byte{keyBytes})
	return err
}

// genrandommek generates a random pending master wrapping key and returns its verification pattern.
func genrandommek(target ep11.Target_t, domain uint32, keyBytes []byte) ([]byte, error) {
	resp, err := ep11.AdminCommand(target, domain, C.XCP_ADM_GEN_WK, nil, [][]byte{keyBytes})
	if err != nil {
		return nil, err
	}
	return resp.Response, nil
}

// commit commits the pending master wrapping key into active state.
func commit(target ep11.Target_t, domain uint32, keyBytes []byte) error {
	resp, err := ep11.AdminQuery(target, domain, C.XCP_ADMQ_NEXT_WK)
	if err != nil {
		return fmt.Errorf("reading next MEK pattern: %w", err)
	}

	resp, err = ep11.AdminCommand(target, domain, C.XCP_ADM_COMMIT_WK, resp.Response, [][]byte{keyBytes})
	if err != nil {
		return fmt.Errorf("commit failed: %w", err)
	}

	fmt.Printf("active mkvp %x\n", resp.Response)
	return nil
}

// final finalizes the pending master wrapping key.
func final(target ep11.Target_t, domain uint32, keyBytes []byte) error {
	resp, err := ep11.AdminQuery(target, domain, C.XCP_ADMQ_NEXT_WK)
	if err != nil {
		return fmt.Errorf("reading next MEK pattern: %w", err)
	}

	mkvp := resp.Response
	resp, err = ep11.AdminCommand(target, domain, C.XCP_ADM_FINALIZE_WK, mkvp[:], nil)
	if err != nil {
		return err
	}
	fmt.Printf("active mkvp %x\n", resp.Response)
	return nil
}

// zero zeroizes the cryptographic domain.
func zero(target ep11.Target_t, domain uint32, keyBytes []byte) error {
	_, err := ep11.AdminCommand(target, domain, C.XCP_ADM_DOM_ZEROIZE, nil, [][]byte{keyBytes})
	return err
}

// origins queries and displays the master wrapping key verification pattern and key part origins.
func origins(target ep11.Target_t, domain uint32) error {
	resp, err := ep11.AdminQuery(target, domain, C.XCP_ADMQ_WK_ORIGINS)
	if err != nil {
		return fmt.Errorf("query WK origins failed: %w", err)
	}

	const vpSize = 32
	data := resp.Response

	if len(data) < vpSize || len(data)%vpSize != 0 {
		return fmt.Errorf("invalid WK origins response length: %d", len(data))
	}

	count := len(data) / vpSize

	// First VP is the complete WK verification pattern.
	fmt.Printf("NEXT WK MKVP: %x\n", data[:vpSize])

	// Remaining VPs are individual key parts.
	fmt.Printf("Number of key parts: %d\n", count-1)
	for i := 1; i < count; i++ {
		start := i * vpSize
		end := start + vpSize
		fmt.Printf("Key part VP %d: %x\n", i, data[start:end])
	}

	return nil
}

// ============================================================================
// Common Signing Key Resolution
// ============================================================================

// resolveSigningKeys checks domain imprint mode and loads the administrator signing key.
func resolveSigningKeys(target ep11.Target_t, domain uint32, keyFile string, requiredInNonImprint bool) ([][]byte, error) {
	imprint, err := isImprintMode(target, domain)
	if err != nil {
		return nil, fmt.Errorf("cannot determine domain mode: %w", err)
	}

	if imprint {
		fmt.Println("Domain in imprint mode: no signature required")
		if keyFile != "" {
			fmt.Println("Warning: --key-file ignored in imprint mode")
		}
		return nil, nil
	}

	if requiredInNonImprint && keyFile == "" {
		return nil, fmt.Errorf("action requires --key-file in non-imprint mode")
	}

	var keyArgs []string
	if keyFile != "" {
		keyArgs = []string{"--key-file", keyFile}
	}

	keyBytes, err := ep11.LoadKeyBytes(keyArgs)
	if err != nil {
		return nil, fmt.Errorf("loading administrator signing key: %w", err)
	}

	if keyFile != "" {
		fmt.Printf("Domain in non-imprint mode: signing with %s\n", keyFile)
	} else {
		fmt.Println("Domain in non-imprint mode: signing with default key")
	}

	return [][]byte{keyBytes}, nil
}

// ============================================================================
// Subcommand Handlers
// ============================================================================

func handleImprint(target ep11.Target_t, domain uint32, args []string) error {
	certBytes, err := ep11.LoadCertBytes(args)
	if err != nil {
		return err
	}
	if err := addAdmin(target, domain, certBytes, nil); err != nil {
		return err
	}
	keyBytes, err := ep11.LoadKeyBytes(args)
	if err != nil {
		return err
	}
	_, err = setattr(target, domain, keyBytes)
	return err
}

func handleAdd(target ep11.Target_t, domain uint32, args []string) error {
	fs := flag.NewFlagSet("add", flag.ExitOnError)
	certFile := fs.String("cert-file", "", "administrator certificate file")
	certHex := fs.String("cert-hex", "", "administrator certificate as hex")
	keyFile := fs.String("key-file", "", "administrator signing key")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument(s): %v", fs.Args())
	}

	var certArgs []string
	switch {
	case *certFile != "":
		certArgs = []string{"--cert-file", *certFile}
	case *certHex != "":
		certArgs = []string{"--cert-hex", *certHex}
	default:
		certArgs = nil
	}

	certBytes, err := ep11.LoadCertBytes(certArgs)
	if err != nil {
		return fmt.Errorf("loading administrator certificate: %w", err)
	}

	keys, err := resolveSigningKeys(target, domain, *keyFile, false)
	if err != nil {
		return err
	}

	return addAdmin(target, domain, certBytes, keys)
}

func handleDel(target ep11.Target_t, domain uint32, args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: del <ski-hex> [--key-file <key.pem>]")
	}

	skiBytes, err := hex.DecodeString(strings.TrimSpace(args[0]))
	if err != nil {
		return fmt.Errorf("invalid administrator SKI: %w", err)
	}
	if len(skiBytes) != 32 {
		return fmt.Errorf("invalid administrator SKI length: %d, expected 32", len(skiBytes))
	}

	fs := flag.NewFlagSet("del", flag.ExitOnError)
	keyFile := fs.String("key-file", "", "administrator signing key")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	keys, err := resolveSigningKeys(target, domain, *keyFile, false)
	if err != nil {
		return err
	}

	return removeAdmin(target, domain, skiBytes, keys)
}

func handleReplace(target ep11.Target_t, domain uint32, args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: replace <old-ski-hex> --cert-file <certificate.pem> [--key-file <key.pem>]")
	}

	oldSKI, err := hex.DecodeString(strings.TrimSpace(args[0]))
	if err != nil {
		return fmt.Errorf("invalid old SKI: %w", err)
	}
	if len(oldSKI) != 32 {
		return fmt.Errorf("invalid old SKI length: %d, expected 32", len(oldSKI))
	}

	fs := flag.NewFlagSet("replace", flag.ExitOnError)
	certFile := fs.String("cert-file", "", "replacement administrator certificate")
	keyFile := fs.String("key-file", "", "administrator signing key")

	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *certFile == "" {
		return fmt.Errorf("replace requires --cert-file")
	}

	certBytes, err := ep11.LoadCertBytes([]string{"--cert-file", *certFile})
	if err != nil {
		return fmt.Errorf("loading replacement certificate %s: %w", *certFile, err)
	}
	fmt.Printf("Replacement certificate: %s (%d bytes)\n", *certFile, len(certBytes))

	keys, err := resolveSigningKeys(target, domain, *keyFile, true)
	if err != nil {
		return err
	}

	return replaceAdmin(target, domain, oldSKI, certBytes, keys)
}

func handleList(target ep11.Target_t, domain uint32, _ []string) error {
	admins, err := listAdmins(target, domain)
	if err != nil {
		return err
	}
	for _, a := range admins {
		fmt.Println(a)
	}
	return nil
}

func handleGetAttr(target ep11.Target_t, domain uint32, _ []string) error {
	param, err := getattr(target, domain)
	if err != nil {
		return err
	}
	PrintAdminAttributes(param)
	return nil
}

func handleSetAttr(target ep11.Target_t, domain uint32, args []string) error {
	keyBytes, err := ep11.LoadKeyBytes(args)
	if err != nil {
		return err
	}
	param, err := setattr(target, domain, keyBytes)
	if err != nil {
		return err
	}
	PrintAdminAttributes(param)
	return nil
}

func handleClearMek(target ep11.Target_t, domain uint32, args []string) error {
	keyBytes, err := ep11.LoadKeyBytes(args)
	if err != nil {
		return err
	}
	return clearmek(target, domain, keyBytes)
}

func handleGenRandomMek(target ep11.Target_t, domain uint32, args []string) error {
	keyBytes, err := ep11.LoadKeyBytes(args)
	if err != nil {
		return err
	}
	mek, err := genrandommek(target, domain, keyBytes)
	if err != nil {
		return err
	}
	fmt.Printf("MEK verification pattern     %x\n", mek)
	return nil
}

func handleCommit(target ep11.Target_t, domain uint32, args []string) error {
	keyBytes, err := ep11.LoadKeyBytes(args)
	if err != nil {
		return err
	}
	return commit(target, domain, keyBytes)
}

func handleFinal(target ep11.Target_t, domain uint32, args []string) error {
	keyBytes, err := ep11.LoadKeyBytes(args)
	if err != nil {
		return err
	}
	return final(target, domain, keyBytes)
}

func handleZero(target ep11.Target_t, domain uint32, args []string) error {
	keyBytes, err := ep11.LoadKeyBytes(args)
	if err != nil {
		return err
	}
	return zero(target, domain, keyBytes)
}

func handleOrigins(target ep11.Target_t, domain uint32, _ []string) error {
	return origins(target, domain)
}

// ============================================================================
// CLI Dispatcher & Usage
// ============================================================================

func printUsage() {
	fmt.Fprintf(os.Stderr, "Usage: %s <control-domain> <domain> <action> [options]\n\n", os.Args[0])
	fmt.Fprintf(os.Stderr, "Actions:\n")
	fmt.Fprintf(os.Stderr, "  imprint                        Bootstrap domain with administrator certificate\n")
	fmt.Fprintf(os.Stderr, "  add [--cert-file|--cert-hex]   Enrol an administrator certificate\n")
	fmt.Fprintf(os.Stderr, "  del <ski-hex> [--key-file]     Remove an administrator by SKI\n")
	fmt.Fprintf(os.Stderr, "  replace <ski> --cert-file ...  Replace an administrator certificate\n")
	fmt.Fprintf(os.Stderr, "  list                           List active administrator SKIs\n")
	fmt.Fprintf(os.Stderr, "  getattr                        Query domain configuration attributes\n")
	fmt.Fprintf(os.Stderr, "  setattr [--key-file]           Set default domain attributes\n")
	fmt.Fprintf(os.Stderr, "  genrandommek [--key-file]      Generate pending master wrapping key\n")
	fmt.Fprintf(os.Stderr, "  clearmek [--key-file]          Clear pending master wrapping key\n")
	fmt.Fprintf(os.Stderr, "  commit [--key-file]            Commit pending master wrapping key\n")
	fmt.Fprintf(os.Stderr, "  final [--key-file]             Finalize master wrapping key\n")
	fmt.Fprintf(os.Stderr, "  zero [--key-file]              Zeroize domain\n")
	fmt.Fprintf(os.Stderr, "  origins                        Query wrapping key verification patterns\n")
}

func main() {
	if len(os.Args) < 4 {
		printUsage()
		os.Exit(1)
	}

	controlDomain := os.Args[1]
	domain64, err := strconv.ParseUint(os.Args[2], 10, 32)
	if err != nil {
		log.Fatalf("invalid domain %q: %v", os.Args[2], err)
	}
	domain := uint32(domain64)

	action := strings.ToLower(os.Args[3])
	args := os.Args[4:]

	target := ep11.HsmInit(controlDomain)

	var runErr error
	switch action {
	case "imprint":
		runErr = handleImprint(target, domain, args)
	case "add":
		runErr = handleAdd(target, domain, args)
	case "del":
		runErr = handleDel(target, domain, args)
	case "replace":
		runErr = handleReplace(target, domain, args)
	case "list":
		runErr = handleList(target, domain, args)
	case "getattr":
		runErr = handleGetAttr(target, domain, args)
	case "setattr":
		runErr = handleSetAttr(target, domain, args)
	case "clearmek":
		runErr = handleClearMek(target, domain, args)
	case "genrandommek":
		runErr = handleGenRandomMek(target, domain, args)
	case "commit":
		runErr = handleCommit(target, domain, args)
	case "final":
		runErr = handleFinal(target, domain, args)
	case "zero":
		runErr = handleZero(target, domain, args)
	case "origins":
		runErr = handleOrigins(target, domain, args)
	default:
		printUsage()
		log.Fatalf("unknown action: %q", action)
	}

	if runErr != nil {
		log.Fatal(runErr)
	}
}
