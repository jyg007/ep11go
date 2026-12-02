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
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"
)

func usage() {
	fmt.Printf(`EP11 Master Encryption Key Loader

Usage:
  %s <control-domain> <domain> [options]

Description:
  Generate, import, commit and finalize an EP11 Master Encryption Key (MEK).

  By default, three random 256-bit key parts are generated and
  combined using XOR to construct the MEK.

Options:
  --key-file <file>
      Administrator private key file.

  --key-hex <hex>
      Administrator private key supplied as hexadecimal.

  --part-file <file>
      Load an existing 32-byte XOR key part.
      May be specified multiple times.
      All supplied parts are required to reconstruct the MEK.

  --nofm <N> <M>
      Generate a Shamir N-of-M MEK.
      N = minimum number of shares required.
      M = total number of shares generated.

  --load-nofm <files...>
      Restore a previously generated Shamir MEK using saved shares.
      Share filenames must follow mek-part-NN.bin.
      Requires --vp-file.

  --vp-file <file>
      Binary file containing the original 32-byte MEK
      verification pattern.

  -h, --help
      Display this help.

Examples:

  Default: Generate three random XOR key parts
    %s 03 5 --key-file admin.pem

  Import existing XOR key parts
    %s 03 5 --key-file admin.pem \
        --part-file part1.bin \
        --part-file part2.bin \
        --part-file part3.bin

  Generate a 3-of-5 Shamir MEK
    %s 03 5 --key-file admin.pem --nofm 3 5

  Restore a Shamir MEK using shares 1, 3 and 5
    %s 03 5 --key-file admin.pem \
        --load-nofm mek-part-01.bin mek-part-03.bin mek-part-05.bin \
        --vp-file mek-vp.bin

Notes:
  - Default importer key type: RSA 4096.
  - XOR and Shamir key parts are not interchangeable.
  - Shamir restoration requires the original share indices.
  - The verification pattern must match the original MEK.
  - Importing a MEK changes the domain wrapping-key state.
  - Protect administrator credentials and plaintext key parts.

`,
		os.Args[0],
		os.Args[0],
		os.Args[0],
		os.Args[0],
		os.Args[0],
	)
}

func printSKIs(payload []byte) {
	const skiSize = 32
	count := len(payload) / skiSize

	fmt.Printf("Detected %d full SKIs (SHA-256):\n", count)

	for i := 0; i < count; i++ {
		start := i * skiSize
		end := start + skiSize
		fmt.Printf("Admin %d SKI: %x\n", i+1, payload[start:end])
	}

	// Check for trailing data (if the payload was 92 instead of 96)
	if len(payload)%skiSize != 0 {
		remainder := payload[count*skiSize:]
		fmt.Printf("Trailing/Partial Data (%d bytes): %x\n", len(remainder), remainder)
	}
}

type SavedShamirPart struct {
	Index int
	Data  []byte
}

func loadShamirParts(files []string) ([]SavedShamirPart, error) {
	var parts []SavedShamirPart
	seen := make(map[int]bool)

	re := regexp.MustCompile(`^mek-part-([0-9]+)\.bin$`)

	for _, filename := range files {
		name := filepath.Base(filename)
		match := re.FindStringSubmatch(name)

		if match == nil {
			return nil, fmt.Errorf(
				"invalid Shamir filename %q: expected mek-part-NN.bin",
				filename,
			)
		}

		index, err := strconv.Atoi(match[1])
		if err != nil || index < 1 || index > 255 {
			return nil, fmt.Errorf("invalid share index in %s", filename)
		}

		if seen[index] {
			return nil, fmt.Errorf("duplicate share index %d", index)
		}
		seen[index] = true

		data, err := os.ReadFile(filename)
		if err != nil {
			return nil, err
		}

		if len(data) != 32 {
			return nil, fmt.Errorf(
				"%s: expected 32 bytes, got %d",
				filename, len(data),
			)
		}

		parts = append(parts, SavedShamirPart{
			Index: index,
			Data:  data,
		})
	}

	if len(parts) < 2 {
		return nil, fmt.Errorf("at least two Shamir shares required")
	}

	return parts, nil
}

func loadKeyParts(args []string) ([][]byte, error) {
	var parts [][]byte

	for i := 0; i < len(args); i++ {
		if args[i] != "--part-file" {
			continue
		}

		if i+1 >= len(args) {
			return nil, fmt.Errorf("--part-file requires a filename")
		}

		filename := args[i+1]

		part, err := os.ReadFile(filename)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", filename, err)
		}

		if len(part) != 32 {
			return nil, fmt.Errorf(
				"%s: expected 32 bytes, got %d",
				filename, len(part),
			)
		}

		parts = append(parts, part)
		i++
	}

	return parts, nil
}

var (
	primeField = big.NewInt(0x10001)
	maxVal     = big.NewInt(0x10000)
)

type poly struct {
	a0 []*big.Int
}

func (p *poly) f(xInt int) ([2]byte, bool) {
	var resultBytes [2]byte

	x := big.NewInt(int64(xInt))
	xPow := big.NewInt(1)
	result := big.NewInt(0)

	for _, coeff := range p.a0 {
		term := new(big.Int).Mul(coeff, xPow)
		result.Add(result, term)
		xPow.Mul(xPow, x)
	}

	result.Mod(result, primeField)

	if result.Cmp(maxVal) >= 0 {
		return resultBytes, false
	}

	binary.BigEndian.PutUint16(
		resultBytes[:],
		uint16(result.Uint64()),
	)

	return resultBytes, true
}

func splitNofM(key []byte, threshold, shares int) ([][]byte, error) {
	if len(key) != 32 {
		return nil, errors.New("MEK must be 32 bytes")
	}

	if threshold < 2 || shares < threshold || shares > 255 {
		return nil, errors.New("invalid N-of-M parameters")
	}

	parts := make([][]byte, shares)

	for i := 0; i < len(key); i += 2 {
	anotherPoly:
		for {
			p := poly{
				a0: make([]*big.Int, threshold),
			}

			p.a0[0] = new(big.Int).SetBytes(key[i : i+2])

			for n := 1; n < threshold; n++ {
				var err error
				p.a0[n], err = rand.Int(rand.Reader, maxVal)
				if err != nil {
					return nil, err
				}
			}

			goodShares := make([][2]byte, 0, shares)

			for x := 1; x <= shares; x++ {
				share, ok := p.f(x)
				if !ok {
					continue anotherPoly
				}

				goodShares = append(goodShares, share)
			}

			for j, share := range goodShares {
				parts[j] = append(parts[j], share[:]...)
			}

			break
		}
	}

	return parts, nil
}

type KeyPartNofM struct {
	Index                         int
	RawKeyPart                    []byte
	RawKeyPartVerificationPattern []byte
	WKVerificationPattern         []byte
}

func encryptKeyPartNofM(
	index int,
	importerKey *rsa.PublicKey,
	part []byte,
	vpWK []byte,
) ([]byte, error) {

	if index < 0 || index >= 255 {
		return nil, fmt.Errorf("invalid share index %d", index)
	}

	if len(part) != 32 {
		return nil, fmt.Errorf("key part must be 32 bytes")
	}

	if len(vpWK) != 32 {
		return nil, fmt.Errorf("WK VP must be 32 bytes")
	}

	vpKP := sha256.Sum256(part)

	// EP11 KeyPartNofM: exactly 100 bytes.
	payload := make([]byte, 100)

	// Share index, one-based, big-endian.
	binary.BigEndian.PutUint32(
		payload[0:4],
		uint32(index+1),
	)

	// 32-byte Shamir share.
	copy(payload[4:36], part)

	// SHA256 of the share.
	copy(payload[36:68], vpKP[:])

	// Verification pattern of the complete MEK.
	copy(payload[68:100], vpWK)

	// No ASN.1 SEQUENCE tag or length.
	// This matches WriteSequence(..., 0, true, true).

	return rsa.EncryptPKCS1v15(
		rand.Reader,
		importerKey,
		payload,
	)
}

func importNofM(
	target ep11.Target_t,
	domain uint32,
	importKey *rsa.PublicKey,
	skiBytes []byte,
	privadmin1Bytes []byte,
	threshold int,
	totalShares int,
) error {

	mek := make([]byte, 32)

	if _, err := rand.Read(mek); err != nil {
		return err
	}

	vpWK := sha256.Sum256(
		append([]byte{1}, mek...),
	)

	parts, err := splitNofM(mek, threshold, totalShares)
	if err != nil {
		return err
	}
	fmt.Printf("\nMEK N-of-M: %d-of-%d\n", threshold, totalShares)
	fmt.Printf("MEK VP: %x\n", vpWK)

	for i, part := range parts {
		fmt.Printf("Key Part %02d: %x\n", i+1, part)
	}
	for i, part := range parts {
		filename := fmt.Sprintf("mek-part-%02d.bin", i+1)

		err := os.WriteFile(filename, part, 0600)
		if err != nil {
			return fmt.Errorf("writing %s: %w", filename, err)
		}

		fmt.Printf("Saved %s\n", filename)
	}
	fmt.Printf("Generated %d-of-%d MEK shares\n",
		threshold, totalShares)

	fmt.Printf("MEK VP: %x\n", vpWK)
	// Save MEK verification pattern for future Shamir restoration.
	if err := os.WriteFile("mek-vp.bin", vpWK[:], 0600); err != nil {
		return fmt.Errorf("failed to save MEK VP: %w", err)
	}

	fmt.Println("Saved mek-vp.bin")

	var combined []byte

	for i := 0; i < threshold; i++ {

		encrypted, err := encryptKeyPartNofM(
			i,
			importKey,
			parts[i],
			vpWK[:],
		)
		if err != nil {
			return err
		}

		signed, err := ep11.SignKeyPart(
			target,
			domain,
			encrypted,
			skiBytes,
			privadmin1Bytes,
		)
		if err != nil {
			return err
		}

		combined = append(combined, signed...)

		fmt.Printf("Prepared share %d\n", i+1)
	}

	resp, err := ep11.AdminCommand(
		target,
		domain,
		C.XCP_ADM_IMPORT_WK,
		combined,
		nil,
	)
	if err != nil {
		return err
	}

	if len(resp.Response) < 32 {
		return errors.New("invalid IMPORT_WK response")
	}

	resp, err = ep11.AdminCommand(
		target,
		domain,
		C.XCP_ADM_COMMIT_WK,
		resp.Response[:32],
		[][]byte{privadmin1Bytes},
	)
	if err != nil {
		return err
	}

	resp, err = ep11.AdminCommand(
		target,
		domain,
		C.XCP_ADM_FINALIZE_WK,
		vpWK[:],
		nil,
	)
	if err != nil {
		return err
	}

	fmt.Printf("Active MEK VP: %x\n", resp.Response)

	return nil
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

func wrapSPKI(spki []byte) ([]byte, *rsa.PublicKey, error) {
	// Parse SPKI directly
	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, nil, fmt.Errorf("failed parsing public key: %w", err)
	}

	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, nil, fmt.Errorf("not an RSA public key")
	}

	// Generate signing key (issuer key)
	issuerKey, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		return nil, nil, fmt.Errorf("failed generating signing key: %w", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"mycorp"},
		},
		DNSNames:              []string{"localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(180 * 24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(
		rand.Reader,
		tmpl,
		tmpl,
		rsaPub,    // embedded public key
		issuerKey, // signing key
	)
	if err != nil {
		return nil, nil, fmt.Errorf("failed creating certificate: %w", err)
	}
	return der, rsaPub, nil
}

func main() {
	// Accept -h or --help anywhere on the command line.
	for _, arg := range os.Args[1:] {
		if arg == "-h" || arg == "--help" {
			usage()
			return
		}
	}

	if len(os.Args) < 3 {
		usage()
		os.Exit(1)
	}
	controlDomain := os.Args[1]

	domain64, err := strconv.ParseUint(os.Args[2], 10, 32)
	if err != nil {
		log.Fatalf("invalid domain: %v", err)
	}
	domain := uint32(domain64)

	target := ep11.HsmInit(controlDomain)

	args := os.Args[3:]
	var loadNofM bool
	var shamirFiles []string
	var vpFile string

	for i := 0; i < len(args); i++ {
		switch args[i] {

		case "--load-nofm":
			loadNofM = true

			for i+1 < len(args) &&
				len(args[i+1]) > 0 &&
				args[i+1][0] != '-' {

				i++
				shamirFiles = append(shamirFiles, args[i])
			}

		case "--vp-file":
			if i+1 >= len(args) {
				log.Fatal("--vp-file requires a filename")
			}

			i++
			vpFile = args[i]
		}
	}

	nofm := false
	threshold := 0
	totalShares := 0

	for i := 0; i < len(args); i++ {
		if args[i] == "--nofm" {
			if i+2 >= len(args) {
				log.Fatal("--nofm requires N and M")
			}

			threshold, err = strconv.Atoi(args[i+1])
			if err != nil {
				log.Fatal(err)
			}

			totalShares, err = strconv.Atoi(args[i+2])
			if err != nil {
				log.Fatal(err)
			}

			nofm = true
			break
		}
	}
	if loadNofM {
		if nofm {
			log.Fatal("--load-nofm and --nofm cannot be combined")
		}

		if vpFile == "" {
			log.Fatal("--load-nofm requires --vp-file")
		}

		if len(shamirFiles) == 0 {
			log.Fatal("--load-nofm requires Shamir share files")
		}
	}
	// Keep only arguments understood by the EP11 credential loaders.
	var keyArgs []string

	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--nofm":
			i += 2

		case "--load-nofm":
			for i+1 < len(args) &&
				len(args[i+1]) > 0 &&
				args[i+1][0] != '-' {
				i++
			}

		case "--vp-file", "--part-file":
			i++

		default:
			keyArgs = append(keyArgs, args[i])
		}
	}

	// Separate private-key and certificate arguments.
	var certArgs []string

	for i := 0; i < len(args); i++ {
		switch args[i] {

		case "--key-file", "--key-hex":
			if i+1 >= len(args) {
				log.Fatalf("%s requires a value", args[i])
			}

			keyArgs = append(keyArgs, args[i], args[i+1])
			i++

		case "--cert-file", "--cert-hex":
			if i+1 >= len(args) {
				log.Fatalf("%s requires a value", args[i])
			}

			certArgs = append(certArgs, args[i], args[i+1])
			i++
		}
	}

	// Load administrator private key.
	privadmin1Bytes, err := ep11.LoadKeyBytes(keyArgs)
	if err != nil {
		log.Fatal(err)
	}

	// Load administrator certificate and calculate SKI.
	skiBytes, err := ep11.LoadSKIBytes(certArgs)
	if err != nil {
		log.Fatal(err)
	}

	// **********************************************************************************************************************
	// SET ATTRIBUTES - IMPRINTNG
	// **********************************************************************************************************************
	/*
	   	attrs := []ep11.AdminAttribute{
	           	{Attribute: C.XCP_ADMINT_SIGN_THR , Value: 1},
	           	{Attribute: C.XCP_ADMINT_REVOKE_THR, Value: 1},
	           	{Attribute: C.XCP_ADMINT_PERMS, Value: uint32(C.XCP_ADMP_WK_RANDOM | C.XCP_ADMP_WK_IMPORT | C.XCP_ADMP_WK_EXPORT | C.XCP_ADMP_WK_1PART | C.XCP_ADMP_1SIGN | C.XCP_ADMP_CHG_1SIGN | C.XCP_ADMP_CP_1SIGN | C.XCP_ADMP_CHG_SIGN_THR | C.XCP_ADMP_CHG_REVOKE_THR )},
	       	}

	   	attrsBytes	:= ep11.GenerateAttributeBytes(attrs)

	   	resp , err := ep11.AdminCommand(target,domain, C.XCP_ADM_DOM_SET_ATTR,attrsBytes,[][]byte{privadmin1Bytes})
	           if err != nil {
	               fmt.Println(err)
	           }
	*/
	// **********************************************************************************************************************
	// **********************************************************************************************************************
	var attr [4]byte
	binary.BigEndian.PutUint32(attr[:], C.XCP_IMPRKEY_RSA_4096)

	resp, err := ep11.AdminCommand(target, domain, C.XCP_ADM_GEN_DOM_IMPORTER, attr[:], [][]byte{privadmin1Bytes})
	if err != nil {
		log.Fatal(err)
	}

	// **********************************************************************************************************************
	// **********************************************************************************************************************
	_, importKey, err := wrapSPKI(resp.Response)

	if nofm {
		err = importNofM(
			target,
			domain,
			importKey,
			skiBytes,
			privadmin1Bytes,
			threshold,
			totalShares,
		)
		if err != nil {
			log.Fatal(err)
		}
		return
	}

	if loadNofM {

		parts, err := loadShamirParts(shamirFiles)
		if err != nil {
			log.Fatal(err)
		}

		vpWK, err := os.ReadFile(vpFile)
		if err != nil {
			log.Fatal(err)
		}

		if len(vpWK) != 32 {
			log.Fatal("WK verification pattern must be 32 bytes")
		}

		fmt.Printf("Restoring MEK using %d Shamir shares\n", len(parts))
		fmt.Printf("Expected MEK VP: %x\n", vpWK)

		var combined []byte

		for _, part := range parts {

			// Existing helper expects a zero-based index.
			encrypted, err := encryptKeyPartNofM(
				part.Index-1,
				importKey,
				part.Data,
				vpWK,
			)
			if err != nil {
				log.Fatal(err)
			}

			signed, err := ep11.SignKeyPart(
				target,
				domain,
				encrypted,
				skiBytes,
				privadmin1Bytes,
			)
			if err != nil {
				log.Fatal(err)
			}

			combined = append(combined, signed...)

			fmt.Printf("Prepared Shamir share %d\n", part.Index)
		}

		resp, err = ep11.AdminCommand(
			target,
			domain,
			C.XCP_ADM_IMPORT_WK,
			combined,
			nil,
		)
		if err != nil {
			log.Fatal(err)
		}

		if len(resp.Response) < 32 {
			log.Fatal("Invalid IMPORT_WK response")
		}

		resp, err = ep11.AdminCommand(
			target,
			domain,
			C.XCP_ADM_COMMIT_WK,
			resp.Response[:32],
			[][]byte{privadmin1Bytes},
		)
		if err != nil {
			log.Fatal(err)
		}

		resp, err = ep11.AdminCommand(
			target,
			domain,
			C.XCP_ADM_FINALIZE_WK,
			vpWK,
			nil,
		)
		if err != nil {
			log.Fatal(err)
		}

		fmt.Printf("Active MEK VP: %x\n", resp.Response)

		return
	}

	// Load key parts from files, or generate three random parts.
	parts, err := loadKeyParts(args)
	if err != nil {
		log.Fatal(err)
	}

	if len(parts) == 0 {
		fmt.Println("No key-part files specified, generating 3 random parts")

		for i := 0; i < 3; i++ {
			part := make([]byte, 32)

			if _, err := rand.Read(part); err != nil {
				log.Fatal(err)
			}

			parts = append(parts, part)
		}
	}

	fmt.Printf("Using %d key parts\n", len(parts))

	// Calculate MEK by XORing all parts.
	m := make([]byte, 32)

	for _, part := range parts {
		for j := 0; j < 32; j++ {
			m[j] ^= part[j]
		}
	}

	mkvp := sha256.Sum256(append([]byte{1}, m...))

	fmt.Printf("Expected MEK VP: %x\n", mkvp)

	// Encrypt and sign every key part.
	var combined []byte

	for i, part := range parts {
		encrypted, err := rsa.EncryptPKCS1v15(
			rand.Reader,
			importKey,
			part,
		)
		if err != nil {
			log.Fatalf("encrypting part %d: %v", i+1, err)
		}

		signed, err := ep11.SignKeyPart(
			target,
			domain,
			encrypted,
			skiBytes,
			privadmin1Bytes,
		)
		if err != nil {
			log.Fatalf("signing part %d: %v", i+1, err)
		}

		combined = append(combined, signed...)

		fmt.Printf("Prepared key part %d/%d\n", i+1, len(parts))
	}

	/*
		mek1 := make([]byte, 32)
		mek2 := make([]byte, 32)
		mek3 := make([]byte, 32)
		_, err = rand.Read(mek1)
		_, err = rand.Read(mek2)
		_, err = rand.Read(mek3)

		fmt.Printf("Key Part1 %x\n", mek1)
		fmt.Printf("Key Part2 %x\n", mek2)
		fmt.Printf("Key Part3 %x\n", mek3)

		m := make([]byte, 32)
		for i := 0; i < 32; i++ {
			m[i] = mek1[i] ^ mek2[i] ^ mek3[i]
		}
		mkvp := sha256.Sum256(append([]byte{1}, m...))

		encmek1, err := rsa.EncryptPKCS1v15(rand.Reader, importKey, mek1)
		encmek2, err := rsa.EncryptPKCS1v15(rand.Reader, importKey, mek2)
		encmek3, err := rsa.EncryptPKCS1v15(rand.Reader, importKey, mek3)

		signedmek1, err := ep11.SignKeyPart(target, domain, encmek1, skiBytes, privadmin1Bytes)
		signedmek2, err := ep11.SignKeyPart(target, domain, encmek2, skiBytes, privadmin1Bytes)
		signedmek3, err := ep11.SignKeyPart(target, domain, encmek3, skiBytes, privadmin1Bytes)
		combined := make([]byte, 0, len(signedmek1)+len(signedmek2)+len(signedmek3))
		combined = append(combined, signedmek1...)
		combined = append(combined, signedmek2...)
		combined = append(combined, signedmek3...)
	*/

	resp, err = ep11.AdminCommand(target, domain, C.XCP_ADM_IMPORT_WK, combined, nil)
	if err != nil {
		log.Fatal(err)
	}
	//	fmt.Printf("new pending mkxp %x\n",resp.Response)

	// **********************************************************************************************************************
	// **********************************************************************************************************************

	resp, err = ep11.AdminCommand(target, domain, C.XCP_ADM_COMMIT_WK, resp.Response[:32], [][]byte{privadmin1Bytes})
	if err != nil {
		log.Fatal(err)
	}
	//	fmt.Printf("committed mkvp %x\n",resp.Response)

	resp, err = ep11.AdminCommand(target, domain, C.XCP_ADM_FINALIZE_WK, mkvp[:], nil)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("active mkvp %x\n", resp.Response)

}
