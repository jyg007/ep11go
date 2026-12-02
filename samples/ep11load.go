package main

/*
#cgo CFLAGS: -I/usr/include/ep11 -I/usr/include/opencryptoki
#include <stdint.h>
#include <ep11.h>
#include <openssl/evp.h>
#include <stdlib.h>
*/
import "C"

import (
	"crypto/aes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"github.com/barklan/go-cryptobin/elliptic/brainpool"
	"github.com/jyg007/ep11go/ep11"
	"log"
	"math/big"
	"os"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------------
// Existing helpers
// ---------------------------------------------------------------------

func printSKIs(payload []byte) {
	const skiSize = 32
	count := len(payload) / skiSize

	fmt.Printf("Detected %d full SKIs (SHA-256):\n", count)

	for i := 0; i < count; i++ {
		start := i * skiSize
		end := start + skiSize
		fmt.Printf("Admin %d SKI: %x\n", i+1, payload[start:end])
	}

	if len(payload)%skiSize != 0 {
		remainder := payload[count*skiSize:]
		fmt.Printf("Trailing/Partial Data (%d bytes): %x\n",
			len(remainder), remainder)
	}
}

// ---------------------------------------------------------------------
// Importer key selection
// ---------------------------------------------------------------------

func getImporterType(name string) (uint32, error) {
	switch name {
	case "rsa2048":
		return uint32(C.XCP_IMPRKEY_RSA_2048), nil

	case "rsa3072":
		return uint32(C.XCP_IMPRKEY_RSA_3072), nil

	case "rsa4096":
		return uint32(C.XCP_IMPRKEY_RSA_4096), nil

	case "ec256":
		return uint32(C.XCP_IMPRKEY_EC_P256), nil

	case "ec521":
		return uint32(C.XCP_IMPRKEY_EC_P521), nil
	case "bp256":
		return uint32(C.XCP_IMPRKEY_EC_BP256r), nil

	case "bp320":
		return uint32(C.XCP_IMPRKEY_EC_BP320r), nil

	case "bp512":
		return uint32(C.XCP_IMPRKEY_EC_BP512r), nil

	default:
		return 0, fmt.Errorf(
			"unsupported importer type: %s", name)
	}
}

func brainpoolCurveFromOID(
	oid asn1.ObjectIdentifier,
) (elliptic.Curve, error) {

	switch oid.String() {

	case "1.3.36.3.3.2.8.1.1.7":
		return brainpool.P256r1(), nil

	case "1.3.36.3.3.2.8.1.1.9":
		return brainpool.P320r1(), nil

	case "1.3.36.3.3.2.8.1.1.13":
		return brainpool.P512r1(), nil

	default:
		return nil, fmt.Errorf(
			"unsupported Brainpool curve OID: %s",
			oid.String(),
		)
	}
}

func parseBrainpoolSPKI(spki []byte) (*ecdsa.PublicKey, error) {

	var info struct {
		Algorithm struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.RawValue
		}
		PublicKey asn1.BitString
	}

	rest, err := asn1.Unmarshal(spki, &info)
	if err != nil {
		return nil, err
	}

	if len(rest) != 0 {
		return nil, fmt.Errorf("trailing SPKI data")
	}

	if !info.Algorithm.Algorithm.Equal(oidECPublicKey) {
		return nil, fmt.Errorf("not an EC public key")
	}

	var curveOID asn1.ObjectIdentifier

	rest, err = asn1.Unmarshal(
		info.Algorithm.Parameters.FullBytes,
		&curveOID,
	)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("invalid EC curve OID: %v", err)
	}

	curve, err := brainpoolCurveFromOID(curveOID)
	if err != nil {
		return nil, err
	}

	if info.PublicKey.BitLength != len(info.PublicKey.Bytes)*8 {
		return nil, fmt.Errorf("invalid EC public key bit length")
	}

	x, y := elliptic.Unmarshal(curve, info.PublicKey.Bytes)

	if x == nil || y == nil {
		return nil, fmt.Errorf("invalid Brainpool public key")
	}

	return &ecdsa.PublicKey{
		Curve: curve,
		X:     x,
		Y:     y,
	}, nil
}

// ---------------------------------------------------------------------
// Parse importer SPKI
// ---------------------------------------------------------------------
func parseImporterSPKI(spki []byte) (any, error) {

	pub, err := x509.ParsePKIXPublicKey(spki)

	if err != nil {
		// Go x509 does not recognize Brainpool curves.
		bpPub, bpErr := parseBrainpoolSPKI(spki)

		if bpErr != nil {
			return nil, fmt.Errorf(
				"failed parsing importer SPKI: %v; Brainpool: %v",
				err, bpErr,
			)
		}

		pub = bpPub
	}

	switch key := pub.(type) {

	case *rsa.PublicKey:
		fmt.Printf(
			"Importer public key: RSA %d bits\n",
			key.N.BitLen(),
		)

	case *ecdsa.PublicKey:
		fmt.Printf(
			"Importer public key: EC %s\n",
			key.Curve.Params().Name,
		)

	default:
		return nil, fmt.Errorf(
			"unsupported importer public key: %T", pub,
		)
	}

	return pub, nil
}

func brainpoolECDH(
	pub *ecdsa.PublicKey,
) ([]byte, []byte, error) {

	curve := pub.Curve

	if !curve.IsOnCurve(pub.X, pub.Y) {
		return nil, nil, fmt.Errorf(
			"invalid Brainpool importer public key",
		)
	}

	// Generate ephemeral EC key pair.
	priv, x, y, err := elliptic.GenerateKey(
		curve,
		rand.Reader,
	)
	if err != nil {
		return nil, nil, err
	}

	defer func() {
		for i := range priv {
			priv[i] = 0
		}
	}()

	ephemeralPublicKey := elliptic.Marshal(
		curve,
		x,
		y,
	)

	// ECDH: ephemeral private scalar * importer public point.
	sharedX, _ := curve.ScalarMult(
		pub.X,
		pub.Y,
		priv,
	)

	if sharedX == nil {
		return nil, nil, fmt.Errorf("Brainpool ECDH failed")
	}

	// Preserve leading zero bytes in the shared secret.
	secretSize := (curve.Params().BitSize + 7) / 8

	sharedSecret := make([]byte, secretSize)

	sharedX.FillBytes(sharedSecret)

	return sharedSecret, ephemeralPublicKey, nil
}

// ---------------------------------------------------------------------
// Existing certificate wrapper, generalized for RSA and EC
// ---------------------------------------------------------------------

func wrapSPKI(spki []byte) ([]byte, any, error) {

	pub, err := parseImporterSPKI(spki)
	if err != nil {
		return nil, nil, err
	}
	// Brainpool: bypass Go x509 certificate generation.
	if ecPub, ok := pub.(*ecdsa.PublicKey); ok {
		if strings.Contains(
			strings.ToLower(ecPub.Curve.Params().Name),
			"brainpool",
		) {
			return nil, pub, nil
		}
	}

	issuerKey, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		return nil, nil, fmt.Errorf(
			"failed generating signing key: %w", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"mycorp"},
		},
		DNSNames:  []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour),
		NotAfter:  time.Now().Add(180 * 24 * time.Hour),
		IsCA:      true,
		KeyUsage: x509.KeyUsageDigitalSignature |
			x509.KeyUsageKeyEncipherment |
			x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
		},
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(
		rand.Reader,
		tmpl,
		tmpl,
		pub,
		issuerKey,
	)
	if err != nil {
		return nil, nil, fmt.Errorf(
			"failed creating certificate: %w", err)
	}

	return der, pub, nil
}

// ---------------------------------------------------------------------
// RSA MEK encryption
// ---------------------------------------------------------------------

func wrapMEKRSA(
	pub *rsa.PublicKey,
	mek []byte,
) ([]byte, error) {

	return rsa.EncryptPKCS1v15(
		rand.Reader,
		pub,
		mek,
	)
}

// ---------------------------------------------------------------------
// EC importer: ephemeral-static ECDH
//
// This function establishes the shared secret.
// EP11-specific MEK wrapping must still be implemented.
// ---------------------------------------------------------------------
// RFC 5753 / CMS OIDs.
var (
	oidECPublicKey = asn1.ObjectIdentifier{
		1, 2, 840, 10045, 2, 1,
	}

	oidP256 = asn1.ObjectIdentifier{
		1, 2, 840, 10045, 3, 1, 7,
	}

	oidP521 = asn1.ObjectIdentifier{
		1, 3, 132, 0, 35,
	}

	oidECDHSHA256 = asn1.ObjectIdentifier{
		1, 3, 132, 1, 11, 1,
	}

	oidAES256Wrap = asn1.ObjectIdentifier{
		2, 16, 840, 1, 101, 3, 4, 1, 45,
	}
)

type ecAlgorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

func derExplicit(tag int, inner []byte) asn1.RawValue {
	return asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		Tag:        tag,
		IsCompound: true,
		Bytes:      inner,
	}
}

func derImplicitSequence(tag int, sequenceDER []byte) ([]byte, error) {
	var raw asn1.RawValue

	rest, err := asn1.Unmarshal(sequenceDER, &raw)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("invalid DER sequence: %v", err)
	}

	if raw.Class != 0 || raw.Tag != asn1.TagSequence {
		return nil, errors.New("expected DER SEQUENCE")
	}

	return asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		Tag:        tag,
		IsCompound: true,
		Bytes:      raw.Bytes,
	})
}

// ANSI X9.63 concatenation KDF as used by RFC 5753.
func ecKDFSHA256(
	secret []byte,
	sharedInfo []byte,
	length int,
) []byte {

	result := make([]byte, 0, length)

	for counter := uint32(1); len(result) < length; counter++ {
		h := sha256.New()

		h.Write(secret)

		var ctr [4]byte
		binary.BigEndian.PutUint32(ctr[:], counter)

		h.Write(ctr[:])
		h.Write(sharedInfo)

		result = append(result, h.Sum(nil)...)
	}

	return result[:length]
}

// RFC 3394 AES Key Wrap.
// Input must be at least 16 bytes and a multiple of 8.
func aesKeyWrap(kek, plaintext []byte) ([]byte, error) {

	if len(kek) != 32 {
		return nil, errors.New("AES-256 KEK must be 32 bytes")
	}

	if len(plaintext) < 16 || len(plaintext)%8 != 0 {
		return nil, errors.New(
			"AES-KW plaintext must be >=16 bytes and multiple of 8",
		)
	}

	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}

	n := len(plaintext) / 8

	A := []byte{
		0xa6, 0xa6, 0xa6, 0xa6,
		0xa6, 0xa6, 0xa6, 0xa6,
	}

	R := make([]byte, len(plaintext))
	copy(R, plaintext)

	var B [16]byte

	for j := 0; j < 6; j++ {
		for i := 1; i <= n; i++ {

			copy(B[:8], A)
			copy(B[8:], R[(i-1)*8:i*8])

			block.Encrypt(B[:], B[:])

			t := uint64(n*j + i)

			a := binary.BigEndian.Uint64(B[:8]) ^ t
			binary.BigEndian.PutUint64(A, a)

			copy(R[(i-1)*8:i*8], B[8:])
		}
	}

	output := make([]byte, 8+len(R))

	copy(output[:8], A)
	copy(output[8:], R)

	return output, nil
}

// Build the RFC 5753 ECC-CMS-SharedInfo.
func ecCMSSharedInfo(ukm []byte) ([]byte, error) {

	wrapAlgorithm, err := asn1.Marshal(struct {
		Algorithm asn1.ObjectIdentifier
	}{
		Algorithm: oidAES256Wrap,
	})
	if err != nil {
		return nil, err
	}

	ukmOctet, err := asn1.Marshal(ukm)
	if err != nil {
		return nil, err
	}

	keyLength := []byte{0, 0, 1, 0} // 256 bits

	keyLengthOctet, err := asn1.Marshal(keyLength)
	if err != nil {
		return nil, err
	}

	return asn1.Marshal(struct {
		KeyInfo     asn1.RawValue
		EntityUInfo asn1.RawValue
		SuppPubInfo asn1.RawValue
	}{
		KeyInfo: asn1.RawValue{
			FullBytes: wrapAlgorithm,
		},
		EntityUInfo: derExplicit(0, ukmOctet),
		SuppPubInfo: derExplicit(2, keyLengthOctet),
	})
}

// EC importer wrapping using RFC 5753.
func wrapMEKEC(
	pub *ecdsa.PublicKey,
	mek []byte,
) ([]byte, error) {

	if len(mek) != 32 {
		return nil, fmt.Errorf(
			"expected 32-byte MEK, got %d bytes",
			len(mek),
		)
	}

	// ---------------------------------------------------------
	// 2-4. ECDH: NIST or Brainpool
	// ---------------------------------------------------------

	var sharedSecret []byte
	var ephemeralPublicKey []byte
	var err error

	curveName := pub.Curve.Params().Name

	if strings.Contains(
		strings.ToLower(curveName),
		"brainpool",
	) {

		// Brainpool ECDH
		sharedSecret, ephemeralPublicKey, err =
			brainpoolECDH(pub)

		if err != nil {
			return nil, fmt.Errorf(
				"Brainpool ECDH failed: %w", err,
			)
		}

	} else {

		// Existing NIST ECDH implementation.
		staticPub, err := pub.ECDH()
		if err != nil {
			return nil, err
		}

		ephemeralPriv, err :=
			staticPub.Curve().GenerateKey(rand.Reader)

		if err != nil {
			return nil, err
		}

		ephemeralPublicKey =
			ephemeralPriv.PublicKey().Bytes()

		sharedSecret, err =
			ephemeralPriv.ECDH(staticPub)

		if err != nil {
			return nil, err
		}
	}

	defer func() {
		for i := range sharedSecret {
			sharedSecret[i] = 0
		}
	}()

	// ---------------------------------------------------------
	// 5. Generate mandatory UKM
	// ---------------------------------------------------------

	ukm := make([]byte, 32)

	if _, err := rand.Read(ukm); err != nil {
		return nil, err
	}

	// ---------------------------------------------------------
	// 6. RFC 5753 shared information
	// ---------------------------------------------------------

	sharedInfo, err := ecCMSSharedInfo(ukm)
	if err != nil {
		return nil, err
	}

	// ---------------------------------------------------------
	// 7. Derive AES-256 KEK
	// ---------------------------------------------------------

	kek := ecKDFSHA256(
		sharedSecret,
		sharedInfo,
		32,
	)
	defer func() {
		for i := range kek {
			kek[i] = 0
		}
	}()

	// ---------------------------------------------------------
	// 8. Wrap MEK using AES-256-KW
	// ---------------------------------------------------------

	wrappedMEK, err := aesKeyWrap(kek, mek)
	if err != nil {
		return nil, err
	}

	// ---------------------------------------------------------
	// 9. Calculate importer SKI
	// SHA256 of subjectPublicKey BIT STRING contents.
	// ---------------------------------------------------------

	importerPublicKey := elliptic.Marshal(
		pub.Curve,
		pub.X,
		pub.Y,
	)

	ski := sha256.Sum256(importerPublicKey)

	// ---------------------------------------------------------
	// 10. Encode ephemeral OriginatorPublicKey
	// ---------------------------------------------------------

	originatorKeyDER, err := asn1.Marshal(struct {
		Algorithm ecAlgorithmIdentifier
		PublicKey asn1.BitString
	}{
		Algorithm: ecAlgorithmIdentifier{
			Algorithm: oidECPublicKey,
		},
		PublicKey: asn1.BitString{
			Bytes:     ephemeralPublicKey,
			BitLength: len(ephemeralPublicKey) * 8,
		},
	})
	if err != nil {
		return nil, err
	}

	// OriginatorIdentifierOrKey:
	// originatorKey [1] IMPLICIT OriginatorPublicKey
	originatorChoice, err := derImplicitSequence(
		1,
		originatorKeyDER,
	)
	if err != nil {
		return nil, err
	}

	// ---------------------------------------------------------
	// 11. Encode key encryption algorithm
	// ---------------------------------------------------------

	wrapAlgDER, err := asn1.Marshal(struct {
		Algorithm  asn1.ObjectIdentifier
		Parameters asn1.RawValue
	}{
		Algorithm: oidAES256Wrap,
		Parameters: asn1.RawValue{
			FullBytes: []byte{0x05, 0x00},
		},
	})

	keyEncryptionAlgorithmDER, err := asn1.Marshal(
		struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.RawValue
		}{
			Algorithm: oidECDHSHA256,
			Parameters: asn1.RawValue{
				FullBytes: wrapAlgDER,
			},
		},
	)
	if err != nil {
		return nil, err
	}

	// ---------------------------------------------------------
	// 12. Encode recipient identifier
	// ---------------------------------------------------------

	skiDER, err := asn1.Marshal(ski[:])
	if err != nil {
		return nil, err
	}

	recipientKeyIDDER, err := asn1.Marshal(struct {
		SubjectKeyIdentifier asn1.RawValue
	}{
		SubjectKeyIdentifier: asn1.RawValue{
			FullBytes: skiDER,
		},
	})
	if err != nil {
		return nil, err
	}

	// rKeyId [0] IMPLICIT RecipientKeyIdentifier
	recipientID, err := derImplicitSequence(
		0,
		recipientKeyIDDER,
	)
	if err != nil {
		return nil, err
	}

	// ---------------------------------------------------------
	// 13. RecipientEncryptedKey
	// ---------------------------------------------------------

	recipientEncryptedKeyDER, err := asn1.Marshal(
		struct {
			RID          asn1.RawValue
			EncryptedKey []byte
		}{
			RID: asn1.RawValue{
				FullBytes: recipientID,
			},
			EncryptedKey: wrappedMEK,
		},
	)
	if err != nil {
		return nil, err
	}

	recipientEncryptedKeysDER, err := asn1.Marshal(
		[]asn1.RawValue{
			{FullBytes: recipientEncryptedKeyDER},
		},
	)
	if err != nil {
		return nil, err
	}

	// ---------------------------------------------------------
	// 14. KeyAgreeRecipientInfo
	// ---------------------------------------------------------

	ukmDER, err := asn1.Marshal(ukm)
	if err != nil {
		return nil, err
	}

	kariDER, err := asn1.Marshal(struct {
		Version                int
		Originator             asn1.RawValue
		UKM                    asn1.RawValue
		KeyEncryptionAlgorithm asn1.RawValue
		RecipientEncryptedKeys asn1.RawValue
	}{
		Version: 3,

		Originator: derExplicit(
			0,
			originatorChoice,
		),

		UKM: derExplicit(
			1,
			ukmDER,
		),

		KeyEncryptionAlgorithm: asn1.RawValue{
			FullBytes: keyEncryptionAlgorithmDER,
		},

		RecipientEncryptedKeys: asn1.RawValue{
			FullBytes: recipientEncryptedKeysDER,
		},
	})
	if err != nil {
		return nil, err
	}

	// ---------------------------------------------------------
	// 15. CMS RecipientInfo CHOICE:
	// kari [1] IMPLICIT KeyAgreeRecipientInfo
	// ---------------------------------------------------------

	return kariDER, nil

}

func getBrainpoolCurve(name string) (elliptic.Curve, error) {
	switch name {
	case "bp256":
		return brainpool.P256r1(), nil

	case "bp320":
		return brainpool.P320r1(), nil

	case "bp512":
		return brainpool.P512r1(), nil

	default:
		return nil, fmt.Errorf(
			"unsupported Brainpool curve: %s", name,
		)
	}
}

var (
	oidBP256 = asn1.ObjectIdentifier{
		1, 3, 36, 3, 3, 2, 8, 1, 1, 7,
	}

	oidBP320 = asn1.ObjectIdentifier{
		1, 3, 36, 3, 3, 2, 8, 1, 1, 9,
	}

	oidBP512 = asn1.ObjectIdentifier{
		1, 3, 36, 3, 3, 2, 8, 1, 1, 13,
	}
)

// ---------------------------------------------------------------------
// Select RSA or EC wrapping
// ---------------------------------------------------------------------

func wrapMEK(
	importerPub any,
	mek []byte,
) ([]byte, error) {

	switch pub := importerPub.(type) {

	case *rsa.PublicKey:
		return wrapMEKRSA(pub, mek)

	case *ecdsa.PublicKey:
		return wrapMEKEC(pub, mek)

	default:
		return nil, fmt.Errorf(
			"unsupported importer public key: %T",
			importerPub,
		)
	}
}

// ---------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------

func main() {

	if len(os.Args) < 3 {
		fmt.Fprintf(
			os.Stderr,
			"usage: %s <control-domain> <domain> "+
				"[--importer rsa4096|rsa3072|rsa2048|ec256|ec521|bp256|bp320|bp512] "+
				"[--mek <hex>] [--new] "+
				"[key/SKI loader arguments]\n",
			os.Args[0],
		)
		os.Exit(1)
	}

	controlDomain := os.Args[1]

	domain64, err := strconv.ParseUint(
		os.Args[2], 10, 32)
	if err != nil {
		log.Fatalf("invalid domain: %v", err)
	}

	domain := uint32(domain64)

	// -------------------------------------------------------------
	// Options
	// -------------------------------------------------------------

	fs := flag.NewFlagSet("optional", flag.ExitOnError)

	mekHex := fs.String(
		"mek",
		"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
		"MEK to import (hex)",
	)

	newOnly := fs.Bool(
		"new",
		false,
		"Stop before commit; only stage the key",
	)

	importerType := fs.String(
		"importer",
		"rsa4096",
		"Importer key type: rsa2048, rsa3072, rsa4096, ec256, ec521",
	)

	if err := fs.Parse(os.Args[3:]); err != nil {
		log.Fatal(err)
	}

	// Validate importer before performing HSM operations.
	keyType, err := getImporterType(*importerType)
	if err != nil {
		log.Fatal(err)
	}

	// -------------------------------------------------------------
	// Initialize HSM
	// -------------------------------------------------------------

	target := ep11.HsmInit(controlDomain)

	// -------------------------------------------------------------
	// Load administrator private key
	// -------------------------------------------------------------

	privadmin1Bytes, err := ep11.LoadKeyBytes(fs.Args())
	if err != nil {
		log.Fatal(err)
	}

	// -------------------------------------------------------------
	// Load administrator SKI
	// -------------------------------------------------------------

	skiBytes, err := ep11.LoadSKIBytes(fs.Args())
	if err != nil {
		log.Fatal(err)
	}

	// -------------------------------------------------------------
	// Decode MEK
	// -------------------------------------------------------------

	mekBytes, err := hex.DecodeString(*mekHex)
	if err != nil {
		log.Fatalf("invalid MEK hex: %v", err)
	}

	if len(mekBytes) != 32 {
		log.Fatalf(
			"expected 32-byte AES-256 MEK, got %d bytes",
			len(mekBytes),
		)
	}

	// -------------------------------------------------------------
	// Generate importer key pair inside HSM
	// -------------------------------------------------------------

	var attr [4]byte
	binary.BigEndian.PutUint32(attr[:], keyType)

	fmt.Printf(
		"Generating %s importer key pair...\n",
		*importerType,
	)

	resp, err := ep11.AdminCommand(
		target,
		domain,
		C.XCP_ADM_GEN_DOM_IMPORTER,
		attr[:],
		[][]byte{privadmin1Bytes},
	)

	if err != nil {
		log.Fatalf(
			"GEN_DOM_IMPORTER failed: %v", err)
	}

	fmt.Println("Importer key pair generated.")

	// -------------------------------------------------------------
	// Parse returned public key
	// -------------------------------------------------------------

	_, importKey, err := wrapSPKI(resp.Response)
	if err != nil {
		log.Fatalf(
			"failed parsing importer public key: %v", err)
	}

	// -------------------------------------------------------------
	// Calculate MKVP
	// -------------------------------------------------------------

	mkvpInput := make([]byte, 1+len(mekBytes))
	mkvpInput[0] = 1
	copy(mkvpInput[1:], mekBytes)

	mkvp := sha256.Sum256(mkvpInput)

	fmt.Printf("mkvp        %x\n", mkvp)

	// -------------------------------------------------------------
	// Wrap MEK using RSA or EC
	// -------------------------------------------------------------

	encmek, err := wrapMEK(importKey, mekBytes)
	if err != nil {
		log.Fatalf("MEK wrapping failed: %v", err)
	}

	// -------------------------------------------------------------
	// Sign encrypted MEK
	// -------------------------------------------------------------
	_, isEC := importKey.(*ecdsa.PublicKey)

	signedmek, err := ep11.SignKeyPart(
		target,
		domain,
		encmek,
		skiBytes,
		privadmin1Bytes,
		isEC,
	)

	if err != nil {
		log.Fatalf("SignKeyPart failed: %v", err)
	}

	// -------------------------------------------------------------
	// Import working key
	// -------------------------------------------------------------

	resp, err = ep11.AdminCommand(
		target,
		domain,
		C.XCP_ADM_IMPORT_WK,
		signedmek,
		nil,
	)

	if err != nil {
		log.Fatalf("IMPORT_WK failed: %v", err)
	}

	// -------------------------------------------------------------
	// Stop after staging if --new
	// -------------------------------------------------------------

	if *newOnly {
		fmt.Println(
			"New key staged but not committed.",
		)
		fmt.Printf(
			"new pending mkvp %x\n",
			resp.Response,
		)
		return
	}

	// -------------------------------------------------------------
	// Commit working key
	// -------------------------------------------------------------

	if len(resp.Response) < 32 {
		log.Fatalf(
			"IMPORT_WK returned only %d bytes; expected at least 32",
			len(resp.Response),
		)
	}

	resp, err = ep11.AdminCommand(
		target,
		domain,
		C.XCP_ADM_COMMIT_WK,
		resp.Response[:32],
		[][]byte{privadmin1Bytes},
	)

	if err != nil {
		log.Fatalf("COMMIT_WK failed: %v", err)
	}

	// -------------------------------------------------------------
	// Finalize working key
	// -------------------------------------------------------------

	resp, err = ep11.AdminCommand(
		target,
		domain,
		C.XCP_ADM_FINALIZE_WK,
		mkvp[:],
		nil,
	)

	if err != nil {
		log.Fatalf("FINALIZE_WK failed: %v", err)
	}

	fmt.Printf(
		"active mkvp %x\n",
		resp.Response,
	)
}

// Compile-time reference for the crypto/ecdh import.
var _ *ecdh.PublicKey
