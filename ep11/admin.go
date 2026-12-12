package ep11

/*
#cgo CFLAGS: -I/usr/include/ep11 -I/usr/include/opencryptoki
#include <stdint.h>
#include <ep11.h>

*/
import "C"
import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/DominicBreuker/ivory/brainpool"
	"math/big"
	"os"
	"strconv"
	"strings"
)

// adminAPIOrdinal is the current EP11 administrative API ordinal.
const adminAPIOrdinal = 6

var oidBrainpoolP256r1 = asn1.ObjectIdentifier{
	1, 3, 36, 3, 3, 2, 8, 1, 1, 7,
}

var oidBrainpoolP384r1 = asn1.ObjectIdentifier{
	1, 3, 36, 3, 3, 2, 8, 1, 1, 11,
}

var oidBrainpoolP512r1 = asn1.ObjectIdentifier{
	1, 3, 36, 3, 3, 2, 8, 1, 1, 13,
}

var oidECPublicKeyAdmin = asn1.ObjectIdentifier{
	1, 2, 840, 10045, 2, 1,
}

type pkcs8PrivateKeyInfo struct {
	Version    int
	Algorithm  AlgorithmIdentifier
	PrivateKey []byte
}

type sec1PrivateKey struct {
	Version    int
	PrivateKey []byte
	Parameters asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
	PublicKey  asn1.BitString        `asn1:"optional,explicit,tag:1"`
}

func brainpoolCurveFromOID(
	oid asn1.ObjectIdentifier,
) (brainpool.Curve, error) {

	switch {
	case oid.Equal(oidBrainpoolP256r1):
		return brainpool.P256r1(), nil

	case oid.Equal(oidBrainpoolP384r1):
		return brainpool.P384r1(), nil

	case oid.Equal(oidBrainpoolP512r1):
		return brainpool.P512r1(), nil

	default:
		return nil, fmt.Errorf(
			"unsupported Brainpool curve OID: %s", oid,
		)
	}
}

func parseBrainpoolPrivateKey(
	der []byte,
) (crypto.Signer, error) {

	var scalar []byte
	var curveOID asn1.ObjectIdentifier

	// First try PKCS#8.
	var p8 pkcs8PrivateKeyInfo

	rest, err := asn1.Unmarshal(der, &p8)

	if err == nil && len(rest) == 0 &&
		p8.Algorithm.Algorithm.Equal(oidECPublicKeyAdmin) {

		if _, err := asn1.Unmarshal(
			p8.Algorithm.Parameters.FullBytes,
			&curveOID,
		); err != nil {
			return nil, fmt.Errorf(
				"invalid EC curve OID: %w", err,
			)
		}

		var sec1 sec1PrivateKey

		rest, err := asn1.Unmarshal(p8.PrivateKey, &sec1)
		if err != nil || len(rest) != 0 || sec1.Version != 1 {
			return nil, fmt.Errorf(
				"invalid SEC1 key inside PKCS#8",
			)
		}

		if len(sec1.Parameters) != 0 &&
			!sec1.Parameters.Equal(curveOID) {
			return nil, errors.New(
				"conflicting EC curve identifiers",
			)
		}

		scalar = sec1.PrivateKey

	} else {
		// Raw SEC1 EC private key.
		var sec1 sec1PrivateKey

		rest, err := asn1.Unmarshal(der, &sec1)
		if err != nil || len(rest) != 0 || sec1.Version != 1 {
			return nil, errors.New(
				"invalid Brainpool SEC1 private key",
			)
		}

		curveOID = sec1.Parameters
		scalar = sec1.PrivateKey
	}

	curve, err := brainpoolCurveFromOID(curveOID)
	if err != nil {
		return nil, err
	}

	return brainpool.NewPrivateKey(curve, scalar)
}

// parseMLDSABoth converts an ML-DSA PKCS#8 "both" key
// into seed-only PKCS#8 and parses it with Go crypto/x509.
func parseMLDSABoth(der []byte) (crypto.Signer, error) {

	var p8 struct {
		Version    int
		Algorithm  AlgorithmIdentifier
		PrivateKey []byte
	}

	rest, err := asn1.Unmarshal(der, &p8)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("invalid ML-DSA PKCS#8")
	}

	var expectedExpanded int

	switch {
	case p8.Algorithm.Algorithm.Equal(oidMLDSA44Admin):
		expectedExpanded = 2560

	case p8.Algorithm.Algorithm.Equal(oidMLDSA65Admin):
		expectedExpanded = 4032

	case p8.Algorithm.Algorithm.Equal(oidMLDSA87Admin):
		expectedExpanded = 4896

	default:
		return nil, errors.New("not an ML-DSA private key")
	}

	if len(p8.Algorithm.Parameters.FullBytes) != 0 {
		return nil, errors.New("unexpected ML-DSA parameters")
	}

	var both struct {
		Seed        []byte
		ExpandedKey []byte
	}

	rest, err = asn1.Unmarshal(p8.PrivateKey, &both)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("invalid ML-DSA both encoding")
	}

	if len(both.Seed) != 32 {
		return nil, fmt.Errorf(
			"invalid ML-DSA seed length: %d",
			len(both.Seed),
		)
	}

	if len(both.ExpandedKey) != expectedExpanded {
		return nil, fmt.Errorf(
			"invalid ML-DSA expanded key length: %d",
			len(both.ExpandedKey),
		)
	}

	// RFC 9881 seed-only encoding:
	// [0] IMPLICIT OCTET STRING containing the 32-byte seed.
	seedDER, err := asn1.Marshal(asn1.RawValue{
		Class: 2,
		Tag:   0,
		Bytes: both.Seed,
	})
	if err != nil {
		return nil, err
	}

	p8.PrivateKey = seedDER

	seedOnlyDER, err := asn1.Marshal(p8)
	if err != nil {
		return nil, err
	}

	key, err := x509.ParsePKCS8PrivateKey(seedOnlyDER)
	if err != nil {
		return nil, fmt.Errorf(
			"cannot parse ML-DSA seed-only key: %w",
			err,
		)
	}

	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf(
			"ML-DSA key does not implement crypto.Signer: %T",
			key,
		)
	}

	return signer, nil
}

type AdminBlock struct {
	AdmFunctionId    []byte `asn1:"octet"`
	Domain           []byte `asn1:"octet"`
	ModuleIdentifier []byte `asn1:"octet"`
	TransactionCtr   []byte `asn1:"octet"`
	Payload          []byte `asn1:"octet"`
}

type AdminResponseBlock struct {
	AdmFunctionId    []byte `asn1:"octet"`
	Domain           []byte `asn1:"octet"`
	ModuleIdentifier []byte `asn1:"octet"`
	TransactionCtr   []byte `asn1:"octet"`
	ResponseCode     []byte `asn1:"octet"` // return value (CKR_...)
	Response         []byte `asn1:"octet"`
}

// Increment16ByteCounter returns a copy of a 16-byte big-endian counter
// incremented by 1. It returns an error if the counter is not 16 bytes long
// (e.g. empty response) or if it is already at its maximum value.
func Increment16ByteCounter(counter []byte) ([]byte, error) {
	if len(counter) != 16 {
		return nil, fmt.Errorf(
			"transaction counter must be 16 bytes, got %d",
			len(counter),
		)
	}

	next := make([]byte, 16)
	copy(next, counter)

	for i := len(next) - 1; i >= 0; i-- {
		next[i]++
		if next[i] != 0 {
			return next, nil
		}
	}

	return nil, errors.New("transaction counter overflow")
}

func NewAdminBlock(admFuncID, domain, moduleID, tcounter, payload []byte) ([]byte, error) {
	block := AdminBlock{
		AdmFunctionId:    admFuncID,
		Domain:           domain,
		ModuleIdentifier: moduleID,
		TransactionCtr:   tcounter,
		Payload:          payload,
	}

	// Marshal to ASN.1 DER
	derBytes, err := asn1.Marshal(block)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal AdminBlock: %w", err)
	}

	return derBytes, nil
}

type AdminAttribute struct {
	Attribute uint32
	Value     uint32
}

func GenerateAttributeBytes(attrs []AdminAttribute) []byte {
	buf := make([]byte, 0, len(attrs)*8) // each attribute = 8 bytes

	for _, a := range attrs {
		indexBytes := make([]byte, 4)
		valueBytes := make([]byte, 4)

		binary.BigEndian.PutUint32(indexBytes, a.Attribute)
		binary.BigEndian.PutUint32(valueBytes, a.Value)

		buf = append(buf, indexBytes...)
		buf = append(buf, valueBytes...)
	}

	return buf
}

// ASN.1 structures for SignerInfo
type AlgorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type SignerInfo struct {
	Version              int
	SubjectKeyIdentifier []byte `asn1:"tag:0"`
	DigestAlgorithm      AlgorithmIdentifier
	SignatureAlgorithm   AlgorithmIdentifier
	Signature            []byte
}

type KeyTransRecipientInfo struct {
	Version                int
	RID                    []byte `asn1:"tag:0,implicit"` // [0] IMPLICIT OCTET STRING
	KeyEncryptionAlgorithm AlgorithmIdentifier
	EncryptedKey           []byte
}

// Helper to compute SKI from RSA public key (PKCS#1)
type pkcs1PublicKey struct {
	N *big.Int
	E int
}

// Example OIDs
var oidSHA256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
var oidSHA256WithRSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
var oidECDSAWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
var oidRSAEncryption = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
var oidMLDSA44Admin = asn1.ObjectIdentifier{
	2, 16, 840, 1, 101, 3, 4, 3, 17,
}

var oidMLDSA65Admin = asn1.ObjectIdentifier{
	2, 16, 840, 1, 101, 3, 4, 3, 18,
}

var oidMLDSA87Admin = asn1.ObjectIdentifier{
	2, 16, 840, 1, 101, 3, 4, 3, 19,
}

var oidSHA512Admin = asn1.ObjectIdentifier{
	2, 16, 840, 1, 101, 3, 4, 2, 3,
}
var oidSHAKE256 = asn1.ObjectIdentifier{
	2, 16, 840, 1, 101, 3, 4, 2, 12,
}
var oidDilithiumR2_87 = asn1.ObjectIdentifier{
	1, 3, 6, 1, 4, 1, 2, 267, 1, 8, 7,
}

var asnNull = asn1.RawValue{Tag: 5, Class: 0}

func ParsePrivateKey(privBytes []byte) (crypto.Signer, error) {

	der := privBytes
	pemType := ""

	if block, rest := pem.Decode(privBytes); block != nil {
		if len(bytes.TrimSpace(rest)) != 0 {
			return nil, errors.New(
				"unexpected data after private key PEM block",
			)
		}

		pemType = block.Type
		der = block.Bytes

		switch pemType {
		case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY":
		default:
			return nil, fmt.Errorf(
				"unsupported PEM private key type %q",
				pemType,
			)
		}
	}

	// Standard PKCS#8: RSA, NIST EC, ML-DSA.
	if key, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		signer, ok := key.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf(
				"unsupported private key type %T", key,
			)
		}
		return signer, nil
	}

	// PKCS#1 RSA.
	if key, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return key, nil
	}

	// SEC1 NIST EC.
	if key, err := x509.ParseECPrivateKey(der); err == nil {
		return key, nil
	}

	// Brainpool SEC1 or PKCS#8.
	if key, err := parseBrainpoolPrivateKey(der); err == nil {
		return key, nil
	}
	// OpenSSL ML-DSA PKCS#8 containing seed + expanded key.
	// OpenSSL ML-DSA PKCS#8 containing seed + expanded key.
	if key, err := parseMLDSABoth(der); err == nil {
		return key, nil
	} else {
		fmt.Errorf("ML-DSA parsing failed: %v\n", err)
	}
	return nil, errors.New(
		"unsupported private key: expected RSA, NIST EC, " +
			"Brainpool EC, or seed-only ML-DSA",
	)
}

// GenerateSignatures generates the raw concatenated SignerInfo bytes
func GenerateSignatures(
	privKeys [][]byte,
	cmdBlock []byte,
) ([]byte, error) {
	var rawSigs []byte

	digest := sha256.Sum256(cmdBlock)

	for index, privBytes := range privKeys {
		priv, err := ParsePrivateKey(privBytes)
		if err != nil {
			return nil, fmt.Errorf(
				"failed to parse private key %d: %w",
				index,
				err,
			)
		}

		var (
			pubBytes           []byte
			signature          []byte
			signatureAlgorithm AlgorithmIdentifier
		)

		digestAlgorithm := AlgorithmIdentifier{
			Algorithm:  oidSHA256,
			Parameters: asnNull,
		}
		switch key := priv.(type) {
		case *rsa.PrivateKey:
			/*
			   Preserve the existing RSA SKI calculation:

			       SHA-256(DER RSAPublicKey { N, E })
			*/
			pubBytes, err = asn1.Marshal(pkcs1PublicKey{
				N: key.PublicKey.N,
				E: key.PublicKey.E,
			})
			if err != nil {
				return nil, fmt.Errorf(
					"failed to marshal RSA public key: %w",
					err,
				)
			}

			/*
			   Preserve the existing RSA signing behavior.

			   rsa.PrivateKey.Sign with crypto.SHA256 uses
			   RSASSA-PKCS1-v1_5 unless PSSOptions are supplied.
			*/
			signature, err = key.Sign(
				rand.Reader,
				digest[:],
				crypto.SHA256,
			)
			if err != nil {
				return nil, fmt.Errorf(
					"RSA signing failed: %w",
					err,
				)
			}

			signatureAlgorithm = AlgorithmIdentifier{
				Algorithm:  oidSHA256WithRSA,
				Parameters: asnNull,
			}
		case *ecdsa.PrivateKey:

			// Bytes() returns the SEC 1 uncompressed point and fails
			// if the public key is invalid (e.g. not on the curve).
			pubBytes, err = key.PublicKey.Bytes()
			if err != nil {
				return nil, fmt.Errorf(
					"invalid EC public key: %w", err,
				)
			}

			signature, err = ecdsa.SignASN1(
				rand.Reader,
				key,
				digest[:],
			)
			if err != nil {
				return nil, err
			}

			if !ecdsa.VerifyASN1(
				&key.PublicKey,
				digest[:],
				signature,
			) {
				return nil, errors.New(
					"ECDSA signature verification failed",
				)
			}

			signatureAlgorithm = AlgorithmIdentifier{
				Algorithm: oidECDSAWithSHA256,
			}
		case *brainpool.PrivateKey:

			pubBytes = key.PublicKey().Bytes()

			signature, err = key.Sign(
				rand.Reader,
				digest[:],
				crypto.SHA256,
			)
			if err != nil {
				return nil, fmt.Errorf(
					"Brainpool signing failed: %w", err,
				)
			}

			if !brainpool.VerifyASN1(
				key.PublicKey(),
				digest[:],
				signature,
			) {
				return nil, errors.New(
					"Brainpool signature verification failed",
				)
			}

			signatureAlgorithm = AlgorithmIdentifier{
				Algorithm: oidECDSAWithSHA256,
			}
		case *mldsa.PrivateKey:
			/*
				digestAlgorithm = AlgorithmIdentifier{
					Algorithm: oidSHA512Admin,
				        Parameters: asnNull,
				}
			*/
			pub := key.PublicKey()
			pubBytes = pub.Bytes()
			// Diagnostic only: map ML-DSA-87 to legacy
			// IBM Dilithium Round 2 (8-7) identifiers.
			if pub.Parameters() != mldsa.MLDSA87() {
				return nil, errors.New(
					"diagnostic mapping only supports ML-DSA-87",
				)
			}
			digestAlgorithm = AlgorithmIdentifier{
				Algorithm:  oidSHAKE256,
				Parameters: asnNull,
			}

			signatureAlgorithm = AlgorithmIdentifier{
				Algorithm:  oidDilithiumR2_87,
				Parameters: asnNull,
			}
			/*
					var sigOID asn1.ObjectIdentifier

					switch pub.Parameters() {
					case mldsa.MLDSA44():
						sigOID = oidMLDSA44Admin

					case mldsa.MLDSA65():
						sigOID = oidMLDSA65Admin

					case mldsa.MLDSA87():
						sigOID = oidMLDSA87Admin
				default:
						return nil, errors.New(
							"unsupported ML-DSA parameter set",
						)
					}
			*/
			// Pure ML-DSA signs the original command block.
			signature, err = key.Sign(
				rand.Reader,
				cmdBlock,
				&mldsa.Options{},
			)
			if err != nil {
				return nil, fmt.Errorf(
					"ML-DSA signing failed: %w", err,
				)
			}
			if err := mldsa.Verify(
				pub,
				cmdBlock,
				signature,
				&mldsa.Options{},
			); err != nil {
				return nil, fmt.Errorf(
					"ML-DSA verification failed: %w", err,
				)
			}
			/*
				signatureAlgorithm = AlgorithmIdentifier{
					Algorithm: sigOID,
				}
			*/
		default:
			return nil, fmt.Errorf(
				"unsupported private key type %T",
				priv,
			)
		}

		ski := sha256.Sum256(pubBytes)

		si := SignerInfo{
			Version:              3,
			SubjectKeyIdentifier: ski[:],
			DigestAlgorithm:      digestAlgorithm,
			SignatureAlgorithm:   signatureAlgorithm,
			Signature:            signature,
		}
		der, err := asn1.Marshal(si)
		if err != nil {
			return nil, fmt.Errorf(
				"failed to marshal SignerInfo for key %d: %w",
				index,
				err,
			)
		}

		rawSigs = append(rawSigs, der...)
	}

	return rawSigs, nil
}

type InnerXCPRequestKeyPart struct {
	FunctionId []byte `asn1:"octet"`
	Domain     []byte `asn1:"octet"`
	Command    []byte `asn1:"octet"`
	Signatures []byte `asn1:"octet"`
}

func SignKeyPart(target C.target_t, hsmDomain uint32, keypart, spi []byte, privKey []byte, isEC ...bool) ([]byte, error) {
	useEC := len(isEC) > 0 && isEC[0]
	var payloadBytes []byte

	if useEC {
		// EC: already encoded as CMS KeyAgreeRecipientInfo
		payloadBytes = keypart
	} else {
		// RSA: existing behavior
		payload := KeyTransRecipientInfo{
			Version: 2,
			RID:     spi,
			KeyEncryptionAlgorithm: AlgorithmIdentifier{
				Algorithm:  oidRSAEncryption,
				Parameters: asnNull,
			},
			EncryptedKey: keypart,
		}

		var err error
		payloadBytes, err = asn1.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal RecipientInfo: %w", err)
		}
	}
	resp, err := adminState(target, hsmDomain, C.XCP_ADMQ_DOMADMIN)
	if err != nil {
		return nil, fmt.Errorf("failed to get domain state: %w", err)
	}

	var p1 [4]byte
	binary.BigEndian.PutUint32(p1[:], C.XCP_ADM_IMPORT_WK)

	nextCtr, err := Increment16ByteCounter(resp.TransactionCtr)
	if err != nil {
		return nil, fmt.Errorf("invalid transaction counter: %w", err)
	}

	cmdblock := AdminBlock{
		AdmFunctionId:    p1[:],
		Domain:           resp.Domain,
		ModuleIdentifier: resp.ModuleIdentifier,
		TransactionCtr:   nextCtr,
		Payload:          payloadBytes,
	}
	cmdblockBytes, err := asn1.Marshal(cmdblock)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal cmdlock: %w", err)
	}

	signature, err := GenerateSignatures([][]byte{privKey}, cmdblockBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to generate signatures: %w", err)
	}

	var p2 [4]byte
	binary.BigEndian.PutUint32(p2[:], (adminAPIOrdinal<<16)|C.__FNID_admin)
	var p3 [4]byte
	binary.BigEndian.PutUint32(p3[:], hsmDomain) 
	r := InnerXCPRequestKeyPart{
		FunctionId: p2[:],
		Domain:     p3[:],
		Command:    cmdblockBytes,
		Signatures: signature,
	}
	rBytes, err := asn1.Marshal(r)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal innerxpcrequestkeypart: %w", err)
	}
	return rBytes, nil

}

func getXPNUMAdapter() (uint32, error) {
	value := strings.TrimSpace(os.Getenv("EP11_XPNUM_ADAPTER"))

	if value == "" {
		fmt.Print("Enter XPNUM adapter (0-255): ")

		reader := bufio.NewReader(os.Stdin)
		input, err := reader.ReadString('\n')
		if err != nil {
			return 0, fmt.Errorf("reading adapter: %w", err)
		}

		value = strings.TrimSpace(input)
	}

	adapter, err := strconv.ParseUint(value, 10, 8)
	if err != nil {
		return 0, fmt.Errorf(
			"invalid XPNUM adapter %q (expected 0-255): %w",
			value, err,
		)
	}

	return uint32(adapter), nil
}

const (
    CPRBFlagTKE       = 0x80
    CPRBFlagMiniboot  = 0x40
    CPRBFlagProtected = 0x20
)

func printXPNUM(
	command, signatures []byte,
	domain uint32,
) {
	adapter, err := getXPNUMAdapter()
	if err != nil {
		fmt.Printf("XPNUM adapter error: %v\n", err)
		return
	}

	// Encode domain as 4-byte big-endian
	var domainBytes [4]byte
	binary.BigEndian.PutUint32(domainBytes[:], domain)

	// XCP administrative request envelope
	type XCPAdminRequest struct {
		FunctionID []byte
		Domain     []byte
		Command    []byte
		Signatures []byte
	}

	envelope := XCPAdminRequest{
		FunctionID: []byte{byte(adminAPIOrdinal >> 8), byte(adminAPIOrdinal), 0, 0x29},
		Command:    command,
		Domain:     domainBytes[:],
		Signatures: signatures,
	}

	payload, err := asn1.Marshal(envelope)
	if err != nil {
		fmt.Printf("XPNUM encoding error: %v\n", err)
		return
	}

	// Build 32-byte CPRB T4 header
	header := make([]byte, 32)

	binary.BigEndian.PutUint16(header[0:2], 32)
	header[2] = 4    // Version
	header[5] = CPRBFlagTKE

	copy(header[6:8], "T4")

	binary.BigEndian.PutUint32(header[12:16], domain)
	binary.BigEndian.PutUint32(
		header[28:32],
		uint32(len(payload)),
	)

	// Complete CPRB
	cprb := append(header, payload...)

	fmt.Println("\n=== XPNUM DEBUG ===")
	fmt.Printf("Adapter: %d\n", adapter)
	fmt.Printf("Domain: %d\n", domain)
	fmt.Printf("Admin DER length: %d\n", len(command))
	fmt.Printf("SignerInfo length: %d\n", len(signatures))
	fmt.Printf("CPRB length: %d\n", len(cprb))

	fmt.Printf(
		"PCI request;XPNUM   ;%d;0;%x\n",
		adapter,
		cprb,
	)

	fmt.Println("===================")
}

func getXPNUMEnvHex(name string, expectedLen int) ([]byte, error) {
	value := strings.TrimSpace(os.Getenv(name))

	if value == "" {
		return nil, fmt.Errorf("%s is not set", name)
	}

	value = strings.TrimPrefix(value, "0x")

	data, err := hex.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("invalid %s: %w", name, err)
	}

	if len(data) != expectedLen {
		return nil, fmt.Errorf(
			"%s must contain %d bytes, got %d",
			name, expectedLen, len(data),
		)
	}

	return data, nil
}

// parseAdminResponse decodes the DER response of an admin command and maps
// the embedded CKR_ return code to an error. A non-zero return code returns
// the parsed block together with the error; a malformed response (bad DER or
// a ResponseCode that is not exactly 4 bytes) returns an empty block.
func parseAdminResponse(response []byte) (AdminResponseBlock, error) {
	var rspBlock AdminResponseBlock

	if _, err := asn1.Unmarshal(response, &rspBlock); err != nil {
		return AdminResponseBlock{},
			fmt.Errorf("failed to unmarshal response: %w", err)
	}

	if len(rspBlock.ResponseCode) != 4 {
		return AdminResponseBlock{}, fmt.Errorf(
			"malformed admin response: response code must be 4 bytes, got %d",
			len(rspBlock.ResponseCode),
		)
	}

	rc := binary.BigEndian.Uint32(rspBlock.ResponseCode)
	if rc != 0 {
		return rspBlock, toError(C.CK_RV(rc))
	}

	return rspBlock, nil
}

// adminState returns the domain, module identifier and current transaction
// counter needed to build an admin command block. With EP11_XPNUM_DEBUG=1 they
// are read from the EP11_XPNUM_* environment variables (offline XPNUM
// generation, no HSM access); otherwise the HSM is queried.
func adminState(
	target C.target_t,
	hsmDomain uint32,
	queryType uint32,
) (AdminResponseBlock, error) {

	if os.Getenv("EP11_XPNUM_DEBUG") != "1" {
		resp, err := AdminQuery(target, hsmDomain, queryType)
		if err != nil {
			return AdminResponseBlock{},
				fmt.Errorf("failed to query HSM: %w", err)
		}
		return resp, nil
	}

	var resp AdminResponseBlock
	var err error

	resp.Domain, err = getXPNUMEnvHex("EP11_XPNUM_DOMAIN", 8)
	if err != nil {
		return AdminResponseBlock{}, err
	}

	moduleID := os.Getenv("EP11_XPNUM_MODULE_ID")

	if len(moduleID) != 16 {
		return AdminResponseBlock{}, fmt.Errorf(
			"EP11_XPNUM_MODULE_ID must be exactly 16 ASCII characters, got %d",
			len(moduleID),
		)
	}

	for _, c := range moduleID {
		if c > 127 {
			return AdminResponseBlock{}, fmt.Errorf(
				"EP11_XPNUM_MODULE_ID must contain only ASCII characters",
			)
		}
	}

	resp.ModuleIdentifier = []byte(moduleID)

	resp.TransactionCtr, err = getXPNUMEnvHex(
		"EP11_XPNUM_TRANSACTION_CTR", 16,
	)
	if err != nil {
		return AdminResponseBlock{}, err
	}

	return resp, nil
}

func AdminCommand(
	target C.target_t,
	hsmDomain uint32,
	admCmd uint32,
	payload []byte,
	privKeys [][]byte,
) (AdminResponseBlock, error) {

	return _AdminCommand(target, hsmDomain, C.XCP_ADMQ_DOMADMIN, admCmd, payload, privKeys)
}

func ModuleAdminCommand(
	target C.target_t,
	admCmd uint32,
	payload []byte,
	privKeys [][]byte,
) (AdminResponseBlock, error) {

	return _AdminCommand(target, 0, C.XCP_ADMQ_ADMIN, admCmd, payload, privKeys)
}

func _AdminCommand(
	target C.target_t,
	hsmDomain uint32,
	queryType uint32,
	admCmd uint32,
	payload []byte,
	privKeys [][]byte,
) (AdminResponseBlock, error) {

	resp, err := adminState(target, hsmDomain, queryType)
	if err != nil {
		return AdminResponseBlock{}, err
	}

	var p1 [4]byte
	binary.BigEndian.PutUint32(p1[:], admCmd)

	//fmt.Printf("=>%x\n",payload)
	nextCtr, err := Increment16ByteCounter(resp.TransactionCtr)
	if err != nil {
		return AdminResponseBlock{},
			fmt.Errorf("invalid transaction counter: %w", err)
	}

	block := AdminBlock{
		AdmFunctionId:    p1[:],
		Domain:           resp.Domain,
		ModuleIdentifier: resp.ModuleIdentifier,
		TransactionCtr:   nextCtr,
		Payload:          payload,
	}

	derBytes, err := asn1.Marshal(block)
	if err != nil {
		return AdminResponseBlock{}, fmt.Errorf("failed to marshal AdminBlock: %w", err)
	}

	// Generate signatures if private keys are provided
	var signatures []byte
	if len(privKeys) > 0 {
		signatures, err = GenerateSignatures(privKeys, derBytes)
		if err != nil {
			return AdminResponseBlock{}, fmt.Errorf("failed to generate signatures: %w", err)
		}
	}
	//    fmt.Printf("%x\n",derBytes)
	//fmt.Printf("[DEBUG] Signatures DER: %x\n", signatures)

	// Submit administrative command

	if os.Getenv("EP11_XPNUM_DEBUG") == "1" {
		printXPNUM(derBytes, signatures, hsmDomain)
		return AdminResponseBlock{},  fmt.Errorf("XPNUM debug mode: request generated but not executed", 		)
	} 
	
	response, err := EP11admin(target, derBytes, signatures)
	if err != nil {
		return AdminResponseBlock{}, fmt.Errorf("EP11admin call failed: %w", err)
	}

	return parseAdminResponse(response)
}

func AdminQuery(target C.target_t, hsmDomain uint32, admCmd uint32) (AdminResponseBlock, error) {
	var p1 [4]byte
	var p2 [8]byte

	// Admin function ID (e.g. XCP_ADMQ_DOM_ATTRS, XCP_ADMQ_WK, etc.)
	binary.BigEndian.PutUint32(p1[:], admCmd)

	// Domain encoding: domain value in high 32 bits
	binary.BigEndian.PutUint64(p2[:], uint64(hsmDomain)<<32)

	block := AdminBlock{
		AdmFunctionId: p1[:],
		Domain:        p2[:],
	}

	derBytes, err := asn1.Marshal(block)
	if err != nil {
		return AdminResponseBlock{}, fmt.Errorf("failed to marshal AdminBlock: %w", err)
	}

	if os.Getenv("EP11_XPNUM_DEBUG") == "1" {
		printXPNUM(derBytes, nil, hsmDomain)
		return AdminResponseBlock{}, nil
	} else {
		response, err := EP11admin(target, derBytes, nil)
		if err != nil {
			return AdminResponseBlock{}, fmt.Errorf("EP11admin call failed: %w", err)
		}

		rspBlock, err := parseAdminResponse(response)
		if err != nil {
			return AdminResponseBlock{}, err
		}

		return rspBlock, nil
	}
}

func AdminQueryWithPayload(target C.target_t, hsmDomain uint32, admCmd uint32, payload []byte) (AdminResponseBlock, error) {
	var p1 [4]byte
	//var p2 [8]byte

	// Admin function ID (e.g. XCP_ADMQ_DOM_ATTRS, XCP_ADMQ_WK, etc.)
	binary.BigEndian.PutUint32(p1[:], admCmd)

	// Domain encoding: domain value in high 32 bits
	//binary.BigEndian.PutUint64(p2[:], uint64(hsmDomain)<<32)

	block := AdminBlock{
		AdmFunctionId: p1[:],
		//        Domain:        p2[:],
		Payload: payload[:],
	}

	derBytes, err := asn1.Marshal(block)
	if err != nil {
		return AdminResponseBlock{}, fmt.Errorf("failed to marshal AdminBlock: %w", err)
	}

	response, err := EP11admin(target, derBytes, nil)
	if err != nil {
		return AdminResponseBlock{}, fmt.Errorf("EP11admin call failed: %w", err)
	}

	rspBlock, err := parseAdminResponse(response)
	if err != nil {
		return AdminResponseBlock{}, err
	}

	return rspBlock, nil
}
