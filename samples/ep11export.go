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
	"bytes"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"strconv"
)

func DomainMask(index, domain uint32) uint32 {
	if domain < index || domain >= index+32 {
		return 0
	}

	offset := uint(domain - index)
	return 1 << (31 - offset)
}

// build inner TLV: [type][id][data]
func buildTLV(t uint16, id uint32, data []byte) []byte {
	buf := new(bytes.Buffer)
	_ = binary.Write(buf, binary.BigEndian, t)
	_ = binary.Write(buf, binary.BigEndian, id)
	buf.Write(data)
	return buf.Bytes()
}

// ASN.1 length encoding (simple form)
func encLen(l int) []byte {
	if l < 128 {
		return []byte{byte(l)}
	}
	// simplified long form
	b := []byte{byte(0x80 | 4)}
	tmp := make([]byte, 4)
	binary.BigEndian.PutUint32(tmp, uint32(l))
	return append(b, tmp...)
}

// wrap OCTET STRING
func octetString(data []byte) []byte {
	return append(append([]byte{0x04}, encLen(len(data))...), data...)
}

// wrap SEQUENCE
func sequence(items [][]byte) []byte {
	var body bytes.Buffer
	for _, i := range items {
		body.Write(i)
	}
	return append(append([]byte{0x30}, encLen(body.Len())...), body.Bytes()...)
}

func buildexportrequest(certs [][]byte, domain uint32) []byte {

	// x001C = number of keyparts/certificates
	x001C := octetString(
		buildTLV(0x001C, uint32(len(certs)), []byte{}),
	)
	x001B := octetString(
		buildTLV(0x001B, uint32(len(certs)), []byte{}),
	)

	x0003 := octetString(
		buildTLV(0x0003, DomainMask(0, domain), []byte{}),
	)

	items := [][]byte{
		x001B,
		x001C,
		x0003,
	}

	// x001D = KPH certificates
	// host-issued indexes: 0, 1, 2, ...
	for i, cert := range certs {
		items = append(
			items,
			octetString(
				buildTLV(0x001D, uint32(i), cert),
			),
		)
	}

	x001F := octetString(
		buildTLV(0x001F, 0x00000008, []byte{}),
	)

	items = append(items, x001F)

	return sequence(items)
}

type node struct {
	class       int
	isCompound  bool
	tag         int
	length      int
	headerLen   int
	valueOffset int
	totalLen    int
}

// decode your inner TLV
func decodeTLV(v []byte) (t uint16, id uint32, payload []byte, ok bool) {
	if len(v) < 6 {
		return 0, 0, nil, false
	}

	t = binary.BigEndian.Uint16(v[0:2])
	id = binary.BigEndian.Uint32(v[2:6])
	payload = v[6:]
	ok = true
	return
}

// parse ASN.1 TLV header
func parseNode(data []byte) (node, []byte, error) {
	if len(data) < 2 {
		return node{}, nil, fmt.Errorf("too short")
	}

	n := node{}

	first := data[0]
	n.class = int(first & 0xC0)
	n.isCompound = (first & 0x20) != 0
	n.tag = int(first & 0x1F)

	length := int(data[1])
	offset := 2

	// long form length
	if length&0x80 != 0 {
		numBytes := length & 0x7F
		length = 0
		for i := 0; i < numBytes; i++ {
			length = (length << 8) | int(data[offset])
			offset++
		}
	}

	n.length = length
	n.headerLen = offset
	n.valueOffset = offset
	n.totalLen = offset + length

	if len(data) < n.totalLen {
		return n, nil, fmt.Errorf("truncated data")
	}

	return n, data[n.totalLen:], nil
}

func dump2(data []byte) ([][]byte, error) {
	// Skip outer SEQUENCE header.
	if len(data) < 2 || data[0] != 0x30 {
		return nil, fmt.Errorf("expected outer SEQUENCE")
	}

	pos := 1

	// Decode BER length of outer SEQUENCE.
	if data[pos]&0x80 == 0 {
		pos++
	} else {
		n := int(data[pos] & 0x7f)
		pos++

		if pos+n > len(data) {
			return nil, fmt.Errorf("invalid outer SEQUENCE length")
		}

		pos += n
	}

	var payloads [][]byte

	for pos < len(data) {

		// EP11 elements in this response are OCTET STRINGs.
		if data[pos] != 0x04 {
			return nil, fmt.Errorf(
				"expected OCTET STRING at offset %d, got %02x",
				pos, data[pos],
			)
		}

		pos++

		if pos >= len(data) {
			return nil, fmt.Errorf("missing length")
		}

		// Decode BER length.
		var length int

		if data[pos]&0x80 == 0 {
			length = int(data[pos])
			pos++
		} else {
			n := int(data[pos] & 0x7f)
			pos++

			if pos+n > len(data) {
				return nil, fmt.Errorf("invalid length at offset %d", pos)
			}

			for i := 0; i < n; i++ {
				length = (length << 8) | int(data[pos+i])
			}

			pos += n
		}

		if pos+length > len(data) {
			return nil, fmt.Errorf(
				"element exceeds response: offset=%d length=%d",
				pos, length,
			)
		}

		element := data[pos : pos+length]
		pos += length

		if len(element) < 6 {
			continue
		}

		tag := binary.BigEndian.Uint16(element[0:2])
		index := binary.BigEndian.Uint32(element[2:6])
		value := element[6:]
		/*
			fmt.Printf(
				"EP11 TLV: tag=%04x index=%d length=%d\n",
				tag,
				index,
				len(value),
			)
		*/
		if tag == 0x0019 {
			fmt.Printf(
				"Found encrypted keypart: index=%d length=%d\n",
				index,
				len(value),
			)

			payloads = append(
				payloads,
				append([]byte(nil), value...),
			)
		}
	}

	if len(payloads) == 0 {
		return nil, fmt.Errorf("no 0x0019 encrypted keyparts found")
	}

	return payloads, nil
}

type AlgorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

var (
	oidSignedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidData          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidSHA256        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA256WithRSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
)
var asnNull = asn1.RawValue{Tag: 5, Class: 0}

type WrappedKey struct {
	Version      int
	PublicKey    asn1.RawValue `asn1:"tag:0,optional"`
	Algorithm    AlgorithmIdentifier
	EncryptedKey []byte
}

type EncryptedKeyPart struct {
	Version        int
	PublicKey      asn1.RawValue
	AdditionalData asn1.RawValue
	KeyAgreement   asn1.RawValue
	EncryptedData  asn1.RawValue
}

type RSAEncryptedKeyPart struct {
	Version      int
	KeyID        asn1.RawValue
	Algorithm    AlgorithmIdentifier
	EncryptedKey []byte
}

func getexport(der []byte) {
	// First decode only the version
	var outer asn1.RawValue

	rest, err := asn1.Unmarshal(der, &outer)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ASN.1 error: %v\n", err)
		return
	}

	if len(rest) != 0 {
		fmt.Fprintf(os.Stderr, "Unexpected trailing data\n")
		return
	}

	if outer.Class != 0 || outer.Tag != asn1.TagSequence {
		fmt.Fprintf(os.Stderr, "Expected ASN.1 SEQUENCE\n")
		return
	}

	var version int

	_, err = asn1.Unmarshal(outer.Bytes, &version)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Version decode error: %v\n", err)
		return
	}

	fmt.Printf("Encrypted KeyPart version: %d\n", version)

	switch version {

	case 2:
		// RSA keypart
		var obj RSAEncryptedKeyPart

		rest, err := asn1.Unmarshal(der, &obj)
		if err != nil {
			fmt.Fprintf(os.Stderr, "RSA ASN.1 error: %v\n", err)
			return
		}
		if len(rest) != 0 {
			fmt.Fprintf(os.Stderr,
				"Unexpected trailing ASN.1 data: %d bytes\n", len(rest))
			return
		}

		// Validate RSA KeyID ASN.1 tag
		if obj.KeyID.Class != asn1.ClassContextSpecific ||
			obj.KeyID.Tag != 0 ||
			obj.KeyID.IsCompound ||
			len(obj.KeyID.Bytes) != 32 {

			fmt.Fprintf(os.Stderr,
				"Invalid RSA KeyID: class=%d tag=%d compound=%v length=%d\n",
				obj.KeyID.Class,
				obj.KeyID.Tag,
				obj.KeyID.IsCompound,
				len(obj.KeyID.Bytes))
			return
		}
	case 3:
		// EC keypart
		var obj EncryptedKeyPart

		rest, err := asn1.Unmarshal(der, &obj)
		if err != nil {
			fmt.Fprintf(os.Stderr, "EC ASN.1 error: %v\n", err)
			return
		}

		if len(rest) != 0 {
			fmt.Fprintf(os.Stderr, "EC trailing data: %d bytes\n", len(rest))
			return
		}

		fmt.Println("EC Encrypted KeyPart:")
		fmt.Printf(" Version: %d\n", obj.Version)

		fmt.Printf(" PublicKey: class=%d tag=%d length=%d\n",
			obj.PublicKey.Class,
			obj.PublicKey.Tag,
			len(obj.PublicKey.Bytes))

		fmt.Printf(" AdditionalData: class=%d tag=%d length=%d\n",
			obj.AdditionalData.Class,
			obj.AdditionalData.Tag,
			len(obj.AdditionalData.Bytes))

		fmt.Printf(" KeyAgreement: class=%d tag=%d length=%d\n",
			obj.KeyAgreement.Class,
			obj.KeyAgreement.Tag,
			len(obj.KeyAgreement.Bytes))

		fmt.Printf(" EncryptedData: class=%d tag=%d length=%d\n",
			obj.EncryptedData.Class,
			obj.EncryptedData.Tag,
			len(obj.EncryptedData.Bytes))

	default:
		fmt.Fprintf(os.Stderr,
			"Unsupported encrypted keypart version: %d\n", version)
	}
}

func main() {
	if len(os.Args) < 4 {
		fmt.Fprintf(os.Stderr,
			"usage: %s <control-domain> <domain> <cert1> [cert2 ...] [-- [admin-key ...]]\n",
			os.Args[0])
		os.Exit(1)
	}
	// 1) Control domain (e.g. "3.19")
	controlDomain := os.Args[1]

	// 2) Target domain (e.g. 16)
	domain64, err := strconv.ParseUint(os.Args[2], 10, 32)
	domain := uint32(domain64)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid domain: %v\n", err)
		os.Exit(1)
	}

	target := ep11.HsmInit(controlDomain)

	// **********************************************************************************************************************
	//
	//	HSM DOMAIN Admin pub der + private key
	//
	// **********************************************************************************************************************
	// Find "--" separating KPH certificates from administrator keys.
	// If absent, all remaining arguments are KPH certificates.
	sep := len(os.Args)

	for i := 3; i < len(os.Args); i++ {
		if os.Args[i] == "--" {
			sep = i
			break
		}
	}
	if sep == -1 {
		fmt.Fprintf(os.Stderr,
			"usage: %s <domain> <cert1> [cert2 ...] -- <admin-key ...>\n",
			os.Args[0])
		os.Exit(1)
	}

	// Decode KPH certificates
	var certs [][]byte

	for _, certHex := range os.Args[3:sep] {
		cert, err := hex.DecodeString(certHex)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid KPH certificate: %v\n", err)
			os.Exit(1)
		}

		certs = append(certs, cert)
	}

	if len(certs) == 0 {
		fmt.Fprintln(os.Stderr, "at least one KPH certificate is required")
		os.Exit(1)
	}

	// Everything after "--" remains the administrator key(s)
	var args []string

	if sep < len(os.Args) {
		args = os.Args[sep+1:]
	}

	// Default administrator key when none is specified
	if len(args) == 0 {
		args = []string{"key.pem"}
	}

	privadmin1Bytes, err := ep11.LoadKeyBytes(args)

	req := buildexportrequest(certs, domain)

	// **********************************************************************************************************************
	// **********************************************************************************************************************
	/*
	   	var attr[4]byte
	           binary.BigEndian.PutUint32(attr[:], C.XCP_IMPRKEY_RSA_4096)

	   	resp , err := ep11.AdminCommand(target,40, C.XCP_ADM_GEN_DOM_IMPORTER,attr[:],[][]byte{privadmin1Bytes})
	           if err != nil {
	               fmt.Println(err)
	           }
	*/
	//	fmt.Printf("%x\n",resp.Response)
	// **********************************************************************************************************************
	// **********************************************************************************************************************
	//importKey,_ ,_:= wrapSPKI(resp.Response)
	//	fmt.Printf("%x",importKey)

	resp, err := ep11.AdminCommand(target, domain, C.XCP_ADM_EXPORT_WK, req, [][]byte{privadmin1Bytes})
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("ResponseCode: %08x\n", resp.ResponseCode)
	//fmt.Printf("RAW RESPONSE (%d bytes):\n%x\n", len(resp.Response), resp.Response)
	if err != nil {
		fmt.Println(err)
	}
	payloads, err := dump2(resp.Response)
	if err != nil {
		log.Fatal(err)
	}

	for i, payload := range payloads {
		fmt.Printf(
			"Payload %d (%d bytes): %x\n",
			i,
			len(payload),
			payload,
		)

		filename := fmt.Sprintf("keypart-%d.bin", i)
		if err := os.WriteFile(filename, payload, 0600); err != nil {
			log.Printf("cannot write %s: %v", filename, err)
			continue
		}

		fmt.Printf("Wrote %s\n", filename)

		// getexport expects a DER SEQUENCE.
		if len(payload) > 0 && payload[0] == 0x30 {
			getexport(payload)
		} else {
			fmt.Printf(
				"Keypart %d is not DER: first byte=%02x; skipping getexport\n",
				i,
				payload[0],
			)
		}
	}
	//	getexport(dump(resp.Response))
	//fmt.Printf("%x\n",resp.Response)
	//fmt.Printf("%x\n",resp.ResponseCode)

}
