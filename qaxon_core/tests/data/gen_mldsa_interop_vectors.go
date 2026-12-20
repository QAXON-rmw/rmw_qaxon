package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"sort"
	"time"
)

func derLen(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var out []byte
	for n > 0 {
		out = append([]byte{byte(n & 0xff)}, out...)
		n >>= 8
	}
	return append([]byte{byte(0x80 | len(out))}, out...)
}

func tlv(tag byte, content []byte) []byte {
	out := []byte{tag}
	out = append(out, derLen(len(content))...)
	out = append(out, content...)
	return out
}

func seq(parts ...[]byte) []byte {
	var content []byte
	for _, p := range parts {
		content = append(content, p...)
	}
	return tlv(0x30, content)
}

func oid(nums ...int) []byte {
	b, err := asn1.Marshal(asn1.ObjectIdentifier(nums))
	if err != nil {
		panic(err)
	}
	return b
}

func integer(n int) []byte {
	b, err := asn1.Marshal(n)
	if err != nil {
		panic(err)
	}
	return b
}

type variant struct {
	Name                string `json:"name"`
	RootDER             string `json:"root_der"`
	LeafDER             string `json:"leaf_der"`
	PublicKey           string `json:"public_key"`
	Message             string `json:"message"`
	Signature           string `json:"signature"`
	CertVerifyMessage   string `json:"cert_verify_message"`
	CertVerifySignature string `json:"cert_verify_signature"`
	CMSContent          string `json:"cms_content"`
	CMSDER              string `json:"cms_der"`
	CMSDetachedDER      string `json:"cms_detached_der"`
}

type fixture struct {
	Source   string    `json:"source"`
	Variants []variant `json:"variants"`
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func makeCMS(leafDER []byte, leafKey *mldsa.PrivateKey, content []byte, mlOID []int, embedded bool) []byte {
	digest := sha256.Sum256(content)
	attrContentType := seq(oid(1, 2, 840, 113549, 1, 9, 3), tlv(0x31, oid(1, 2, 840, 113549, 1, 7, 1)))
	attrMessageDigest := seq(oid(1, 2, 840, 113549, 1, 9, 4), tlv(0x31, tlv(0x04, digest[:])))
	attrSigningTime := seq(oid(1, 2, 840, 113549, 1, 9, 5), tlv(0x31, tlv(0x17, []byte("250101000000Z"))))
	attrsList := [][]byte{attrContentType, attrMessageDigest, attrSigningTime}
	sort.Slice(attrsList, func(i, j int) bool { return bytes.Compare(attrsList[i], attrsList[j]) < 0 })
	var attrsContent []byte
	for _, a := range attrsList {
		attrsContent = append(attrsContent, a...)
	}
	signedAttrsSet := tlv(0x31, attrsContent)
	signature, err := leafKey.Sign(nil, signedAttrsSet, nil)
	if err != nil {
		panic(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		panic(err)
	}
	serialDER, err := asn1.Marshal(leaf.SerialNumber)
	if err != nil {
		panic(err)
	}
	sha256Alg := seq(oid(2, 16, 840, 1, 101, 3, 4, 2, 1), tlv(0x05, nil))
	signerInfo := seq(
		integer(1),
		seq(leaf.RawIssuer, serialDER),
		sha256Alg,
		tlv(0xa0, attrsContent),
		seq(oid(mlOID...)),
		tlv(0x04, signature),
	)
	var encap []byte
	if embedded {
		encap = seq(oid(1, 2, 840, 113549, 1, 7, 1), tlv(0xa0, tlv(0x04, content)))
	} else {
		encap = seq(oid(1, 2, 840, 113549, 1, 7, 1))
	}
	signedData := seq(
		integer(1),
		tlv(0x31, sha256Alg),
		encap,
		tlv(0xa0, leafDER),
		tlv(0x31, signerInfo),
	)
	return seq(oid(1, 2, 840, 113549, 1, 7, 2), tlv(0xa0, signedData))
}

func main() {
	type spec struct {
		name   string
		params mldsa.Parameters
		oid    []int
		seed   byte
	}
	specs := []spec{
		{"ML-DSA-44", mldsa.MLDSA44(), []int{2, 16, 840, 1, 101, 3, 4, 3, 17}, 0x44},
		{"ML-DSA-65", mldsa.MLDSA65(), []int{2, 16, 840, 1, 101, 3, 4, 3, 18}, 0x65},
		{"ML-DSA-87", mldsa.MLDSA87(), []int{2, 16, 840, 1, 101, 3, 4, 3, 19}, 0x87},
	}
	notBefore := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	notAfter := time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	message := []byte("QAXON ML-DSA external interop message v1")
	content := []byte("<dds><permissions><grant name=\"/go-interop\"/></permissions></dds>")
	out := fixture{Source: "Go 1.27 crypto/mldsa + crypto/x509 + manual RFC 5652 DER"}
	for _, s := range specs {
		rootSeed := bytes.Repeat([]byte{s.seed}, 32)
		leafSeed := bytes.Repeat([]byte{s.seed + 1}, 32)
		rootKey, err := mldsa.NewPrivateKey(s.params, rootSeed)
		if err != nil {
			panic(err)
		}
		leafKey, err := mldsa.NewPrivateKey(s.params, leafSeed)
		if err != nil {
			panic(err)
		}
		rootTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(int64(0x7000) + int64(s.seed)),
			Subject:               pkix.Name{CommonName: "Go " + s.name + " Root"},
			NotBefore:             notBefore,
			NotAfter:              notAfter,
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
		rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, rootKey.Public(), rootKey)
		if err != nil {
			panic(err)
		}
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(0x7100) + int64(s.seed)),
			Subject:      pkix.Name{CommonName: "qaxon"},
			NotBefore:    notBefore,
			NotAfter:     notAfter,
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
			DNSNames:     []string{"qaxon", "localhost"},
			IPAddresses:  nil,
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, rootTmpl, leafKey.Public(), rootKey)
		if err != nil {
			panic(err)
		}
		public := leafKey.Public().(*mldsa.PublicKey).Bytes()
		sig, err := leafKey.Sign(nil, message, nil)
		if err != nil {
			panic(err)
		}
		cvMsg := append(bytes.Repeat([]byte(" "), 64), []byte("TLS 1.3, server CertificateVerify")...)
		cvMsg = append(cvMsg, 0)
		hash := sha256.Sum256([]byte("qaxon Go interop transcript"))
		cvMsg = append(cvMsg, hash[:]...)
		cvSig, err := leafKey.Sign(nil, cvMsg, nil)
		if err != nil {
			panic(err)
		}
		cms := makeCMS(leafDER, leafKey, content, s.oid, true)
		cmsDetached := makeCMS(leafDER, leafKey, content, s.oid, false)
		out.Variants = append(out.Variants, variant{
			Name:                s.name,
			RootDER:             b64(rootDER),
			LeafDER:             b64(leafDER),
			PublicKey:           b64(public),
			Message:             b64(message),
			Signature:           b64(sig),
			CertVerifyMessage:   b64(cvMsg),
			CertVerifySignature: b64(cvSig),
			CMSContent:          b64(content),
			CMSDER:              b64(cms),
			CMSDetachedDER:      b64(cmsDetached),
		})
	}
	encoded, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(os.Args[1], encoded, 0o644); err != nil {
		panic(err)
	}
	fmt.Println("wrote", os.Args[1])
}
