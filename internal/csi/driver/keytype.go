/*
Copyright The Athenz Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package driver

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"strings"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// keyType names the private key algorithm and size for a volume's service and
// role certificates. The names match Athenz SIA's key.Type
// (libs/go/sia/pki/key), so an SIA key_type value carries over unchanged.
type keyType string

const (
	keyTypeRSA2048 keyType = "rsa-2048"
	keyTypeRSA3072 keyType = "rsa-3072"
	keyTypeRSA4096 keyType = "rsa-4096"
	keyTypeEC256   keyType = "ec-p256"
	keyTypeEC384   keyType = "ec-p384"
	keyTypeEC521   keyType = "ec-p521"

	// defaultKeyType applies when a volume sets no key type. It is P-384,
	// not SIA's RSA-2048 default: the driver has always issued EC keys, and
	// P-256 stays available for consumers that need it.
	defaultKeyType = keyTypeEC384
)

// parseKeyType reads the key-type volume attribute. An empty value returns
// defaultKeyType. The value is case-insensitive and accepts SIA's spellings,
// with one difference: "ec" and "ecdsa" mean P-384, the driver's default
// curve, where SIA reads them as P-256. RSA keys are never smaller than 2048
// bits, because no smaller size is accepted.
func parseKeyType(value string) (keyType, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "":
		return defaultKeyType, nil
	case "rsa", "rsa-2048", "rsa2048":
		return keyTypeRSA2048, nil
	case "rsa-3072", "rsa3072":
		return keyTypeRSA3072, nil
	case "rsa-4096", "rsa4096":
		return keyTypeRSA4096, nil
	case "ec-p256", "ec-256", "p256":
		return keyTypeEC256, nil
	case "ec", "ecdsa", "ec-p384", "ec-384", "p384":
		return keyTypeEC384, nil
	case "ec-p521", "ec-521", "p521":
		return keyTypeEC521, nil
	}
	return "", fmt.Errorf("invalid %s %q: must be one of rsa-2048, rsa-3072, rsa-4096, ec-p256, ec-p384 or ec-p521",
		attrKeyType, value)
}

// generate creates a new private key of type t.
func (t keyType) generate() (crypto.Signer, error) {
	switch t {
	case keyTypeRSA2048:
		return rsa.GenerateKey(rand.Reader, 2048)
	case keyTypeRSA3072:
		return rsa.GenerateKey(rand.Reader, 3072)
	case keyTypeRSA4096:
		return rsa.GenerateKey(rand.Reader, 4096)
	case keyTypeEC256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case keyTypeEC384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case keyTypeEC521:
		return ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	}
	return nil, fmt.Errorf("unsupported key type %q", t)
}

// signatureAlgorithm returns the CSR signature algorithm for key. The hash
// follows the key's strength, as in SIA's key.SignatureAlgorithm: SHA-256 for
// RSA-2048 and P-256, SHA-384 for RSA-3072 and P-384, SHA-512 for RSA-4096
// and P-521. Other keys get UnknownSignatureAlgorithm, which lets crypto/x509
// choose.
func signatureAlgorithm(key crypto.PrivateKey) x509.SignatureAlgorithm {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		switch bits := k.N.BitLen(); {
		case bits >= 4096:
			return x509.SHA512WithRSA
		case bits >= 3072:
			return x509.SHA384WithRSA
		}
		return x509.SHA256WithRSA
	case *ecdsa.PrivateKey:
		switch k.Curve {
		case elliptic.P521():
			return x509.ECDSAWithSHA512
		case elliptic.P384():
			return x509.ECDSAWithSHA384
		}
		return x509.ECDSAWithSHA256
	}
	return x509.UnknownSignatureAlgorithm
}

// keyOptions are a volume's key settings: the key-type and pkcs12-encoding
// attributes.
type keyOptions struct {
	keyType    keyType
	p12Encoder *pkcs12.Encoder
}

// parseKeyOptions reads and checks both key settings of a volume. Every
// csi-lib callback calls it first, before generating a key or writing a file,
// because csi-lib can reach writeKeypair without generatePrivateKey or
// generateRequest, for example when it resumes a pending request.
func parseKeyOptions(volumeContext map[string]string) (keyOptions, error) {
	t, err := parseKeyType(volumeContext[attrKeyType])
	if err != nil {
		return keyOptions{}, err
	}
	enc, err := parsePKCS12Encoding(volumeContext[attrPKCS12Encoding])
	if err != nil {
		return keyOptions{}, err
	}
	return keyOptions{keyType: t, p12Encoder: enc}, nil
}

// pkcs12EncodingModern and pkcs12EncodingLegacy are the values of the
// pkcs12-encoding volume attribute.
const (
	pkcs12EncodingModern = "modern"
	pkcs12EncodingLegacy = "legacy"
)

// parsePKCS12Encoding reads the pkcs12-encoding volume attribute. An empty
// value or "modern" selects pkcs12.Modern2023 (PBES2 with PBKDF2-HMAC-SHA-256
// and AES-256-CBC, and a SHA-256 MAC), what OpenSSL 3 and current JDKs
// write. "legacy" selects pkcs12.LegacyRC2 (3DES key bags, RC2 certificate
// bags and a SHA-1 MAC), for Java readers older than 8u301 or 11.0.12.
func parsePKCS12Encoding(value string) (*pkcs12.Encoder, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", pkcs12EncodingModern:
		return pkcs12.Modern2023, nil
	case pkcs12EncodingLegacy:
		return pkcs12.LegacyRC2, nil
	}
	return nil, fmt.Errorf("invalid %s %q: must be %q or %q",
		attrPKCS12Encoding, value, pkcs12EncodingModern, pkcs12EncodingLegacy)
}
