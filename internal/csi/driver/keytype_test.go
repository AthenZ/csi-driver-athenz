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
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"net/http"
	"testing"
	"time"

	"github.com/cert-manager/csi-lib/metadata"
	"github.com/cert-manager/csi-lib/storage"
	keystore "github.com/pavlo-v-chernykh/keystore-go/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// keyTypeTestTokens is the csi.storage.k8s.io/serviceAccount.tokens fixture
// for an unsigned test token, not a credential.
const keyTypeTestTokens = `{"":{"token":"eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InYwIn0.eyJhdWQiOlsiaHR0cHM6Ly96dHMuYXRoZW56LmlvL3p0cy92MSJdLCJleHAiOjIwMjYyMzY5NjIsImlhdCI6MTY5MDI0Njc5MywiaXNzIjoiaHR0cHM6Ly9rdWJlcm5ldGVzLmRlZmF1bHQuc3ZjLmNsdXN0ZXIubG9jYWwiLCJrdWJlcm5ldGVzLmlvIjp7Im5hbWVzcGFjZSI6InNhbmRib3giLCJwb2QiOnsibmFtZSI6Im15LWNzaS1hcHAtNTQ3OGM0ZDRjZC1nNjQ4ayIsInVpZCI6ImZlNWYwOWUxLTE3N2MtNGFjZS1iNzE5LWJmMjk5MmQ3MTAyNiJ9LCJzZXJ2aWNlYWNjb3VudCI6eyJuYW1lIjoiYXRoZW56LmV4YW1wbGUiLCJ1aWQiOiI2NGNhYjY2MC0wMjk2LTQ5MzItYmMxMC05ZWJlNWRkMzBlMjcifX0sIm5iZiI6MTY5MDI0Njc5Mywic3ViIjoic3lzdGVtOnNlcnZpY2VhY2NvdW50OnNhbmRib3g6YXRoZW56LmV4YW1wbGUifQ.sig","expirationTimestamp":"2023-07-13T01:16:41Z"}}` //nolint:gosec // G101: test fixture

// wantKey describes the key a key type must produce.
type wantKey struct {
	rsaBits int
	curve   elliptic.Curve
	sigAlg  x509.SignatureAlgorithm
}

var keyTypeWants = map[keyType]wantKey{
	keyTypeRSA2048: {rsaBits: 2048, sigAlg: x509.SHA256WithRSA},
	keyTypeRSA3072: {rsaBits: 3072, sigAlg: x509.SHA384WithRSA},
	keyTypeRSA4096: {rsaBits: 4096, sigAlg: x509.SHA512WithRSA},
	keyTypeEC256:   {curve: elliptic.P256(), sigAlg: x509.ECDSAWithSHA256},
	keyTypeEC384:   {curve: elliptic.P384(), sigAlg: x509.ECDSAWithSHA384},
	keyTypeEC521:   {curve: elliptic.P521(), sigAlg: x509.ECDSAWithSHA512},
}

func assertKey(t *testing.T, want wantKey, key any) {
	t.Helper()
	switch k := key.(type) {
	case *rsa.PrivateKey:
		require.NotZero(t, want.rsaBits, "got an RSA key, want EC %v", want.curve)
		assert.Equal(t, want.rsaBits, k.N.BitLen())
	case *ecdsa.PrivateKey:
		require.NotNil(t, want.curve, "got an EC key, want RSA-%d", want.rsaBits)
		assert.Equal(t, want.curve, k.Curve)
	default:
		t.Fatalf("unexpected key type %T", key)
	}
}

func Test_parseKeyType(t *testing.T) {
	valid := map[string]keyType{
		"":         keyTypeEC384,
		"rsa":      keyTypeRSA2048,
		"RSA-2048": keyTypeRSA2048,
		"rsa2048":  keyTypeRSA2048,
		"rsa-3072": keyTypeRSA3072,
		"rsa3072":  keyTypeRSA3072,
		"rsa-4096": keyTypeRSA4096,
		"rsa4096":  keyTypeRSA4096,
		"ec":       keyTypeEC384,
		"ecdsa":    keyTypeEC384,
		"ec-p256":  keyTypeEC256,
		"ec-256":   keyTypeEC256,
		"p256":     keyTypeEC256,
		"ec-p384":  keyTypeEC384,
		"ec-384":   keyTypeEC384,
		"p384":     keyTypeEC384,
		"ec-p521":  keyTypeEC521,
		"ec-521":   keyTypeEC521,
		"P521":     keyTypeEC521,
	}
	for in, want := range valid {
		got, err := parseKeyType(in)
		require.NoError(t, err, "input %q", in)
		assert.Equal(t, want, got, "input %q", in)
	}

	got, err := parseKeyType("  RSA-4096\t")
	require.NoError(t, err, "surrounding whitespace is ignored")
	assert.Equal(t, keyTypeRSA4096, got)

	// RSA below 2048 bits, curves outside P-256..P-521 and algorithms the
	// driver does not issue are all refused.
	for _, in := range []string{"rsa-1024", "rsa1024", "rsa-1536", "rsa-512", "ec-p224", "p224", "ml-dsa-65", "ed25519", "dsa", "bogus"} {
		_, err := parseKeyType(in)
		require.Error(t, err, "input %q", in)
		assert.Contains(t, err.Error(), attrKeyType)
	}
}

func Test_generatePrivateKey(t *testing.T) {
	for kt, want := range keyTypeWants {
		t.Run(string(kt), func(t *testing.T) {
			key, err := generatePrivateKey(metadata.Metadata{VolumeContext: map[string]string{attrKeyType: string(kt)}})
			require.NoError(t, err)
			assertKey(t, want, key)
		})
	}

	t.Run("default is P-384", func(t *testing.T) {
		key, err := generatePrivateKey(metadata.Metadata{})
		require.NoError(t, err)
		assertKey(t, keyTypeWants[keyTypeEC384], key)
	})

	t.Run("invalid", func(t *testing.T) {
		_, err := generatePrivateKey(metadata.Metadata{VolumeContext: map[string]string{attrKeyType: "rsa-1024"}})
		require.Error(t, err)
	})
}

func Test_signRequest_signatureAlgorithmFollowsKey(t *testing.T) {
	for kt, want := range keyTypeWants {
		t.Run(string(kt), func(t *testing.T) {
			key, err := kt.generate()
			require.NoError(t, err)

			// A stale algorithm on the request must not survive.
			req := &x509.CertificateRequest{
				Subject:            pkix.Name{CommonName: "athenz.example"},
				SignatureAlgorithm: x509.ECDSAWithSHA256,
			}
			csrPEM, err := signRequest(metadata.Metadata{}, key, req)
			require.NoError(t, err)

			block, _ := pem.Decode(csrPEM)
			require.NotNil(t, block)
			csr, err := x509.ParseCertificateRequest(block.Bytes)
			require.NoError(t, err)
			require.NoError(t, csr.CheckSignature())
			assert.Equal(t, want.sigAlg, csr.SignatureAlgorithm)
		})
	}
}

func Test_generateRequest_rejectsInvalidKeyTypeAndPKCS12Encoding(t *testing.T) {
	d := &Driver{trustDomain: "athenz.io"}
	newMeta := func(attr, value string) metadata.Metadata {
		return metadata.Metadata{
			VolumeID: "vol-id",
			VolumeContext: map[string]string{
				"csi.storage.k8s.io/serviceAccount.tokens": keyTypeTestTokens,
				attr: value,
			},
		}
	}

	_, err := d.generateRequest(newMeta(attrKeyType, "rsa-1024"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), attrKeyType)

	_, err = d.generateRequest(newMeta(attrPKCS12Encoding, "rc2"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), attrPKCS12Encoding)

	_, err = d.generateRequest(newMeta(attrKeyType, "rsa-3072"))
	require.NoError(t, err)
	_, err = d.generateRequest(newMeta(attrPKCS12Encoding, "legacy"))
	require.NoError(t, err)
}

func Test_parsePKCS12Encoding(t *testing.T) {
	for _, in := range []string{"", "modern", "Modern "} {
		enc, err := parsePKCS12Encoding(in)
		require.NoError(t, err, "input %q", in)
		assert.Same(t, pkcs12.Modern2023, enc, "input %q", in)
	}
	enc, err := parsePKCS12Encoding("LEGACY")
	require.NoError(t, err)
	assert.Same(t, pkcs12.LegacyRC2, enc)

	_, err = parsePKCS12Encoding("rc2")
	require.Error(t, err)
	assert.Contains(t, err.Error(), attrPKCS12Encoding)
}

// OIDs that tell the two PKCS#12 encodings apart on disk.
var (
	oidAES256CBC          = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
	oidPBES2              = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBEWithSHAAnd3DES  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 3}
	oidPBEWithSHAAnd40RC2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 6}
)

func containsOID(t *testing.T, der []byte, oid asn1.ObjectIdentifier) bool {
	t.Helper()
	enc, err := asn1.Marshal(oid)
	require.NoError(t, err)
	return bytes.Contains(der, enc)
}

func Test_writeKeypair_PKCS12Encoding(t *testing.T) {
	t.Run("modern by default", func(t *testing.T) {
		leafpk, leafPEM, d, store, meta := keystoreFixture(t)
		require.NoError(t, d.writeKeypair(meta, leafpk, leafPEM, nil))

		files, err := store.ReadFiles("vol-id")
		require.NoError(t, err)
		p12 := files["service.pkcs12"]
		assert.True(t, containsOID(t, p12, oidPBES2), "modern PKCS12 must use PBES2")
		assert.True(t, containsOID(t, p12, oidAES256CBC), "modern PKCS12 must use AES-256-CBC")
		assert.False(t, containsOID(t, p12, oidPBEWithSHAAnd3DES), "modern PKCS12 must not use 3DES")
		assert.False(t, containsOID(t, p12, oidPBEWithSHAAnd40RC2), "modern PKCS12 must not use RC2")

		gotKey, _, _, err := pkcs12.DecodeChain(p12, "changeit")
		require.NoError(t, err)
		assert.True(t, gotKey.(*ecdsa.PrivateKey).Equal(leafpk))
	})

	t.Run("legacy opt-out", func(t *testing.T) {
		leafpk, leafPEM, d, store, meta := keystoreFixture(t)
		meta.VolumeContext = map[string]string{attrPKCS12Encoding: "legacy"}
		require.NoError(t, d.writeKeypair(meta, leafpk, leafPEM, nil))

		files, err := store.ReadFiles("vol-id")
		require.NoError(t, err)
		p12 := files["service.pkcs12"]
		assert.True(t, containsOID(t, p12, oidPBEWithSHAAnd3DES), "legacy PKCS12 must use 3DES key bags")
		assert.False(t, containsOID(t, p12, oidAES256CBC), "legacy PKCS12 must not use AES")

		gotKey, _, _, err := pkcs12.DecodeChain(p12, "changeit")
		require.NoError(t, err)
		assert.True(t, gotKey.(*ecdsa.PrivateKey).Equal(leafpk))
	})

	t.Run("invalid value fails the write", func(t *testing.T) {
		leafpk, leafPEM, d, _, meta := keystoreFixture(t)
		meta.VolumeContext = map[string]string{attrPKCS12Encoding: "rc2"}
		require.Error(t, d.writeKeypair(meta, leafpk, leafPEM, nil))
	})
}

// Test_writeKeypair_RSAKeystores writes an RSA service key through the PEM,
// PKCS12 and JKS outputs.
func Test_writeKeypair_RSAKeystores(t *testing.T) {
	ca := newTestCA(t)
	key, err := keyTypeRSA3072.generate()
	require.NoError(t, err)
	rsaKey := key.(*rsa.PrivateKey)
	chain := ca.sign(t, &x509.Certificate{
		Subject:     pkix.Name{CommonName: testPrincipal},
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, rsaKey.Public())

	store := storage.NewMemoryFS()
	d := &Driver{
		certFileName:     "tls.crt",
		keyFileName:      "tls.key",
		caFileName:       "ca.crt",
		keystoreEnabled:  true,
		keystoreFileName: "service.pkcs12",
		jksFileName:      "service.jks",
		keystorePassword: "changeit",
		keystoreAlias:    "service",
		store:            store,
	}
	meta := metadata.Metadata{VolumeID: "vol-id", VolumeContext: map[string]string{attrKeyType: "rsa-3072"}}
	_, err = store.RegisterMetadata(meta)
	require.NoError(t, err)

	require.NoError(t, d.writeKeypair(meta, rsaKey, chain, nil))
	files, err := store.ReadFiles("vol-id")
	require.NoError(t, err)

	pair, err := tls.X509KeyPair(files["tls.crt"], files["tls.key"])
	require.NoError(t, err)
	assert.True(t, pair.PrivateKey.(*rsa.PrivateKey).Equal(rsaKey))

	p12Key, _, _, err := pkcs12.DecodeChain(files["service.pkcs12"], "changeit")
	require.NoError(t, err)
	assert.True(t, p12Key.(*rsa.PrivateKey).Equal(rsaKey))

	ks := keystore.New()
	require.NoError(t, ks.Load(bytes.NewReader(files["service.jks"]), []byte("changeit")))
	entry, err := ks.GetPrivateKeyEntry("service", []byte("changeit"))
	require.NoError(t, err)
	jksKey, err := x509.ParsePKCS8PrivateKey(entry.PrivateKey)
	require.NoError(t, err)
	assert.True(t, jksKey.(*rsa.PrivateKey).Equal(rsaKey))
}

// Test_writeKeypair_roleCerts_followKeyType checks that role keys use the
// volume's key type, defaulting to P-384.
func Test_writeKeypair_roleCerts_followKeyType(t *testing.T) {
	for _, tc := range []struct {
		attr string
		want wantKey
	}{
		{attr: "", want: keyTypeWants[keyTypeEC384]},
		{attr: "ec-p256", want: keyTypeWants[keyTypeEC256]},
		{attr: "ec-p521", want: keyTypeWants[keyTypeEC521]},
		{attr: "rsa-3072", want: keyTypeWants[keyTypeRSA3072]},
	} {
		t.Run("key-type="+tc.attr, func(t *testing.T) {
			ca := newTestCA(t)
			z := newFakeZTS(t, ca)
			store := readableMemoryFS{storage.NewMemoryFS()}
			d := newRoleCertDriver(z, store)

			meta := roleCertMeta("vol-id", testRoleA)
			if tc.attr != "" {
				meta.VolumeContext[attrKeyType] = tc.attr
			}
			_, err := store.RegisterMetadata(meta)
			require.NoError(t, err)

			svcKey, svcChain := ca.serviceCert(t)
			require.NoError(t, d.writeKeypair(meta, svcKey, svcChain, nil))

			files, err := store.ReadFiles("vol-id")
			require.NoError(t, err)
			pair, err := tls.X509KeyPair(files[testRoleA+".cert.pem"], files[testRoleA+".key.pem"])
			require.NoError(t, err)
			assertKey(t, tc.want, pair.PrivateKey)
		})
	}
}

// Test_keySettingsCheckedBeforeAnyWork covers csi-lib paths that reach
// writeKeypair without generatePrivateKey or generateRequest: every callback
// rejects a bad key setting before it generates a key or writes a file.
func Test_keySettingsCheckedBeforeAnyWork(t *testing.T) {
	bad := []map[string]string{
		{attrKeyType: "rsa-1024"},
		{attrPKCS12Encoding: "rc2"},
		{attrKeyType: "ec-p384", attrPKCS12Encoding: "rc2"},
	}
	for _, ctx := range bad {
		_, err := generatePrivateKey(metadata.Metadata{VolumeContext: ctx})
		require.Error(t, err, "generatePrivateKey %v", ctx)

		// No role certificates and keystores disabled: nothing else in
		// writeKeypair would read these settings.
		leafpk, leafPEM, d, store, meta := keystoreFixture(t, func(d *Driver) { d.keystoreEnabled = false })
		meta.VolumeContext = ctx
		require.Error(t, d.writeKeypair(meta, leafpk, leafPEM, nil), "writeKeypair %v", ctx)
		files, err := store.ReadFiles("vol-id")
		require.NoError(t, err)
		delete(files, "metadata.json") // registered by the fixture
		assert.Empty(t, files, "writeKeypair %v must not write files", ctx)
	}
}

// Test_writeKeypair_roleCerts_carriedForwardKeepsKeyType documents that a
// role certificate kept through a ZTS failure keeps its key, and so its old
// key type, until the retry succeeds with the new type.
func Test_writeKeypair_roleCerts_carriedForwardKeepsKeyType(t *testing.T) {
	ca := newTestCA(t)
	z := newFakeZTS(t, ca)
	store := readableMemoryFS{storage.NewMemoryFS()}
	d := newRoleCertDriver(z, store)

	meta := roleCertMeta("vol-id", testRoleA)
	meta.VolumeContext[attrKeyType] = "ec-p256"
	_, err := store.RegisterMetadata(meta)
	require.NoError(t, err)

	svcKey, svcChain := ca.serviceCert(t)
	require.NoError(t, d.writeKeypair(meta, svcKey, svcChain, nil))

	roleKey := func() any {
		files, err := store.ReadFiles("vol-id")
		require.NoError(t, err)
		pair, err := tls.X509KeyPair(files[testRoleA+".cert.pem"], files[testRoleA+".key.pem"])
		require.NoError(t, err)
		return pair.PrivateKey
	}
	assertKey(t, keyTypeWants[keyTypeEC256], roleKey())

	// The key type moves to P-384 while ZTS is failing: the P-256 role
	// certificate is kept and a retry is scheduled.
	meta.VolumeContext[attrKeyType] = "ec-p384"
	z.set(func(z *fakeZTS) { z.status = http.StatusInternalServerError })
	before := time.Now()
	require.NoError(t, d.writeKeypair(meta, svcKey, svcChain, nil))
	assertKey(t, keyTypeWants[keyTypeEC256], roleKey())
	updated, err := store.ReadMetadata("vol-id")
	require.NoError(t, err)
	require.NotNil(t, updated.NextIssuanceTime)
	assert.WithinDuration(t, before.Add(roleCertRetryInterval), *updated.NextIssuanceTime, 5*time.Second)

	// The retry succeeds and the role certificate moves to P-384.
	z.set(func(z *fakeZTS) { z.status = http.StatusOK })
	require.NoError(t, d.writeKeypair(meta, svcKey, svcChain, nil))
	assertKey(t, keyTypeWants[keyTypeEC384], roleKey())
}
