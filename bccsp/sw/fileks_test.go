/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package sw

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hyperledger/fabric-lib-go/bccsp"
	"github.com/stretchr/testify/require"
)

func TestInvalidStoreKey(t *testing.T) {
	t.Parallel()

	tempDir := t.TempDir()

	ks, err := NewFileBasedKeyStore(nil, filepath.Join(tempDir, "bccspks"), false)
	if err != nil {
		t.Fatalf("Failed initiliazing KeyStore [%s]", err)
	}

	err = ks.StoreKey(nil)
	if err == nil {
		t.Fatal("Error should be different from nil in this case")
	}

	err = ks.StoreKey(&ecdsaPrivateKey{nil})
	if err == nil {
		t.Fatal("Error should be different from nil in this case")
	}

	err = ks.StoreKey(&ecdsaPublicKey{nil})
	if err == nil {
		t.Fatal("Error should be different from nil in this case")
	}

	err = ks.StoreKey(&ed25519PrivateKey{nil})
	if err == nil {
		t.Fatal("Error should be different from nil in this case")
	}

	err = ks.StoreKey(&ed25519PublicKey{nil})
	if err == nil {
		t.Fatal("Error should be different from nil in this case")
	}

	err = ks.StoreKey(&aesPrivateKey{nil, false})
	if err == nil {
		t.Fatal("Error should be different from nil in this case")
	}

	err = ks.StoreKey(&aesPrivateKey{nil, true})
	if err == nil {
		t.Fatal("Error should be different from nil in this case")
	}
}

func TestBigKeyFile(t *testing.T) {
	ksPath := t.TempDir()

	ks, err := NewFileBasedKeyStore(nil, ksPath, false)
	require.NoError(t, err)

	// Generate a key for keystore to find
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	cspKey := &ecdsaPrivateKey{privKey}
	ski := cspKey.SKI()
	rawKey, err := privateKeyToPEM(privKey, nil)
	require.NoError(t, err)

	// Large padding array, of some values PEM parser will NOOP
	bigBuff := make([]byte, 1<<17)
	for i := range bigBuff {
		bigBuff[i] = '\n'
	}
	copy(bigBuff, rawKey)

	// >64k, so that total file size will be too big
	os.WriteFile(filepath.Join(ksPath, "bigfile.pem"), bigBuff, 0o666)

	_, err = ks.GetKey(ski)
	require.Error(t, err)
	expected := fmt.Sprintf("key with SKI %x not found in %s", ski, ksPath)
	require.EqualError(t, err, expected)

	// 1k, so that the key would be found
	os.WriteFile(filepath.Join(ksPath, "smallerfile.pem"), bigBuff[0:1<<10], 0o666)

	_, err = ks.GetKey(ski)
	require.NoError(t, err)
}

func TestReInitKeyStore(t *testing.T) {
	ksPath := t.TempDir()

	ks, err := NewFileBasedKeyStore(nil, ksPath, false)
	require.NoError(t, err)
	fbKs, isFileBased := ks.(*fileBasedKeyStore)
	require.True(t, isFileBased)
	err = fbKs.Init(nil, ksPath, false)
	require.EqualError(t, err, "keystore is already initialized")
}

func TestDirExists(t *testing.T) {
	r, err := dirExists("")
	require.False(t, r)
	require.NoError(t, err)

	r, err = dirExists(os.TempDir())
	require.NoError(t, err)
	require.Equal(t, true, r)

	r, err = dirExists(filepath.Join(os.TempDir(), "7rhf90239vhev90"))
	require.NoError(t, err)
	require.Equal(t, false, r)
}

func TestDirEmpty(t *testing.T) {
	_, err := dirEmpty("")
	require.Error(t, err)

	path := filepath.Join(os.TempDir(), "7rhf90239vhev90")
	defer os.Remove(path)
	os.Mkdir(path, os.ModePerm)

	r, err := dirEmpty(path)
	require.NoError(t, err)
	require.Equal(t, true, r)

	r, err = dirEmpty(os.TempDir())
	require.NoError(t, err)
	require.Equal(t, false, r)
}

func TestStoreAndGetEd25519Keys(t *testing.T) {
	ksPath, err := os.MkdirTemp("", "bccspks")
	require.NoError(t, err)
	defer os.RemoveAll(ksPath)

	ks, err := NewFileBasedKeyStore(nil, filepath.Join(tempDir, "bccspks"), false)
	require.NoError(t, err)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	ed25519FabricPriv := &ed25519PrivateKey{privKey: &priv}
	ed25519FabricPub := &ed25519PublicKey{pubKey: &pub}

	err = ks.StoreKey(ed25519FabricPriv)
	require.NoError(t, err)
	_, err = ks.GetKey(ed25519FabricPriv.SKI())
	require.NoError(t, err)

	err = ks.StoreKey(ed25519FabricPub)
	require.NoError(t, err)
	_, err = ks.GetKey(ed25519FabricPub.SKI())
	require.NoError(t, err)
}

// TestGetKeyPrefersPrivateKeyOverPublic checks that when both <ski>_sk and
// <ski>_pk are present in the keystore, GetKey returns the private key.
// See https://github.com/hyperledger/fabric-lib-go/issues/61
func TestGetKeyPrefersPrivateKeyOverPublic(t *testing.T) {
	t.Parallel()

	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)

	tests := []struct {
		name string
		key  bccsp.Key
	}{
		{"ecdsa", &ecdsaPrivateKey{ecdsaKey}},
		{"ed25519", &ed25519PrivateKey{&edKey}},
		{"rsa", &rsaPrivateKey{rsaKey}},
		{"mldsa", &mldsaPrivateKey{mldsaKey}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ks, err := NewFileBasedKeyStore(nil, t.TempDir(), false)
			require.NoError(t, err)

			pub, err := tt.key.PublicKey()
			require.NoError(t, err)
			require.Equal(t, tt.key.SKI(), pub.SKI())

			// Only the public half stored: GetKey returns the public key.
			require.NoError(t, ks.StoreKey(pub))
			k, err := ks.GetKey(pub.SKI())
			require.NoError(t, err)
			require.False(t, k.Private())

			// Both halves stored: GetKey must return the private key.
			require.NoError(t, ks.StoreKey(tt.key))
			k, err = ks.GetKey(tt.key.SKI())
			require.NoError(t, err)
			require.True(t, k.Private())
		})
	}
}

// TestSignAfterImportingOwnCertificate reproduces the scenario of
// https://github.com/hyperledger/fabric-lib-go/issues/61: importing the
// certificate of a stored private key non-ephemerally must not prevent
// signing with that key.
func TestSignAfterImportingOwnCertificate(t *testing.T) {
	t.Parallel()

	msg := []byte("hello")
	digest := sha256.Sum256(msg)
	pssOpts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}

	tests := []struct {
		name string
		// newKey creates and stores a non-ephemeral private key and
		// returns it together with the matching crypto.Signer.
		newKey    func(t *testing.T, csp bccsp.BCCSP, ks bccsp.KeyStore) (bccsp.Key, crypto.Signer)
		signInput []byte
		signOpts  bccsp.SignerOpts
	}{
		{
			name: "ecdsa",
			newKey: func(t *testing.T, csp bccsp.BCCSP, _ bccsp.KeyStore) (bccsp.Key, crypto.Signer) {
				k, err := csp.KeyGen(&bccsp.ECDSAP256KeyGenOpts{Temporary: false})
				require.NoError(t, err)
				return k, k.(*ecdsaPrivateKey).privKey
			},
			signInput: digest[:],
		},
		{
			name: "ed25519",
			newKey: func(t *testing.T, csp bccsp.BCCSP, _ bccsp.KeyStore) (bccsp.Key, crypto.Signer) {
				k, err := csp.KeyGen(&bccsp.ED25519KeyGenOpts{Temporary: false})
				require.NoError(t, err)
				return k, *k.(*ed25519PrivateKey).privKey
			},
			signInput: msg,
		},
		{
			name: "rsa",
			// The SW provider has no RSA key generator: store the key directly.
			newKey: func(t *testing.T, _ bccsp.BCCSP, ks bccsp.KeyStore) (bccsp.Key, crypto.Signer) {
				rk, err := rsa.GenerateKey(rand.Reader, 2048)
				require.NoError(t, err)
				k := &rsaPrivateKey{rk}
				require.NoError(t, ks.StoreKey(k))
				return k, rk
			},
			signInput: digest[:],
			signOpts:  pssOpts,
		},
		{
			name: "mldsa",
			newKey: func(t *testing.T, csp bccsp.BCCSP, _ bccsp.KeyStore) (bccsp.Key, crypto.Signer) {
				k, err := csp.KeyGen(&bccsp.MLDSA65KeyGenOpts{Temporary: false})
				require.NoError(t, err)
				return k, k.(*mldsaPrivateKey).privKey
			},
			signInput: msg,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ks, err := NewFileBasedKeyStore(nil, t.TempDir(), false)
			require.NoError(t, err)
			csp, err := NewDefaultSecurityLevelWithKeystore(ks)
			require.NoError(t, err)

			k, signer := tt.newKey(t, csp, ks)

			template := &x509.Certificate{
				SerialNumber: big.NewInt(1),
				Subject:      pkix.Name{CommonName: "issue-61"},
				NotBefore:    time.Now().Add(-time.Hour),
				NotAfter:     time.Now().Add(time.Hour),
			}
			der, err := x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
			require.NoError(t, err)
			cert, err := x509.ParseCertificate(der)
			require.NoError(t, err)

			pk, err := csp.KeyImport(cert, &bccsp.X509PublicKeyImportOpts{Temporary: false})
			require.NoError(t, err)
			require.Equal(t, k.SKI(), pk.SKI())

			k2, err := csp.GetKey(k.SKI())
			require.NoError(t, err)
			require.True(t, k2.Private())

			sig, err := csp.Sign(k2, tt.signInput, tt.signOpts)
			require.NoError(t, err)
			valid, err := csp.Verify(pk, sig, tt.signInput, tt.signOpts)
			require.NoError(t, err)
			require.True(t, valid)
		})
	}
}
