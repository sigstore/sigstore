//
// Copyright 2021 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package signature

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"

	"github.com/sigstore/sigstore/pkg/cryptoutils"
)

// Generated with:
// openssl ecparam -genkey -name prime256v1 > ec_private.pem
// openssl pkcs8 -topk8 -in ec_private.pem  -nocrypt
const ecdsaPriv = `-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgmrLtCpBdXgXLUr7o
nSUPfo3oXMjmvuwTOjpTulIBKlKhRANCAATH6KSpTFe6uXFmW1qNEFXaO7fWPfZt
pPZrHZ1cFykidZoURKoYXfkohJ+U/USYy8Sd8b4DMd5xDRZCnlDM0h37
-----END PRIVATE KEY-----`

// Extracted from above with:
// openssl ec -in ec_private.pem -pubout
const ecdsaPub = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEx+ikqUxXurlxZltajRBV2ju31j32
baT2ax2dXBcpInWaFESqGF35KISflP1EmMvEnfG+AzHecQ0WQp5QzNId+w==
-----END PUBLIC KEY-----`

func TestECDSASignerVerifier(t *testing.T) {
	privateKey, err := cryptoutils.UnmarshalPEMToPrivateKey([]byte(ecdsaPriv), cryptoutils.SkipPassword)
	if err != nil {
		t.Errorf("unexpected error unmarshalling private key: %v", err)
	}
	k, ok := privateKey.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("error asserting key type")
	}
	sv, err := LoadECDSASignerVerifier(k, crypto.SHA256)
	if err != nil {
		t.Errorf("unexpected error creating signer/verifier: %v", err)
	}

	message := []byte("sign me")
	// created with openssl dgst -sign privKey.pem -sha256
	sig, _ := base64.StdEncoding.DecodeString("MEQCIGvnAsUT6P4PoJoKxP331ZFU2LfzxnuvulK14Rl3zNKIAiBJCSA7NdmAZkLNqxmWnbBp8ntJYVZmUR0Tbmv6ftS8ww==")
	testingSigner(t, sv, "ecdsa", crypto.SHA256, message)
	testingVerifier(t, sv, "ecdsa", crypto.SHA256, sig, message)

	publicKey, err := cryptoutils.UnmarshalPEMToPublicKey([]byte(ecdsaPub))
	if err != nil {
		t.Errorf("unexpected error unmarshalling public key: %v", err)
	}
	pub, ok := publicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("error asserting key type")
	}
	v, err := LoadECDSAVerifier(pub, crypto.SHA256)
	if err != nil {
		t.Errorf("unexpected error creating verifier: %v", err)
	}
	testingVerifier(t, v, "ecdsa", crypto.SHA256, sig, message)

	// test IEEE P1363 encoded signature
	// created via
	// import "github.com/tink-crypto/tink-go/signature/subtle"
	// subtle.NewECDSASignerFromPrivateKey("SHA256", "IEEE_P1363", privKey.(*ecdsa.PrivateKey))
	ieeeSig, _ := base64.StdEncoding.DecodeString("bmvQGbNZEJyS3HAVPiuXY0/BGFcUq5cl22v3+sttMxBls5LO0W52qR2yk6q0E59wDNs15gvaODeTZ2d6MwH9OQ==")
	testingVerifier(t, v, "ecdsa", crypto.SHA256, ieeeSig, message)
}

func TestECDSASignerVerifierUnsupportedHash(t *testing.T) {
	privateKey, err := cryptoutils.UnmarshalPEMToPrivateKey([]byte(ecdsaPriv), cryptoutils.SkipPassword)
	if err != nil {
		t.Errorf("unexpected error unmarshalling private key: %v", err)
	}
	publicKey, err := cryptoutils.UnmarshalPEMToPublicKey([]byte(ecdsaPub))
	if err != nil {
		t.Errorf("unexpected error unmarshalling public key key: %v", err)
	}

	privKey, _ := privateKey.(*ecdsa.PrivateKey)
	_, err = LoadECDSASigner(privKey, crypto.SHA1)
	if !strings.Contains(err.Error(), "invalid hash function specified") {
		t.Errorf("expected error 'invalid hash function specified', got: %v", err.Error())
	}

	pubKey, _ := publicKey.(*ecdsa.PublicKey)
	_, err = LoadECDSAVerifier(pubKey, crypto.SHA1)
	if !strings.Contains(err.Error(), "invalid hash function specified") {
		t.Errorf("expected error 'invalid hash function specified', got: %v", err.Error())
	}
}

func TestECDSALoadVerifierWithoutKey(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	v, err := LoadECDSAVerifier(&key.PublicKey, crypto.SHA256)
	if err != nil {
		t.Fatalf("error creating verifier: %v", err)
	}
	v.publicKey = nil
	if err := v.VerifySignature(nil, nil); err == nil || !strings.Contains(err.Error(), "no public key") {
		t.Fatalf("expected error without public key, got: %v", err)
	}
}

func TestECDSALoadVerifierInvalidKey(t *testing.T) {
	t.Run("unsupported or nil curve", func(t *testing.T) {
		_, err := LoadECDSAVerifier(&ecdsa.PublicKey{}, crypto.SHA256)
		if err == nil || !strings.Contains(err.Error(), "invalid ECDSA public key") || !strings.Contains(err.Error(), "curve not supported") {
			t.Fatalf("expected unsupported curve error, got: %v", err)
		}
	})

	t.Run("off-curve point", func(t *testing.T) {
		//nolint:staticcheck // SA1019: intentionally constructing off-curve key to test LoadECDSAVerifier rejection
		pub := &ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     big.NewInt(1),
			Y:     big.NewInt(1),
		}

		_, err := LoadECDSAVerifier(pub, crypto.SHA256)
		if err == nil || !strings.Contains(err.Error(), "invalid ECDSA public key") || !strings.Contains(err.Error(), "point not on curve") {
			t.Fatalf("expected point not on curve error, got: %v", err)
		}
	})
}

func TestECDSAVerifySignatureFailures(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("unexpected error generating key: %v", err)
	}
	verifier, err := LoadECDSAVerifier(&key.PublicKey, crypto.SHA256)
	if err != nil {
		t.Fatalf("unexpected error loading verifier: %v", err)
	}

	msg := []byte("hello")
	digest := sha256.Sum256(msg)

	// Generate a valid ASN.1 signature using a different key to ensure asn1.Unmarshal succeeds and hits ecdsa.VerifyASN1
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("unexpected error generating other key: %v", err)
	}
	asn1Sig, err := ecdsa.SignASN1(rand.Reader, otherKey, digest[:])
	if err != nil {
		t.Fatalf("unexpected error generating ASN.1 signature: %v", err)
	}

	err = verifier.VerifySignature(bytes.NewReader(asn1Sig), bytes.NewReader(msg))
	if err == nil || !strings.Contains(err.Error(), "validating ASN.1 encoded signature") {
		t.Fatalf("expected ASN.1 validation error, got %v", err)
	}

	// Provide a 64-byte dummy signature that fails ASN.1 parsing (first byte is 0x00, not ASN.1 SEQUENCE 0x30) and hits ecdsa.Verify (IEEE P1363 fallback)
	ieeeSig := make([]byte, 64)
	err = verifier.VerifySignature(bytes.NewReader(ieeeSig), bytes.NewReader(msg))
	if err == nil || !strings.Contains(err.Error(), "validating IEEE_P1363 encoded signature") {
		t.Fatalf("expected IEEE_P1363 validation error, got %v", err)
	}
}

func TestECDSAVerifyIEEEP1363Width(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("unexpected error generating key: %v", err)
	}
	verifier, err := LoadECDSAVerifier(&key.PublicKey, crypto.SHA256)
	if err != nil {
		t.Fatalf("unexpected error loading verifier: %v", err)
	}

	msg := []byte("hello")
	digest := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("unexpected error signing: %v", err)
	}

	encode := func(width int) []byte {
		sig := make([]byte, 2*width)
		r.FillBytes(sig[:width])
		s.FillBytes(sig[width:])
		return sig
	}

	// 32 bytes per coordinate is the only valid P1363 width for P-256.
	if err := verifier.VerifySignature(bytes.NewReader(encode(32)), bytes.NewReader(msg)); err != nil {
		t.Fatalf("unexpected error verifying P1363 signature: %v", err)
	}

	for _, width := range []int{33, 40, 48, 66} {
		err := verifier.VerifySignature(bytes.NewReader(encode(width)), bytes.NewReader(msg))
		if err == nil || !strings.Contains(err.Error(), "Invalid IEEE_P1363 encoded bytes") {
			t.Fatalf("expected %d-byte signature to be rejected, got %v", 2*width, err)
		}
	}
}
