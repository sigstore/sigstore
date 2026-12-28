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
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
)

const validDigest = "sha256:d34db33fd34db33fd34db33fd34db33fd34db33fd34db33fd34db33fd34db33f"

func mustParseDigest(t *testing.T, digestStr string) name.Digest {
	t.Helper()
	digest, err := name.NewDigest(digestStr)
	if err != nil {
		t.Fatalf("could not parse digest %q: %v", digestStr, err)
	}
	return digest
}

func TestProviderRoundtrip(t *testing.T) {
	ecdsaSV, _, err := NewDefaultECDSASignerVerifier()
	if err != nil {
		t.Fatalf("Could not generate ecdsa SignerVerifier for test: %v", err)
	}
	rsaSV, _, err := NewDefaultRSAPSSSignerVerifier()
	if err != nil {
		t.Fatalf("Could not generate rsa SignerVerifier for test: %v", err)
	}

	testCases := []struct {
		desc   string
		sv     SignerVerifier
		digest name.Digest
		claims map[string]any
	}{
		{
			desc:   "ECDSA",
			sv:     ecdsaSV,
			digest: mustParseDigest(t, "example.com/ecdsa@"+validDigest),
			claims: map[string]any{
				"creator":  "ECDSA",
				"optional": "extras",
			},
		},
		{
			desc:   "RSA",
			sv:     rsaSV,
			digest: mustParseDigest(t, "example.com/rsa@"+validDigest),
			claims: map[string]any{
				"creator":            "RSA",
				"Floaty McFloatface": 6.022e23,
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.desc, func(t *testing.T) {
			payload, sig, err := SignImage(tc.sv, tc.digest, tc.claims)
			if err != nil {
				t.Fatalf("SignImage returned error: %v", err)
			}

			rtDigest, rtClaims, err := VerifyImageSignature(tc.sv, payload, sig)
			if err != nil {
				t.Fatalf("VerifyImageSignature returned error: %v", err)
			}
			if tc.digest.Name() != rtDigest.Name() {
				t.Errorf("got digest %q, wanted %q", rtDigest.Name(), tc.digest.Name())
			}
			if diff := cmp.Diff(tc.claims, rtClaims); diff != "" {
				t.Errorf("claims were altered during the roundtrip (-want +got):\n%s", diff)
			}
		})
	}
}

func TestGetOptsFromAlgorithmDetails(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("unexpected error creating rsa key: %v", err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("unexpected error creating ed25519 key: %v", err)
	}

	tts := []struct {
		name                 string
		algorithm            v1.PublicKeyDetails
		pub                  crypto.PublicKey
		priv                 crypto.PrivateKey
		expectedSignerType   any
		expectedVerifierType any
	}{
		{
			name:                 "rsa-2048-pkcs1v15",
			algorithm:            v1.PublicKeyDetails_PKIX_RSA_PKCS1V15_2048_SHA256,
			pub:                  rsaKey.Public(),
			priv:                 rsaKey,
			expectedSignerType:   &RSAPKCS1v15Signer{},
			expectedVerifierType: &RSAPKCS1v15Verifier{},
		},
		{
			name:                 "rsa-2048-pss",
			algorithm:            v1.PublicKeyDetails_PKIX_RSA_PSS_2048_SHA256,
			pub:                  rsaKey.Public(),
			priv:                 rsaKey,
			expectedSignerType:   &RSAPSSSigner{},
			expectedVerifierType: &RSAPSSVerifier{},
		},
		{
			name:                 "ed25519",
			algorithm:            v1.PublicKeyDetails_PKIX_ED25519,
			pub:                  edPub,
			priv:                 edPriv,
			expectedSignerType:   &ED25519Signer{},
			expectedVerifierType: &ED25519Verifier{},
		},
		{
			name:                 "ed25519-ph",
			algorithm:            v1.PublicKeyDetails_PKIX_ED25519_PH,
			pub:                  edPub,
			priv:                 edPriv,
			expectedSignerType:   &ED25519phSigner{},
			expectedVerifierType: &ED25519phVerifier{},
		},
	}

	for _, tt := range tts {
		t.Run(tt.name, func(t *testing.T) {
			details, err := GetAlgorithmDetails(tt.algorithm)
			if err != nil {
				t.Fatalf("unexpected error getting algorithm details: %v", err)
			}

			signer, err := LoadSignerFromAlgorithmDetails(tt.priv, details)
			if err != nil {
				t.Fatalf("unexpected error creating signer: %v", err)
			}
			if got, want := fmt.Sprintf("%T", signer), fmt.Sprintf("%T", tt.expectedSignerType); got != want {
				t.Errorf("got signer %s, wanted %s", got, want)
			}

			verifier, err := LoadVerifierFromAlgorithmDetails(tt.pub, details)
			if err != nil {
				t.Fatalf("unexpected error creating verifier: %v", err)
			}
			if got, want := fmt.Sprintf("%T", verifier), fmt.Sprintf("%T", tt.expectedVerifierType); got != want {
				t.Errorf("got verifier %s, wanted %s", got, want)
			}

			message := []byte("sign me")
			sig, err := signer.SignMessage(bytes.NewReader(message))
			if err != nil {
				t.Fatalf("unexpected error signing message: %v", err)
			}
			if err := verifier.VerifySignature(bytes.NewReader(sig), bytes.NewReader(message)); err != nil {
				t.Errorf("unexpected error verifying signature: %v", err)
			}
		})
	}

	t.Run("rsa-2048-pss-rejects-pkcs1v15", func(t *testing.T) {
		details, err := GetAlgorithmDetails(v1.PublicKeyDetails_PKIX_RSA_PSS_2048_SHA256)
		if err != nil {
			t.Fatalf("unexpected error getting algorithm details: %v", err)
		}
		verifier, err := LoadVerifierFromAlgorithmDetails(rsaKey.Public(), details)
		if err != nil {
			t.Fatalf("unexpected error creating verifier: %v", err)
		}

		message := []byte("sign me")
		digest := crypto.SHA256.New()
		digest.Write(message)
		sig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, digest.Sum(nil))
		if err != nil {
			t.Fatalf("unexpected error signing message: %v", err)
		}
		if err := verifier.VerifySignature(bytes.NewReader(sig), bytes.NewReader(message)); err == nil {
			t.Error("expected PKCS1v15 signature to be rejected by a PSS verifier")
		}
	})
}
