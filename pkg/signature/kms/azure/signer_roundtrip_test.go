//
// Copyright 2026 The Sigstore Authors.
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

package azure

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/asn1"
	"math/big"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/jellydator/ttlcache/v3"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// These tests exercise the full SignMessage -> VerifySignature round-trip using
// *real* crypto, via a kvClient mock that mimics Azure Key Vault: for EC keys it
// returns/consumes a fixed-width r||s signature, and for RSA keys a PKCS#1 v1.5
// signature. The existing testKVClient in client_test.go is a no-op (Verify
// always succeeds), so it cannot catch signature (un)wrapping bugs. These tests
// can, and guard against regressions like an incorrect ASN.1 -> r||s conversion.

func hashForDigestLen(n int) crypto.Hash {
	switch n {
	case 48:
		return crypto.SHA384
	case 64:
		return crypto.SHA512
	default:
		return crypto.SHA256
	}
}

func azCurveName(c elliptic.Curve) azkeys.CurveName {
	switch c {
	case elliptic.P384():
		return azkeys.CurveNameP384
	case elliptic.P521():
		return azkeys.CurveNameP521
	default:
		return azkeys.CurveNameP256
	}
}

func signVerifyKeyOps() []*azkeys.KeyOperation {
	return []*azkeys.KeyOperation{
		to.Ptr(azkeys.KeyOperationSign),
		to.Ptr(azkeys.KeyOperationVerify),
	}
}

// realCryptoKVClient performs actual ECDSA/RSA signing and verification,
// mirroring Azure Key Vault's raw signature formats.
type realCryptoKVClient struct {
	testKVClient
	ec  *ecdsa.PrivateKey
	rsa *rsa.PrivateKey
}

func (c *realCryptoKVClient) GetKey(_ context.Context, _, _ string, _ *azkeys.GetKeyOptions) (azkeys.GetKeyResponse, error) {
	kid := azkeys.ID("https://honk-vault.vault.azure.net/keys/honk-key/abc123")
	jwk := &azkeys.JSONWebKey{KID: &kid, KeyOps: signVerifyKeyOps()}
	switch {
	case c.ec != nil:
		x, y, err := ecPublicKeyCoordinates(&c.ec.PublicKey)
		if err != nil {
			return azkeys.GetKeyResponse{}, err
		}
		jwk.Kty = to.Ptr(azkeys.KeyTypeEC)
		jwk.Crv = to.Ptr(azCurveName(c.ec.Curve))
		jwk.X = x
		jwk.Y = y
	case c.rsa != nil:
		jwk.Kty = to.Ptr(azkeys.KeyTypeRSA)
		jwk.N = c.rsa.N.Bytes()
		jwk.E = big.NewInt(int64(c.rsa.E)).Bytes()
	}
	return azkeys.GetKeyResponse{KeyBundle: azkeys.KeyBundle{Key: jwk}}, nil
}

func (c *realCryptoKVClient) Sign(_ context.Context, _, _ string, params azkeys.SignParameters, _ *azkeys.SignOptions) (azkeys.SignResponse, error) {
	digest := params.Value
	var raw []byte
	if c.ec != nil {
		r, s, err := ecdsa.Sign(rand.Reader, c.ec, digest)
		if err != nil {
			return azkeys.SignResponse{}, err
		}
		size := (c.ec.Curve.Params().BitSize + 7) / 8
		raw = make([]byte, 2*size)
		r.FillBytes(raw[:size])
		s.FillBytes(raw[size:])
	} else {
		var err error
		raw, err = rsa.SignPKCS1v15(rand.Reader, c.rsa, hashForDigestLen(len(digest)), digest)
		if err != nil {
			return azkeys.SignResponse{}, err
		}
	}
	return azkeys.SignResponse{KeyOperationResult: azkeys.KeyOperationResult{Result: raw}}, nil
}

func (c *realCryptoKVClient) Verify(_ context.Context, _, _ string, params azkeys.VerifyParameters, _ *azkeys.VerifyOptions) (azkeys.VerifyResponse, error) {
	ok := false
	if c.ec != nil {
		// Azure requires a fixed-width r||s; reject anything else, exactly as
		// the real service does. This makes the padding behaviour observable.
		size := (c.ec.Curve.Params().BitSize + 7) / 8
		if len(params.Signature) == 2*size {
			r := new(big.Int).SetBytes(params.Signature[:size])
			s := new(big.Int).SetBytes(params.Signature[size:])
			ok = ecdsa.Verify(&c.ec.PublicKey, params.Digest, r, s)
		}
	} else {
		ok = rsa.VerifyPKCS1v15(&c.rsa.PublicKey, hashForDigestLen(len(params.Digest)), params.Digest, params.Signature) == nil
	}
	return azkeys.VerifyResponse{KeyVerifyResult: azkeys.KeyVerifyResult{Value: &ok}}, nil
}

func newSignerVerifier(t *testing.T, client kvClient) *SignerVerifier {
	t.Helper()
	return &SignerVerifier{
		defaultCtx: context.Background(),
		client: &azureVaultClient{
			client: client,
			keyCache: ttlcache.New[string, crypto.PublicKey](
				ttlcache.WithDisableTouchOnHit[string, crypto.PublicKey](),
			),
		},
	}
}

func TestVerifySignatureRoundTrip(t *testing.T) {
	newEC := func(curve elliptic.Curve) kvClient {
		priv, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatalf("generating EC key: %v", err)
		}
		return &realCryptoKVClient{ec: priv}
	}
	newRSA := func(bits int) kvClient {
		priv, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatalf("generating RSA key: %v", err)
		}
		return &realCryptoKVClient{rsa: priv}
	}

	tests := []struct {
		name   string
		client kvClient
	}{
		{"EC-P256", newEC(elliptic.P256())},
		{"EC-P384", newEC(elliptic.P384())},
		{"EC-P521", newEC(elliptic.P521())},
		{"RSA-2048", newRSA(2048)},
		{"RSA-3072", newRSA(3072)},
		{"RSA-4096", newRSA(4096)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sv := newSignerVerifier(t, tc.client)
			// Multiple iterations: EC r/s vary per signature, so any
			// coordinate mixup is caught with overwhelming probability.
			for i := 0; i < 10; i++ {
				msg := []byte("azure kms round-trip test message")
				sig, err := sv.SignMessage(bytes.NewReader(msg))
				if err != nil {
					t.Fatalf("SignMessage: %v", err)
				}
				if err := sv.VerifySignature(bytes.NewReader(sig), bytes.NewReader(msg)); err != nil {
					t.Fatalf("VerifySignature failed on a valid signature: %v", err)
				}
			}
		})
	}
}

// encodingAssertKVClient checks that VerifySignature reconstructs the raw EC
// signature as a fixed-width r||s with the correct r and s values, regardless of
// whether the signature is cryptographically valid. This deterministically
// guards both the r/s ordering and the leading-zero padding.
type encodingAssertKVClient struct {
	testKVClient
	pub          *ecdsa.PublicKey
	wantR, wantS *big.Int
	coordSize    int
}

func (c *encodingAssertKVClient) GetKey(_ context.Context, _, _ string, _ *azkeys.GetKeyOptions) (azkeys.GetKeyResponse, error) {
	x, y, err := ecPublicKeyCoordinates(c.pub)
	if err != nil {
		return azkeys.GetKeyResponse{}, err
	}
	kid := azkeys.ID("https://honk-vault.vault.azure.net/keys/honk-key/abc123")
	return azkeys.GetKeyResponse{KeyBundle: azkeys.KeyBundle{Key: &azkeys.JSONWebKey{
		KID:    &kid,
		Kty:    to.Ptr(azkeys.KeyTypeEC),
		Crv:    to.Ptr(azCurveName(c.pub.Curve)),
		X:      x,
		Y:      y,
		KeyOps: signVerifyKeyOps(),
	}}}, nil
}

func (c *encodingAssertKVClient) Verify(_ context.Context, _, _ string, params azkeys.VerifyParameters, _ *azkeys.VerifyOptions) (azkeys.VerifyResponse, error) {
	ok := len(params.Signature) == 2*c.coordSize &&
		new(big.Int).SetBytes(params.Signature[:c.coordSize]).Cmp(c.wantR) == 0 &&
		new(big.Int).SetBytes(params.Signature[c.coordSize:]).Cmp(c.wantS) == 0
	return azkeys.VerifyResponse{KeyVerifyResult: azkeys.KeyVerifyResult{Value: &ok}}, nil
}

// TestVerifySignatureECFixedWidthEncoding deterministically checks that an
// ASN.1 signature whose s has a leading zero byte is reconstructed to a
// full-width r||s (not truncated), and that r and s are not swapped/duplicated.
func TestVerifySignatureECFixedWidthEncoding(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	const coordSize = 32

	// r: full width (high bit set). s: small, so s.Bytes() is only 1 byte and
	// must be left-padded to 32 bytes.
	r := new(big.Int).SetBytes(bytes.Repeat([]byte{0xAB}, coordSize))
	s := big.NewInt(1)

	sigDER, err := asn1.Marshal(struct{ R, S *big.Int }{R: r, S: s})
	if err != nil {
		t.Fatalf("marshaling ASN.1 signature: %v", err)
	}

	sv := newSignerVerifier(t, &encodingAssertKVClient{
		pub:       &priv.PublicKey,
		wantR:     r,
		wantS:     s,
		coordSize: coordSize,
	})

	if err := sv.VerifySignature(bytes.NewReader(sigDER), bytes.NewReader([]byte("msg"))); err != nil {
		t.Fatalf("expected full-width r||s reconstruction, got error: %v", err)
	}
}

func marshalECDSADER(t *testing.T, r, s *big.Int) []byte {
	t.Helper()
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1BigInt(r)
		b.AddASN1BigInt(s)
	})
	der, err := b.Bytes()
	if err != nil {
		t.Fatalf("marshaling ECDSA DER: %v", err)
	}
	return der
}

func unmarshalECDSADER(t *testing.T, der []byte) (*big.Int, *big.Int) {
	t.Helper()
	var (
		r, s  = &big.Int{}, &big.Int{}
		inner cryptobyte.String
	)
	input := cryptobyte.String(der)
	if !input.ReadASN1(&inner, cbasn1.SEQUENCE) ||
		!input.Empty() ||
		!inner.ReadASN1Integer(r) ||
		!inner.ReadASN1Integer(s) ||
		!inner.Empty() {
		t.Fatalf("failed to parse valid DER signature")
	}
	return r, s
}

type countingVerifyKVClient struct {
	*realCryptoKVClient
	verifyCalls int
}

func (c *countingVerifyKVClient) Verify(ctx context.Context, name, version string, params azkeys.VerifyParameters, opts *azkeys.VerifyOptions) (azkeys.VerifyResponse, error) {
	c.verifyCalls++
	return c.realCryptoKVClient.Verify(ctx, name, version, params, opts)
}

func TestVerifySignatureRejectsNegativeASN1ECDSACoordinates(t *testing.T) {
	curves := []struct {
		name  string
		curve elliptic.Curve
	}{
		{"P256", elliptic.P256()},
		{"P384", elliptic.P384()},
		{"P521", elliptic.P521()},
	}

	msg := []byte("azure kms negative asn1 signature test")
	for _, tc := range curves {
		t.Run(tc.name, func(t *testing.T) {
			priv, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			if err != nil {
				t.Fatalf("generating key: %v", err)
			}
			client := &countingVerifyKVClient{realCryptoKVClient: &realCryptoKVClient{ec: priv}}
			sv := newSignerVerifier(t, client)

			validSig, err := sv.SignMessage(bytes.NewReader(msg))
			if err != nil {
				t.Fatalf("SignMessage: %v", err)
			}
			if err := sv.VerifySignature(bytes.NewReader(validSig), bytes.NewReader(msg)); err != nil {
				t.Fatalf("valid signature failed verification: %v", err)
			}

			r, s := unmarshalECDSADER(t, validSig)
			negR := new(big.Int).Neg(r)
			negS := new(big.Int).Neg(s)

			cases := []struct {
				name string
				sig  []byte
			}{
				{"negative_r", marshalECDSADER(t, negR, s)},
				{"negative_s", marshalECDSADER(t, r, negS)},
				{"negative_r_and_s", marshalECDSADER(t, negR, negS)},
			}
			for _, sub := range cases {
				t.Run(sub.name, func(t *testing.T) {
					hashAlg, _, _, err := sv.client.getKeyVaultHashFunc(context.Background())
					if err != nil {
						t.Fatalf("getKeyVaultHashFunc: %v", err)
					}
					h := hashAlg.New()
					_, _ = h.Write(msg)
					if ecdsa.VerifyASN1(&priv.PublicKey, h.Sum(nil), sub.sig) {
						t.Fatalf("expected crypto/ecdsa.VerifyASN1 to reject %s", sub.name)
					}
					beforeCalls := client.verifyCalls
					err = sv.VerifySignature(bytes.NewReader(sub.sig), bytes.NewReader(msg))
					if err == nil {
						t.Fatalf("VerifySignature accepted invalid negative ASN.1 signature (%s)", sub.name)
					}
					if client.verifyCalls != beforeCalls {
						t.Fatalf("expected invalid signature to be rejected before calling Key Vault Verify")
					}
				})
			}
		})
	}
}

func TestVerifySignatureRejectsOutOfRangeECDSACoordinates(t *testing.T) {
	curves := []struct {
		name  string
		curve elliptic.Curve
	}{
		{"P256", elliptic.P256()},
		{"P384", elliptic.P384()},
		{"P521", elliptic.P521()},
	}

	msg := []byte("azure kms out of range ecdsa coordinate test")
	for _, tc := range curves {
		t.Run(tc.name, func(t *testing.T) {
			priv, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			if err != nil {
				t.Fatalf("generating key: %v", err)
			}
			client := &countingVerifyKVClient{realCryptoKVClient: &realCryptoKVClient{ec: priv}}
			sv := newSignerVerifier(t, client)

			params := tc.curve.Params()
			keyBytes := (params.BitSize + 7) / 8
			order := params.N
			one := big.NewInt(1)
			oversized := new(big.Int).Lsh(one, uint(keyBytes*8)) // keyBytes+1 bytes
			negOversized := new(big.Int).Neg(oversized)

			cases := []struct {
				name string
				r, s *big.Int
			}{
				{"oversized_r", oversized, one},
				{"oversized_s", one, oversized},
				{"neg_oversized_r", negOversized, one},
				{"r_equals_order", order, one},
				{"s_equals_order", one, order},
				{"r_zero", big.NewInt(0), one},
				{"s_zero", one, big.NewInt(0)},
			}
			if tc.curve == elliptic.P521() {
				// Fits in 66 bytes (528 bits) but exceeds P-521 order N (< 2^521).
				aboveP521Order := new(big.Int).Lsh(one, 521)
				cases = append(cases, struct {
					name string
					r, s *big.Int
				}{"p521_fits_bytes_but_ge_order", aboveP521Order, one})
			}

			for _, sub := range cases {
				t.Run(sub.name, func(t *testing.T) {
					sigDER := marshalECDSADER(t, sub.r, sub.s)
					beforeCalls := client.verifyCalls
					err := sv.VerifySignature(bytes.NewReader(sigDER), bytes.NewReader(msg))
					if err == nil {
						t.Fatalf("VerifySignature accepted out-of-range ECDSA signature (%s)", sub.name)
					}
					if client.verifyCalls != beforeCalls {
						t.Fatalf("expected out-of-range signature to be rejected before calling Key Vault Verify")
					}
				})
			}
		})
	}
}

type malformedRespKVClient struct {
	testKVClient
	keyBundle azkeys.KeyBundle
	rawSign   []byte
	verifyRes azkeys.VerifyResponse
}

func (c *malformedRespKVClient) GetKey(_ context.Context, _, _ string, _ *azkeys.GetKeyOptions) (azkeys.GetKeyResponse, error) {
	return azkeys.GetKeyResponse{KeyBundle: c.keyBundle}, nil
}

func (c *malformedRespKVClient) Sign(_ context.Context, _, _ string, _ azkeys.SignParameters, _ *azkeys.SignOptions) (azkeys.SignResponse, error) {
	return azkeys.SignResponse{KeyOperationResult: azkeys.KeyOperationResult{Result: c.rawSign}}, nil
}

func (c *malformedRespKVClient) Verify(_ context.Context, _, _ string, _ azkeys.VerifyParameters, _ *azkeys.VerifyOptions) (azkeys.VerifyResponse, error) {
	return c.verifyRes, nil
}

func TestNilSignatureAndMalformedVaultResponses(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	msg := []byte("nil and malformed test")

	t.Run("nil_signature_reader", func(t *testing.T) {
		sv := newSignerVerifier(t, &realCryptoKVClient{ec: priv})
		if err := sv.VerifySignature(nil, bytes.NewReader(msg)); err == nil {
			t.Fatalf("expected error for nil signature reader")
		}
	})

	t.Run("nil_verify_result_value", func(t *testing.T) {
		key, err := generatePublicKey("EC")
		if err != nil {
			t.Fatalf("generating public key: %v", err)
		}
		sv := newSignerVerifier(t, &malformedRespKVClient{
			keyBundle: azkeys.KeyBundle{Key: &key},
			verifyRes: azkeys.VerifyResponse{}, // Value is nil
		})
		sigDER := marshalECDSADER(t, big.NewInt(1), big.NewInt(1))
		if err := sv.VerifySignature(bytes.NewReader(sigDER), bytes.NewReader(msg)); err == nil {
			t.Fatalf("expected error when Key Vault returns nil VerifyResponse.Value")
		}
	})

	t.Run("nil_key_in_bundle", func(t *testing.T) {
		sv := newSignerVerifier(t, &malformedRespKVClient{
			keyBundle: azkeys.KeyBundle{Key: nil},
		})
		if _, err := sv.PublicKey(); err == nil {
			t.Fatalf("expected error when Key Vault returns nil Key")
		}
	})

	t.Run("nil_kty_in_key", func(t *testing.T) {
		sv := newSignerVerifier(t, &malformedRespKVClient{
			keyBundle: azkeys.KeyBundle{Key: &azkeys.JSONWebKey{}},
		})
		if _, err := sv.PublicKey(); err == nil {
			t.Fatalf("expected error when Key Vault returns nil Kty")
		}
	})

	t.Run("invalid_raw_ec_sig_length_on_sign", func(t *testing.T) {
		key, err := generatePublicKey("EC")
		if err != nil {
			t.Fatalf("generating public key: %v", err)
		}
		for _, raw := range [][]byte{nil, {}, {0x01, 0x02, 0x03}} {
			sv := newSignerVerifier(t, &malformedRespKVClient{
				keyBundle: azkeys.KeyBundle{Key: &key},
				rawSign:   raw,
			})
			if _, err := sv.SignMessage(bytes.NewReader(msg)); err == nil {
				t.Fatalf("expected error for raw ECDSA signature of length %d", len(raw))
			}
		}
	})
}
