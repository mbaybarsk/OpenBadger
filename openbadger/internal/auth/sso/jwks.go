package sso

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
)

type jwkSetPayload struct {
	Keys []jwkPayload `json:"keys"`
}

type jwkPayload struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type jwkKey struct {
	kid string
	alg string
	kty string
	pub crypto.PublicKey
}

func parseJWKS(data []byte) ([]jwkKey, error) {
	var set jwkSetPayload
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, fmt.Errorf("decode jwks json: %w", err)
	}

	keys := make([]jwkKey, 0, len(set.Keys))
	for _, raw := range set.Keys {
		if raw.Use != "" && !strings.EqualFold(raw.Use, "sig") {
			continue
		}
		pub, err := parseJWKPublicKey(raw)
		if err != nil {
			continue
		}
		keys = append(keys, jwkKey{
			kid: strings.TrimSpace(raw.Kid),
			alg: strings.TrimSpace(raw.Alg),
			kty: strings.ToUpper(strings.TrimSpace(raw.Kty)),
			pub: pub,
		})
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("jwks contains no supported RSA or EC signing keys")
	}
	return keys, nil
}

func parseJWKPublicKey(raw jwkPayload) (crypto.PublicKey, error) {
	switch strings.ToUpper(strings.TrimSpace(raw.Kty)) {
	case "RSA":
		nBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(raw.N))
		if err != nil || len(nBytes) == 0 {
			return nil, fmt.Errorf("invalid rsa modulus")
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(raw.E))
		if err != nil || len(eBytes) == 0 {
			return nil, fmt.Errorf("invalid rsa exponent")
		}
		n := new(big.Int).SetBytes(nBytes)
		eBig := new(big.Int).SetBytes(eBytes)
		if !eBig.IsInt64() {
			return nil, fmt.Errorf("rsa exponent overflow")
		}
		e := int(eBig.Int64())
		if e < 3 || e%2 == 0 || n.Sign() <= 0 || n.BitLen() < 1024 {
			return nil, fmt.Errorf("invalid rsa key parameters")
		}
		return &rsa.PublicKey{N: n, E: e}, nil

	case "EC":
		var curve elliptic.Curve
		var coordLen int
		switch strings.TrimSpace(raw.Crv) {
		case "P-256":
			curve = elliptic.P256()
			coordLen = 32
		case "P-384":
			curve = elliptic.P384()
			coordLen = 48
		case "P-521":
			curve = elliptic.P521()
			coordLen = 66
		default:
			return nil, fmt.Errorf("unsupported ec curve %q", raw.Crv)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(raw.X))
		if err != nil || len(xBytes) != coordLen {
			return nil, fmt.Errorf("invalid ec x coordinate")
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(raw.Y))
		if err != nil || len(yBytes) != coordLen {
			return nil, fmt.Errorf("invalid ec y coordinate")
		}
		x := new(big.Int).SetBytes(xBytes)
		y := new(big.Int).SetBytes(yBytes)
		if !curve.IsOnCurve(x, y) {
			return nil, fmt.Errorf("ec point is not on curve %s", raw.Crv)
		}
		return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil

	default:
		return nil, fmt.Errorf("unsupported jwk key type %q", raw.Kty)
	}
}

func isAllowedJWSAlg(alg string) bool {
	switch alg {
	case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512":
		return true
	default:
		return false
	}
}

func verifyJWSSignature(alg string, signingInput []byte, sig []byte, pub crypto.PublicKey) error {
	if !isAllowedJWSAlg(alg) {
		return fmt.Errorf("unsupported or disallowed jwt algorithm %q", alg)
	}

	var hashFunc crypto.Hash
	var digest []byte
	switch alg {
	case "RS256", "PS256", "ES256":
		hashFunc = crypto.SHA256
		sum := sha256.Sum256(signingInput)
		digest = sum[:]
	case "RS384", "PS384", "ES384":
		hashFunc = crypto.SHA384
		sum := sha512.Sum384(signingInput)
		digest = sum[:]
	case "RS512", "PS512", "ES512":
		hashFunc = crypto.SHA512
		sum := sha512.Sum512(signingInput)
		digest = sum[:]
	}

	switch {
	case strings.HasPrefix(alg, "RS"):
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("jwk key type mismatch for %s", alg)
		}
		if err := rsa.VerifyPKCS1v15(rsaPub, hashFunc, digest, sig); err != nil {
			return fmt.Errorf("invalid jwt rsa signature")
		}
		return nil

	case strings.HasPrefix(alg, "PS"):
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("jwk key type mismatch for %s", alg)
		}
		opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: hashFunc}
		if err := rsa.VerifyPSS(rsaPub, hashFunc, digest, sig, opts); err != nil {
			return fmt.Errorf("invalid jwt rsa-pss signature")
		}
		return nil

	case strings.HasPrefix(alg, "ES"):
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("jwk key type mismatch for %s", alg)
		}
		expectedCurve := expectedECCurveForAlg(alg)
		if ecPub.Curve != expectedCurve {
			return fmt.Errorf("ec curve mismatch for %s", alg)
		}
		coordLen := (ecPub.Curve.Params().BitSize + 7) / 8
		if len(sig) != 2*coordLen {
			return fmt.Errorf("invalid jwt ecdsa signature length")
		}
		r := new(big.Int).SetBytes(sig[:coordLen])
		s := new(big.Int).SetBytes(sig[coordLen:])
		if !ecdsa.Verify(ecPub, digest, r, s) {
			return fmt.Errorf("invalid jwt ecdsa signature")
		}
		return nil
	}

	return fmt.Errorf("unsupported jwt algorithm %q", alg)
}

func expectedECCurveForAlg(alg string) elliptic.Curve {
	switch alg {
	case "ES256":
		return elliptic.P256()
	case "ES384":
		return elliptic.P384()
	case "ES512":
		return elliptic.P521()
	default:
		return nil
	}
}

func keyMatchesAlg(k jwkKey, alg string) bool {
	if k.alg != "" && k.alg != alg {
		return false
	}
	if strings.HasPrefix(alg, "RS") || strings.HasPrefix(alg, "PS") {
		_, ok := k.pub.(*rsa.PublicKey)
		return ok
	}
	if strings.HasPrefix(alg, "ES") {
		ecPub, ok := k.pub.(*ecdsa.PublicKey)
		return ok && ecPub.Curve == expectedECCurveForAlg(alg)
	}
	return false
}
