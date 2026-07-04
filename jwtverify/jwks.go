package jwtverify

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
)

// jwk is a single JSON Web Key. Only the fields needed to reconstruct an RSA or
// EC public signing key are modelled.
type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`

	// RSA.
	N string `json:"n"`
	E string `json:"e"`

	// EC.
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// jwkSet is a JSON Web Key Set (RFC 7517 section 5).
type jwkSet struct {
	Keys []jwk `json:"keys"`
}

// keyStore holds public keys parsed from a JWKS, indexed by key id. Keys that
// carry no "kid" are kept separately and used only when a token also omits its
// "kid" and the choice is unambiguous.
type keyStore struct {
	byKID map[string]crypto.PublicKey
	noKID []crypto.PublicKey
}

// lookup resolves the verification key for a token's "kid" header. A token with
// no "kid" is accepted only when exactly one key is known, to avoid silently
// picking the wrong key.
func (s keyStore) lookup(kid string) (crypto.PublicKey, bool) {
	if kid != "" {
		k, ok := s.byKID[kid]
		return k, ok
	}
	if len(s.byKID) == 1 && len(s.noKID) == 0 {
		for _, k := range s.byKID {
			return k, true
		}
	}
	if len(s.noKID) == 1 && len(s.byKID) == 0 {
		return s.noKID[0], true
	}
	return nil, false
}

// parseJWKS parses a JWKS document into a keyStore. Encryption keys (use other
// than "sig") and keys of unsupported type are skipped. It returns an error
// only when the document is malformed or contains no usable signing key.
func parseJWKS(data []byte) (keyStore, error) {
	var set jwkSet
	if err := json.Unmarshal(data, &set); err != nil {
		return keyStore{}, fmt.Errorf("decode JWKS: %w", err)
	}
	store := keyStore{byKID: make(map[string]crypto.PublicKey)}
	for _, k := range set.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		pub, err := k.publicKey()
		if err != nil {
			// Skip keys we cannot use rather than failing the whole set; a
			// single bad entry should not disable verification.
			continue
		}
		if k.Kid != "" {
			store.byKID[k.Kid] = pub
		} else {
			store.noKID = append(store.noKID, pub)
		}
	}
	if len(store.byKID) == 0 && len(store.noKID) == 0 {
		return keyStore{}, errors.New("JWKS contains no usable signing keys")
	}
	return store, nil
}

// publicKey reconstructs the crypto public key described by the JWK.
func (k jwk) publicKey() (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		return k.rsaPublicKey()
	case "EC":
		return k.ecPublicKey()
	default:
		return nil, fmt.Errorf("unsupported key type %q", k.Kty)
	}
}

func (k jwk) rsaPublicKey() (*rsa.PublicKey, error) {
	nb, err := b64.DecodeString(k.N)
	if err != nil {
		return nil, fmt.Errorf("RSA modulus: %w", err)
	}
	eb, err := b64.DecodeString(k.E)
	if err != nil {
		return nil, fmt.Errorf("RSA exponent: %w", err)
	}
	if len(nb) == 0 || len(eb) == 0 {
		return nil, errors.New("RSA key missing modulus or exponent")
	}
	e := new(big.Int).SetBytes(eb)
	if !e.IsInt64() || e.Int64() < 2 || e.Int64() > (1<<31-1) {
		return nil, fmt.Errorf("RSA exponent out of range")
	}
	return &rsa.PublicKey{
		N: new(big.Int).SetBytes(nb),
		E: int(e.Int64()),
	}, nil
}

func (k jwk) ecPublicKey() (*ecdsa.PublicKey, error) {
	curve, err := curveForName(k.Crv)
	if err != nil {
		return nil, err
	}
	xb, err := b64.DecodeString(k.X)
	if err != nil {
		return nil, fmt.Errorf("EC x: %w", err)
	}
	yb, err := b64.DecodeString(k.Y)
	if err != nil {
		return nil, fmt.Errorf("EC y: %w", err)
	}
	if len(xb) == 0 || len(yb) == 0 {
		return nil, errors.New("EC key missing coordinate")
	}
	return &ecdsa.PublicKey{
		Curve: curve,
		X:     new(big.Int).SetBytes(xb),
		Y:     new(big.Int).SetBytes(yb),
	}, nil
}

func curveForName(name string) (elliptic.Curve, error) {
	switch name {
	case "P-256":
		return elliptic.P256(), nil
	case "P-384":
		return elliptic.P384(), nil
	case "P-521":
		return elliptic.P521(), nil
	default:
		return nil, fmt.Errorf("unsupported EC curve %q", name)
	}
}

// b64 is the base64url encoding without padding, as used by JWK per RFC 7518.
var b64 = base64.RawURLEncoding
