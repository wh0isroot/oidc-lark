// Package keys manages the RSA signing key for id_token / access_token JWTs
// and exposes the corresponding JWKS document.
//
// The key is generated on first run (KeyBits) and persisted to disk (KeyFileMode).
// Restarts reuse the same key so previously-issued tokens remain verifiable.
package keys

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"

	"github.com/wh0isroot/oidc-lark/internal/constants"
)

// Manager owns the RSA private key and exposes signing + JWKS.
type Manager struct {
	Private *rsa.PrivateKey
	KeyID   string
}

// Load returns a Manager, generating and persisting a new key if path is missing.
func Load(path string) (*Manager, error) {
	if path == "" {
		path = constants.DefaultKeyPath
	}

	if data, err := os.ReadFile(path); err == nil {
		key, err := parsePEM(data)
		if err != nil {
			return nil, fmt.Errorf("keys: parse %s: %w", path, err)
		}
		slog.Info("keys: loaded existing", "path", path)
		return &Manager{Private: key, KeyID: constants.JWTKeyID}, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("keys: stat %s: %w", path, err)
	}

	// First run: generate and persist.
	slog.Info("keys: generating new RSA key", "bits", constants.KeyBits, "path", path)
	key, err := rsa.GenerateKey(rand.Reader, constants.KeyBits)
	if err != nil {
		return nil, fmt.Errorf("keys: generate: %w", err)
	}
	if err := writePEM(path, key); err != nil {
		return nil, err
	}
	return &Manager{Private: key, KeyID: constants.JWTKeyID}, nil
}

func parsePEM(data []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	// Support PKCS#1 and PKCS#8.
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	rsaKey, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("not an RSA key")
	}
	return rsaKey, nil
}

func writePEM(path string, key *rsa.PrivateKey) error {
	if err := os.MkdirAll(filepath.Dir(path), constants.KeyDirMode); err != nil {
		return fmt.Errorf("keys: mkdir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, constants.KeyFileMode)
	if err != nil {
		return fmt.Errorf("keys: create: %w", err)
	}
	defer f.Close()
	return pem.Encode(f, &pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
}

// JWK is a single-entry JWKS. Only the fields required by RFC 7517 §9.3 for RSA sig keys.
type JWK struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// JWKS is the discovery document at /jwks.json.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// JWKS builds the JWKS document from the manager's public key.
func (m *Manager) JWKS() JWKS {
	pub := m.Private.PublicKey
	e := big.NewInt(int64(pub.E)).Bytes()
	return JWKS{Keys: []JWK{{
		Kty: "RSA",
		Use: "sig",
		Alg: constants.JWTAlgorithm,
		Kid: m.KeyID,
		N:   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(e),
	}}}
}
