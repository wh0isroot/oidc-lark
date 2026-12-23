package oidc

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/wh0isroot/oidc-lark/internal/constants"
)

// stateClaims is what we round-trip through Feishu's `state` parameter.
// It is JSON-serialized then HMAC-signed and base64url-encoded.
// This lets us stay stateless: the server does not need Redis or a session table.
type stateClaims struct {
	ClientID    string `json:"cid"`
	RedirectURI string `json:"ru"`
	Downstream  string `json:"ds"` // downstream client's state param (opaque)
	Nonce       string `json:"n,omitempty"`
	Scope       string `json:"sc,omitempty"`
	Exp         int64  `json:"exp"`

	// ResponseType and ResponseMode are decided and validated at /authorize;
	// the callback replays them instead of re-deriving them from config, so a
	// config edit mid-login can never turn a code login into a token grant.
	// Empty ResponseType means constants.ResponseTypeCode, which keeps state
	// tokens minted by an older build decodable after a rolling upgrade.
	ResponseType string `json:"rt,omitempty"`
	ResponseMode string `json:"rm,omitempty"`
}

// stateCodec signs/verifies state payloads.
type stateCodec struct {
	key []byte
}

func newStateCodec(secret string) *stateCodec {
	return &stateCodec{key: []byte(secret)}
}

// encode returns a URL-safe token holding claims + signature.
// Format: base64url(payload) + "." + base64url(hmac_sha256(payload))
func (s *stateCodec) encode(c stateClaims) (string, error) {
	if c.Exp == 0 {
		c.Exp = time.Now().Add(constants.StateTTL).Unix()
	}
	payload, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	sig := s.sign(payload)
	return base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// decode verifies signature and expiry, returning the parsed claims.
func (s *stateCodec) decode(token string) (*stateClaims, error) {
	var pB64, sigB64 string
	for i := 0; i < len(token); i++ {
		if token[i] == '.' {
			pB64, sigB64 = token[:i], token[i+1:]
			break
		}
	}
	if pB64 == "" || sigB64 == "" {
		return nil, errors.New("state: malformed")
	}
	payload, err := base64.RawURLEncoding.DecodeString(pB64)
	if err != nil {
		return nil, fmt.Errorf("state: decode payload: %w", err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return nil, fmt.Errorf("state: decode sig: %w", err)
	}
	if !hmac.Equal(sig, s.sign(payload)) {
		return nil, errors.New("state: bad signature")
	}
	var c stateClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, fmt.Errorf("state: unmarshal: %w", err)
	}
	if time.Now().Unix() >= c.Exp {
		return nil, errors.New("state: expired")
	}
	return &c, nil
}

func (s *stateCodec) sign(payload []byte) []byte {
	m := hmac.New(sha256.New, s.key)
	m.Write(payload)
	return m.Sum(nil)
}
