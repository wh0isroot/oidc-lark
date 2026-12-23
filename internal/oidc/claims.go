package oidc

import (
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/wh0isroot/oidc-lark/internal/feishu"
)

// idClaims is the payload of both id_token and access_token JWTs.
//
// All standard JWT/OIDC claims are declared as explicit fields (NOT embedded
// from jwt.RegisteredClaims) for two reasons documented once here so no one
// re-introduces either regression:
//
//  1. If we embed jwt.RegisteredClaims with `json:"-"`, encoding/json silently
//     drops the whole embedded struct, so tokens ship with NO iss/aud/exp/iat.
//     If we embed without `json:"-"`, jwt.ClaimStrings marshals a single-value
//     audience as a bare JSON string (RFC 7519 §4.1.3 allows it), which goth
//     (Gitea's OIDC client) cannot decode into its []string audience field —
//     it reports "audience in token does not match client key".
//
//  2. Explicit []string for Aud always serializes as a JSON array of length 1,
//     which is what every real-world OIDC client expects.
//
// idClaims implements jwt.Claims so both signing and validation (WithIssuer,
// WithAudience) work.
type idClaims struct {
	Iss   string   `json:"iss"`
	Sub   string   `json:"sub"`
	Aud   []string `json:"aud"`
	Iat   int64    `json:"iat"`
	Exp   int64    `json:"exp"`
	Nbf   int64    `json:"nbf,omitempty"`
	Nonce string   `json:"nonce,omitempty"`

	Name              string `json:"name,omitempty"`
	PreferredUsername string `json:"preferred_username,omitempty"`
	Email             string `json:"email,omitempty"`
	EmailVerified     bool   `json:"email_verified,omitempty"`
	Picture           string `json:"picture,omitempty"`
	PhoneNumber       string `json:"phone_number,omitempty"`
}

func (c *idClaims) GetExpirationTime() (*jwt.NumericDate, error) {
	if c.Exp == 0 {
		return nil, nil
	}
	return jwt.NewNumericDate(time.Unix(c.Exp, 0)), nil
}

func (c *idClaims) GetIssuedAt() (*jwt.NumericDate, error) {
	if c.Iat == 0 {
		return nil, nil
	}
	return jwt.NewNumericDate(time.Unix(c.Iat, 0)), nil
}

func (c *idClaims) GetNotBefore() (*jwt.NumericDate, error) {
	if c.Nbf == 0 {
		return nil, nil
	}
	return jwt.NewNumericDate(time.Unix(c.Nbf, 0)), nil
}

func (c *idClaims) GetIssuer() (string, error)  { return c.Iss, nil }
func (c *idClaims) GetSubject() (string, error) { return c.Sub, nil }
func (c *idClaims) GetAudience() (jwt.ClaimStrings, error) {
	return jwt.ClaimStrings(c.Aud), nil
}

// fromFeishu builds idClaims (with only the user-facing fields filled) from a
// Feishu user_info payload. signJWT fills the standard claims later per-token.
// See docs/feishu-mapping.md.
func fromFeishu(u *feishu.UserInfo) idClaims {
	c := idClaims{
		Sub:         u.UnionID,
		Name:        u.Name,
		Picture:     u.AvatarURL,
		PhoneNumber: u.Mobile,
	}
	if u.EnterpriseEmail != "" {
		c.Email = u.EnterpriseEmail
		c.EmailVerified = true
	} else if u.Email != "" {
		c.Email = u.Email
		c.EmailVerified = false
	}
	c.PreferredUsername = derivePreferredUsername(c.Email, u.EnName, u.Name)
	return c
}

// derivePreferredUsername returns an ASCII-safe login name for downstream
// clients that constrain their username charset (Gitea allows only
// [a-zA-Z0-9_.-]). Priority:
//  1. email local-part — enterprise emails at this tenant are ASCII by
//     construction (test.user@example.test → "test.user") and directly usable.
//  2. Feishu en_name if entirely ASCII — some employees leave en_name empty
//     or set it as a mixed CJK/ASCII string ("测试用户-Test") which Gitea rejects.
//  3. Sanitized Feishu name — final fallback that strips non-conforming runes.
//     Rare (only fires when both email and en_name are missing/unusable).
//
// An empty return is not returned unless the input has zero valid runes.
func derivePreferredUsername(email, enName, name string) string {
	if local, ok := emailLocalPart(email); ok {
		if s := sanitizeUsername(local); s != "" {
			return s
		}
	}
	if isASCIIName(enName) {
		if s := sanitizeUsername(enName); s != "" {
			return s
		}
	}
	return sanitizeUsername(name)
}

func emailLocalPart(email string) (string, bool) {
	at := strings.IndexByte(email, '@')
	if at <= 0 {
		return "", false
	}
	return email[:at], true
}

// isASCIIName reports whether s contains only characters Gitea accepts in a
// username plus intra-name spaces (rejected here). Used to skip en_name that
// mixes CJK with ASCII.
func isASCIIName(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r > 0x7F {
			return false
		}
	}
	return true
}

// sanitizeUsername keeps [a-zA-Z0-9_.-] and trims disallowed leading/trailing
// punctuation so the result is a valid Gitea login name. Consecutive dots are
// left as-is (Gitea rejects them, but sanitize would otherwise silently munge
// an intentional value — surface the error instead of hiding it).
func sanitizeUsername(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z',
			r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9',
			r == '.', r == '-', r == '_':
			b.WriteRune(r)
		}
	}
	out := b.String()
	out = strings.TrimLeft(out, ".-_")
	out = strings.TrimRight(out, ".-_")
	return out
}
