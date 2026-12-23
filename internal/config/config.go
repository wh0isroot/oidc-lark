// Package config loads and validates the service YAML configuration.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/wh0isroot/oidc-lark/internal/constants"
)

// Config is the top-level YAML shape. See configs/config.example.yaml.
type Config struct {
	Server  ServerConfig `yaml:"server"`
	Feishu  FeishuConfig `yaml:"feishu"`
	Keys    KeysConfig   `yaml:"keys"`
	State   StateConfig  `yaml:"state"`
	Clients []Client     `yaml:"clients"`
}

type ServerConfig struct {
	// Addr is the HTTP listen address, e.g. ":8080".
	Addr string `yaml:"addr"`
	// Issuer is the external issuer URL for this service, e.g. "https://oidc.example.com".
	// It MUST match what downstream clients configure and MUST NOT have a trailing slash.
	Issuer string `yaml:"issuer"`
}

type FeishuConfig struct {
	AppID     string `yaml:"app_id"`
	AppSecret string `yaml:"app_secret"`
	// RedirectURI is the URL Feishu redirects to after authorize. This is the
	// service's own /feishu/callback URL. Feishu app console must have this in
	// its "Redirect URL" whitelist.
	RedirectURI string `yaml:"redirect_uri"`
}

type KeysConfig struct {
	// Path is the on-disk RSA private key location. Auto-generated on first run.
	Path string `yaml:"path"`
}

type StateConfig struct {
	// HMACSecret is used to sign the state parameter passed to Feishu.
	// Must be at least 32 bytes when hex/base64-decoded.
	HMACSecret string `yaml:"hmac_secret"`
}

// Client is a statically-registered downstream OIDC client
// (typically Headscale, Gitea, or another internal service).
//
// ResponseTypes is the opt-in switch for the implicit flow. An empty value
// means constants.ResponseTypeCode only, so every client written before
// implicit existed keeps its exact previous behaviour.
//
// Secret is required exactly when the client can use the code flow, because
// only /token authenticates a client. A pure implicit client never reaches
// /token, so carrying a secret there would be an unusable credential.
type Client struct {
	ID            string   `yaml:"id" json:"id,omitempty"`
	Secret        string   `yaml:"secret" json:"secret,omitempty"`
	RedirectURIs  []string `yaml:"redirect_uris" json:"redirect_uris,omitempty"`
	Name          string   `yaml:"name" json:"name,omitempty"`
	ResponseTypes []string `yaml:"response_types" json:"response_types,omitempty"`
	ResponseMode  string   `yaml:"response_mode" json:"response_mode,omitempty"`
}

// Load reads and validates a YAML config file.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	return Parse(raw)
}

// Parse decodes and validates a config document that is already in memory.
// Deployment tooling uses it to prove a rewritten config would start the
// server before that config is handed to the cluster.
func Parse(raw []byte) (*Config, error) {
	var cfg Config
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) validate() error {
	if c.Server.Addr == "" {
		return errors.New("server.addr is required")
	}
	if c.Server.Issuer == "" {
		return errors.New("server.issuer is required")
	}
	if strings.HasSuffix(c.Server.Issuer, "/") {
		return errors.New("server.issuer must not have a trailing slash")
	}
	if _, err := url.Parse(c.Server.Issuer); err != nil {
		return fmt.Errorf("server.issuer: %w", err)
	}
	if c.Feishu.AppID == "" || c.Feishu.AppSecret == "" {
		return errors.New("feishu.app_id and feishu.app_secret are required")
	}
	if c.Feishu.RedirectURI == "" {
		return errors.New("feishu.redirect_uri is required (this is the /feishu/callback URL registered in Feishu console)")
	}
	if _, err := url.Parse(c.Feishu.RedirectURI); err != nil {
		return fmt.Errorf("feishu.redirect_uri: %w", err)
	}
	if c.State.HMACSecret == "" {
		return errors.New("state.hmac_secret is required (32+ random bytes hex-encoded)")
	}
	if len(c.State.HMACSecret) < 32 {
		return errors.New("state.hmac_secret must be at least 32 characters")
	}
	return ValidateClients(c.Clients)
}

// ValidateClients checks static registrations for both the Go server and Worker tool.
func ValidateClients(clients []Client) error {
	if len(clients) == 0 {
		return errors.New("at least one entry in clients is required (add Headscale/Gitea)")
	}
	seen := make(map[string]struct{}, len(clients))
	for i, cli := range clients {
		if cli.ID == "" {
			return fmt.Errorf("clients[%d].id is required", i)
		}
		if _, dup := seen[cli.ID]; dup {
			return fmt.Errorf("clients[%d].id %q is duplicated", i, cli.ID)
		}
		seen[cli.ID] = struct{}{}
		if len(cli.RedirectURIs) == 0 {
			return fmt.Errorf("clients[%d].redirect_uris must not be empty", i)
		}
		for j, ru := range cli.RedirectURIs {
			if _, err := url.Parse(ru); err != nil {
				return fmt.Errorf("clients[%d].redirect_uris[%d] %q: %w", i, j, ru, err)
			}
		}
		if err := validateClientFlows(i, cli); err != nil {
			return err
		}
	}
	return nil
}

func validateClientFlows(i int, cli Client) error {
	for j, rt := range cli.ResponseTypes {
		if rt != constants.ResponseTypeCode && rt != constants.ResponseTypeIDToken {
			return fmt.Errorf("clients[%d].response_types[%d] %q: must be %q or %q",
				i, j, rt, constants.ResponseTypeCode, constants.ResponseTypeIDToken)
		}
	}
	usesCode := cli.AllowsResponseType(constants.ResponseTypeCode)
	usesIDToken := cli.AllowsResponseType(constants.ResponseTypeIDToken)

	switch {
	case usesCode && cli.Secret == "":
		return fmt.Errorf("clients[%d].secret is required for response_type=%s",
			i, constants.ResponseTypeCode)
	case !usesCode && cli.Secret != "":
		return fmt.Errorf("clients[%d].secret must be empty: without response_type=%s the client never authenticates at the token endpoint",
			i, constants.ResponseTypeCode)
	}

	if !usesIDToken {
		if cli.ResponseMode != "" {
			return fmt.Errorf("clients[%d].response_mode is only meaningful with response_type=%s",
				i, constants.ResponseTypeIDToken)
		}
		return nil
	}
	if cli.ResponseMode != constants.ResponseModeFormPost {
		return fmt.Errorf("clients[%d].response_mode must be %q when response_type=%s is enabled (got %q)",
			i, constants.ResponseModeFormPost, constants.ResponseTypeIDToken, cli.ResponseMode)
	}
	return nil
}

// AllowsResponseType reports whether cli may use rt. An empty ResponseTypes
// list means constants.ResponseTypeCode only, which is what every client
// registered before the implicit flow existed relies on.
func (c Client) AllowsResponseType(rt string) bool {
	if len(c.ResponseTypes) == 0 {
		return rt == constants.ResponseTypeCode
	}
	for _, allowed := range c.ResponseTypes {
		if allowed == rt {
			return true
		}
	}
	return false
}

// FindClient returns the Client matching id, or nil.
func (c *Config) FindClient(id string) *Client {
	for i := range c.Clients {
		if c.Clients[i].ID == id {
			return &c.Clients[i]
		}
	}
	return nil
}

// ClientAllowsRedirect reports whether cli permits the given redirect URI (exact match).
func ClientAllowsRedirect(cli *Client, redirectURI string) bool {
	if cli == nil {
		return false
	}
	for _, ru := range cli.RedirectURIs {
		if ru == redirectURI {
			return true
		}
	}
	return false
}
