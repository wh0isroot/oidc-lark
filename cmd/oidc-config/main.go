// Command oidc-config edits a feishu-oidc config document in place.
//
// It exists so a production client can be registered without regenerating the
// document: the RSA path, state HMAC, Feishu credentials and every previously
// issued client secret are carried over from the input byte-for-byte, and the
// result is rejected unless internal/config accepts it as loadable.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/wh0isroot/oidc-lark/internal/config"
)

const (
	clientsField = "clients"
	yamlIndent   = 2
)

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error {
	if v == "" {
		return errors.New("must not be empty")
	}
	*s = append(*s, v)
	return nil
}

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "oidc-config: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout io.Writer) error {
	if len(args) == 0 || args[0] != "upsert-client" {
		return errors.New("usage: oidc-config upsert-client -id <client-id> [flags]")
	}

	fs := flag.NewFlagSet("upsert-client", flag.ContinueOnError)
	clientsJSON := fs.Bool("clients-json", false, "edit the Worker CLIENTS JSON array")
	in := fs.String("in", "-", "config.yaml to read, or - for stdin")
	out := fs.String("out", "-", "where to write the result, or - for stdout")
	id := fs.String("id", "", "client_id to create or replace")
	name := fs.String("name", "", "human-readable client name")
	secretFile := fs.String("secret-file", "", "file holding the client secret; omit for a public client")
	responseMode := fs.String("response-mode", "", "response_mode, e.g. form_post")
	responseTypes := fs.String("response-types", "", "comma-separated response_types, e.g. id_token")
	var redirectURIs stringList
	fs.Var(&redirectURIs, "redirect-uri", "registered redirect URI, repeatable")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *id == "" {
		return errors.New("-id is required")
	}
	if len(redirectURIs) == 0 {
		return errors.New("at least one -redirect-uri is required")
	}

	client := config.Client{
		ID:           *id,
		Name:         *name,
		RedirectURIs: redirectURIs,
		ResponseMode: *responseMode,
	}
	if *responseTypes != "" {
		client.ResponseTypes = strings.Split(*responseTypes, ",")
	}
	if *secretFile != "" {
		secret, err := os.ReadFile(*secretFile)
		if err != nil {
			return fmt.Errorf("read -secret-file: %w", err)
		}
		client.Secret = strings.TrimSpace(string(secret))
	}

	raw, err := read(*in, stdin)
	if err != nil {
		return err
	}
	var result []byte
	if *clientsJSON {
		result, err = upsertWorkerClient(raw, client)
	} else {
		result, err = upsertClient(raw, client)
	}
	if err != nil {
		return err
	}
	return write(*out, result, stdout)
}

func read(path string, stdin io.Reader) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(stdin)
	}
	return os.ReadFile(path)
}

func write(path string, data []byte, stdout io.Writer) error {
	if path == "-" {
		_, err := stdout.Write(data)
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

// upsertClient replaces the clients entry whose id matches, or appends one, and
// returns the re-serialised document. Editing the parsed YAML tree rather than
// a decoded Config is what keeps unmodelled fields, comments and key order of
// the live production document intact.
func upsertClient(raw []byte, client config.Client) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse input config: %w", err)
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("input config is not a YAML mapping")
	}
	root := doc.Content[0]

	clients, err := clientsSequence(root)
	if err != nil {
		return nil, err
	}
	entry, err := clientNode(client)
	if err != nil {
		return nil, err
	}
	replaced := false
	for i, existing := range clients.Content {
		if nodeClientID(existing) != client.ID {
			continue
		}
		clients.Content[i] = entry
		replaced = true
		break
	}
	if !replaced {
		clients.Content = append(clients.Content, entry)
	}

	result, err := marshalDoc(&doc)
	if err != nil {
		return nil, err
	}
	if _, err := config.Parse(result); err != nil {
		return nil, fmt.Errorf("result would not load: %w", err)
	}
	return result, nil
}

func marshalDoc(doc *yaml.Node) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(yamlIndent)
	if err := enc.Encode(doc); err != nil {
		return nil, fmt.Errorf("serialise config: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("serialise config: %w", err)
	}
	return buf.Bytes(), nil
}

func clientsSequence(root *yaml.Node) (*yaml.Node, error) {
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != clientsField {
			continue
		}
		value := root.Content[i+1]
		if value.Kind != yaml.SequenceNode {
			return nil, fmt.Errorf("%s must be a YAML sequence", clientsField)
		}
		return value, nil
	}
	return nil, fmt.Errorf("input config has no %s section", clientsField)
}

func nodeClientID(entry *yaml.Node) string {
	if entry.Kind != yaml.MappingNode {
		return ""
	}
	for i := 0; i+1 < len(entry.Content); i += 2 {
		if entry.Content[i].Value == "id" {
			return entry.Content[i+1].Value
		}
	}
	return ""
}

func clientNode(client config.Client) (*yaml.Node, error) {
	encoded, err := yaml.Marshal(client)
	if err != nil {
		return nil, fmt.Errorf("encode client: %w", err)
	}
	var wrapper yaml.Node
	if err := yaml.Unmarshal(encoded, &wrapper); err != nil {
		return nil, fmt.Errorf("decode client: %w", err)
	}
	return pruneEmpty(wrapper.Content[0]), nil
}

// pruneEmpty drops the zero-valued keys yaml.Marshal always emits for a struct.
// config rejects a secret on a public client and a response_mode on a
// code-only client, so an empty string written out as `secret: ""` would turn
// a valid registration into a config the server refuses to load.
func pruneEmpty(entry *yaml.Node) *yaml.Node {
	kept := make([]*yaml.Node, 0, len(entry.Content))
	for i := 0; i+1 < len(entry.Content); i += 2 {
		value := entry.Content[i+1]
		if value.Kind == yaml.ScalarNode && value.Value == "" {
			continue
		}
		if value.Kind == yaml.SequenceNode && len(value.Content) == 0 {
			continue
		}
		kept = append(kept, entry.Content[i], value)
	}
	entry.Content = kept
	return entry
}

// upsertWorkerClient rejects unknown fields rather than dropping private
// configuration from an input document it doesn't understand.
func upsertWorkerClient(raw []byte, client config.Client) ([]byte, error) {
	var clients []config.Client
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&clients); err != nil || clients == nil || dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("invalid Worker client array")
	}
	found := false
	for i := range clients {
		if clients[i].ID == client.ID {
			clients[i] = client
			found = true
		}
	}
	if !found {
		clients = append(clients, client)
	}
	if err := config.ValidateClients(clients); err != nil {
		return nil, err
	}
	result, err := json.MarshalIndent(clients, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(result, '\n'), nil
}
