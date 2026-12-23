package oidc

import (
	"crypto/rand"
	"encoding/base64"
	"sync"
	"time"

	"github.com/wh0isroot/oidc-lark/internal/constants"
)

// codeEntry holds everything we need to mint an id_token/access_token
// when the downstream client POSTs to /token with the code.
type codeEntry struct {
	ClientID    string
	RedirectURI string
	Nonce       string
	Scope       string
	Claims      idClaims
	ExpiresAt   time.Time
}

// codeStore is a one-time-use, in-memory authorization code store with TTL.
// A single process is sufficient for the passthrough bridge; scale to multiple
// replicas requires replacing this with Redis (SETEX + GETDEL).
type codeStore struct {
	mu   sync.Mutex
	data map[string]codeEntry
	stop chan struct{}
}

func newCodeStore() *codeStore {
	cs := &codeStore{
		data: make(map[string]codeEntry),
		stop: make(chan struct{}),
	}
	go cs.sweeper()
	return cs
}

// mint generates a fresh opaque code and stores the entry with AuthCodeTTL.
func (s *codeStore) mint(e codeEntry) string {
	code := randCode()
	e.ExpiresAt = time.Now().Add(constants.AuthCodeTTL)
	s.mu.Lock()
	s.data[code] = e
	s.mu.Unlock()
	return code
}

// consume looks up code and deletes it atomically. Returns (entry, true) on hit.
// Not-found or expired returns (_, false).
func (s *codeStore) consume(code string) (codeEntry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.data[code]
	if !ok {
		return codeEntry{}, false
	}
	delete(s.data, code)
	if time.Now().After(e.ExpiresAt) {
		return codeEntry{}, false
	}
	return e, true
}

func (s *codeStore) Close() { close(s.stop) }

func (s *codeStore) sweeper() {
	t := time.NewTicker(constants.CodeSweepInterval)
	defer t.Stop()
	for {
		select {
		case <-s.stop:
			return
		case now := <-t.C:
			s.mu.Lock()
			for k, v := range s.data {
				if now.After(v.ExpiresAt) {
					delete(s.data, k)
				}
			}
			s.mu.Unlock()
		}
	}
}

func randCode() string {
	var b [constants.AuthCodeBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failure at process level is unrecoverable
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b[:])
}
