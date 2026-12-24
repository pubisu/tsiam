package verify

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/pubisu/tsiam/internal/signing"
)

const (
	discoveryPath = "/.well-known/openid-configuration"
	// Largest document that's read
	maxDocumentBytes = 1 << 20
	// Time for a fetch of both documents
	fetchTimeout = 10 * time.Second
	// Age at which the keys held are fetched again
	refreshInterval = time.Hour
	// Least time between fetches for keys that aren't known, and after a fetch that failed
	retryInterval = time.Minute
)

type publicKey struct {
	id     string
	alg    string
	public crypto.PublicKey
}

// The keys a Verifier holds, and the state of its fetches. The zero value holds none.
type keySet struct {
	mu sync.Mutex
	// By kid
	keys map[string]publicKey
	// Why the other keys of the JWKS can't be used, by kid
	unusable map[string]error
	// When the keys held were fetched; zero before the first fetch that worked
	fetched time.Time
	// Why the last fetch failed; nil if it worked
	err error
	// When the last fetch ran that failed, or was for a key that wasn't known: the next one waits for retryInterval
	limited time.Time
	// Closed when the fetch in progress ends; nil without one
	fetching chan struct{}
}

// Returns the key with an ID. It fetches the keys first if that one isn't known, or if they're old.
func (v *Verifier) key(ctx context.Context, kid string) (publicKey, error) {
	h := &v.held
	now := v.now()
	h.mu.Lock()
	key, known := h.keys[kid]
	if known && within(h.fetched, now, refreshInterval) {
		h.mu.Unlock()
		return key, nil
	}
	if h.fetching == nil && !within(h.limited, now, retryInterval) {
		h.fetching = make(chan struct{})
		// Other callers wait for this fetch too, so it doesn't end with this caller's context
		go v.fetch(context.WithoutCancel(ctx), kid, now)
	}
	fetching := h.fetching
	// During an outage, only the first callers wait for tsiam: the next fetches run while the known keys are used
	if known && h.err != nil && within(h.limited, now, refreshInterval) {
		fetching = nil
	}
	h.mu.Unlock()
	if fetching != nil {
		select {
		case <-fetching:
		case <-ctx.Done():
			return publicKey{}, fmt.Errorf("%w: %w", ErrUnavailable, ctx.Err())
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	key, known = h.keys[kid]
	switch {
	case known:
		return key, nil
	case len(h.keys) == 0 && h.err != nil:
		return publicKey{}, fmt.Errorf("%w: %w", ErrUnavailable, h.err)
	case len(h.keys) == 0:
		return publicKey{}, fmt.Errorf("%w: the JWKS has no key that can be used", ErrUnavailable)
	case h.unusable[kid] != nil:
		return publicKey{}, invalid("its key can't be used: %w", h.unusable[kid])
	case h.err != nil:
		// It may be a new key of tsiam's, so the token isn't known to be bad
		return publicKey{}, fmt.Errorf("%w: the token's key isn't known, and the keys can't be fetched to look for it: %w", ErrUnavailable, h.err)
	default:
		return publicKey{}, invalid("its key isn't in tsiam's JWKS")
	}
}

// Reports whether less than d has passed since t. If the clock went back since, it can't tell, and says no.
func within(t time.Time, now time.Time, d time.Duration) bool {
	passed := now.Sub(t)
	return passed >= 0 && passed < d
}

// Fetches the keys, for a token that names kid, and replaces the ones held if that works
func (v *Verifier) fetch(ctx context.Context, kid string, now time.Time) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	keys, unusable, err := v.fetchKeys(ctx)
	h := &v.held
	h.mu.Lock()
	defer h.mu.Unlock()
	_, known := h.keys[kid]
	first := h.fetched.IsZero()
	h.err = err
	if err == nil {
		h.keys, h.unusable, h.fetched = keys, unusable, now
	}
	_, found := h.keys[kid]
	// The first fetch doesn't hold back the next one if it found the key: the keys may be rotated right after it
	if err != nil || !found || (!first && !known) {
		h.limited = now
	}
	close(h.fetching)
	h.fetching = nil
}

// Reads the discovery document and the JWKS. It returns the keys that can be used, and why the others can't, by kid.
func (v *Verifier) fetchKeys(ctx context.Context) (map[string]publicKey, map[string]error, error) {
	issuer, err := parseIssuer(v.Issuer)
	if err != nil {
		return nil, nil, err
	}
	var discovery struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	err = v.get(ctx, v.Issuer+discoveryPath, &discovery)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to fetch the discovery document: %w", err)
	}
	if discovery.Issuer != v.Issuer {
		return nil, nil, errors.New("the discovery document is for another issuer")
	}
	jwksURI, err := url.Parse(discovery.JWKSURI)
	if err != nil {
		return nil, nil, errors.New("the discovery document's jwks_uri isn't a valid URL")
	}
	if !sameOrigin(issuer, jwksURI) {
		return nil, nil, errors.New("the discovery document's jwks_uri isn't on the issuer's origin")
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	err = v.get(ctx, discovery.JWKSURI, &set)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to fetch the JWKS: %w", err)
	}
	if set.Keys == nil {
		return nil, nil, errors.New("the JWKS has no keys member")
	}
	keys, unusable := map[string]publicKey{}, map[string]error{}
	for _, raw := range set.Keys {
		key, err := parseKey(raw)
		if err != nil {
			unusable[key.id] = err
			continue
		}
		keys[key.id] = key
	}
	return keys, unusable, nil
}

// Decodes a key. A key that can't be used has an ID too, if it could be read.
func parseKey(raw json.RawMessage) (publicKey, error) {
	var jwk signing.JWK
	err := json.Unmarshal(raw, &jwk)
	key := publicKey{id: jwk.Kid, alg: jwk.Alg}
	switch {
	case err != nil:
		return key, fmt.Errorf("it isn't a valid JWK: %w", err)
	case jwk.Kid == "":
		return key, errors.New("it has no kid")
	case jwk.Use != "sig":
		return key, errors.New("its use isn't sig")
	}
	key.public, err = jwk.PublicKey()
	return key, err
}

func sameOrigin(a *url.URL, b *url.URL) bool {
	return a.Scheme == b.Scheme && strings.EqualFold(a.Hostname(), b.Hostname()) && port(a) == port(b)
}

func port(u *url.URL) string {
	switch {
	case u.Port() != "":
		return u.Port()
	case u.Scheme == "https":
		return "443"
	default:
		return "80"
	}
}

// Reads a JSON document
func (v *Verifier) get(ctx context.Context, target string, doc any) (err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return fmt.Errorf("failed to create the request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	client := *http.DefaultClient
	if v.HTTP != nil {
		client = *v.HTTP
	}
	// tsiam publishes the documents on the issuer's origin, which a redirect could leave
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		closeErr := resp.Body.Close()
		if closeErr != nil {
			err = errors.Join(err, fmt.Errorf("failed to close the response: %w", closeErr))
		}
	}()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the server answered %s", resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxDocumentBytes+1))
	if err != nil {
		return fmt.Errorf("failed to read the response: %w", err)
	}
	if len(data) > maxDocumentBytes {
		return fmt.Errorf("the response is over %d bytes", maxDocumentBytes)
	}
	err = json.Unmarshal(data, doc)
	if err != nil {
		return fmt.Errorf("the response isn't the JSON expected: %w", err)
	}
	return nil
}
