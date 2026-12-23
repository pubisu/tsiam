// Package publish writes the discovery document and JWKS to a gocloud.dev bucket, for a static host to serve at the issuer URL.
package publish

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"gocloud.dev/blob"
	_ "gocloud.dev/blob/azureblob"
	_ "gocloud.dev/blob/fileblob"
	_ "gocloud.dev/blob/gcsblob"
	_ "gocloud.dev/blob/memblob"
	_ "gocloud.dev/blob/s3blob"
	"gocloud.dev/gcerrors"

	"github.com/pubisu/tsiam/internal/oidc"
)

// MaxRetainedKeys is how many previously published keys the JWKS keeps.
const MaxRetainedKeys = 10

// Cache lifetimes: short for the JWKS, so relying parties see new keys soon after a restart
const (
	jwksCacheControl      = "public, max-age=60"
	discoveryCacheControl = "public, max-age=300"
)

// Members that only private or symmetric keys have; a published key with any of them is never republished
var privateMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"}

// Publisher writes the documents to a bucket.
type Publisher struct {
	bucket *blob.Bucket
	prefix string
	now    func() time.Time
}

// Open opens the bucket. Objects are named prefix + ".well-known/...".
func Open(ctx context.Context, bucketURL string, prefix string) (*Publisher, error) {
	u, err := url.Parse(bucketURL)
	if err != nil {
		return nil, fmt.Errorf("invalid publish bucket URL: %w", err)
	}
	if u.Scheme == "file" {
		err = prepareFileBucket(u)
		if err != nil {
			return nil, err
		}
	}
	bucket, err := blob.OpenBucket(ctx, u.String())
	if err != nil {
		return nil, fmt.Errorf("failed to open publish bucket: %w", err)
	}
	return &Publisher{bucket: bucket, prefix: prefix, now: time.Now}, nil
}

func prepareFileBucket(u *url.URL) error {
	// The files are public, so the directory is readable by everyone
	dir := u.Path
	// As fileblob does: file://./dir is relative to the working directory
	if u.Host == "." || runtime.GOOS == "windows" {
		dir = strings.TrimPrefix(dir, "/")
	}
	if dir != "" {
		err := os.MkdirAll(filepath.FromSlash(dir), 0o755) //nolint:gosec // Public files
		if err != nil {
			return fmt.Errorf("failed to create the publish directory: %w", err)
		}
	}
	q := u.Query()
	// The sidecar metadata files would be served too
	if !q.Has("metadata") {
		q.Set("metadata", "skip")
	}
	// fileblob renames a temporary file to the object's name, which fails if os.TempDir is on another filesystem, as it is with a Docker volume
	if !q.Has("no_tmp_dir") {
		q.Set("no_tmp_dir", "true")
	}
	u.RawQuery = q.Encode()
	return nil
}

// Close closes the bucket.
func (p *Publisher) Close() error {
	return p.bucket.Close()
}

// DiscoveryObject returns the name of the discovery document's object.
func (p *Publisher) DiscoveryObject() string {
	return p.prefix + strings.TrimPrefix(oidc.DiscoveryPath, "/")
}

// JWKSObject returns the name of the JWKS object.
func (p *Publisher) JWKSObject() string {
	return p.prefix + strings.TrimPrefix(oidc.JWKSPath, "/")
}

// Retain says which earlier keys stay in the JWKS, so that tokens signed before a restart still verify.
type Retain struct {
	// How long a key stays after the first Publish without it; the JWKS records when that ends, so publishing again doesn't extend it
	For time.Duration
	// IDs of keys to remove at once
	Revoked []string
}

// Result describes what Publish wrote.
type Result struct {
	// Earlier keys kept in the JWKS
	Retained int
	// When the first of them expires, and Publish has to run again to remove it; zero if there are none
	NextExpiry time.Time
	// Earlier keys removed because their time is over
	Expired int
	// Earlier keys removed because they're revoked
	Revoked int
	// Earlier keys left out: over MaxRetainedKeys, or without a kid, with private members, or not a JSON object
	Dropped int
	// The published JWKS wasn't a valid key set, so it was replaced
	ReplacedInvalid bool
}

// Publish writes the JWKS, then the discovery document.
// The JWKS also keeps public keys already published that aren't in docs, as retain says, up to MaxRetainedKeys.
func (p *Publisher) Publish(ctx context.Context, docs oidc.Documents, retain Retain) (Result, error) {
	jwks, res, err := p.withPrevious(ctx, docs.JWKS, retain)
	if err != nil {
		return Result{}, err
	}
	err = p.write(ctx, p.JWKSObject(), jwks, jwksCacheControl)
	if err != nil {
		return Result{}, err
	}
	err = p.write(ctx, p.DiscoveryObject(), docs.Discovery, discoveryCacheControl)
	if err != nil {
		return Result{}, err
	}
	return res, nil
}

type keySet struct {
	Keys []json.RawMessage `json:"keys"`
}

// Appends the previously published keys to the new JWKS
func (p *Publisher) withPrevious(ctx context.Context, current []byte, retain Retain) ([]byte, Result, error) {
	var set keySet
	err := json.Unmarshal(current, &set)
	if err != nil {
		return nil, Result{}, fmt.Errorf("invalid JWKS: %w", err)
	}
	seen := map[string]bool{}
	for _, k := range set.Keys {
		info, err := parseKey(k)
		if err != nil {
			return nil, Result{}, fmt.Errorf("invalid key in the JWKS: %w", err)
		}
		seen[info.Kid] = true
	}
	old, err := p.bucket.ReadAll(ctx, p.JWKSObject())
	switch {
	case gcerrors.Code(err) == gcerrors.NotFound:
		return current, Result{}, nil
	case err != nil:
		return nil, Result{}, fmt.Errorf("failed to read the published JWKS: %w", err)
	}
	var previous keySet
	err = json.Unmarshal(old, &previous)
	if err != nil {
		return current, Result{ReplacedInvalid: true}, nil //nolint:nilerr // An unreadable JWKS is replaced, and ReplacedInvalid reports it
	}
	var res Result
	now := p.now()
	for _, k := range previous.Keys {
		info, err := parseKey(k)
		switch {
		case err != nil || info.Kid == "" || hasPrivateMembers(k):
			res.Dropped++
			continue
		case seen[info.Kid]:
			// Still current
			continue
		case slices.Contains(retain.Revoked, info.Kid):
			res.Revoked++
			continue
		}
		if info.Exp == 0 {
			info.Exp = now.Add(retain.For).Unix()
			k, err = withExpiry(k, info.Exp)
			if err != nil {
				return nil, Result{}, err
			}
		}
		expiry := time.Unix(info.Exp, 0)
		switch {
		case !now.Before(expiry):
			res.Expired++
			continue
		case res.Retained == MaxRetainedKeys:
			res.Dropped++
			continue
		}
		seen[info.Kid] = true
		set.Keys = append(set.Keys, k)
		res.Retained++
		if res.NextExpiry.IsZero() || expiry.Before(res.NextExpiry) {
			res.NextExpiry = expiry
		}
	}
	merged, err := json.Marshal(set)
	if err != nil {
		return nil, Result{}, fmt.Errorf("failed to encode JWKS: %w", err)
	}
	return merged, res, nil
}

func (p *Publisher) write(ctx context.Context, key string, data []byte, cacheControl string) error {
	err := p.bucket.WriteAll(ctx, key, data, &blob.WriterOptions{
		ContentType:  "application/json",
		CacheControl: cacheControl,
	})
	if err != nil {
		return fmt.Errorf("failed to write %s: %w", key, err)
	}
	return nil
}

type keyInfo struct {
	Kid string `json:"kid"`
	// When an earlier key leaves the JWKS, in Unix seconds; 0 while it's current. OpenID Federation registers this JWK member.
	Exp int64 `json:"exp"`
}

func parseKey(raw json.RawMessage) (keyInfo, error) {
	var k keyInfo
	err := json.Unmarshal(raw, &k)
	if err != nil {
		return keyInfo{}, fmt.Errorf("key isn't a JSON object with a string kid: %w", err)
	}
	return k, nil
}

func withExpiry(raw json.RawMessage, exp int64) (json.RawMessage, error) {
	var members map[string]json.RawMessage
	err := json.Unmarshal(raw, &members)
	if err != nil {
		return nil, fmt.Errorf("key isn't a JSON object: %w", err)
	}
	members["exp"] = strconv.AppendInt(nil, exp, 10)
	out, err := json.Marshal(members)
	if err != nil {
		return nil, fmt.Errorf("failed to encode key: %w", err)
	}
	return out, nil
}

// A key that can't be decoded counts as private, so it's never republished
func hasPrivateMembers(raw json.RawMessage) bool {
	var members map[string]json.RawMessage
	err := json.Unmarshal(raw, &members)
	if err != nil {
		return true
	}
	for _, m := range privateMembers {
		if _, ok := members[m]; ok {
			return true
		}
	}
	return false
}
