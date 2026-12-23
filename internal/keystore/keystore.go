// Package keystore keeps the token signing keys in a gocloud.dev blob bucket, one object per algorithm, optionally encrypted by a gocloud.dev secrets keeper.
//
// Supported bucket schemes: file, mem, s3, gs, azblob. Keeper schemes: hpke, and awskms and gcpkms for keys in AWS KMS and Google Cloud KMS.
package keystore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"gocloud.dev/blob"
	_ "gocloud.dev/blob/azureblob"
	_ "gocloud.dev/blob/fileblob"
	_ "gocloud.dev/blob/gcsblob"
	_ "gocloud.dev/blob/memblob"
	_ "gocloud.dev/blob/s3blob"
	"gocloud.dev/gcerrors"
	"gocloud.dev/secrets"
	_ "gocloud.dev/secrets/awskms"
	_ "gocloud.dev/secrets/gcpkms"

	"github.com/pubisu/tsiam/internal/hpkekeeper"
	"github.com/pubisu/tsiam/internal/signing"
)

var (
	// ErrNotFound means the bucket has no signing key for the algorithm.
	ErrNotFound = errors.New("signing key not found")
	// ErrExists means the bucket already has a signing key for the algorithm.
	ErrExists = errors.New("signing key already exists")
)

// Options configures Open.
type Options struct {
	// gocloud.dev bucket URL
	BucketURL string
	// Prepended to the object names
	Prefix string
	// gocloud.dev keeper URL; empty to store the keys unencrypted
	KeeperURL string
}

// Store reads and writes the signing keys.
type Store struct {
	bucket *blob.Bucket
	keeper *secrets.Keeper
	// Names the keeper's key, so errors can leave it out
	keeperURL *url.URL
	prefix    string

	// Called between a failed Load and Save in LoadOrCreate, for tests
	beforeSave func()
}

// Open opens the bucket and the keeper.
// For file:// buckets, it creates the directory with mode 0700 if it doesn't exist, doesn't write metadata files unless the URL sets "metadata", and writes temporary files in that directory unless the URL sets "no_tmp_dir".
func Open(ctx context.Context, opts Options) (*Store, error) {
	u, err := url.Parse(opts.BucketURL)
	if err != nil {
		return nil, fmt.Errorf("invalid bucket URL: %w", err)
	}
	if u.Scheme == "file" {
		err = prepareFileBucket(u)
		if err != nil {
			return nil, err
		}
	}
	bucket, err := blob.OpenBucket(ctx, u.String())
	if err != nil {
		return nil, fmt.Errorf("failed to open bucket: %w", err)
	}
	s := &Store{bucket: bucket, prefix: opts.Prefix}
	if opts.KeeperURL != "" {
		err = s.openKeeper(ctx, opts.KeeperURL)
		if err != nil {
			closeErr := bucket.Close()
			if closeErr != nil {
				err = errors.Join(err, fmt.Errorf("failed to close bucket: %w", closeErr))
			}
			return nil, err
		}
	}
	return s, nil
}

func (s *Store) openKeeper(ctx context.Context, keeperURL string) error {
	var err error
	s.keeperURL, err = url.Parse(keeperURL)
	if err != nil {
		// The parse error quotes the URL
		return errors.New("failed to open keeper: invalid URL")
	}
	s.keeper, err = secrets.OpenKeeper(ctx, keeperURL)
	if err != nil {
		return fmt.Errorf("failed to open keeper: %w", s.withoutKey(err))
	}
	return nil
}

// Leaves the key's URL and name out of the message of an error from the keeper: the KMS drivers and services quote them.
// The hpke driver's errors only name the file or the environment variable.
func (s *Store) withoutKey(err error) error {
	if s.keeperURL.Scheme == hpkekeeper.Scheme {
		return err
	}
	msg := err.Error()
	for _, secret := range []string{s.keeperURL.String(), strings.Trim(s.keeperURL.Host+s.keeperURL.Path, "/")} {
		if secret != "" {
			msg = strings.ReplaceAll(msg, secret, "[key]")
		}
	}
	return &keeperError{msg: msg, err: err}
}

type keeperError struct {
	msg string
	err error
}

func (e *keeperError) Error() string { return e.msg }
func (e *keeperError) Unwrap() error { return e.err }

func prepareFileBucket(u *url.URL) error {
	dir := u.Path
	// As fileblob does: file://./dir is relative to the working directory
	if u.Host == "." || runtime.GOOS == "windows" {
		dir = strings.TrimPrefix(dir, "/")
	}
	if dir != "" {
		err := os.MkdirAll(filepath.FromSlash(dir), 0o700) //nolint:gosec // The operator's configuration names the directory
		if err != nil {
			return fmt.Errorf("failed to create key directory: %w", err)
		}
	}
	q := u.Query()
	// The sidecar metadata file would hold a hash of the key file
	if !q.Has("metadata") {
		q.Set("metadata", "skip")
	}
	// fileblob renames a temporary file to the key's name, which fails if os.TempDir is on another filesystem, as it is with a Docker volume.
	// This also keeps the temporary file in the 0700 directory.
	if !q.Has("no_tmp_dir") {
		q.Set("no_tmp_dir", "true")
	}
	u.RawQuery = q.Encode()
	return nil
}

// Encrypted reports whether the keys are encrypted at rest.
func (s *Store) Encrypted() bool {
	return s.keeper != nil
}

// Close closes the bucket and the keeper.
func (s *Store) Close() error {
	err := s.bucket.Close()
	if s.keeper != nil {
		err = errors.Join(err, s.keeper.Close())
	}
	return err
}

// ObjectName returns the name of the object with the key for the algorithm.
func (s *Store) ObjectName(alg string) string {
	return s.prefix + strings.ToLower(alg) + ".key"
}

// Load reads the key for the algorithm, returning ErrNotFound if there is none.
func (s *Store) Load(ctx context.Context, alg string) (*signing.Key, error) {
	data, err := s.bucket.ReadAll(ctx, s.ObjectName(alg))
	if gcerrors.Code(err) == gcerrors.NotFound {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read %s signing key: %w", alg, err)
	}
	isJSON := bytes.HasPrefix(bytes.TrimSpace(data), []byte("{"))
	switch {
	case s.keeper == nil && !isJSON:
		return nil, fmt.Errorf("stored %s signing key is encrypted: set signing.encryption_key", alg)
	case s.keeper != nil && isJSON:
		return nil, fmt.Errorf("stored %s signing key isn't encrypted, but signing.encryption_key is set: delete the key or unset the option", alg)
	case s.keeper != nil:
		data, err = s.keeper.Decrypt(ctx, data)
		if err != nil {
			return nil, fmt.Errorf("failed to decrypt %s signing key: %w", alg, s.withoutKey(err))
		}
	}
	defer clear(data)
	key, err := signing.ParseKey(data)
	if err != nil {
		return nil, err
	}
	if key.Algorithm() != alg {
		return nil, fmt.Errorf("object %s holds a %s key, not %s", s.ObjectName(alg), key.Algorithm(), alg)
	}
	return key, nil
}

// Save writes the key, returning ErrExists if there already is one for its algorithm.
func (s *Store) Save(ctx context.Context, key *signing.Key) error {
	data, err := key.MarshalBinary()
	if err != nil {
		return fmt.Errorf("failed to encode signing key: %w", err)
	}
	defer clear(data)
	opts := &blob.WriterOptions{
		ContentType: "application/json",
		IfNotExist:  true,
		BeforeWrite: ownerOnly,
	}
	if s.keeper != nil {
		data, err = s.keeper.Encrypt(ctx, data)
		if err != nil {
			return fmt.Errorf("failed to encrypt signing key: %w", s.withoutKey(err))
		}
		opts.ContentType = "application/octet-stream"
	}
	err = s.bucket.WriteAll(ctx, s.ObjectName(key.Algorithm()), data, opts)
	if gcerrors.Code(err) == gcerrors.FailedPrecondition {
		return ErrExists
	}
	if err != nil {
		return fmt.Errorf("failed to write signing key: %w", err)
	}
	return nil
}

// LoadOrCreate loads the key for the algorithm, or creates and saves one if there is none.
// If another instance saves a key first, it loads that one.
func (s *Store) LoadOrCreate(ctx context.Context, alg string, opts signing.GenerateOptions) (key *signing.Key, created bool, err error) {
	key, err = s.Load(ctx, alg)
	if !errors.Is(err, ErrNotFound) {
		return key, false, err
	}
	key, err = signing.GenerateKey(alg, opts)
	if err != nil {
		return nil, false, err
	}
	if s.beforeSave != nil {
		s.beforeSave()
	}
	err = s.Save(ctx, key)
	if errors.Is(err, ErrExists) {
		key, err = s.Load(ctx, alg)
		return key, false, err
	}
	if err != nil {
		return nil, false, err
	}
	return key, true, nil
}

// fileblob creates files with mode 0666 minus the umask, and exposes the temporary file before anything is written to it
func ownerOnly(asFunc func(any) bool) error {
	var f *os.File
	if runtime.GOOS == "windows" || !asFunc(&f) || f == nil {
		return nil
	}
	return f.Chmod(0o600)
}
