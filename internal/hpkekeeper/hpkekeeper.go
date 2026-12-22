// Package hpkekeeper is a gocloud.dev/secrets driver that encrypts with HPKE (RFC 9180) using ML-KEM.
//
// Importing the package registers the "hpke" scheme with secrets.DefaultURLMux:
//
//	hpke:///path/to/key       key in a file
//	hpke://env/NAME           key in the environment variable NAME
//
// A key is a single line "<KEM>:<base64url private key>", created by GenerateKey and Key.MarshalText.
package hpkekeeper

import (
	"bytes"
	"context"
	"crypto/hpke"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"gocloud.dev/gcerrors"
	"gocloud.dev/secrets"
	"gocloud.dev/secrets/driver"
)

// Scheme is the URL scheme the package registers.
const Scheme = "hpke"

// DefaultKEM is ML-KEM-768 combined with X25519 (X-Wing).
const DefaultKEM = "MLKEM768-X25519"

// HPKE suites, by KEM name
var suites = map[string]struct {
	kem func() hpke.KEM
	kdf func() hpke.KDF
}{
	"MLKEM768-X25519": {hpke.MLKEM768X25519, hpke.HKDFSHA256},
	"MLKEM1024-P384":  {hpke.MLKEM1024P384, hpke.HKDFSHA384},
	"MLKEM768":        {hpke.MLKEM768, hpke.HKDFSHA256},
	"MLKEM1024":       {hpke.MLKEM1024, hpke.HKDFSHA384},
}

// KEMs returns the names of the supported KEMs.
func KEMs() []string {
	names := make([]string, 0, len(suites))
	for name := range suites {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

var (
	// ErrMalformed is returned for ciphertexts that weren't produced by this package.
	ErrMalformed = errors.New("hpkekeeper: malformed ciphertext")
	// ErrDecrypt is returned when a ciphertext can't be decrypted with the key.
	ErrDecrypt = errors.New("hpkekeeper: decryption failed")
)

// Key is an HPKE private key.
type Key struct {
	kem  string
	priv hpke.PrivateKey
}

// GenerateKey creates a key for the named KEM; an empty name selects DefaultKEM.
func GenerateKey(kem string) (*Key, error) {
	if kem == "" {
		kem = DefaultKEM
	}
	suite, ok := suites[kem]
	if !ok {
		return nil, fmt.Errorf("unsupported KEM %q, use one of %s", kem, strings.Join(KEMs(), ", "))
	}
	priv, err := suite.kem().GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("failed to generate %s key: %w", kem, err)
	}
	return &Key{kem: kem, priv: priv}, nil
}

// KEM returns the name of the key's KEM.
func (k *Key) KEM() string {
	return k.kem
}

// MarshalText encodes the private key.
func (k *Key) MarshalText() ([]byte, error) {
	raw, err := k.priv.Bytes()
	if err != nil {
		return nil, fmt.Errorf("failed to serialize key: %w", err)
	}
	return []byte(k.kem + ":" + base64.RawURLEncoding.EncodeToString(raw)), nil
}

// ParseKey decodes a key encoded by MarshalText, ignoring surrounding whitespace.
// Errors don't include any part of the input.
func ParseKey(text []byte) (*Key, error) {
	kem, encoded, ok := strings.Cut(strings.TrimSpace(string(text)), ":")
	if !ok {
		return nil, errors.New("key must have the format <KEM>:<base64url private key>")
	}
	suite, ok := suites[kem]
	if !ok {
		return nil, fmt.Errorf("key uses an unsupported KEM; supported: %s", strings.Join(KEMs(), ", "))
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		// base64.CorruptInputError only holds the offset
		return nil, fmt.Errorf("key isn't valid base64url: %w", err)
	}
	priv, err := suite.kem().NewPrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("key isn't a valid %s private key: %w", kem, err)
	}
	return &Key{kem: kem, priv: priv}, nil
}

// NewKeeper returns a keeper that encrypts and decrypts with key.
func NewKeeper(key *Key) *secrets.Keeper {
	return secrets.NewKeeper(&keeper{key: key})
}

// Ciphertext layout: magic, KEM ID, KDF ID, AEAD ID, then the output of hpke.Seal (encapsulated key and sealed data).
var magic = []byte("TSH1")

const headerSize = 4 + 2 + 2 + 2

// The header is part of the HPKE info, so it can't be changed without breaking decryption
func info(header []byte) []byte {
	return append([]byte("tsiam hpkekeeper v1\x00"), header...)
}

type keeper struct {
	key *Key
}

var _ driver.Keeper = (*keeper)(nil)

func (k *keeper) Encrypt(_ context.Context, plaintext []byte, opts *driver.EncryptOptions) ([]byte, error) {
	if opts != nil && opts.BeforeEncrypt != nil {
		err := opts.BeforeEncrypt(func(any) bool { return false })
		if err != nil {
			return nil, err
		}
	}

	kdf := suites[k.key.kem].kdf()
	aead := hpke.AES256GCM()
	header := make([]byte, 0, headerSize)
	header = append(header, magic...)
	header = binary.BigEndian.AppendUint16(header, k.key.priv.KEM().ID())
	header = binary.BigEndian.AppendUint16(header, kdf.ID())
	header = binary.BigEndian.AppendUint16(header, aead.ID())

	sealed, err := hpke.Seal(k.key.priv.PublicKey(), kdf, aead, info(header), plaintext)
	if err != nil {
		return nil, fmt.Errorf("hpkekeeper: failed to encrypt: %w", err)
	}
	return append(header, sealed...), nil
}

func (k *keeper) Decrypt(_ context.Context, ciphertext []byte, opts *driver.DecryptOptions) ([]byte, error) {
	if opts != nil && opts.BeforeDecrypt != nil {
		err := opts.BeforeDecrypt(func(any) bool { return false })
		if err != nil {
			return nil, err
		}
	}

	if len(ciphertext) < headerSize || !bytes.Equal(ciphertext[:4], magic) {
		return nil, ErrMalformed
	}
	header := ciphertext[:headerSize]
	kemID := binary.BigEndian.Uint16(header[4:])
	if kemID != k.key.priv.KEM().ID() {
		return nil, fmt.Errorf("%w: encrypted for KEM 0x%04x, but the key is %s", ErrDecrypt, kemID, k.key.kem)
	}
	kdf, err := hpke.NewKDF(binary.BigEndian.Uint16(header[6:]))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	aeadID := binary.BigEndian.Uint16(header[8:])
	if aeadID == hpke.ExportOnly().ID() {
		return nil, ErrMalformed
	}
	aead, err := hpke.NewAEAD(aeadID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}

	plaintext, err := hpke.Open(k.key.priv, kdf, aead, info(header), ciphertext[headerSize:])
	if err != nil {
		return nil, ErrDecrypt
	}
	return plaintext, nil
}

func (k *keeper) Close() error { return nil }

func (k *keeper) ErrorAs(error, any) bool { return false }

func (k *keeper) ErrorCode(err error) gcerrors.ErrorCode {
	switch {
	case errors.Is(err, ErrMalformed), errors.Is(err, ErrDecrypt):
		return gcerrors.InvalidArgument
	default:
		return gcerrors.Unknown
	}
}

// URLOpener opens hpke:// keeper URLs.
type URLOpener struct{}

func init() {
	secrets.DefaultURLMux().RegisterKeeper(Scheme, URLOpener{})
}

// OpenKeeperURL implements secrets.KeeperURLOpener.
// Errors never include key material.
func (URLOpener) OpenKeeperURL(_ context.Context, u *url.URL) (*secrets.Keeper, error) {
	if u.RawQuery != "" {
		return nil, errors.New("hpkekeeper: URL doesn't accept query parameters")
	}

	var text []byte
	switch {
	case u.Host == "env":
		name := strings.TrimPrefix(u.Path, "/")
		value, ok := os.LookupEnv(name)
		if name == "" || !ok {
			return nil, fmt.Errorf("hpkekeeper: environment variable %q is not set", name)
		}
		text = []byte(value)
	case u.Host == "" && u.Path != "":
		path := u.Path
		if runtime.GOOS == "windows" {
			path = strings.TrimPrefix(path, "/")
		}
		data, err := os.ReadFile(filepath.FromSlash(path)) //nolint:gosec // The operator's configuration names the key file
		if err != nil {
			return nil, fmt.Errorf("hpkekeeper: failed to read key file: %w", err)
		}
		text = data
	default:
		return nil, errors.New("hpkekeeper: use hpke:///path/to/key or hpke://env/NAME")
	}

	key, err := ParseKey(text)
	if err != nil {
		return nil, fmt.Errorf("hpkekeeper: %w", err)
	}
	return NewKeeper(key), nil
}
