package hpkekeeper

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gocloud.dev/gcerrors"
	"gocloud.dev/secrets"
)

func TestKeyRoundTrip(t *testing.T) {
	for _, kem := range KEMs() {
		t.Run(kem, func(t *testing.T) {
			key, err := GenerateKey(kem)
			require.NoError(t, err)
			assert.Equal(t, kem, key.KEM())

			text, err := key.MarshalText()
			require.NoError(t, err)
			assert.True(t, strings.HasPrefix(string(text), kem+":"))

			parsed, err := ParseKey(append(text, '\n'))
			require.NoError(t, err)
			again, err := parsed.MarshalText()
			require.NoError(t, err)
			assert.Equal(t, text, again)

			// A ciphertext from one copy of the key opens with the other
			ct, err := NewKeeper(key).Encrypt(t.Context(), []byte("secret"))
			require.NoError(t, err)
			pt, err := NewKeeper(parsed).Decrypt(t.Context(), ct)
			require.NoError(t, err)
			assert.Equal(t, []byte("secret"), pt)
		})
	}
}

func TestGenerateKey(t *testing.T) {
	key, err := GenerateKey("")
	require.NoError(t, err)
	assert.Equal(t, DefaultKEM, key.KEM())

	_, err = GenerateKey("X25519")
	require.ErrorContains(t, err, "unsupported KEM")
}

func TestParseKeyErrors(t *testing.T) {
	for name, input := range map[string]string{
		"no separator":   "c2VjcmV0",
		"unknown KEM":    "RSA:c2VjcmV0",
		"bad base64":     "MLKEM768-X25519:!!!",
		"wrong key size": "MLKEM768-X25519:c2VjcmV0",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseKey([]byte(input))
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "c2VjcmV0", "errors must not echo key material")
		})
	}
}

func TestKeeper(t *testing.T) {
	key, err := GenerateKey(DefaultKEM)
	require.NoError(t, err)
	k := NewKeeper(key)
	t.Cleanup(func() { assert.NoError(t, k.Close()) })

	plaintext := bytes.Repeat([]byte("signing key "), 400)

	t.Run("round trip", func(t *testing.T) {
		ct, err := k.Encrypt(t.Context(), plaintext)
		require.NoError(t, err)
		assert.True(t, bytes.HasPrefix(ct, []byte("TSH1")))
		assert.NotContains(t, string(ct), "signing key")

		pt, err := k.Decrypt(t.Context(), ct)
		require.NoError(t, err)
		assert.Equal(t, plaintext, pt)
	})

	t.Run("ciphertexts are randomized", func(t *testing.T) {
		a, err := k.Encrypt(t.Context(), plaintext)
		require.NoError(t, err)
		b, err := k.Encrypt(t.Context(), plaintext)
		require.NoError(t, err)
		assert.NotEqual(t, a, b)
	})

	t.Run("empty plaintext", func(t *testing.T) {
		ct, err := k.Encrypt(t.Context(), nil)
		require.NoError(t, err)
		pt, err := k.Decrypt(t.Context(), ct)
		require.NoError(t, err)
		assert.Empty(t, pt)
	})

	t.Run("tampering is detected", func(t *testing.T) {
		ct, err := k.Encrypt(t.Context(), plaintext)
		require.NoError(t, err)
		for _, i := range []int{len(ct) - 1, headerSize + 5} {
			tampered := bytes.Clone(ct)
			tampered[i] ^= 1
			_, err = k.Decrypt(t.Context(), tampered)
			require.Error(t, err)
			assert.Equal(t, gcerrors.InvalidArgument, gcerrors.Code(err))
		}
	})

	t.Run("header is authenticated", func(t *testing.T) {
		ct, err := k.Encrypt(t.Context(), plaintext)
		require.NoError(t, err)
		// Switch the AEAD from AES-256-GCM to ChaCha20-Poly1305
		tampered := bytes.Clone(ct)
		tampered[9] = 0x03
		_, err = k.Decrypt(t.Context(), tampered)
		require.Error(t, err)
	})

	t.Run("another key can't decrypt", func(t *testing.T) {
		ct, err := k.Encrypt(t.Context(), plaintext)
		require.NoError(t, err)
		other, err := GenerateKey(DefaultKEM)
		require.NoError(t, err)
		_, err = NewKeeper(other).Decrypt(t.Context(), ct)
		require.ErrorContains(t, err, "decryption failed")
	})

	t.Run("a key for another KEM can't decrypt", func(t *testing.T) {
		ct, err := k.Encrypt(t.Context(), plaintext)
		require.NoError(t, err)
		other, err := GenerateKey("MLKEM1024")
		require.NoError(t, err)
		_, err = NewKeeper(other).Decrypt(t.Context(), ct)
		require.ErrorContains(t, err, "encrypted for KEM")
	})

	t.Run("malformed input", func(t *testing.T) {
		for _, ct := range [][]byte{nil, []byte("TSH1"), []byte("{\"kty\":\"AKP\"}"), append([]byte("TSH1\x06\x47\x00\x01\xff\xff"), make([]byte, 64)...)} {
			_, err := k.Decrypt(t.Context(), ct)
			require.Error(t, err)
			assert.Equal(t, gcerrors.InvalidArgument, gcerrors.Code(err))
		}
	})
}

func TestOpenKeeperURL(t *testing.T) {
	key, err := GenerateKey(DefaultKEM)
	require.NoError(t, err)
	text, err := key.MarshalText()
	require.NoError(t, err)

	ct, err := NewKeeper(key).Encrypt(t.Context(), []byte("hello"))
	require.NoError(t, err)

	open := func(t *testing.T, u string) (*secrets.Keeper, error) {
		t.Helper()
		return secrets.OpenKeeper(t.Context(), u)
	}

	t.Run("file", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "encryption.key")
		require.NoError(t, os.WriteFile(p, append(text, '\n'), 0o600))

		k, err := open(t, "hpke://"+filepath.ToSlash(p))
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, k.Close()) })
		pt, err := k.Decrypt(t.Context(), ct)
		require.NoError(t, err)
		assert.Equal(t, "hello", string(pt))
	})

	t.Run("environment variable", func(t *testing.T) {
		t.Setenv("TSIAM_TEST_HPKE_KEY", string(text))
		k, err := open(t, "hpke://env/TSIAM_TEST_HPKE_KEY")
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, k.Close()) })
		pt, err := k.Decrypt(t.Context(), ct)
		require.NoError(t, err)
		assert.Equal(t, "hello", string(pt))
	})

	t.Run("errors", func(t *testing.T) {
		t.Setenv("TSIAM_TEST_BAD_KEY", "MLKEM768-X25519:c2VjcmV0")
		for u, want := range map[string]string{
			"hpke://env/TSIAM_TEST_MISSING":    "is not set",
			"hpke://env/":                      "is not set",
			"hpke://env/TSIAM_TEST_BAD_KEY":    "isn't a valid",
			"hpke:///does/not/exist":           "failed to read key file",
			"hpke://somehost/path":             "use hpke:///path",
			"hpke:///etc/key?format=raw":       "query parameters",
			"hpke://env/TSIAM_TEST_BAD_KEY?x=": "query parameters",
		} {
			_, err := open(t, u)
			require.ErrorContains(t, err, want, u)
			assert.NotContains(t, err.Error(), "c2VjcmV0")
		}
	})
}
