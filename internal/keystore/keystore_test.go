package keystore

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pubisu/tsiam/internal/hpkekeeper"
	"github.com/pubisu/tsiam/internal/signing"
)

// Puts a new HPKE key in an environment variable and returns its keeper URL
func keeperURL(t *testing.T, name string) string {
	t.Helper()
	key, err := hpkekeeper.GenerateKey("")
	require.NoError(t, err)
	text, err := key.MarshalText()
	require.NoError(t, err)
	t.Setenv(name, string(text))
	return "hpke://env/" + name
}

func open(t *testing.T, bucketURL string, prefix string, keeper string) *Store {
	t.Helper()
	s, err := Open(t.Context(), Options{BucketURL: bucketURL, Prefix: prefix, KeeperURL: keeper})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, s.Close()) })
	return s
}

func fileURL(dir string) string {
	return "file://" + filepath.ToSlash(dir)
}

func TestObjectName(t *testing.T) {
	assert.Equal(t, "rs256.key", open(t, "mem://", "", "").ObjectName("RS256"))
	assert.Equal(t, "tsiam/ml-dsa-65.key", open(t, "mem://", "tsiam/", "").ObjectName("ML-DSA-65"))
}

func TestLoadOrCreate(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		name := "unencrypted"
		keeper := ""
		if encrypted {
			name = "encrypted"
			keeper = keeperURL(t, "TSIAM_TEST_KEEPER_"+name)
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			s := open(t, fileURL(dir), "", keeper)
			assert.Equal(t, encrypted, s.Encrypted())
			_, err := s.Load(t.Context(), "ES256")
			require.ErrorIs(t, err, ErrNotFound)
			key, created, err := s.LoadOrCreate(t.Context(), "ES256", signing.GenerateOptions{})
			require.NoError(t, err)
			assert.True(t, created)
			again, created, err := open(t, fileURL(dir), "", keeper).LoadOrCreate(t.Context(), "ES256", signing.GenerateOptions{})
			require.NoError(t, err)
			assert.False(t, created)
			assert.Equal(t, key.ID(), again.ID())
			// A second algorithm gets its own key
			other, created, err := s.LoadOrCreate(t.Context(), "ML-DSA-44", signing.GenerateOptions{})
			require.NoError(t, err)
			assert.True(t, created)
			assert.NotEqual(t, key.ID(), other.ID())
			stored, err := os.ReadFile(filepath.Join(dir, "es256.key"))
			require.NoError(t, err)
			if encrypted {
				assert.NotContains(t, string(stored), "ES256", "nothing about the key is stored in the clear")
			} else {
				parsed, err := signing.ParseKey(stored)
				require.NoError(t, err)
				assert.Equal(t, key.ID(), parsed.ID())
			}
		})
	}
}

func TestLoadChecksAlgorithm(t *testing.T) {
	dir := t.TempDir()
	key, err := signing.GenerateKey("ES256", signing.GenerateOptions{})
	require.NoError(t, err)
	data, err := key.MarshalBinary()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "es384.key"), data, 0o600))
	_, err = open(t, fileURL(dir), "", "").Load(t.Context(), "ES384")
	require.ErrorContains(t, err, "holds a ES256 key")
}

func TestLoadOrCreateRace(t *testing.T) {
	dir := t.TempDir()
	winner, err := signing.GenerateKey("ES256", signing.GenerateOptions{})
	require.NoError(t, err)
	s := open(t, fileURL(dir), "", "")
	s.beforeSave = func() {
		// Another instance saves its key first
		require.NoError(t, open(t, fileURL(dir), "", "").Save(t.Context(), winner))
	}
	key, created, err := s.LoadOrCreate(t.Context(), "ES256", signing.GenerateOptions{})
	require.NoError(t, err)
	assert.False(t, created)
	assert.Equal(t, winner.ID(), key.ID())
}

func TestSaveDoesNotOverwrite(t *testing.T) {
	s := open(t, "mem://", "", "")
	a, err := signing.GenerateKey("ES256", signing.GenerateOptions{})
	require.NoError(t, err)
	b, err := signing.GenerateKey("ES256", signing.GenerateOptions{})
	require.NoError(t, err)
	require.NoError(t, s.Save(t.Context(), a))
	require.ErrorIs(t, s.Save(t.Context(), b), ErrExists)
	loaded, err := s.Load(t.Context(), "ES256")
	require.NoError(t, err)
	assert.Equal(t, a.ID(), loaded.ID())
}

func TestRSAKeySize(t *testing.T) {
	s := open(t, "mem://", "", "")
	key, _, err := s.LoadOrCreate(t.Context(), "RS256", signing.GenerateOptions{RSABits: 2048})
	require.NoError(t, err)
	assert.Equal(t, "RS256", key.Algorithm())
}

func TestFileBucket(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state", "keys")
	s := open(t, fileURL(dir), "", "")
	_, _, err := s.LoadOrCreate(t.Context(), "ES256", signing.GenerateOptions{})
	require.NoError(t, err)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1, "no metadata sidecar files")
	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(dir)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o700), dirInfo.Mode().Perm())
		fileInfo, err := os.Stat(filepath.Join(dir, "es256.key"))
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), fileInfo.Mode().Perm())
	}
}

func TestRelativeFileBucket(t *testing.T) {
	t.Chdir(t.TempDir())
	_, created, err := open(t, "file://./state/keys", "", "").LoadOrCreate(t.Context(), "ES256", signing.GenerateOptions{})
	require.NoError(t, err)
	assert.True(t, created)
	assert.FileExists(t, filepath.Join("state", "keys", "es256.key"))
}

func TestFileBucketDefaults(t *testing.T) {
	for _, tc := range []struct {
		name  string
		query string
		want  url.Values
	}{
		{"defaults", "", url.Values{"metadata": {"skip"}, "no_tmp_dir": {"true"}}},
		{"no_tmp_dir set", "?no_tmp_dir=1", url.Values{"metadata": {"skip"}, "no_tmp_dir": {"1"}}},
		// fileblob takes any other value as true
		{"no_tmp_dir turned off", "?no_tmp_dir=", url.Values{"metadata": {"skip"}, "no_tmp_dir": {""}}},
		{"metadata set", "?metadata=", url.Values{"metadata": {""}, "no_tmp_dir": {"true"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, err := url.Parse(fileURL(t.TempDir()) + tc.query)
			require.NoError(t, err)
			require.NoError(t, prepareFileBucket(u))
			assert.Equal(t, tc.want, u.Query())
		})
	}
}

// A rename from os.TempDir fails when it's on another filesystem than the bucket
func TestSaveDoesNotUseTempDir(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TMPDIR", filepath.Join(dir, "missing"))
	s := open(t, fileURL(filepath.Join(dir, "keys")), "", "")
	key, created, err := s.LoadOrCreate(t.Context(), "ES256", signing.GenerateOptions{})
	require.NoError(t, err)
	assert.True(t, created)
	loaded, err := s.Load(t.Context(), "ES256")
	require.NoError(t, err)
	assert.Equal(t, key.ID(), loaded.ID())
}

func TestEncryptionMismatch(t *testing.T) {
	keeper := keeperURL(t, "TSIAM_TEST_KEEPER_A")
	otherKeeper := keeperURL(t, "TSIAM_TEST_KEEPER_B")
	create := func(t *testing.T, dir string, keeper string) {
		t.Helper()
		_, _, err := open(t, fileURL(dir), "", keeper).LoadOrCreate(t.Context(), "ES256", signing.GenerateOptions{})
		require.NoError(t, err)
	}
	t.Run("encrypted key without keeper", func(t *testing.T) {
		dir := t.TempDir()
		create(t, dir, keeper)
		_, err := open(t, fileURL(dir), "", "").Load(t.Context(), "ES256")
		require.ErrorContains(t, err, "is encrypted")
	})
	t.Run("unencrypted key with keeper", func(t *testing.T) {
		dir := t.TempDir()
		create(t, dir, "")
		_, err := open(t, fileURL(dir), "", keeper).Load(t.Context(), "ES256")
		require.ErrorContains(t, err, "isn't encrypted")
	})
	t.Run("wrong keeper key", func(t *testing.T) {
		dir := t.TempDir()
		create(t, dir, keeper)
		_, err := open(t, fileURL(dir), "", otherKeeper).Load(t.Context(), "ES256")
		require.ErrorContains(t, err, "failed to decrypt")
	})
}

// Answers AWS KMS requests: the ciphertext is the plaintext, reversed
func fakeKMS(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			KeyId                     string
			Plaintext, CiphertextBlob []byte
		}
		if !assert.NoError(t, json.NewDecoder(r.Body).Decode(&req)) {
			return
		}
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		var answer map[string]any
		switch {
		case req.KeyId == "alias/denied":
			w.WriteHeader(http.StatusBadRequest)
			answer = map[string]any{"__type": "AccessDeniedException", "message": "not authorized to use alias/denied"}
		case r.Header.Get("X-Amz-Target") == "TrentService.Encrypt":
			assert.LessOrEqual(t, len(req.Plaintext), 4096, "the most AWS KMS encrypts")
			slices.Reverse(req.Plaintext)
			answer = map[string]any{"KeyId": req.KeyId, "CiphertextBlob": req.Plaintext}
		default:
			slices.Reverse(req.CiphertextBlob)
			answer = map[string]any{"KeyId": req.KeyId, "Plaintext": req.CiphertextBlob}
		}
		assert.NoError(t, json.NewEncoder(w).Encode(answer))
	}))
	t.Cleanup(srv.Close)
	return "?region=us-east-1&anonymous=true&endpoint=" + url.QueryEscape(srv.URL)
}

func TestAWSKMS(t *testing.T) {
	params := fakeKMS(t)
	dir := t.TempDir()
	s := open(t, fileURL(dir), "", "awskms:///alias/tsiam"+params)
	assert.True(t, s.Encrypted())
	// The largest key tsiam creates
	key, created, err := s.LoadOrCreate(t.Context(), "RS256", signing.GenerateOptions{RSABits: 4096})
	require.NoError(t, err)
	assert.True(t, created)
	stored, err := os.ReadFile(filepath.Join(dir, "rs256.key"))
	require.NoError(t, err)
	assert.NotContains(t, string(stored), "RS256")
	loaded, err := s.Load(t.Context(), "RS256")
	require.NoError(t, err)
	assert.Equal(t, key.ID(), loaded.ID())
	// Errors say what went wrong, but not with which key
	_, _, err = open(t, fileURL(t.TempDir()), "", "awskms:///alias/denied"+params).LoadOrCreate(t.Context(), "ES256", signing.GenerateOptions{})
	require.ErrorContains(t, err, "AccessDeniedException")
	assert.NotContains(t, err.Error(), "alias/denied")
}

func TestKMSOpenErrorsLeaveOutTheKey(t *testing.T) {
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filepath.Join(t.TempDir(), "missing.json"))
	for _, keeper := range []string{
		"awskms:///alias/secret-name?region=us-east-1&nope=1",
		"gcpkms://projects/secret-name/locations/global/keyRings/r/cryptoKeys/k",
		"base64key://secret-name",
		"awskms://secret-name:port",
	} {
		_, err := Open(t.Context(), Options{BucketURL: "mem://", KeeperURL: keeper})
		require.ErrorContains(t, err, "failed to open keeper")
		assert.NotContains(t, err.Error(), "secret-name")
	}
}

func TestOpenErrors(t *testing.T) {
	_, err := Open(t.Context(), Options{BucketURL: "ftp://bucket"})
	require.ErrorContains(t, err, "failed to open bucket")
	_, err = Open(t.Context(), Options{BucketURL: "mem://", KeeperURL: "base64key://c2VjcmV0"})
	require.ErrorContains(t, err, "failed to open keeper")
	_, err = Open(t.Context(), Options{BucketURL: "mem://", KeeperURL: "hpke://env/TSIAM_TEST_UNSET"})
	require.ErrorContains(t, err, "is not set")
}
