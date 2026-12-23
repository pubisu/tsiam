package buildinfo

import (
	"crypto/fips140"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestFIPS140(t *testing.T) {
	want := "off"
	if fips140.Enabled() {
		want = fips140.Version()
	}
	assert.Equal(t, want, FIPS140())
}

func TestString(t *testing.T) {
	t.Cleanup(func() { Version, Commit, BuildDate = "dev", "", "" })
	suffix := ", FIPS 140-3 module: " + FIPS140()
	assert.Equal(t, "tsiam dev"+suffix, String())
	Version, Commit = "v1.2.3", "abc1234"
	assert.Equal(t, "tsiam v1.2.3 (commit abc1234)"+suffix, String())
	BuildDate = "2026-12-24T00:00:00Z"
	assert.Equal(t, "tsiam v1.2.3 (commit abc1234, built 2026-12-24T00:00:00Z)"+suffix, String())
}
