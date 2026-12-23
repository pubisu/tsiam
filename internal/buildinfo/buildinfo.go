// Package buildinfo describes the running binary.
package buildinfo

import (
	"crypto/fips140"
	"fmt"
)

const (
	// AppName is the name of the application.
	AppName = "tsiam"

	// Capability is the app capability name of tsiam grants in the Tailscale ACL policy: the module path.
	Capability = "github.com/pubisu/tsiam"
)

// Set at build time with -ldflags "-X github.com/pubisu/tsiam/internal/buildinfo.Version=...".
var (
	Version   = "dev"
	Commit    = ""
	BuildDate = ""
)

// FIPS140 returns the version of the Go Cryptographic Module in use, or "off" outside FIPS 140-3 mode.
// It's "latest" for the toolchain's own copy, which isn't a validated module.
func FIPS140() string {
	if !fips140.Enabled() {
		return "off"
	}
	return fips140.Version()
}

// String returns a one-line description of the build.
func String() string {
	s := AppName + " " + Version
	switch {
	case Commit != "" && BuildDate != "":
		s += fmt.Sprintf(" (commit %s, built %s)", Commit, BuildDate)
	case Commit != "":
		s += fmt.Sprintf(" (commit %s)", Commit)
	}
	return s + ", FIPS 140-3 module: " + FIPS140()
}
