// Package buildinfo describes the running binary.
package buildinfo

import "fmt"

const (
	// AppName is the name of the application.
	AppName = "tsiam"

	// Capability is the app capability name of tsiam grants in the Tailscale ACL policy: the module path.
	Capability = "github.com/italypaleale/tsiam"
)

// Set at build time with -ldflags "-X github.com/italypaleale/tsiam/internal/buildinfo.Version=...".
var (
	Version   = "dev"
	Commit    = ""
	BuildDate = ""
)

// String returns a one-line description of the build.
func String() string {
	s := AppName + " " + Version
	switch {
	case Commit != "" && BuildDate != "":
		s += fmt.Sprintf(" (commit %s, built %s)", Commit, BuildDate)
	case Commit != "":
		s += fmt.Sprintf(" (commit %s)", Commit)
	}
	return s
}
