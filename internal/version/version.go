// Package version carries build identity for the binary.
package version

// Set via -ldflags at release time; the defaults describe a local build.
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// String renders a single-line build identity.
func String() string {
	return "pathprobe " + Version + " (" + Commit + ", built " + Date + ")"
}
