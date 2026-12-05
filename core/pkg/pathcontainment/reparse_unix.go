//go:build !windows

package pathcontainment

// walkLinkTargets is false where filepath.EvalSymlinks resolves every link
// itself.
const walkLinkTargets = false

// reparseTag is only consulted on Windows.
var reparseTag = func(string) (uint32, error) { return 0, nil }
