//go:build !unix && !windows

package cautils

// anchoredOutputSupported is false on platforms where os.Root tracks a
// directory by path string rather than an OS directory handle (such as plan9
// and js), so parent-directory-swap protection cannot be guaranteed.
const anchoredOutputSupported = false
