//go:build unix || windows

package cautils

// anchoredOutputSupported reports whether os.Root tracks the opened parent
// directory via an OS file descriptor or handle across directory renames and
// swaps on this platform (openat/renameat on Unix; NtOpenFile and
// FileRenameInformationEx with RootDirectory handle on Windows).
const anchoredOutputSupported = true
