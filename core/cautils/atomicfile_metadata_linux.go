//go:build linux

package cautils

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"golang.org/x/sys/unix"
)

var linuxACLAttrs = []string{
	"system.posix_acl_access",
	"system.nfs4_acl",
}

type xattrEntry struct {
	name  string
	value []byte
}

type existingAccessMetadata struct {
	xattrs []xattrEntry
	gid    int
}

func readAccessMetadataFromFile(f *os.File, rawPath string) (*existingAccessMetadata, error) {
	gid, err := existingFileGroup(f)
	if err != nil {
		return nil, fmt.Errorf("read ownership metadata for %q: %w", rawPath, err)
	}
	fd := int(f.Fd())
	var entries []xattrEntry
	for _, attr := range linuxACLAttrs {
		val, ok, err := readFDXattr(fd, attr)
		if err != nil {
			return nil, fmt.Errorf("read access metadata (%s) for %q: %w", attr, rawPath, err)
		}
		if ok {
			entries = append(entries, xattrEntry{name: attr, value: val})
		}
	}
	return &existingAccessMetadata{xattrs: entries, gid: gid}, nil
}

func readFDXattr(fd int, attr string) ([]byte, bool, error) {
	for {
		sz, err := unix.Fgetxattr(fd, attr, nil)
		if err != nil {
			if isMissingOrUnsupportedXattrErr(err) {
				return nil, false, nil
			}
			return nil, false, err
		}
		if sz == 0 {
			return nil, false, nil
		}
		buf := make([]byte, sz)
		n, err := unix.Fgetxattr(fd, attr, buf)
		if err != nil {
			if errors.Is(err, unix.ERANGE) {
				continue
			}
			if isMissingOrUnsupportedXattrErr(err) {
				return nil, false, nil
			}
			return nil, false, err
		}
		return buf[:n], true, nil
	}
}

func isMissingOrUnsupportedXattrErr(err error) bool {
	return errors.Is(err, unix.ENODATA) ||
		errors.Is(err, unix.ENOTSUP) ||
		errors.Is(err, unix.EOPNOTSUPP) ||
		errors.Is(err, unix.ENOSYS)
}

func prepareTempForModeAndMetadata(temp *os.File, rawPath string, mode fs.FileMode, existingRegular bool, meta *existingAccessMetadata) error {
	if atomicWriteApplyAccessMetadataHook != nil {
		if err := atomicWriteApplyAccessMetadataHook(); err != nil {
			return fmt.Errorf("preserve access metadata on %q: %w", rawPath, err)
		}
	}
	fd := int(temp.Fd())
	if existingRegular && meta != nil {
		if err := preserveTempGroup(temp, meta.gid); err != nil {
			return fmt.Errorf("preserve group ownership on %q: %w", rawPath, err)
		}
	}
	// When replacing an existing regular file that had no ACL entries, remove any
	// ACL inherited from the parent directory's default ACL before setting the
	// file's mode bits so Chmod does not activate an inherited named reader.
	if existingRegular && meta != nil && len(meta.xattrs) == 0 {
		for _, attr := range linuxACLAttrs {
			if err := unix.Fremovexattr(fd, attr); err != nil && !isMissingOrUnsupportedXattrErr(err) {
				return fmt.Errorf("clear inherited access metadata (%s) on %q: %w", attr, rawPath, err)
			}
		}
	}
	if err := temp.Chmod(mode); err != nil {
		return fmt.Errorf("set permissions on temporary output for %q: %w", rawPath, err)
	}
	if meta == nil {
		return nil
	}
	for _, entry := range meta.xattrs {
		if err := unix.Fsetxattr(fd, entry.name, entry.value, 0); err != nil {
			return fmt.Errorf("preserve access metadata (%s) on %q: %w", entry.name, rawPath, err)
		}
	}
	return nil
}
