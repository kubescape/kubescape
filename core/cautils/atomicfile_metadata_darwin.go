//go:build darwin

package cautils

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	darwinAttrBitMapCount         = 5
	darwinAttrCmnExtendedSecurity = 0x00400000
	darwinAttrCmnReturnedAttrs    = 0x80000000

	darwinKauthFilesecMagic   = 0x012cc16d
	darwinKauthFilesecNoACL   = 0xffffffff
	darwinKauthFilesecMinSize = 44 // fsec_magic(4) + fsec_owner(16) + fsec_group(16) + acl_entrycount(4) + acl_flags(4)
)

type existingAccessMetadata struct {
	filesec []byte
	gid     int
}

func darwinFgetattrlist(fd int, al *unix.Attrlist, buf []byte) error {
	_, _, errno := syscall.Syscall6(
		unix.SYS_FGETATTRLIST,
		uintptr(fd),
		uintptr(unsafe.Pointer(al)),      // #nosec G103 -- required for Darwin fgetattrlist(2)
		uintptr(unsafe.Pointer(&buf[0])), // #nosec G103 -- required for Darwin fgetattrlist(2)
		uintptr(len(buf)),
		0,
		0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}

func darwinFsetattrlist(fd int, al *unix.Attrlist, buf []byte) error {
	_, _, errno := syscall.Syscall6(
		unix.SYS_FSETATTRLIST,
		uintptr(fd),
		uintptr(unsafe.Pointer(al)),      // #nosec G103 -- required for Darwin fsetattrlist(2)
		uintptr(unsafe.Pointer(&buf[0])), // #nosec G103 -- required for Darwin fsetattrlist(2)
		uintptr(len(buf)),
		0,
		0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}

func isUnsupportedDarwinACLErr(err error) bool {
	return errors.Is(err, unix.ENOTSUP) ||
		errors.Is(err, unix.EOPNOTSUPP) ||
		errors.Is(err, unix.ENOSYS)
}

func readDarwinFilesec(fd int) ([]byte, error) {
	al := unix.Attrlist{
		Bitmapcount: darwinAttrBitMapCount,
		Commonattr:  darwinAttrCmnReturnedAttrs | darwinAttrCmnExtendedSecurity,
	}
	buf := make([]byte, 4096)
	for range 4 {
		if err := darwinFgetattrlist(fd, &al, buf); err != nil {
			if isUnsupportedDarwinACLErr(err) {
				return nil, nil
			}
			return nil, err
		}
		totalLen := binary.NativeEndian.Uint32(buf[0:4])
		if totalLen > math.MaxInt32 {
			return nil, fmt.Errorf("extended security attribute length %d exceeds limit", totalLen)
		}
		if int(totalLen) > len(buf) {
			buf = make([]byte, int(totalLen))
			continue
		}
		if int(totalLen) < 32 {
			return nil, nil
		}
		returnedCmn := binary.NativeEndian.Uint32(buf[4:8])
		if returnedCmn&darwinAttrCmnExtendedSecurity == 0 {
			return nil, nil
		}
		// Layout: length(4) + attribute_set_t(20) + attrreference_t(8).
		const refOffset = 24
		dataOffset := int(int32(binary.NativeEndian.Uint32(buf[refOffset : refOffset+4])))
		dataLen := binary.NativeEndian.Uint32(buf[refOffset+4 : refOffset+8])
		if dataLen == 0 {
			return nil, nil
		}
		if dataOffset < 0 || dataLen > math.MaxInt32 {
			return nil, fmt.Errorf("invalid extended security attribute reference (offset=%d len=%d)", dataOffset, dataLen)
		}
		start := refOffset + dataOffset
		end := start + int(dataLen)
		if start < refOffset || end > len(buf) || end < start {
			return nil, fmt.Errorf("extended security attribute out of bounds (start=%d end=%d buf=%d)", start, end, len(buf))
		}
		filesec := make([]byte, int(dataLen))
		copy(filesec, buf[start:end])
		if len(filesec) < darwinKauthFilesecMinSize {
			return nil, fmt.Errorf("extended security attribute truncated (%d bytes)", len(filesec))
		}
		entryCount := binary.NativeEndian.Uint32(filesec[36:40])
		if entryCount == darwinKauthFilesecNoACL || entryCount == 0 {
			return nil, nil
		}
		// Zero owner and group GUIDs (KAUTH_NULL_GUID) so fsetattrlist only
		// copies ACL entries without attempting a privileged ownership change.
		clear(filesec[4:36])
		return filesec, nil
	}
	return nil, errors.New("extended security attribute resized repeatedly while reading")
}

func writeDarwinFilesec(fd int, filesec []byte) error {
	if len(filesec) > math.MaxInt32 {
		return fmt.Errorf("extended security attribute length %d exceeds limit", len(filesec))
	}
	al := unix.Attrlist{
		Bitmapcount: darwinAttrBitMapCount,
		Commonattr:  darwinAttrCmnExtendedSecurity,
	}
	buf := make([]byte, 8+len(filesec))
	binary.NativeEndian.PutUint32(buf[0:4], 8) // attr_dataoffset relative to attrreference_t
	binary.NativeEndian.PutUint32(buf[4:8], uint32(len(filesec)))
	copy(buf[8:], filesec)
	return darwinFsetattrlist(fd, &al, buf)
}

func clearDarwinFilesec(fd int) error {
	emptySec := make([]byte, darwinKauthFilesecMinSize)
	binary.NativeEndian.PutUint32(emptySec[0:4], darwinKauthFilesecMagic)
	binary.NativeEndian.PutUint32(emptySec[36:40], darwinKauthFilesecNoACL)
	return writeDarwinFilesec(fd, emptySec)
}

func readAccessMetadataFromFile(f *os.File, rawPath string) (*existingAccessMetadata, error) {
	gid, err := existingFileGroup(f)
	if err != nil {
		return nil, fmt.Errorf("read ownership metadata for %q: %w", rawPath, err)
	}
	filesec, err := readDarwinFilesec(int(f.Fd()))
	if err != nil {
		return nil, fmt.Errorf("read access metadata for %q: %w", rawPath, err)
	}
	return &existingAccessMetadata{filesec: filesec, gid: gid}, nil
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
	if existingRegular && (meta == nil || len(meta.filesec) == 0) {
		inherited, err := readDarwinFilesec(fd)
		if err != nil {
			return fmt.Errorf("inspect inherited access metadata on %q: %w", rawPath, err)
		}
		if len(inherited) > 0 {
			if err := clearDarwinFilesec(fd); err != nil {
				return fmt.Errorf("clear inherited access metadata on %q: %w", rawPath, err)
			}
		}
	}
	if err := temp.Chmod(mode); err != nil {
		return fmt.Errorf("set permissions on temporary output for %q: %w", rawPath, err)
	}
	if meta == nil || len(meta.filesec) == 0 {
		return nil
	}
	if err := writeDarwinFilesec(fd, meta.filesec); err != nil {
		return fmt.Errorf("preserve access metadata on %q: %w", rawPath, err)
	}
	return nil
}
