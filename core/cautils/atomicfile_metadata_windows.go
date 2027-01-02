//go:build windows

package cautils

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"runtime"
	"syscall"

	"golang.org/x/sys/windows"
)

var (
	kernel32DLL    = windows.NewLazySystemDLL("kernel32.dll")
	procReOpenFile = kernel32DLL.NewProc("ReOpenFile")
)

type existingAccessMetadata struct {
	sd        *windows.SECURITY_DESCRIPTOR
	dacl      *windows.ACL
	protected bool
}

func readAccessMetadataFromFile(f *os.File, rawPath string) (*existingAccessMetadata, error) {
	sd, err := windows.GetSecurityInfo(
		windows.Handle(f.Fd()),
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		if errors.Is(err, windows.ERROR_NOT_SUPPORTED) || errors.Is(err, windows.ERROR_INVALID_FUNCTION) {
			return nil, nil
		}
		return nil, fmt.Errorf("read access metadata for %q: %w", rawPath, err)
	}
	control, _, err := sd.Control()
	if err != nil {
		return nil, fmt.Errorf("read security descriptor control for %q: %w", rawPath, err)
	}
	if control&windows.SE_DACL_PRESENT == 0 {
		return nil, nil
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return nil, fmt.Errorf("read DACL for %q: %w", rawPath, err)
	}
	if dacl == nil {
		return nil, nil
	}
	return &existingAccessMetadata{
		sd:        sd,
		dacl:      dacl,
		protected: control&windows.SE_DACL_PROTECTED != 0,
	}, nil
}

func reopenWithAccess(h windows.Handle, desiredAccess uint32) (windows.Handle, error) {
	r1, _, callErr := procReOpenFile.Call(
		uintptr(h),
		uintptr(desiredAccess),
		uintptr(windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE),
		0,
	)
	newHandle := windows.Handle(r1)
	if newHandle == windows.InvalidHandle || newHandle == 0 {
		if callErr != nil && !errors.Is(callErr, syscall.Errno(0)) {
			return windows.InvalidHandle, callErr
		}
		return windows.InvalidHandle, windows.ERROR_ACCESS_DENIED
	}
	return newHandle, nil
}

func reopenWithWriteDAC(h windows.Handle) (windows.Handle, error) {
	return reopenWithAccess(h, windows.WRITE_DAC|windows.READ_CONTROL|windows.SYNCHRONIZE)
}

func prepareTempForModeAndMetadata(temp *os.File, rawPath string, mode fs.FileMode, _ bool, meta *existingAccessMetadata) error {
	if atomicWriteApplyAccessMetadataHook != nil {
		if err := atomicWriteApplyAccessMetadataHook(); err != nil {
			return fmt.Errorf("preserve access metadata on %q: %w", rawPath, err)
		}
	}
	if meta != nil && meta.dacl != nil {
		dacHandle, openErr := reopenWithWriteDAC(windows.Handle(temp.Fd()))
		if openErr != nil {
			return fmt.Errorf("open temporary output for DACL update on %q: %w", rawPath, openErr)
		}
		defer func() {
			_ = windows.CloseHandle(dacHandle)
		}()

		secInfo := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION)
		if meta.protected {
			secInfo |= windows.PROTECTED_DACL_SECURITY_INFORMATION
		} else {
			secInfo |= windows.UNPROTECTED_DACL_SECURITY_INFORMATION
		}
		setErr := windows.SetSecurityInfo(
			dacHandle,
			windows.SE_FILE_OBJECT,
			secInfo,
			nil,
			nil,
			meta.dacl,
			nil,
		)
		runtime.KeepAlive(meta.sd)
		if setErr != nil {
			return fmt.Errorf("preserve access metadata on %q: %w", rawPath, setErr)
		}
	}
	if err := temp.Chmod(mode); err != nil {
		return fmt.Errorf("set permissions on temporary output for %q: %w", rawPath, err)
	}
	return nil
}
