//go:build windows

package cautils

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"runtime"

	"golang.org/x/sys/windows"
)

type existingOwnership struct {
	sd    *windows.SECURITY_DESCRIPTOR
	owner *windows.SID
}

func readOwnershipFromFile(f *os.File, _ fs.FileInfo, rawPath string) (*existingOwnership, error) {
	sd, err := windows.GetSecurityInfo(
		windows.Handle(f.Fd()),
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION,
	)
	if err != nil {
		if errors.Is(err, windows.ERROR_NOT_SUPPORTED) || errors.Is(err, windows.ERROR_INVALID_FUNCTION) {
			return nil, nil
		}
		return nil, fmt.Errorf("read ownership for %q: %w", rawPath, err)
	}
	if sd == nil {
		return nil, nil
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return nil, fmt.Errorf("read owner for %q: %w", rawPath, err)
	}
	if owner == nil {
		return nil, nil
	}
	return &existingOwnership{sd: sd, owner: owner}, nil
}

func currentOwner(f *os.File) (*windows.SID, *windows.SECURITY_DESCRIPTOR, error) {
	sd, err := windows.GetSecurityInfo(
		windows.Handle(f.Fd()),
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION,
	)
	if err != nil {
		return nil, nil, err
	}
	if sd == nil {
		return nil, nil, nil
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return nil, sd, err
	}
	return owner, sd, nil
}

func applyOwnership(temp *os.File, rawPath string, ownership *existingOwnership) error {
	if ownership == nil || ownership.owner == nil {
		return nil
	}
	owner, currentSD, err := currentOwner(temp)
	if err != nil {
		return fmt.Errorf("inspect temporary output ownership for %q: %w", rawPath, err)
	}
	if owner != nil && owner.Equals(ownership.owner) {
		runtime.KeepAlive(currentSD)
		return nil
	}

	ownerHandle, err := reopenWithAccess(windows.Handle(temp.Fd()), windows.WRITE_OWNER|windows.READ_CONTROL|windows.SYNCHRONIZE)
	if err != nil {
		return fmt.Errorf("open temporary output for ownership update on %q: %w", rawPath, err)
	}
	defer func() {
		_ = windows.CloseHandle(ownerHandle)
	}()

	setErr := windows.SetSecurityInfo(
		ownerHandle,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION,
		ownership.owner,
		nil,
		nil,
		nil,
	)
	runtime.KeepAlive(ownership.sd)
	if setErr != nil {
		return fmt.Errorf("preserve ownership on %q: %w", rawPath, setErr)
	}
	return nil
}
