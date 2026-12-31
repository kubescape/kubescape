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
	group *windows.SID
}

func readOwnershipFromFile(f *os.File, _ fs.FileInfo, rawPath string) (*existingOwnership, error) {
	sd, err := windows.GetSecurityInfo(
		windows.Handle(f.Fd()),
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION,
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
	group, _, err := sd.Group()
	if err != nil {
		return nil, fmt.Errorf("read group for %q: %w", rawPath, err)
	}
	if owner == nil && group == nil {
		return nil, nil
	}
	return &existingOwnership{sd: sd, owner: owner, group: group}, nil
}

func currentOwnership(f *os.File) (*windows.SID, *windows.SID, *windows.SECURITY_DESCRIPTOR, error) {
	sd, err := windows.GetSecurityInfo(
		windows.Handle(f.Fd()),
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION,
	)
	if err != nil {
		return nil, nil, nil, err
	}
	if sd == nil {
		return nil, nil, nil, nil
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return nil, nil, sd, err
	}
	group, _, err := sd.Group()
	if err != nil {
		return nil, nil, sd, err
	}
	return owner, group, sd, nil
}

func applyOwnership(temp *os.File, rawPath string, ownership *existingOwnership) error {
	if ownership == nil || (ownership.owner == nil && ownership.group == nil) {
		return nil
	}
	owner, group, currentSD, err := currentOwnership(temp)
	if err != nil {
		return fmt.Errorf("inspect temporary output ownership for %q: %w", rawPath, err)
	}
	ownerMatches := ownership.owner == nil || (owner != nil && owner.Equals(ownership.owner))
	groupMatches := ownership.group == nil || (group != nil && group.Equals(ownership.group))
	runtime.KeepAlive(currentSD)
	if ownerMatches && groupMatches {
		return nil
	}

	ownerHandle, err := reopenWithAccess(windows.Handle(temp.Fd()), windows.WRITE_OWNER|windows.READ_CONTROL|windows.SYNCHRONIZE)
	if err != nil {
		return fmt.Errorf("open temporary output for ownership update on %q: %w", rawPath, err)
	}
	defer func() {
		_ = windows.CloseHandle(ownerHandle)
	}()

	var secInfo windows.SECURITY_INFORMATION
	var setOwner, setGroup *windows.SID
	if !ownerMatches {
		secInfo |= windows.OWNER_SECURITY_INFORMATION
		setOwner = ownership.owner
	}
	if !groupMatches {
		secInfo |= windows.GROUP_SECURITY_INFORMATION
		setGroup = ownership.group
	}
	setErr := windows.SetSecurityInfo(
		ownerHandle,
		windows.SE_FILE_OBJECT,
		secInfo,
		setOwner,
		setGroup,
		nil,
		nil,
	)
	runtime.KeepAlive(ownership.sd)
	if setErr != nil {
		return fmt.Errorf("preserve ownership on %q: %w", rawPath, setErr)
	}
	return nil
}
