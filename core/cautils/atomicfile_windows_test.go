//go:build windows

package cautils

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestWriteFileAtomically_PreservesDACLOnWindows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	require.NoError(t, os.WriteFile(path, []byte("initial report"), 0o600))

	ownerSD, err := windows.GetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if errors.Is(err, windows.ERROR_NOT_SUPPORTED) || errors.Is(err, windows.ERROR_INVALID_FUNCTION) {
		t.Skip("filesystem does not support Windows ACLs")
	}
	require.NoError(t, err)
	ownerSID, _, err := ownerSD.Owner()
	require.NoError(t, err)
	readerSID, err := windows.CreateWellKnownSid(windows.WinAuthenticatedUserSid)
	require.NoError(t, err)

	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(ownerSID)
	pinner.Pin(readerSID)

	dacl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(ownerSID),
			},
		},
		{
			AccessPermissions: windows.GENERIC_READ,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(readerSID),
			},
		},
	}, nil)
	require.NoError(t, err)

	err = windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
	if errors.Is(err, windows.ERROR_NOT_SUPPORTED) || errors.Is(err, windows.ERROR_INVALID_FUNCTION) {
		t.Skip("filesystem does not support Windows ACLs")
	}
	require.NoError(t, err)

	beforeSD, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	require.NoError(t, err)

	require.NoError(t, WriteFileAtomically(path, []byte("updated report"), 0o600))

	afterSD, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	require.NoError(t, err)
	afterControl, _, err := afterSD.Control()
	require.NoError(t, err)
	assert.NotZero(t, afterControl&windows.SE_DACL_PROTECTED)
	assert.Equal(t, beforeSD.String(), afterSD.String())

	afterOwnerSD, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	require.NoError(t, err)
	afterOwner, _, err := afterOwnerSD.Owner()
	require.NoError(t, err)
	require.NotNil(t, afterOwner)
	assert.True(t, afterOwner.Equals(ownerSID), "replacement must preserve the owner")

	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "updated report", string(got))
}

func TestWriteFileAtomically_OwnershipFailureLeavesDestinationIntactOnWindows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	original := []byte("initial report")
	require.NoError(t, os.WriteFile(path, original, 0o600))

	if _, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION); err != nil {
		if errors.Is(err, windows.ERROR_NOT_SUPPORTED) || errors.Is(err, windows.ERROR_INVALID_FUNCTION) {
			t.Skip("filesystem does not support Windows ownership")
		}
		require.NoError(t, err)
	}

	simulatedErr := errors.New("owner update denied")
	origHook := atomicWriteApplyOwnershipHook
	t.Cleanup(func() { atomicWriteApplyOwnershipHook = origHook })
	atomicWriteApplyOwnershipHook = func() error {
		return simulatedErr
	}

	err := WriteFileAtomically(path, []byte("updated report"), 0o600)
	require.ErrorIs(t, err, simulatedErr)

	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, original, got)
	assert.Empty(t, atomicTempFiles(t, path))
}
