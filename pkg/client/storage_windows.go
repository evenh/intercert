//go:build windows

package client

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// storageDACL gives full access to SYSTEM, the Administrators and the owner, and to no other
// user. The directories and files in the storage directory inherit it.
const storageDACL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)"

// makeStorage makes the storage directory and sets a protected DACL on it. A new directory
// under C:\ or C:\ProgramData inherits read access for all users, and the storage has the
// private keys. If another user owns the directory, makeStorage returns an error. That user
// can change the DACL and can put a key in the directory before the first start.
func makeStorage(dir string) error {
	if err := os.MkdirAll(dir, identityDirMode); err != nil {
		return fmt.Errorf("make the storage directory: %w", err)
	}
	if err := checkOwner(dir); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(storageDACL)
	if err != nil {
		return fmt.Errorf("parse the DACL of the storage directory: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("read the DACL of the storage directory: %w", err)
	}
	// SetNamedSecurityInfo also gives the inherited entries to the files that exist.
	err = windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
	if err != nil {
		return fmt.Errorf("set the DACL of %s: %w", dir, err)
	}
	return nil
}

// checkOwner returns an error if the owner of the file or directory dir is not SYSTEM, the
// Administrators or the user of the process.
func checkOwner(dir string) error {
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read the owner of %s: %w", dir, err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("read the owner of %s: %w", dir, err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("read the user of the process: %w", err)
	}
	if owner.Equals(user.User.Sid) {
		return nil
	}
	for _, t := range []windows.WELL_KNOWN_SID_TYPE{windows.WinLocalSystemSid, windows.WinBuiltinAdministratorsSid} {
		sid, sidErr := windows.CreateWellKnownSid(t)
		if sidErr != nil {
			return fmt.Errorf("make a well-known SID: %w", sidErr)
		}
		if owner.Equals(sid) {
			return nil
		}
	}
	return fmt.Errorf("%s has the owner %s: "+
		"set the owner to SYSTEM, the Administrators or the user of the client", dir, owner)
}

// CheckConfigFile returns an error if the owner of the configuration file at path is not SYSTEM,
// the Administrators or the user of the client. The configuration gives the commands of the
// hooks, which run as the client.
// ponytail: the owner only. A DACL that gives write access to other users passes. Read the DACL
// with GetEffectiveRightsFromAcl if a machine needs it.
func CheckConfigFile(path string) error {
	return checkOwner(path)
}
