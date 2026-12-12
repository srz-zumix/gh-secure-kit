//go:build !windows

package urlverify

import "os"

func fingerprintKeyFileIsReadableByOthers(info os.FileInfo) bool {
	return info.Mode().Perm()&0o077 != 0
}
