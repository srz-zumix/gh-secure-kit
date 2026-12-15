//go:build windows

package urlverify

import "os"

func fingerprintKeyFileIsReadableByOthers(os.FileInfo) bool {
	return false
}
