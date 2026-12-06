//go:build !windows

package waf

import "os"

func setGroup(path string) error {
	return os.Chown(path, -1, os.Getegid())
}
