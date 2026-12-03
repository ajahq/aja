//go:build !unix

package keystore

import "io/fs"

func ownedByMe(fs.FileInfo) bool { return true }
