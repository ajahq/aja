// Package secretfile reads a secret file of the targets directory.
//
// The file may be a symbolic link (a Kubernetes projected volume holds each
// file as a link into a hidden directory that the kubelet replaces when the
// token rotates), so the link is resolved at each read, not once. The resolved
// file must stay inside the directory of the link, and it is opened and
// checked through the open descriptor, so the file that is
// checked is the file that is read.
package secretfile

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// maxSize is the most a secret file may hold (a token or a CA bundle).
const maxSize = 1 << 20

// Read returns the contents of the file at path. The error never holds them.
func Read(path string) ([]byte, error) {
	dir := filepath.Dir(path)
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, fmt.Errorf("secret file %s: %w", filepath.Base(path), err)
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, fmt.Errorf("secret file %s: %w", filepath.Base(path), err)
	}
	if !strings.HasPrefix(real, realDir+string(filepath.Separator)) {
		return nil, fmt.Errorf("secret file %s is a symbolic link that leaves its directory", filepath.Base(path))
	}
	f, err := os.OpenFile(real, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("secret file %s: %w", filepath.Base(path), err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	// A directory or a device is not a secret file. (A named pipe in the
	// directory of the targets can only be made by somebody who may write
	// there, who may write a file as well.)
	if st.Mode()&(os.ModeDir|os.ModeDevice|os.ModeCharDevice|os.ModeSocket) != 0 {
		return nil, fmt.Errorf("secret file %s is not a regular file", filepath.Base(path))
	}
	b, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxSize {
		return nil, fmt.Errorf("secret file %s is too large", filepath.Base(path))
	}
	return b, nil
}
