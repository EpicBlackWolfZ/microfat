//go:build unix

package runtimeinfo

import (
	"fmt"
	"os"
	"syscall"
)

func openRegularNonblock(path string) (*os.File, os.FileInfo, error) {
	// #nosec G304 -- path is resolved and validated by ResolveVerifiedExecutable
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	// #nosec G115 -- fd returned from successful syscall.Open is non-negative
	f := os.NewFile(uintptr(fd), path)
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%w: %s is not a regular file", ErrInvalidContainer, path)
	}
	return f, info, nil
}
