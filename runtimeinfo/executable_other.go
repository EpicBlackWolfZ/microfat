//go:build !unix

package runtimeinfo

import (
	"fmt"
	"os"
)

func openRegularNonblock(path string) (*os.File, os.FileInfo, error) {
	// #nosec G304 -- path is resolved and validated by ResolveVerifiedExecutable
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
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
