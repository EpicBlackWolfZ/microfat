//go:build !linux

package v050bench

import (
	"context"
	"errors"
)

type otherPlatformDeps struct{}

func newPlatformDeps() runDeps { return otherPlatformDeps{} }

func (otherPlatformDeps) prepareEnvironment(_ context.Context, _ Config, _ string) (EnvironmentInfo, buildProductSet, error) {
	return EnvironmentInfo{}, buildProductSet{}, errors.New("v0.5.0 paired benchmark collection requires Linux")
}

func (otherPlatformDeps) execMeasured(_ context.Context, _ Config, _ buildProductSet, _ execRequest) execOutcome {
	return execOutcome{ExitCode: -1, ErrText: "v0.5.0 paired benchmark execution requires Linux"}
}
