package pack

import (
	"fmt"
	"os"
	"strconv"
)

// SourceDateEpochEnv names the standard environment variable overriding packaging and trim timestamps.
const SourceDateEpochEnv = "SOURCE_DATE_EPOCH"

// ParseSourceDateEpoch resolves SOURCE_DATE_EPOCH as signed ASCII base-10 Unix seconds
// without modifying the inherited process environment. Returns (nil, nil) when unset.
func ParseSourceDateEpoch() (*int64, error) {
	raw, present := os.LookupEnv(SourceDateEpochEnv)
	if !present {
		return nil, nil
	}
	epoch, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid %s %q: expected signed ASCII base-10 integer Unix seconds in the int64 range; "+
			"unset the variable to use the current time: %w", SourceDateEpochEnv, raw, err)
	}
	return &epoch, nil
}
