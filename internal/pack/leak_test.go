package pack

import (
	"os"
	"testing"

	"github.com/nodewright/microfat/internal/testutil"
)

func TestMain(m *testing.M) {
	os.Exit(testutil.CheckLeaksIfEnabled(m))
}
