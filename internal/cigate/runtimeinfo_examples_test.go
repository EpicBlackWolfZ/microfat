package cigate

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRuntimeinfoExamplesTaskAndWorkflowContract(t *testing.T) {
	t.Parallel()
	taskfile, err := os.ReadFile(filepath.Join("..", "..", "Taskfile.yml"))
	require.NoError(t, err)
	text := string(taskfile)
	assert.Contains(t, text, "./internal/cmd/runtimeinfo-examples",
		"test-runtimeinfo-examples must invoke the checked Go helper instead of raw mod tidy -diff")
	assert.Contains(t, text, "for module in examples/runtimeinfo/prometheus examples/runtimeinfo/opentelemetry",
		"task tidy must keep isolated runtimeinfo examples synchronized")

	ci := readWorkflow(t, "ci.yml")
	var ranExamples bool
	for _, step := range ci.Jobs["lint"].Steps {
		if step.Run == "task test-runtimeinfo-examples" {
			ranExamples = true
		}
	}
	assert.True(t, ranExamples, "CI lint job must run task test-runtimeinfo-examples")
}
