package webapi

import (
	"strings"

	"github.com/xbuyan/kinga/internal/log"
)

// VerifyLog checks a pasted JSONL log chain with the same rules as the
// CLI. An empty log is reported as such, not as a verified chain.
func VerifyLog(text string) Result {
	if strings.TrimSpace(text) == "" {
		return Result{Error: "No records: the log is empty."}
	}
	if err := log.VerifyReader(strings.NewReader(text)); err != nil {
		return Result{Error: "Log verification failed: " + err.Error()}
	}
	return Result{Value: "The log chain verifies."}
}
