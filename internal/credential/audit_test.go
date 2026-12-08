package credential

import (
	"bufio"
	"bytes"
	"encoding/json"
	"log/slog"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

type lockedBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.String()
}

// captureLog sends the default logger's JSON lines to the returned buffer for the rest of the test.
func captureLog(t *testing.T) *lockedBuffer {
	t.Helper()
	buffer := &lockedBuffer{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(buffer, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return buffer
}

// auditLog captures the default logger for the rest of the test and returns the audit events
// logged so far with the given operation and outcome.
func auditLog(t *testing.T) func(operation, outcome string) []map[string]any {
	t.Helper()
	buffer := captureLog(t)
	return func(operation, outcome string) []map[string]any {
		buffer.mu.Lock()
		defer buffer.mu.Unlock()
		var entries []map[string]any
		scanner := bufio.NewScanner(bytes.NewReader(buffer.buffer.Bytes()))
		for scanner.Scan() {
			var entry map[string]any
			require.NoError(t, json.Unmarshal(scanner.Bytes(), &entry))
			if entry["msg"] == "credential audit" && entry["operation"] == operation && entry["outcome"] == outcome {
				entries = append(entries, entry)
			}
		}
		return entries
	}
}
