package credential

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestExpiredCleanupCannotDeleteAReusedOperationsFile(t *testing.T) {
	f := protocolSetup(t)
	values := map[string]json.RawMessage{"client_id": json.RawMessage(`"synthetic-id"`), "client_secret": json.RawMessage(`"` + sentinel + `"`), "file": json.RawMessage(`"synthetic-file"`)}
	for _, pauseDelete := range []bool{false, true} {
		name := "stale record"
		requestName := "cleanup-stale-record"
		if pauseDelete {
			name, requestName = "replaced file", "cleanup-replaced-file"
		}
		t.Run(name, func(t *testing.T) {
			creation := f.commitRequest(requestName, "alice")
			opened := f.open(t, creation)
			_, err := f.commitSave(t, f.service, "alice", opened.ID, values)
			require.NoError(t, err)
			stored, err := f.service.store.read(t.Context(), opened.ID)
			require.NoError(t, err)
			stored.ExpiresAt = time.Now().Add(-retention - fileGrace - time.Second)
			require.NoError(t, f.service.store.put(t.Context(), stored))
			staleOperation, cleanupOperation := *stored, *stored
			started, resume, done := make(chan struct{}), make(chan struct{}, 1), make(chan struct{})
			t.Cleanup(func() { close(resume) })
			stale := f.withTransport(t, func(request *http.Request) bool {
				if pauseDelete && request.Method == http.MethodDelete && request.URL.Path == "/api/v1/namespaces/agent-platform-credential-api/secrets/"+fileName(opened.ID) {
					close(started)
					<-resume
				}
				return false
			})
			if pauseDelete {
				go func() {
					defer close(done)
					stale.store.expireFile(t.Context(), &staleOperation)
				}()
				require.Eventually(t, func() bool {
					select {
					case <-started:
						return true
					default:
						return false
					}
				}, 5*time.Second, 10*time.Millisecond)
			}
			f.service.store.expireFile(t.Context(), &cleanupOperation)
			require.Equal(t, fileExpired, cleanupOperation.FileState)
			reopened := f.open(t, creation)
			require.Equal(t, opened.ID, reopened.ID)
			_, err = f.commitSave(t, f.service, "alice", reopened.ID, values)
			require.NoError(t, err)
			files := f.admin.CoreV1().Secrets(f.service.configuration.Namespace)
			before, err := files.Get(t.Context(), fileName(reopened.ID), metav1.GetOptions{})
			require.NoError(t, err)
			if pauseDelete {
				resume <- struct{}{}
				require.Eventually(t, func() bool {
					select {
					case <-done:
						return true
					default:
						return false
					}
				}, 5*time.Second, 10*time.Millisecond)
			} else {
				stale.store.expireFile(t.Context(), &staleOperation)
			}
			after, err := files.Get(t.Context(), fileName(reopened.ID), metav1.GetOptions{})
			require.NoError(t, err)
			require.Equal(t, before.UID, after.UID)
			file, err := f.service.FetchFile(t.Context(), managerIdentity, reopened.ID)
			require.NoError(t, err)
			require.Equal(t, before.Data[fileKey], file.Content)
		})
	}
}
