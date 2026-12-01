package credential

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/credential-api/client"
)

func (f *protocolFixture) fileRecovery(t *testing.T) {
	values := map[string]json.RawMessage{"client_id": json.RawMessage(`"synthetic-id"`), "client_secret": json.RawMessage(`"` + sentinel + `"`), "file": json.RawMessage(`"synthetic-file"`)}
	for _, resource := range []string{"configmaps", "secrets"} {
		t.Run("a failed "+resource+" read is retryable", func(t *testing.T) {
			logged := auditLog(t)
			operation := f.open(t, f.commitRequest("commit-fetch-outage-"+resource, "alice"))
			_, err := f.commitSave(t, f.service, "alice", operation.ID, values)
			require.NoError(t, err)
			failing := f.withTransport(t, func(request *http.Request) bool {
				return request.Method == http.MethodGet && strings.Contains(request.URL.Path, "/"+resource+"/")
			})
			file, err := failing.FetchFile(t.Context(), managerIdentity, operation.ID)
			require.ErrorIs(t, err, errDependencyUnavailable)
			require.NotErrorIs(t, err, errOperationGone)
			require.Empty(t, file)
			status, _ := problem(err)
			require.Equal(t, http.StatusServiceUnavailable, status)
			refusals := logged("", string(outcomeRefusedManager))
			require.NotEmpty(t, refusals)
			require.NotEmpty(t, refusals[len(refusals)-1]["reason"])
			file, err = f.service.FetchFile(t.Context(), managerIdentity, operation.ID)
			require.NoError(t, err)
			require.NotEmpty(t, file)
		})
	}

	t.Run("a failed acknowledgement record can be retried after deletion", func(t *testing.T) {
		operation := f.open(t, f.commitRequest("commit-acknowledge-outage", "alice"))
		_, err := f.commitSave(t, f.service, "alice", operation.ID, values)
		require.NoError(t, err)
		file, err := f.service.FetchFile(t.Context(), managerIdentity, operation.ID)
		require.NoError(t, err)
		failing := f.withTransport(t, func(request *http.Request) bool {
			return request.Method == http.MethodPut && strings.HasSuffix(request.URL.Path, "/credential-"+operation.ID)
		})
		require.ErrorIs(t, failing.AcknowledgeFile(t.Context(), managerIdentity, operation.ID, []string{file.ETag}), errDependencyUnavailable)
		manager := f.managerClient(t, f.managerToken)
		require.NoError(t, manager.AcknowledgeFile(t.Context(), operation.ID, file.ETag))
		require.NoError(t, manager.AcknowledgeFile(t.Context(), operation.ID, file.ETag))
		status, err := manager.Status(t.Context(), operation.ID)
		require.NoError(t, err)
		require.Equal(t, client.FileAcknowledged, status.FileState)
		_, err = manager.FetchFile(t.Context(), operation.ID)
		require.ErrorIs(t, err, client.ErrNotFound)
	})
}
