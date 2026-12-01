package credential

import (
	"encoding/json"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestManagerAcknowledgementCannotDeleteAReusedOperationsFile(t *testing.T) {
	f := protocolSetup(t)
	logged := auditLog(t)
	values := map[string]json.RawMessage{"client_id": json.RawMessage(`"synthetic-id"`), "client_secret": json.RawMessage(`"` + sentinel + `"`), "file": json.RawMessage(`"synthetic-file"`)}
	creation := f.commitRequest("acknowledgement-reuse", "alice")
	opened := f.open(t, creation)
	_, err := f.commitSave(t, f.service, "alice", opened.ID, values)
	require.NoError(t, err)
	stored, err := f.service.store.read(t.Context(), opened.ID)
	require.NoError(t, err)
	oldETag := strconv.Quote(stored.WriteResourceVersion)
	stored.ExpiresAt = time.Now().Add(-retention - fileGrace - time.Second)
	require.NoError(t, f.service.store.put(t.Context(), stored))
	f.service.store.expireFile(t.Context(), stored)
	require.Equal(t, fileExpired, stored.FileState)
	reopened := f.open(t, creation)
	require.Equal(t, opened.ID, reopened.ID)
	_, err = f.commitSave(t, f.service, "alice", reopened.ID, values)
	require.NoError(t, err)
	files := f.admin.CoreV1().Secrets(f.service.configuration.Namespace)
	before, err := files.Get(t.Context(), fileName(reopened.ID), metav1.GetOptions{})
	require.NoError(t, err)
	status, body, _ := protocolRequest(t, f.client(t), http.MethodDelete, f.standalone.URL+managerAPI+"/"+opened.ID+"/file", nil, map[string]string{"Authorization": "Bearer " + f.managerToken, "If-Match": oldETag})
	after, err := files.Get(t.Context(), fileName(reopened.ID), metav1.GetOptions{})
	require.NoError(t, err, "an acknowledgement for the old file must preserve the new file")
	require.Equal(t, before.UID, after.UID)
	require.Equal(t, http.StatusPreconditionFailed, status, string(body))
	require.Empty(t, logged(opened.ID, "file-acknowledged"))
	refusals := logged("", "refused-manager")
	require.NotEmpty(t, refusals)
	require.Equal(t, "acknowledgement is for another file version", refusals[len(refusals)-1]["reason"])
}

func TestFileAcknowledgementRequiresTheFetchedStrongETag(t *testing.T) {
	f := protocolSetup(t)
	values := map[string]json.RawMessage{"client_id": json.RawMessage(`"synthetic-id"`), "client_secret": json.RawMessage(`"` + sentinel + `"`), "file": json.RawMessage(`"synthetic-file"`)}
	for _, test := range []struct {
		name    string
		headers func(string) []string
		status  int
	}{
		{"missing", func(string) []string { return nil }, http.StatusPreconditionRequired},
		{"wildcard", func(string) []string { return []string{"*"} }, http.StatusBadRequest},
		{"weak", func(tag string) []string { return []string{"W/" + tag} }, http.StatusPreconditionFailed},
		{"different", func(string) []string { return []string{`"different"`} }, http.StatusPreconditionFailed},
		{"malformed", func(tag string) []string { return []string{tag + ", invalid"} }, http.StatusBadRequest},
		{"strong", func(tag string) []string { return []string{tag} }, http.StatusNoContent},
		{"mixed-list", func(tag string) []string { return []string{`"other,tag", W/` + tag + ", " + tag} }, http.StatusNoContent},
		{"multiple-lines", func(tag string) []string { return []string{`"other,tag"`, tag} }, http.StatusNoContent},
	} {
		t.Run(test.name, func(t *testing.T) {
			opened := f.open(t, f.commitRequest("ack-"+test.name, "alice"))
			_, err := f.commitSave(t, f.service, "alice", opened.ID, values)
			require.NoError(t, err)
			address := f.standalone.URL + managerAPI + "/" + opened.ID + "/file"
			status, file, headers := protocolRequest(t, f.client(t), http.MethodGet, address, nil, map[string]string{"Authorization": "Bearer " + f.managerToken})
			require.Equal(t, http.StatusOK, status)
			tag := headers.Get("ETag")
			require.NotEmpty(t, tag)
			request, err := http.NewRequestWithContext(t.Context(), http.MethodDelete, address, nil)
			require.NoError(t, err)
			request.Header.Set("Authorization", "Bearer "+f.managerToken)
			for _, value := range test.headers(tag) {
				request.Header.Add("If-Match", value)
			}
			response, err := f.client(t).Do(request)
			require.NoError(t, err)
			require.NoError(t, response.Body.Close())
			require.Equal(t, test.status, response.StatusCode)
			require.Empty(t, response.Header.Get("ETag"))
			if test.status != http.StatusNoContent {
				status, again, headers := protocolRequest(t, f.client(t), http.MethodGet, address, nil, map[string]string{"Authorization": "Bearer " + f.managerToken})
				require.Equal(t, http.StatusOK, status)
				require.Equal(t, file, again)
				require.Equal(t, tag, headers.Get("ETag"))
			} else {
				manager := f.managerClient(t, f.managerToken)
				require.NoError(t, manager.AcknowledgeFile(t.Context(), opened.ID, tag))
				status, _, _ := protocolRequest(t, f.client(t), http.MethodDelete, address, nil, map[string]string{"Authorization": "Bearer " + f.managerToken, "If-Match": `"different"`})
				require.Equal(t, http.StatusPreconditionFailed, status)
			}
		})
	}
}
