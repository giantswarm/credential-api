package credential

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/getsops/sops/v3/cmd/sops/formats"
	"github.com/getsops/sops/v3/decrypt"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/yaml"
)

func (f *protocolFixture) commitRequest(name, subject string) Create {
	creation := f.request(name, subject)
	creation.Mode, creation.Recipients = modeCommit, []string{f.commitKey.Recipient().String()}
	return creation
}

func (f *protocolFixture) commitSave(t *testing.T, service *Service, subject, id string, values map[string]json.RawMessage) (*Status, error) {
	t.Helper()
	person, token := Person{Issuer: f.idp.server.URL, Subject: subject}, f.idp.token(t, subject, "")
	confirmation, err := service.Confirm(t.Context(), person, token, id)
	if err != nil {
		return nil, err
	}
	return service.Save(t.Context(), person, token, id, Save{Version: confirmation.Version, Confirmation: confirmation.Confirmation, Values: values})
}

// abandon stores the operation as claimed by an attempt that outlived the save, as a replica that
// stopped mid-save leaves it.
func (f *protocolFixture) abandon(t *testing.T, id string) *Operation {
	t.Helper()
	stored, err := f.service.store.read(t.Context(), id)
	require.NoError(t, err)
	stored.claim(time.Now().Add(-saveBudget - time.Second))
	require.NoError(t, f.service.store.put(t.Context(), stored))
	return stored
}

func (f *protocolFixture) commitMode(t *testing.T) {
	t.Run("recovery failures", f.commitRecovery)
	t.Run("admission and authorization", f.commitAdmission)
	files := f.admin.CoreV1().Secrets("agent-platform-credential-api")
	tenant := f.admin.CoreV1().Secrets("tenant")
	values := map[string]json.RawMessage{"client_id": json.RawMessage(`"synthetic-id"`), "client_secret": json.RawMessage(`"` + sentinel + `"`), "file": json.RawMessage(`"synthetic-file"`)}
	noFile := func(t *testing.T, id string) {
		t.Helper()
		_, err := files.Get(t.Context(), fileName(id), metav1.GetOptions{})
		require.True(t, apierrors.IsNotFound(err), "no file for %s: %v", id, err)
	}

	t.Run("an editor without Secret rights is refused before any file exists", func(t *testing.T) {
		logged := auditLog(t)
		operation := f.open(t, f.commitRequest("commit-editor", "editor"))
		editor, token := Person{Issuer: f.idp.server.URL, Subject: "editor"}, f.idp.token(t, "editor", "")
		_, err := f.service.Confirm(t.Context(), editor, token, operation.ID)
		require.ErrorIs(t, err, errSecretWriteDenied)
		stored, err := f.service.store.read(t.Context(), operation.ID)
		require.NoError(t, err)
		_, err = f.service.Save(t.Context(), editor, token, operation.ID, Save{Version: stored.Version, Confirmation: stored.Confirmation, Values: values})
		require.ErrorIs(t, err, errSecretWriteDenied)
		noFile(t, operation.ID)
		stored, err = f.service.store.read(t.Context(), operation.ID)
		require.NoError(t, err)
		require.Equal(t, pending, stored.State)
		require.Empty(t, stored.File)
		refusals := logged(operation.ID, "refused")
		require.Len(t, refusals, 2)
		for index, refusal := range refusals {
			require.Equal(t, []string{"access review denied create on the Secret", "Secret write: Forbidden (403)"}[index], refusal["reason"])
			require.Equal(t, modeCommit, refusal["mode"])
		}
		require.Empty(t, logged(operation.ID, "attempt"))
	})

	t.Run("a Secret already in the cluster needs a replacement", func(t *testing.T) {
		creation := f.commitRequest("commit-exists", "alice")
		_, err := tenant.Create(t.Context(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: creation.Secret}, Type: corev1.SecretTypeOpaque}, metav1.CreateOptions{})
		require.NoError(t, err)
		operation := f.open(t, creation)
		_, err = f.commitSave(t, f.service, "alice", operation.ID, values)
		require.ErrorIs(t, err, errSecretExists)
		status, _ := problem(err)
		require.Equal(t, http.StatusConflict, status)
		creation.RequestID, creation.Replace = "commit-exists-replace", true
		operation = f.open(t, creation)
		saved, err := f.commitSave(t, f.service, "alice", operation.ID, values)
		require.NoError(t, err)
		require.Equal(t, complete, saved.State)
		existing, err := tenant.Get(t.Context(), creation.Secret, metav1.GetOptions{})
		require.NoError(t, err)
		require.Empty(t, existing.Data, "commit mode never writes the Secret in the cluster")
	})

	t.Run("values above the Secret limit are refused before the claim", func(t *testing.T) {
		creation := f.commitRequest("commit-large", "alice")
		creation.Fields = Fields{Type: "object", Properties: map[string]Field{}}
		large := map[string]json.RawMessage{}
		for index := range 12 {
			name := fmt.Sprintf("part_%02d", index)
			creation.Fields.Properties[name] = Field{Type: fieldTypeString, WriteOnly: true, MaxLength: 65536}
			large[name] = json.RawMessage(`"` + strings.Repeat("a", 65536) + `"`)
		}
		operation := f.open(t, creation)
		_, err := f.commitSave(t, f.service, "alice", operation.ID, large)
		require.ErrorIs(t, err, errFileTooLarge)
		status, detail := problem(err)
		require.Equal(t, http.StatusBadRequest, status)
		require.Contains(t, detail, "1 MiB")
		stored, err := f.service.store.read(t.Context(), operation.ID)
		require.NoError(t, err)
		require.Equal(t, pending, stored.State)
		require.Empty(t, stored.File)
		noFile(t, operation.ID)
	})

	t.Run("a saved commit operation keeps one encrypted file for its manager", func(t *testing.T) {
		logged := auditLog(t)
		operation := f.open(t, f.commitRequest("commit-saved", "alice"))
		saved, err := f.commitSave(t, f.service, "alice", operation.ID, values)
		require.NoError(t, err)
		require.Equal(t, complete, saved.State)
		stored, err := f.service.store.read(t.Context(), operation.ID)
		require.NoError(t, err)
		require.Equal(t, fileWaiting, stored.File)
		file, err := files.Get(t.Context(), fileName(operation.ID), metav1.GetOptions{})
		require.NoError(t, err)
		require.True(t, *file.Immutable)
		require.Equal(t, stored.ExpiresAt.Add(fileGrace).UTC().Format(time.RFC3339), file.Annotations[expiresAtAnnotation])
		require.Equal(t, stored.attempt(), file.Annotations[attemptAnnotation])
		require.NotContains(t, string(file.Data[fileKey]), sentinel)
		t.Setenv("SOPS_AGE_KEY", f.commitKey.String())
		plain, err := decrypt.DataWithFormat(file.Data[fileKey], formats.Yaml)
		require.NoError(t, err)
		var secret corev1.Secret
		require.NoError(t, yaml.Unmarshal(plain, &secret))
		require.Equal(t, "tenant-credential-model-commit-saved", secret.Name)
		require.Equal(t, "tenant", secret.Namespace)
		require.Equal(t, sentinel, string(secret.Data["client_secret"]))
		_, err = tenant.Get(t.Context(), secret.Name, metav1.GetOptions{})
		require.True(t, apierrors.IsNotFound(err), "commit mode never writes the Secret in the cluster")
		for _, outcome := range []string{"attempt", "complete"} {
			records := logged(operation.ID, outcome)
			require.Len(t, records, 1, outcome)
			require.Equal(t, modeCommit, records[0]["mode"])
		}
		again, err := f.service.Save(t.Context(), stored.Person, f.idp.token(t, "alice", ""), operation.ID, Save{})
		require.NoError(t, err)
		require.Equal(t, complete, again.State)
		require.Len(t, logged(operation.ID, "attempt"), 1, "a saved operation never writes again")
	})

	t.Run("recovery reads the file by name", func(t *testing.T) {
		logged := auditLog(t)
		restarted, err := New(f.service.configuration, f.base)
		require.NoError(t, err)

		before := f.open(t, f.commitRequest("commit-crash-before", "alice"))
		f.abandon(t, before.ID)
		status, err := restarted.ManagerStatus(t.Context(), managerIdentity, before.ID)
		require.NoError(t, err)
		require.Equal(t, pending, status.State, "no file: the operation goes back to pending")
		saved, err := f.commitSave(t, restarted, "alice", before.ID, values)
		require.NoError(t, err)
		require.Equal(t, complete, saved.State)

		after := f.open(t, f.commitRequest("commit-crash-after", "alice"))
		stored := f.abandon(t, after.ID)
		_, err = files.Create(t.Context(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: fileName(after.ID), Annotations: map[string]string{attemptAnnotation: stored.attempt()}}, Data: map[string][]byte{fileKey: []byte("sealed")}}, metav1.CreateOptions{})
		require.NoError(t, err)
		status, err = restarted.ManagerStatus(t.Context(), managerIdentity, after.ID)
		require.NoError(t, err)
		require.Equal(t, complete, status.State, "the attempt's file: the operation completes")
		require.Len(t, logged(after.ID, "complete"), 1)

		stale := f.open(t, f.commitRequest("commit-crash-stale", "alice"))
		f.abandon(t, stale.ID)
		_, err = files.Create(t.Context(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: fileName(stale.ID), Annotations: map[string]string{attemptAnnotation: "an earlier attempt"}}, Data: map[string][]byte{fileKey: []byte("stale")}}, metav1.CreateOptions{})
		require.NoError(t, err)
		status, err = restarted.ManagerStatus(t.Context(), managerIdentity, stale.ID)
		require.NoError(t, err)
		require.Equal(t, pending, status.State, "an earlier attempt's file is not this attempt's")
		saved, err = f.commitSave(t, restarted, "alice", stale.ID, values)
		require.NoError(t, err)
		require.Equal(t, complete, saved.State)
		stored, err = f.service.store.read(t.Context(), stale.ID)
		require.NoError(t, err)
		replaced, err := files.Get(t.Context(), fileName(stale.ID), metav1.GetOptions{})
		require.NoError(t, err)
		require.Equal(t, stored.attempt(), replaced.Annotations[attemptAnnotation])
		require.NotEqual(t, "stale", string(replaced.Data[fileKey]))
	})

	t.Run("a lost answer to the file write is read back, never uncertain", func(t *testing.T) {
		base := rest.CopyConfig(f.base)
		base.WrapTransport = func(next http.RoundTripper) http.RoundTripper {
			return transportFunc(func(request *http.Request) (*http.Response, error) {
				response, err := next.RoundTrip(request)
				if request.Method == http.MethodPost && request.URL.Path == "/api/v1/namespaces/agent-platform-credential-api/secrets" {
					if response != nil {
						_, _ = io.Copy(io.Discard, response.Body)
						_ = response.Body.Close()
					}
					return nil, io.ErrUnexpectedEOF
				}
				return response, err
			})
		}
		interrupted, err := New(f.service.configuration, base)
		require.NoError(t, err)
		operation := f.open(t, f.commitRequest("commit-lost-answer", "alice"))
		saved, err := f.commitSave(t, interrupted, "alice", operation.ID, values)
		require.NoError(t, err)
		require.Equal(t, complete, saved.State)
	})

	t.Run("an expired file is deleted by name", func(t *testing.T) {
		operation := f.open(t, f.commitRequest("commit-expiry", "alice"))
		_, err := f.commitSave(t, f.service, "alice", operation.ID, values)
		require.NoError(t, err)
		stored, err := f.service.store.read(t.Context(), operation.ID)
		require.NoError(t, err)
		stored.ExpiresAt = time.Now().Add(-fileGrace - time.Second)
		require.NoError(t, f.service.store.put(t.Context(), stored))
		f.service.store.expireOperations(t.Context())
		noFile(t, operation.ID)
		stored, err = f.service.store.read(t.Context(), operation.ID)
		require.NoError(t, err)
		require.Equal(t, fileExpired, stored.File)
		require.Equal(t, complete, stored.State)
	})
}
