package credential

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getsops/sops/v3/cmd/sops/formats"
	"github.com/getsops/sops/v3/decrypt"
	"github.com/giantswarm/gitops-commit/forge"
	"github.com/giantswarm/gitops-commit/forge/forgetest"
	"github.com/giantswarm/gitops-commit/layout"
	"github.com/giantswarm/gitops-commit/provenance"
	"github.com/giantswarm/gitops-commit/sopsenc"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/yaml"

	"github.com/giantswarm/credential-api/client"
)

func (f *protocolFixture) commitRequest(name, subject string) Create {
	creation := f.request(name, subject)
	creation.Mode, creation.Recipients = modeCommit, []string{f.commitKey.Recipient().String()}
	return creation
}

func (f *protocolFixture) commitSave(t *testing.T, service *Service, subject, id string, values map[string]json.RawMessage) (*Status, error) {
	t.Helper()
	person, token := Person{Issuer: f.idp.server.URL, Subject: subject}, f.idp.token(t, subject, "")
	confirmation, err := service.Confirmation(t.Context(), person, token, id)
	if err != nil {
		return nil, err
	}
	return service.Save(t.Context(), person, token, id, Save{Version: confirmation.Version, Confirmation: confirmation.Confirmation, Values: values})
}

// noFile requires the operation's record to hold no encrypted file.
func (f *protocolFixture) noFile(t *testing.T, id string) {
	t.Helper()
	stored, err := f.service.store.read(t.Context(), id)
	require.NoError(t, err)
	require.Empty(t, stored.File, "no file for %s", id)
}

// abandon stores the operation as claimed by an attempt that outlived the save, as a replica that
// stopped mid-save leaves it.
func (f *protocolFixture) abandon(t *testing.T, id string) *Operation {
	t.Helper()
	stored, err := f.service.store.read(t.Context(), id)
	require.NoError(t, err)
	stored.startSave(time.Now().Add(-saveBudget - time.Second))
	require.NoError(t, f.service.store.put(t.Context(), stored))
	return stored
}

func (f *protocolFixture) commitMode(t *testing.T) {
	t.Run("recovery failures", f.commitRecovery)
	t.Run("admission and authorization", f.commitAdmission)
	tenant := f.admin.CoreV1().Secrets("tenant")
	values := map[string]json.RawMessage{"client_id": json.RawMessage(`"synthetic-id"`), "client_secret": json.RawMessage(`"` + sentinel + `"`), "file": json.RawMessage(`"synthetic-file"`)}

	t.Run("an editor without Secret rights is refused before any file exists", func(t *testing.T) {
		logged := auditLog(t)
		operation := f.open(t, f.commitRequest("commit-editor", "editor"))
		editor, token := Person{Issuer: f.idp.server.URL, Subject: "editor"}, f.idp.token(t, "editor", "")
		_, err := f.service.Confirmation(t.Context(), editor, token, operation.ID)
		require.ErrorIs(t, err, errSecretWriteDenied)
		stored, err := f.service.store.read(t.Context(), operation.ID)
		require.NoError(t, err)
		_, err = f.service.Save(t.Context(), editor, token, operation.ID, Save{Version: stored.Version, Confirmation: stored.Confirmation, Values: values})
		require.ErrorIs(t, err, errSecretWriteDenied)
		f.noFile(t, operation.ID)
		stored, err = f.service.store.read(t.Context(), operation.ID)
		require.NoError(t, err)
		require.Equal(t, pending, stored.State)
		refusals := logged(operation.ID, "refused")
		require.Len(t, refusals, 2)
		for index, refusal := range refusals {
			require.Equal(t, []string{"access review denied create on the Secret", "Secret write: Forbidden (403)"}[index], refusal["reason"])
			require.Equal(t, modeCommit, refusal["mode"])
		}
		require.Empty(t, logged(operation.ID, "attempt"))
	})

	t.Run("a Secret already in the cluster needs an update, and an update needs the Secret", func(t *testing.T) {
		creation := f.commitRequest("commit-exists", "alice")
		operation := f.open(t, creation)
		chosen := f.name(t, operation.ID)
		_, err := tenant.Create(t.Context(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: chosen}, Type: corev1.SecretTypeOpaque}, metav1.CreateOptions{})
		require.NoError(t, err)
		_, err = f.commitSave(t, f.service, "alice", operation.ID, values)
		require.ErrorIs(t, err, errSecretExists)
		status, _ := problem(err)
		require.Equal(t, http.StatusConflict, status)
		creation.RequestID, creation.Verb, creation.GenerateName, creation.Name = "commit-exists-update", verbUpdate, "", chosen
		operation = f.open(t, creation)
		saved, err := f.commitSave(t, f.service, "alice", operation.ID, values)
		require.NoError(t, err)
		require.Equal(t, complete, phase(saved.Conditions))
		existing, err := tenant.Get(t.Context(), creation.Name, metav1.GetOptions{})
		require.NoError(t, err)
		require.Empty(t, existing.Data, "commit mode never writes the Secret in the cluster")

		creation.RequestID, creation.Name = "commit-missing-update", "tenant-credential-model-never-created"
		operation = f.open(t, creation)
		_, err = f.commitSave(t, f.service, "alice", operation.ID, values)
		require.ErrorIs(t, err, errSecretMissing)
		status, _ = problem(err)
		require.Equal(t, http.StatusConflict, status)
		stored, err := f.service.store.read(t.Context(), operation.ID)
		require.NoError(t, err)
		require.Equal(t, pending, stored.State, "refused before the claim")
		f.noFile(t, operation.ID)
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
		f.noFile(t, operation.ID)
	})

	t.Run("a record above 1 MiB with its file is refused before the claim", func(t *testing.T) {
		logged := auditLog(t)
		creation := f.commitRequest("commit-large-record", "alice")
		creation.Fields = Fields{Type: "object", Properties: map[string]Field{"padding": {Type: fieldTypeString, WriteOnly: true, Enum: []string{}}}}
		for index := range 56 {
			padding := creation.Fields.Properties["padding"]
			padding.Enum = append(padding.Enum, fmt.Sprintf("%02d", index)+strings.Repeat("p", 2046))
			creation.Fields.Properties["padding"] = padding
		}
		parts := 9
		for index := range parts {
			creation.Fields.Properties[fmt.Sprintf("part_%02d", index)] = Field{Type: fieldTypeString, WriteOnly: true, MaxLength: 65536}
		}
		operation := f.open(t, creation)
		stored, err := f.service.store.read(t.Context(), operation.ID)
		require.NoError(t, err)
		body, err := json.Marshal(stored)
		require.NoError(t, err)
		// The file must pass the 1 MiB Secret limit on its own and fail it with the operation.
		window := func(size int) map[string][]byte {
			data := map[string][]byte{}
			for index := range parts {
				data[fmt.Sprintf("part_%02d", index)] = []byte(strings.Repeat("a", size/parts))
			}
			return data
		}
		size := 560 * 1024
		file, err := seal(stored, window(size))
		require.NoError(t, err)
		target := corev1.MaxSecretSize - (len(body)+recordSlack)/2
		size = size * target / len(file)
		file, err = seal(stored, window(size))
		require.NoError(t, err)
		require.Less(t, len(file), corev1.MaxSecretSize, "the file alone fits")
		require.Greater(t, len(body)+len(file)+recordSlack, corev1.MaxSecretSize, "the record does not")
		large := map[string]json.RawMessage{}
		for key, value := range window(size) {
			large[key] = json.RawMessage(`"` + string(value) + `"`)
		}
		_, err = f.commitSave(t, f.service, "alice", operation.ID, large)
		require.ErrorIs(t, err, errFileTooLarge)
		require.Contains(t, reasonOf(err), "operation record")
		stored, err = f.service.store.read(t.Context(), operation.ID)
		require.NoError(t, err)
		require.Equal(t, pending, stored.State)
		require.Empty(t, logged(operation.ID, string(outcomeAttempt)), "refused before the claim")
		f.noFile(t, operation.ID)
	})

	t.Run("a saved commit operation keeps one encrypted file in its record for its manager", func(t *testing.T) {
		logged := auditLog(t)
		creation := f.commitRequest("commit-saved", "alice")
		operation := f.open(t, creation)
		saved, err := f.commitSave(t, f.service, "alice", operation.ID, values)
		require.NoError(t, err)
		require.Equal(t, complete, phase(saved.Conditions))
		require.Empty(t, saved.File, "the person's save answer never carries the file")
		stored, err := f.service.store.read(t.Context(), operation.ID)
		require.NoError(t, err)
		require.NotEmpty(t, stored.File)
		require.NotContains(t, stored.File, sentinel)
		record, err := f.admin.CoreV1().ConfigMaps(f.service.configuration.Namespace).Get(t.Context(), "credential-"+operation.ID, metav1.GetOptions{})
		require.NoError(t, err)
		require.Equal(t, stored.File, record.Data[fileKey], "the file is text in the record, beside the operation")
		require.NotContains(t, record.Data[operationKey], stored.File)
		status, err := f.service.ManagerStatus(t.Context(), f.modelManager, operation.ID)
		require.NoError(t, err)
		require.Equal(t, stored.File, status.File)

		found, err := sopsenc.InspectSecret([]byte(status.File))
		require.NoError(t, err)
		require.Equal(t, saved.Name, found.Name, "the manager learns the name with the outcome")
		require.Equal(t, "tenant", found.Namespace)
		t.Setenv("SOPS_AGE_KEY", f.commitKey.String())
		plain, err := decrypt.DataWithFormat([]byte(status.File), formats.Yaml)
		require.NoError(t, err)
		var secret corev1.Secret
		require.NoError(t, yaml.Unmarshal(plain, &secret))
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
		require.Equal(t, complete, phase(again.Conditions))
		require.Empty(t, again.File)
		require.Len(t, logged(operation.ID, "attempt"), 1, "a saved operation never writes again")
	})

	t.Run("recovery reads the receipt in the record", func(t *testing.T) {
		logged := auditLog(t)
		restarted, err := New(f.service.configuration, f.base)
		require.NoError(t, err)

		before := f.open(t, f.commitRequest("commit-crash-before", "alice"))
		f.abandon(t, before.ID)
		status, err := restarted.ManagerStatus(t.Context(), f.modelManager, before.ID)
		require.NoError(t, err)
		require.Equal(t, pending, phase(status.Conditions), "no receipt: the operation goes back to pending")
		require.Empty(t, status.File)
		require.Len(t, logged(before.ID, string(outcomeRefused)), 1)
		saved, err := f.commitSave(t, restarted, "alice", before.ID, values)
		require.NoError(t, err)
		require.Equal(t, complete, phase(saved.Conditions))

		after := f.open(t, f.commitRequest("commit-crash-after", "alice"))
		stored := f.abandon(t, after.ID)
		stored.File = "sealed"
		stored.receipt(stored.attempt())
		require.NoError(t, f.service.store.put(t.Context(), stored))
		status, err = restarted.ManagerStatus(t.Context(), f.modelManager, after.ID)
		require.NoError(t, err)
		require.Equal(t, complete, phase(status.Conditions), "the receipt and its file: the operation completes")
		require.Equal(t, "sealed", status.File)
		require.Len(t, logged(after.ID, "complete"), 1)
	})

	t.Run("a lost answer to the receipt is read back, never uncertain", func(t *testing.T) {
		operation := f.open(t, f.commitRequest("commit-lost-answer", "alice"))
		var updates atomic.Int32
		base := rest.CopyConfig(f.base)
		base.WrapTransport = func(next http.RoundTripper) http.RoundTripper {
			return transportFunc(func(request *http.Request) (*http.Response, error) {
				response, err := next.RoundTrip(request)
				// The claim is the record's first update, the receipt with the file its second.
				if request.Method == http.MethodPut && strings.HasSuffix(request.URL.Path, "/configmaps/credential-"+operation.ID) && updates.Add(1) == 2 {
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
		_, err = f.commitSave(t, interrupted, "alice", operation.ID, values)
		require.ErrorIs(t, err, errDependencyUnavailable)
		require.NotErrorIs(t, err, errOutcomeUncertain)
		stored, err := f.service.store.read(t.Context(), operation.ID)
		require.NoError(t, err)
		require.Equal(t, saving, stored.State)
		require.NotEmpty(t, stored.WriteResourceVersion, "the update was applied, only its answer lost")
		require.NotEmpty(t, stored.File, "with its file")
		status, err := f.service.ManagerStatus(t.Context(), f.modelManager, operation.ID)
		require.NoError(t, err)
		require.Equal(t, saving, phase(status.Conditions), "a commit operation is never uncertain")
		require.Empty(t, status.File)
		saved, err := f.service.Save(t.Context(), stored.Person, f.idp.token(t, "alice", ""), operation.ID, Save{})
		require.NoError(t, err, "a retried save finishes from the receipt")
		require.Equal(t, complete, phase(saved.Conditions))
		status, err = f.service.ManagerStatus(t.Context(), f.modelManager, operation.ID)
		require.NoError(t, err)
		require.Equal(t, stored.File, status.File, "the file written with the receipt, not encrypted again")
	})

	t.Run("a manager reads the file from its status and commits it as given", func(t *testing.T) {
		models := f.managerClient(t, f.managerToken)
		connectors := f.managerClient(t, f.otherToken)
		creation := f.commitRequest("commit-fetch", "alice")
		opened, err := models.Open(t.Context(), clientRequest(t, creation))
		require.NoError(t, err)
		require.Equal(t, client.ModeCommit, opened.Mode)
		require.Empty(t, opened.File)
		waiting, err := models.Status(t.Context(), opened.ID)
		require.NoError(t, err)
		require.Empty(t, waiting.File, "an incomplete operation has no file")
		_, err = f.commitSave(t, f.service, "alice", opened.ID, values)
		require.NoError(t, err)
		status, err := models.Status(t.Context(), opened.ID)
		require.NoError(t, err)
		require.Equal(t, complete, clientPhase(status))
		require.NotEmpty(t, status.File)
		again, err := models.Status(t.Context(), opened.ID)
		require.NoError(t, err)
		require.Equal(t, status.File, again.File, "a retried tool call reads the same file")
		_, err = connectors.Status(t.Context(), opened.ID)
		require.ErrorIs(t, err, client.ErrNotFound, "another manager gets nothing")
		reopened, err := models.Open(t.Context(), clientRequest(t, creation))
		require.NoError(t, err)
		require.Equal(t, complete, clientPhase(reopened))
		require.Empty(t, reopened.File, "only the status call carries the file")
		withdrawn, body, _ := protocolRequest(t, f.client(t), http.MethodPost, f.standalone.URL+managerAPI+"/"+opened.ID+"/cancel", nil, map[string]string{"Authorization": "Bearer " + f.managerToken})
		require.Equal(t, http.StatusOK, withdrawn)
		require.NotContains(t, string(body), `"file"`, "only the status call carries the file")

		found, err := sopsenc.InspectSecret([]byte(status.File))
		require.NoError(t, err)
		require.Equal(t, status.Name, found.Name, "the manager checks the file's plaintext metadata against its request")
		require.Equal(t, creation.Namespace, found.Namespace)

		repository := forge.Repository{Owner: "giantswarm", Name: "installation-gitops"}
		reader := forgetest.NewRemote()
		reader.AddBranch(repository, "main", map[string][]byte{layout.SOPSConfigFile: []byte("creation_rules:\n  - path_regex: .*-secret\\.enc\\.yaml$\n    encrypted_regex: ^(data|stringData)$\n    age: " + f.commitKey.Recipient().String() + "\n")})
		directory := layout.Directory{Location: provenance.Location{Repository: repository, Branch: "main", Directory: "management-clusters/protocol/organizations/example"}, Name: "model-manager"}
		path := directory.ObjectFile("Secret", status.Name)
		plan, err := layout.Build(t.Context(), reader, directory, map[string][]byte{path: []byte(status.File)}, nil, layout.Encrypted(path))
		require.NoError(t, err)
		require.Equal(t, []byte(status.File), plan.Change().Files[path], "the file lands byte for byte")

		stored, err := f.service.store.read(t.Context(), opened.ID)
		require.NoError(t, err)
		stored.ExpiresAt = time.Now().Add(-time.Minute)
		require.NoError(t, f.service.store.put(t.Context(), stored))
		expired, err := models.Status(t.Context(), opened.ID)
		require.NoError(t, err)
		require.Equal(t, status.File, expired.File, "the file stays readable while the record is")

		applied := f.open(t, f.request("commit-fetch-apply", "alice"))
		_, err = f.saveAs(t, "alice", applied.ID, values)
		require.NoError(t, err)
		appliedStatus, err := models.Status(t.Context(), applied.ID)
		require.NoError(t, err)
		require.Equal(t, complete, clientPhase(appliedStatus))
		require.Empty(t, appliedStatus.File, "an apply operation has no file")
	})

	t.Run("the file goes with its record", func(t *testing.T) {
		operation := f.open(t, f.commitRequest("commit-expiry", "alice"))
		_, err := f.commitSave(t, f.service, "alice", operation.ID, values)
		require.NoError(t, err)
		stored, err := f.service.store.read(t.Context(), operation.ID)
		require.NoError(t, err)
		stored.ExpiresAt = time.Now().Add(-retention - time.Second)
		require.NoError(t, f.service.store.put(t.Context(), stored))
		_, err = f.service.ManagerStatus(t.Context(), f.modelManager, operation.ID)
		require.ErrorIs(t, err, errOperationGone)
		f.service.store.expireOperations(t.Context())
		_, err = f.service.store.read(t.Context(), operation.ID)
		require.ErrorIs(t, err, errOperationGone)
	})
}

func (f *protocolFixture) managerClient(t *testing.T, token string) *client.Client {
	t.Helper()
	manager, err := client.New(f.standalone.URL, func(context.Context) (string, error) { return token, nil }, f.standalone.Client())
	require.NoError(t, err)
	return manager
}

func clientRequest(t *testing.T, creation Create) client.Request {
	t.Helper()
	raw, err := json.Marshal(creation)
	require.NoError(t, err)
	var request client.Request
	require.NoError(t, json.Unmarshal(raw, &request))
	return request
}
