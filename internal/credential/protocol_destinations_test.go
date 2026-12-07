package credential

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/giantswarm/credential-api/client"
	"github.com/giantswarm/credential-api/destinations"
)

func (f *protocolFixture) list(t *testing.T, namespace string) map[string]string {
	t.Helper()
	list, err := f.admin.CoreV1().ConfigMaps(namespace).Get(t.Context(), destinations.ConfigMapName, metav1.GetOptions{})
	require.NoError(t, err)
	return list.Data
}

func (f *protocolFixture) saveAs(t *testing.T, subject, id string, values map[string]json.RawMessage) (*Status, error) {
	t.Helper()
	person, token := Person{Issuer: f.idp.server.URL, Subject: subject}, f.idp.token(t, subject, "")
	confirmation, err := f.service.Confirmation(t.Context(), person, token, id)
	if err != nil {
		return nil, err
	}
	return f.service.Save(t.Context(), person, token, id, Save{Version: confirmation.Version, Confirmation: confirmation.Confirmation, Values: values})
}

func TestCredentialDestinationList(t *testing.T) {
	f := protocolSetup(t)
	values := map[string]json.RawMessage{"client_id": json.RawMessage(`"synthetic-id"`), "client_secret": json.RawMessage(`"` + sentinel + `"`), "file": json.RawMessage(`"synthetic-file"`)}

	t.Run("an open in a namespace without its list is refused and creates no operation", func(t *testing.T) {
		logged := auditLog(t)
		f.servedNamespace(t, "unlisted", false, "models")
		models := f.managerClient(t, f.managerToken)
		creation := f.request("unlisted", "alice")
		creation.Namespace = "unlisted"
		_, err := models.Open(t.Context(), clientRequest(t, creation))
		require.ErrorIs(t, err, client.ErrDestinationListMissing)
		var problem *client.Error
		require.ErrorAs(t, err, &problem)
		require.Equal(t, http.StatusConflict, problem.Status)
		require.Equal(t, destinationListMissingType, problem.Type)
		refusals := logged("", string(outcomeRefusedManager))
		require.Equal(t, "destination list missing", refusals[len(refusals)-1]["reason"])
		id := identifier(f.service.configuration.IdentifierKey, f.modelManager, creation)
		_, err = f.service.store.read(t.Context(), id)
		require.ErrorIs(t, err, errOperationGone, "no pending operation is left behind")
		_, err = f.admin.CoreV1().ConfigMaps("unlisted").Get(t.Context(), destinations.ConfigMapName, metav1.GetOptions{})
		require.True(t, apierrors.IsNotFound(err), "credential-api never creates a list")

		f.createList(t, "unlisted")
		opened, err := models.Open(t.Context(), clientRequest(t, creation))
		require.NoError(t, err)
		saved, err := f.saveAs(t, "alice", opened.ID, values)
		require.NoError(t, err)
		require.Equal(t, complete, saved.State)
		require.Equal(t, map[string]string{saved.Secret: "https://provider.example.test"}, f.list(t, "unlisted"))
	})

	t.Run("a save after the list was deleted is refused and writes nothing", func(t *testing.T) {
		logged := auditLog(t)
		f.servedNamespace(t, "deleted-list", true, "models")
		creation := f.request("deleted-list", "alice")
		creation.Namespace = "deleted-list"
		applied := f.open(t, creation)
		creation.RequestID, creation.Mode, creation.Recipients = "deleted-list-commit", modeCommit, []string{f.commitKey.Recipient().String()}
		committed := f.open(t, creation)
		require.NoError(t, f.admin.CoreV1().ConfigMaps("deleted-list").Delete(t.Context(), destinations.ConfigMapName, metav1.DeleteOptions{}))
		for _, id := range []string{applied.ID, committed.ID} {
			_, err := f.saveAs(t, "alice", id, values)
			require.ErrorIs(t, err, errDestinationListMissing)
			stored, err := f.service.store.read(t.Context(), id)
			require.NoError(t, err)
			require.Equal(t, pending, stored.State, "the person can save once the platform created the list again")
			_, err = f.admin.CoreV1().Secrets("deleted-list").Get(t.Context(), stored.Name, metav1.GetOptions{})
			require.True(t, apierrors.IsNotFound(err), "no Secret without its list")
			_, err = f.admin.CoreV1().Secrets("agent-platform-credential-api").Get(t.Context(), fileName(id), metav1.GetOptions{})
			require.True(t, apierrors.IsNotFound(err), "no encrypted file without its list")
			require.Empty(t, logged(id, string(outcomeAttempt)), "refused before the claim")
			refusals := logged(id, string(outcomeRefused))
			require.Equal(t, "destination list missing", refusals[len(refusals)-1]["reason"])
		}

		client := f.client(t)
		f.login(t, client, f.standalone.URL, applied.ID, "alice")
		confirmation, csrf := f.confirmation(t, client, f.standalone.URL, applied.ID)
		status, body, _ := protocolRequest(t, client, http.MethodPost, f.standalone.URL+browserAPI+"/"+applied.ID+"/save", Save{Version: confirmation.Version, Confirmation: confirmation.Confirmation, Values: values}, map[string]string{"Origin": f.standalone.URL, "X-CSRF-Token": csrf})
		require.Equal(t, http.StatusConflict, status, string(body))
		require.Contains(t, string(body), destinationListMissingType)
		require.NotContains(t, string(body), sentinel)

		f.createList(t, "deleted-list")
		saved, err := f.saveAs(t, "alice", applied.ID, values)
		require.NoError(t, err)
		require.Equal(t, complete, saved.State)
		saved, err = f.commitSave(t, f.service, "alice", committed.ID, values)
		require.NoError(t, err)
		require.Equal(t, complete, saved.State)
	})

	var name string
	t.Run("an apply save writes the Secret, then the entry, and names both once complete", func(t *testing.T) {
		operation := f.open(t, f.request("listed", "alice"))
		require.Empty(t, operation.Secret, "nothing can reference a credential before its save")
		require.Empty(t, operation.Destinations)
		name = f.name(t, operation.ID)
		require.True(t, strings.HasPrefix(name, "tenant-credential-model-listed-"), name)
		_, err := f.admin.CoreV1().Secrets("tenant").Get(t.Context(), name, metav1.GetOptions{})
		require.True(t, apierrors.IsNotFound(err))

		saved, err := f.saveAs(t, "alice", operation.ID, values)
		require.NoError(t, err)
		require.Equal(t, complete, saved.State)
		require.Equal(t, name, saved.Secret)
		require.Equal(t, []string{"https://provider.example.test"}, saved.Destinations)
		require.Equal(t, "https://provider.example.test", f.list(t, "tenant")[name])
		status, err := f.service.ManagerStatus(t.Context(), f.modelManager, operation.ID)
		require.NoError(t, err)
		require.Equal(t, name, status.Secret)
		_, err = f.admin.CoreV1().Secrets("tenant").Get(t.Context(), name, metav1.GetOptions{})
		require.NoError(t, err)
	})

	addDestinations := func(requestID, subject, mode string, destinations ...string) Create {
		creation := f.request(requestID, subject)
		creation.Secret, creation.Verb, creation.Fields, creation.Mode = name, verbUpdate, Fields{}, mode
		creation.Consumers = []Consumer{{Kind: "ModelConfig", Name: requestID, Destinations: destinations}}
		if mode == modeCommit {
			creation.Recipients = []string{f.commitKey.Recipient().String()}
		}
		return creation
	}

	t.Run("adding a destination keeps the value and joins the entry", func(t *testing.T) {
		before, err := f.admin.CoreV1().Secrets("tenant").Get(t.Context(), name, metav1.GetOptions{})
		require.NoError(t, err)
		operation := f.open(t, addDestinations("also-anthropic", "alice", modeApply, "provider:Anthropic"))
		person, token := Person{Issuer: f.idp.server.URL, Subject: "alice"}, f.idp.token(t, "alice", "")
		confirmation, err := f.service.Confirmation(t.Context(), person, token, operation.ID)
		require.NoError(t, err)
		require.Equal(t, name, confirmation.Secret)
		require.Equal(t, verbUpdate, confirmation.Verb)
		require.True(t, confirmation.addsDestinations())
		_, err = f.service.Save(t.Context(), person, token, operation.ID, Save{Version: confirmation.Version, Confirmation: confirmation.Confirmation, Values: values})
		require.ErrorIs(t, err, errMalformedRequest, "no value is taken")

		saved, err := f.saveAs(t, "alice", operation.ID, nil)
		require.NoError(t, err)
		require.Equal(t, complete, saved.State)
		require.Equal(t, []string{"https://provider.example.test", "provider:Anthropic"}, saved.Destinations)
		require.Equal(t, "https://provider.example.test,provider:Anthropic", f.list(t, "tenant")[name])
		after, err := f.admin.CoreV1().Secrets("tenant").Get(t.Context(), name, metav1.GetOptions{})
		require.NoError(t, err)
		require.Equal(t, before.ResourceVersion, after.ResourceVersion, "the Secret is not written")

		editor := f.open(t, addDestinations("also-editor", "editor", modeApply, "provider:OpenAI"))
		_, err = f.saveAs(t, "editor", editor.ID, nil)
		require.ErrorIs(t, err, errSecretWriteDenied, "only someone who may update the Secret allows it somewhere new")
		require.Equal(t, "https://provider.example.test,provider:Anthropic", f.list(t, "tenant")[name])
	})

	t.Run("adding destinations needs the Secret to exist", func(t *testing.T) {
		for _, mode := range []string{modeApply, modeCommit} {
			creation := addDestinations("missing-"+mode, "alice", mode, "provider:Nowhere")
			creation.Secret = "tenant-credential-model-never-created"
			operation := f.open(t, creation)
			person, token := Person{Issuer: f.idp.server.URL, Subject: "alice"}, f.idp.token(t, "alice", "")
			_, err := f.service.Confirmation(t.Context(), person, token, operation.ID)
			require.ErrorIs(t, err, errSecretMissing, mode)
			status, _ := problem(err)
			require.Equal(t, http.StatusConflict, status)
			stored, err := f.service.store.read(t.Context(), operation.ID)
			require.NoError(t, err)
			require.Equal(t, pending, stored.State)
			require.NotContains(t, f.list(t, "tenant"), creation.Secret, "no entry for a Secret that does not exist")
		}
	})

	t.Run("adding a destination in commit mode returns the entry and writes nothing", func(t *testing.T) {
		before := f.list(t, "tenant")
		operation := f.open(t, addDestinations("also-endpoint", "alice", modeCommit, "endpoint:acme"))
		saved, err := f.commitSave(t, f.service, "alice", operation.ID, nil)
		require.NoError(t, err)
		require.Equal(t, complete, saved.State)
		require.Empty(t, saved.FileState, "there is no file to fetch")
		require.Equal(t, name, saved.Secret)
		require.Equal(t, []string{"endpoint:acme", "https://provider.example.test", "provider:Anthropic"}, saved.Destinations)
		require.Equal(t, before, f.list(t, "tenant"), "the pull request carries the change")
		_, err = f.admin.CoreV1().Secrets("agent-platform-credential-api").Get(t.Context(), fileName(operation.ID), metav1.GetOptions{})
		require.True(t, apierrors.IsNotFound(err))
	})

	t.Run("an entry above its limit is refused as a full list", func(t *testing.T) {
		full := "tenant-credential-model-full"
		_, err := f.admin.CoreV1().Secrets("tenant").Create(t.Context(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: full}, Type: corev1.SecretTypeOpaque}, metav1.CreateOptions{})
		require.NoError(t, err)
		held := make([]string, 0, 128)
		for index := range 128 {
			held = append(held, fmt.Sprintf("https://%03d.%s", index, strings.Repeat("a", 499)))
		}
		entry, err := destinations.FormatEntry(held)
		require.NoError(t, err, "the entry the list holds fits")
		list, err := f.admin.CoreV1().ConfigMaps("tenant").Get(t.Context(), destinations.ConfigMapName, metav1.GetOptions{})
		require.NoError(t, err)
		list.Data[full] = entry
		_, err = f.admin.CoreV1().ConfigMaps("tenant").Update(t.Context(), list, metav1.UpdateOptions{})
		require.NoError(t, err)

		creation := addDestinations("overflow", "alice", modeApply, "provider:Overflow")
		creation.Secret = full
		operation := f.open(t, creation)
		browser := f.client(t)
		f.login(t, browser, f.standalone.URL, operation.ID, "alice")
		confirmation, csrf := f.confirmation(t, browser, f.standalone.URL, operation.ID)
		status, body, headers := protocolRequest(t, browser, http.MethodPost, f.standalone.URL+browserAPI+"/"+operation.ID+"/save", Save{Version: confirmation.Version, Confirmation: confirmation.Confirmation, Values: map[string]json.RawMessage{}}, map[string]string{"Origin": f.standalone.URL, "X-CSRF-Token": csrf})
		require.Equal(t, http.StatusConflict, status, string(body))
		require.Equal(t, "application/problem+json", headers.Get("Content-Type"))
		var refusal map[string]any
		require.NoError(t, json.Unmarshal(body, &refusal))
		require.Equal(t, destinationListFullType, refusal["type"])
		require.Equal(t, "Destination list full", refusal["title"])
		require.Equal(t, entry, f.list(t, "tenant")[full], "the entry is unchanged")
		stored, err := f.service.store.read(t.Context(), operation.ID)
		require.NoError(t, err)
		require.Equal(t, pending, stored.State, "a destination-only write is released")
	})

	t.Run("a value write whose entry would not fit is refused before the Secret is written", func(t *testing.T) {
		logged := auditLog(t)
		full := "tenant-credential-model-full"
		entry := f.list(t, "tenant")[full]
		require.NotEmpty(t, entry)
		before, err := f.admin.CoreV1().Secrets("tenant").Get(t.Context(), full, metav1.GetOptions{})
		require.NoError(t, err)
		update := f.request("overflow-update", "alice")
		update.Verb, update.Secret = verbUpdate, full
		update.Consumers = []Consumer{{Kind: "Model", Name: "overflow-update", Destinations: []string{"provider:Overflow"}}}
		updated := f.open(t, update)

		created := f.open(t, f.request("overflow-create", "alice"))
		name := f.name(t, created.ID)
		list, err := f.admin.CoreV1().ConfigMaps("tenant").Get(t.Context(), destinations.ConfigMapName, metav1.GetOptions{})
		require.NoError(t, err)
		list.Data[name] = entry
		_, err = f.admin.CoreV1().ConfigMaps("tenant").Update(t.Context(), list, metav1.UpdateOptions{})
		require.NoError(t, err)

		for _, id := range []string{updated.ID, created.ID} {
			_, err := f.saveAs(t, "alice", id, values)
			require.ErrorIs(t, err, errDestinationListFull)
			require.NotErrorIs(t, err, errEntryPending)
			status, _ := problem(err)
			require.Equal(t, http.StatusConflict, status)
			stored, err := f.service.store.read(t.Context(), id)
			require.NoError(t, err)
			require.Equal(t, pending, stored.State, "refused before the claim")
			require.Empty(t, stored.WriteResourceVersion)
			require.Empty(t, logged(id, string(outcomeAttempt)))
			require.Equal(t, entry, f.list(t, "tenant")[stored.Name], "the entry is unchanged")
		}
		after, err := f.admin.CoreV1().Secrets("tenant").Get(t.Context(), full, metav1.GetOptions{})
		require.NoError(t, err)
		require.Equal(t, before.ResourceVersion, after.ResourceVersion, "the existing value is not written")
		_, err = f.admin.CoreV1().Secrets("tenant").Get(t.Context(), name, metav1.GetOptions{})
		require.True(t, apierrors.IsNotFound(err), "no new Secret is created")
	})

	t.Run("an entry write refused after the Secret write leaves the save to finish", func(t *testing.T) {
		logged := auditLog(t)
		fail := admissionv1.Fail
		_, err := f.admin.AdmissionregistrationV1().ValidatingAdmissionPolicies().Create(t.Context(), &admissionv1.ValidatingAdmissionPolicy{ObjectMeta: metav1.ObjectMeta{Name: "frozen-list"}, Spec: admissionv1.ValidatingAdmissionPolicySpec{FailurePolicy: &fail, MatchConstraints: &admissionv1.MatchResources{ResourceRules: []admissionv1.NamedRuleWithOperations{{RuleWithOperations: admissionv1.RuleWithOperations{Operations: []admissionv1.OperationType{admissionv1.Create, admissionv1.Update}, Rule: admissionv1.Rule{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"configmaps"}}}}}}, Validations: []admissionv1.Validation{{Expression: "request.namespace != 'tenant' || request.name != 'credential-destinations'", Message: "list frozen"}}}}, metav1.CreateOptions{})
		require.NoError(t, err)
		_, err = f.admin.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Create(t.Context(), &admissionv1.ValidatingAdmissionPolicyBinding{ObjectMeta: metav1.ObjectMeta{Name: "frozen-list"}, Spec: admissionv1.ValidatingAdmissionPolicyBindingSpec{PolicyName: "frozen-list", ValidationActions: []admissionv1.ValidationAction{admissionv1.Deny}}}, metav1.CreateOptions{})
		require.NoError(t, err)
		t.Cleanup(func() {
			_ = f.admin.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Delete(t.Context(), "frozen-list", metav1.DeleteOptions{})
		})
		frozen := func() bool {
			list, err := f.admin.CoreV1().ConfigMaps("tenant").Get(t.Context(), destinations.ConfigMapName, metav1.GetOptions{})
			if err != nil {
				return false
			}
			_, err = f.admin.CoreV1().ConfigMaps("tenant").Update(t.Context(), list, metav1.UpdateOptions{DryRun: []string{metav1.DryRunAll}})
			return apierrors.IsInvalid(err) || apierrors.IsForbidden(err)
		}
		require.Eventually(t, frozen, 10*time.Second, 50*time.Millisecond)

		saved := f.open(t, f.request("frozen", "alice"))
		settled := f.open(t, f.request("frozen-settled", "alice"))
		written := map[string]string{}
		for _, id := range []string{saved.ID, settled.ID} {
			_, err = f.saveAs(t, "alice", id, values)
			require.ErrorIs(t, err, errEntryPending)
			require.NotErrorIs(t, err, errDestinationListFull, "an admission denial is not a full list")
			refusals := logged(id, string(outcomeRefused))
			require.NotEmpty(t, refusals)
			require.Equal(t, "destination list write: Invalid (422)", refusals[len(refusals)-1]["reason"])
			status, _ := problem(err)
			require.Equal(t, http.StatusConflict, status)
			stored, err := f.service.store.read(t.Context(), id)
			require.NoError(t, err)
			require.Equal(t, saving, stored.State)
			require.True(t, stored.recoverable(), "the receipt is kept, so finishing writes no value again")
			require.Empty(t, stored.Destinations)
			secret, err := f.admin.CoreV1().Secrets("tenant").Get(t.Context(), stored.Name, metav1.GetOptions{})
			require.NoError(t, err, "the value is written first")
			written[id] = secret.ResourceVersion
			require.NotContains(t, f.list(t, "tenant"), stored.Name, "the value has no destination yet")
			status2, err := f.service.ManagerStatus(t.Context(), f.modelManager, id)
			require.NoError(t, err)
			require.Equal(t, saving, status2.State, "a write with its receipt is not uncertain")
			require.Empty(t, status2.Secret)
		}

		f.abandon(t, settled.ID)
		status, err := f.service.ManagerStatus(t.Context(), f.modelManager, settled.ID)
		require.NoError(t, err)
		require.Equal(t, saving, status.State, "an abandoned save whose entry is still refused stays to finish")

		require.NoError(t, f.admin.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Delete(t.Context(), "frozen-list", metav1.DeleteOptions{}))
		require.Eventually(t, func() bool { return !frozen() }, 10*time.Second, 50*time.Millisecond)

		finished, err := f.saveAs(t, "alice", saved.ID, values)
		require.NoError(t, err, "saving again finishes")
		require.Equal(t, complete, finished.State)
		require.Equal(t, []string{"https://provider.example.test"}, finished.Destinations)
		require.Equal(t, "https://provider.example.test", f.list(t, "tenant")[finished.Secret])

		status, err = f.service.ManagerStatus(t.Context(), f.modelManager, settled.ID)
		require.NoError(t, err)
		require.Equal(t, complete, status.State, "the manager's read finishes an abandoned save")
		require.Equal(t, []string{"https://provider.example.test"}, status.Destinations)
		require.Equal(t, "https://provider.example.test", f.list(t, "tenant")[status.Secret])

		for _, id := range []string{saved.ID, settled.ID} {
			stored, err := f.service.store.read(t.Context(), id)
			require.NoError(t, err)
			secret, err := f.admin.CoreV1().Secrets("tenant").Get(t.Context(), stored.Name, metav1.GetOptions{})
			require.NoError(t, err)
			require.Equal(t, written[id], secret.ResourceVersion, "the value is written once")
			require.Len(t, logged(id, string(outcomeAttempt)), 1)
			require.Len(t, logged(id, string(outcomeComplete)), 1)
		}
	})
}
