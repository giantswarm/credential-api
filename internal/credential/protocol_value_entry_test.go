package credential

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestNoListListingOrFileRouteIsLeft covers that no route serves a listing, and the encrypted
// file only in the operation status.
func TestNoListListingOrFileRouteIsLeft(t *testing.T) {
	f := protocolSetup(t)
	operation := f.open(t, f.commitRequest("routes", "alice"))
	_, err := f.saveAs(t, "alice", operation.ID, map[string]json.RawMessage{"client_id": json.RawMessage(`"id"`), "client_secret": json.RawMessage(`"secret"`), "file": json.RawMessage(`"file"`)})
	require.NoError(t, err)
	manager := map[string]string{"Authorization": "Bearer " + f.managerToken}
	client := f.client(t)
	f.login(t, client, f.standalone.URL, f.open(t, f.request("routes-session", "alice")).ID, "alice")
	for _, route := range []struct {
		method, base, path string
		headers            map[string]string
	}{
		{http.MethodGet, f.managers.URL, managerAPI + "/" + operation.ID + "/file", manager},
		{http.MethodDelete, f.managers.URL, managerAPI + "/" + operation.ID + "/file", manager},
		{http.MethodGet, f.standalone.URL, browserPrefix + "/api/v1/namespaces/tenant/credentials", readHeaders},
		{http.MethodGet, f.standalone.URL, browserPrefix + "/namespaces/tenant", nil},
	} {
		status, body, _ := protocolRequest(t, client, route.method, route.base+route.path, nil, route.headers)
		require.Contains(t, []int{http.StatusNotFound, http.StatusMethodNotAllowed}, status, "%s %s: %s", route.method, route.path, body)
		require.NotContains(t, string(body), "ENC[", "%s %s", route.method, route.path)
	}
	status, body, headers := protocolRequest(t, client, http.MethodGet, f.standalone.URL+browserPrefix+"/listing.js", nil, nil)
	require.Equal(t, http.StatusBadRequest, status, "the page route takes it as a malformed operation link")
	require.Equal(t, "text/html; charset=utf-8", headers.Get("Content-Type"))
	require.Contains(t, string(body), "This link does not work")
	status, _, _ = protocolRequest(t, client, http.MethodGet, f.standalone.URL+browserPrefix+"/signin?namespace=tenant", nil, nil)
	require.Equal(t, http.StatusBadRequest, status, "a sign-in names an operation")
	document, err := json.Marshal(f.browser.API(http.NewServeMux()).OpenAPI())
	require.NoError(t, err)
	for _, removed := range []string{"/file", "/namespaces/", "listing", "acknowledge"} {
		require.NotContains(t, strings.ToLower(string(document)), removed)
	}
}

// TestEverySaveOutcomeIsOneLoggedEventWithoutAValue covers the audit trail: one structured event
// per outcome, naming who, through which manager and agent, wrote which Secret where, and never a
// value.
func TestEverySaveOutcomeIsOneLoggedEventWithoutAValue(t *testing.T) {
	f := protocolSetup(t)
	buffer := captureLog(t)
	values := map[string]json.RawMessage{"client_id": json.RawMessage(`"synthetic-client-id-value"`), "client_secret": json.RawMessage(`"` + sentinel + `"`), "file": json.RawMessage(`"synthetic-file-value"`)}
	var operations []string
	for _, creation := range []Create{f.request("logged-apply", "alice"), f.commitRequest("logged-commit", "alice")} {
		creation.Actor = &Actor{Issuer: f.idp.server.URL, Subject: "agent-builder"}
		creation.Description = "Key for the " + creation.RequestID + " model"
		operation := f.open(t, creation)
		saved, err := f.saveAs(t, "alice", operation.ID, values)
		require.NoError(t, err)
		require.Equal(t, complete, phase(saved.Conditions))
		operations = append(operations, operation.ID)
	}
	refused, err := f.saveAs(t, "editor", f.open(t, f.request("logged-refused", "editor")).ID, values)
	require.ErrorIs(t, err, errSecretWriteDenied)
	require.Nil(t, refused)

	logged := buffer.String()
	for _, value := range []string{sentinel, "synthetic-client-id-value", "synthetic-file-value", f.managerToken} {
		require.NotContains(t, logged, value)
	}
	read := func(operation, outcome string) []map[string]any {
		var entries []map[string]any
		for line := range strings.SplitSeq(strings.TrimSpace(logged), "\n") {
			var entry map[string]any
			require.NoError(t, json.Unmarshal([]byte(line), &entry))
			if entry["msg"] == "credential audit" && entry["operation"] == operation && entry["outcome"] == outcome {
				entries = append(entries, entry)
			}
		}
		return entries
	}
	for index, operation := range operations {
		requestID := []string{"logged-apply", "logged-commit"}[index]
		descriptionHash := sha256.Sum256([]byte("Key for the " + requestID + " model"))
		completed := read(operation, string(outcomeComplete))
		require.Len(t, completed, 1, "one event per outcome")
		entry := completed[0]
		require.Equal(t, map[string]any{
			"operation": operation, "outcome": "complete",
			"person_issuer": f.idp.server.URL, "person_subject": "alice",
			"actor_issuer": f.idp.server.URL, "actor_subject": "agent-builder",
			"manager": managerIdentity, "manager_uid": f.modelManager.UID,
			"namespace": "tenant", "secret": f.name(t, operation), "verb": verbCreate, "mode": []string{modeApply, modeCommit}[index],
			"consumers": []any{"Model/" + requestID}, "description_sha256": hex.EncodeToString(descriptionHash[:]),
		}, without(entry, "time", "level", "msg"))
	}
	require.Positive(t, strings.Count(logged, `"outcome":"refused"`), "a refused save is logged too")
}

func without(entry map[string]any, keys ...string) map[string]any {
	kept := maps.Clone(entry)
	for _, key := range keys {
		delete(kept, key)
	}
	return kept
}
