package credential

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/credential-api/client"
)

// strict decodes JSON into target, refusing any field target does not have.
func strict(t *testing.T, raw []byte, target any) {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	require.NoError(t, decoder.Decode(target))
}

func TestClientTypesMatchTheAPI(t *testing.T) {
	limit := 1.0
	// #nosec G101 -- The Secret field holds a fixture Secret name, not a credential.
	request := client.Request{
		RequestID: "request", Person: client.Person{Issuer: "https://issuer.example.test", Subject: "alice"}, Actor: &client.Actor{Issuer: "https://issuer.example.test", Subject: "agent"},
		Namespace: "tenant", Secret: "tenant-credential-model-x", Mode: client.ModeCommit, Action: client.ActionReplace, Recipients: []string{"age1"},
		Fields:    client.Fields{Type: "object", Properties: map[string]client.Field{"key": {Type: "number", Title: "t", Description: "d", WriteOnly: true, MinLength: 1, MaxLength: 2, Minimum: &limit, Maximum: &limit, Enum: []string{"a"}, ContentMediaType: client.MediaTypeJSON, ContentSchema: json.RawMessage(`{"type":"object"}`)}}, Required: []string{"key"}},
		Consumers: []client.Consumer{{Kind: "Model", Name: "x", Destinations: []string{"https://provider.example.test"}}}, Description: "note",
	}
	sent, err := json.Marshal(request) // #nosec G117 -- The secret field is the Secret's name, not a value.
	require.NoError(t, err)
	var create Create
	strict(t, sent, &create)
	received, err := json.Marshal(create) // #nosec G117 -- The secret field is the Secret's name, not a value.
	require.NoError(t, err)
	require.JSONEq(t, string(sent), string(received))

	status, err := json.Marshal(Status{ID: "id", State: complete, Mode: modeCommit, FileState: fileWaiting, ExpiresAt: time.Now().UTC(), URL: "https://credentials.example.test", Secret: "tenant-credential-model-x-b2c4d", Destinations: []string{"provider:Anthropic"}}) // #nosec G101 G117 -- The secret field is the Secret's name, not a value.
	require.NoError(t, err)
	var read client.Status
	strict(t, status, &read)
	again, err := json.Marshal(read) // #nosec G117 -- The secret field is the Secret's name, not a value.
	require.NoError(t, err)
	require.JSONEq(t, string(status), string(again))
	for _, constant := range [][2]string{{client.StateComplete, complete}, {client.StatePending, pending}, {client.StateSaving, saving}, {client.StateCancelled, cancelled}, {client.StateUncertain, uncertain}, {client.FileWaiting, fileWaiting}, {client.FileAcknowledged, fileAcknowledged}, {client.FileExpired, fileExpired}, {client.ModeApply, modeApply}, {client.ModeCommit, modeCommit}, {client.ActionCreate, actionCreate}, {client.ActionReplace, actionReplace}, {client.ActionAddDestinations, actionAddDestinations}, {client.MediaTypeJSON, mediaTypeJSON}} {
		require.Equal(t, constant[1], constant[0])
	}
}

func TestClientRecognizesTheUnservedNamespaceProblem(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		problem := apiError(refused(errNamespaceNotServed, "namespace not selected"))
		encoded, err := json.Marshal(problem)
		if err != nil {
			t.Error(err)
		}
		writer.Header().Set("Content-Type", "application/problem+json")
		writer.WriteHeader(problem.(interface{ GetStatus() int }).GetStatus())
		_, _ = writer.Write(encoded)
	}))
	t.Cleanup(server.Close)
	managers, err := client.New(server.URL, func(context.Context) (string, error) { return "synthetic-token", nil }, server.Client())
	require.NoError(t, err)
	_, err = managers.Open(t.Context(), client.Request{RequestID: "request"})
	require.ErrorIs(t, err, client.ErrNamespaceNotServed)
	var problem *client.Error
	require.ErrorAs(t, err, &problem)
	require.Equal(t, http.StatusBadRequest, problem.Status)
	require.Equal(t, namespaceNotServedType, problem.Type)

	recorder := httptest.NewRecorder()
	respondError(recorder, errNamespaceNotServed)
	var written struct {
		Type   string `json:"type"`
		Status int    `json:"status"`
	}
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &written))
	require.Equal(t, namespaceNotServedType, written.Type)
	require.Equal(t, http.StatusBadRequest, written.Status)
}
