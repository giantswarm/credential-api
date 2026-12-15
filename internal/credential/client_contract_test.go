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
	request := client.Request{
		RequestID: "request", Person: client.Person{Issuer: "https://issuer.example.test", Subject: "alice"}, Actor: &client.Actor{Issuer: "https://issuer.example.test", Subject: "agent"},
		Namespace: "tenant", Name: "tenant-credential-model-x", Mode: client.ModeCommit, Verb: client.VerbUpdate, Recipients: []string{"age1"},
		Fields:    client.Fields{Type: "object", Properties: map[string]client.Field{"key": {Type: "number", Title: "t", Description: "d", WriteOnly: true, MinLength: 1, MaxLength: 2, Minimum: &limit, Maximum: &limit, Enum: []string{"a"}, ContentMediaType: client.MediaTypeJSON}}, Required: []string{"key"}},
		Consumers: []client.Consumer{{Kind: "Model", Name: "x"}}, Description: "note",
	}
	sent, err := json.Marshal(request)
	require.NoError(t, err)
	var create Create
	strict(t, sent, &create)
	received, err := json.Marshal(create)
	require.NoError(t, err)
	require.JSONEq(t, string(sent), string(received))

	status, err := json.Marshal(Status{ID: "id", Mode: modeCommit, ExpiresAt: time.Now().UTC(), URL: "https://credentials.example.test", Name: "tenant-credential-model-x-b2c4d", Conditions: []Condition{{Type: conditionComplete, Status: conditionTrue, Reason: reasonEncrypted, Message: "m", LastTransitionTime: time.Now().UTC()}}, File: "apiVersion: v1\nkind: Secret\n"})
	require.NoError(t, err)
	var read client.Status
	strict(t, status, &read)
	again, err := json.Marshal(read)
	require.NoError(t, err)
	require.JSONEq(t, string(status), string(again))
	for _, constant := range [][2]string{{client.ConditionApproved, conditionApproved}, {client.ConditionDenied, conditionDenied}, {client.ConditionComplete, conditionComplete}, {client.ConditionTrue, conditionTrue}, {client.ConditionUnknown, conditionUnknown}, {client.ReasonConfirmedByPerson, reasonConfirmed}, {client.ReasonCancelledByPerson, reasonByPerson}, {client.ReasonCancelledByManager, reasonByManager}, {client.ReasonSaved, reasonSaved}, {client.ReasonEncrypted, reasonEncrypted}, {client.ReasonOutcomeUncertain, reasonUncertain}, {client.ModeApply, modeApply}, {client.ModeCommit, modeCommit}, {client.VerbCreate, verbCreate}, {client.VerbUpdate, verbUpdate}, {client.MediaTypeJSON, mediaTypeJSON}} {
		require.Equal(t, constant[1], constant[0])
	}
}

func TestClientRecognizesAGoneOperation(t *testing.T) {
	for name, write := range map[string]func(http.ResponseWriter){
		"a handler's problem": func(writer http.ResponseWriter) { respondError(writer, errOperationGone) },
		"the API's problem": func(writer http.ResponseWriter) {
			model := apiError(errOperationGone)
			writer.WriteHeader(model.(interface{ GetStatus() int }).GetStatus())
			require.NoError(t, json.NewEncoder(writer).Encode(model))
		},
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { write(writer) }))
			t.Cleanup(server.Close)
			managers, err := client.New(server.URL, func(context.Context) (string, error) { return "synthetic-token", nil }, server.Client())
			require.NoError(t, err)
			_, err = managers.Status(t.Context(), "id")
			require.ErrorIs(t, err, client.ErrNotFound)
			var problem *client.Error
			require.ErrorAs(t, err, &problem)
			require.Equal(t, http.StatusNotFound, problem.Status)
			require.Equal(t, errOperationGone.Error(), problem.Detail)
		})
	}
}

func TestUntypedProblemsKeepTheStatusTextAsTitle(t *testing.T) {
	recorder := httptest.NewRecorder()
	respondError(recorder, errOperationChanged)
	var body struct {
		Type  string `json:"type"`
		Title string `json:"title"`
	}
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &body))
	require.Equal(t, http.StatusConflict, recorder.Code)
	require.Contains(t, []string{"", "about:blank"}, body.Type)
	require.Equal(t, http.StatusText(http.StatusConflict), body.Title)
}

func TestTheClientsGoogleServiceAccountKeyIsAcceptedAndChecked(t *testing.T) {
	sent, err := json.Marshal(client.Fields{Type: "object", Properties: map[string]client.Field{"GOOGLE_APPLICATION_CREDENTIALS": client.GoogleServiceAccountKey()}, Required: []string{"GOOGLE_APPLICATION_CREDENTIALS"}})
	require.NoError(t, err)
	var fields Fields
	strict(t, sent, &fields)
	require.NoError(t, validateFields(fields))
	file := func(document map[string]any) map[string]json.RawMessage {
		content, err := json.Marshal(document)
		require.NoError(t, err)
		encoded, err := json.Marshal(string(content))
		require.NoError(t, err)
		return map[string]json.RawMessage{"GOOGLE_APPLICATION_CREDENTIALS": encoded}
	}
	key := map[string]any{
		"type": "service_account", "project_id": "example-project", "private_key_id": "0123", "private_key": pemPrivateKey + "\nsynthetic\n",
		"client_email": "agent@example-project.iam.gserviceaccount.com", "client_id": "1", "token_uri": "https://oauth2.googleapis.com/token",
	}
	_, err = fieldValues(fields, file(key))
	require.NoError(t, err)
	for name, change := range map[string]func(map[string]any){
		"a user's credentials":  func(document map[string]any) { document["type"] = "authorized_user" },
		"no private key":        func(document map[string]any) { delete(document, "private_key") },
		"a key that is not PEM": func(document map[string]any) { document["private_key"] = "synthetic" },
		"no token endpoint":     func(document map[string]any) { delete(document, "token_uri") },
	} {
		t.Run(name, func(t *testing.T) {
			document := map[string]any{}
			for member, value := range key {
				document[member] = value
			}
			change(document)
			_, err := fieldValues(fields, file(document))
			require.ErrorIs(t, err, errContentMismatch)
		})
	}
}
