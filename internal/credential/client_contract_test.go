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
