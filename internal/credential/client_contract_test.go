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
		Namespace: "tenant", Secret: "tenant-credential-model-x", Mode: client.ModeCommit, Verb: client.VerbUpdate, Recipients: []string{"age1"},
		Fields:    client.Fields{Type: "object", Properties: map[string]client.Field{"key": {Type: "number", Title: "t", Description: "d", WriteOnly: true, MinLength: 1, MaxLength: 2, Minimum: &limit, Maximum: &limit, Enum: []string{"a"}, ContentMediaType: client.MediaTypeJSON}}, Required: []string{"key"}},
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
	for _, constant := range [][2]string{{client.StateComplete, complete}, {client.StatePending, pending}, {client.StateSaving, saving}, {client.StateCancelled, cancelled}, {client.StateUncertain, uncertain}, {client.FileWaiting, fileWaiting}, {client.FileAcknowledged, fileAcknowledged}, {client.FileExpired, fileExpired}, {client.ModeApply, modeApply}, {client.ModeCommit, modeCommit}, {client.VerbCreate, verbCreate}, {client.VerbUpdate, verbUpdate}, {client.MediaTypeJSON, mediaTypeJSON}} {
		require.Equal(t, constant[1], constant[0])
	}
}

func TestClientRecognizesTheProblemTypes(t *testing.T) {
	for name, test := range map[string]struct {
		refusal error
		target  error
		status  int
		kind    string
		title   string
	}{
		"an unserved namespace":      {refusal: refused(errNamespaceNotServed, "namespace not selected"), target: client.ErrNamespaceNotServed, status: http.StatusForbidden, kind: namespaceNotServedType, title: "Namespace not served"},
		"a missing destination list": {refusal: refused(errDestinationListMissing, "destination list missing"), target: client.ErrDestinationListMissing, status: http.StatusConflict, kind: destinationListMissingType, title: "Destination list missing"},
		"a full destination list":    {refusal: refused(errDestinationListFull, "destination list entry above its limit"), target: client.ErrDestinationListFull, status: http.StatusConflict, kind: destinationListFullType, title: "Destination list full"},
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				respondError(writer, test.refusal)
			}))
			t.Cleanup(server.Close)
			managers, err := client.New(server.URL, func(context.Context) (string, error) { return "synthetic-token", nil }, server.Client())
			require.NoError(t, err)
			_, err = managers.Open(t.Context(), client.Request{RequestID: "request"})
			require.ErrorIs(t, err, test.target)
			for _, other := range []error{client.ErrNamespaceNotServed, client.ErrDestinationListMissing, client.ErrDestinationListFull, client.ErrNotFound} {
				if other != test.target {
					require.NotErrorIs(t, err, other)
				}
			}
			var problem *client.Error
			require.ErrorAs(t, err, &problem)
			require.Equal(t, test.status, problem.Status)
			require.Equal(t, test.kind, problem.Type)

			for _, written := range []func() *httptest.ResponseRecorder{
				func() *httptest.ResponseRecorder {
					recorder := httptest.NewRecorder()
					respondError(recorder, test.refusal)
					return recorder
				},
				func() *httptest.ResponseRecorder {
					recorder := httptest.NewRecorder()
					model := apiError(test.refusal)
					recorder.WriteHeader(model.(interface{ GetStatus() int }).GetStatus())
					require.NoError(t, json.NewEncoder(recorder).Encode(model))
					return recorder
				},
			} {
				recorder := written()
				var body struct {
					Type   string `json:"type"`
					Title  string `json:"title"`
					Status int    `json:"status"`
				}
				require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &body))
				require.Equal(t, test.status, recorder.Code)
				require.Equal(t, test.kind, body.Type)
				require.Equal(t, test.title, body.Title)
				require.Equal(t, test.status, body.Status)
			}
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
