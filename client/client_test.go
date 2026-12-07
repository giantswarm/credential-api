package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClientSendsTheTokenAndReadsProblems(t *testing.T) {
	var seen []string
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		seen = append(seen, request.Method+" "+request.URL.Path+" "+request.Header.Get("Authorization"))
		switch request.Method + " " + request.URL.Path {
		case "GET /v1/operations/abc":
			_, _ = writer.Write([]byte(`{"id":"abc","state":"complete","mode":"commit","fileState":"waiting"}`))
		case "GET /v1/operations/abc/file":
			writer.Header().Set("ETag", `"file-version"`)
			_, _ = writer.Write([]byte("apiVersion: v1\n"))
		case "DELETE /v1/operations/abc/file":
			if request.Header.Get("If-Match") != `"file-version"` {
				t.Error("acknowledgement has no fetched ETag")
			}
			writer.WriteHeader(http.StatusNoContent)
		default:
			writer.Header().Set("Content-Type", "application/problem+json")
			writer.WriteHeader(http.StatusNotFound)
			_, _ = writer.Write([]byte(`{"status":404,"detail":"operation unavailable"}`))
		}
	}))
	t.Cleanup(server.Close)
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("synthetic-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := New(server.URL+"/", TokenFile(token), server.Client())
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	status, err := client.Status(ctx, "abc")
	if err != nil || status.State != StateComplete || status.Mode != ModeCommit || status.FileState != FileWaiting {
		t.Fatalf("status = %+v, %v", status, err)
	}
	file, err := client.FetchFile(ctx, "abc")
	if err != nil || string(file.Content) != "apiVersion: v1\n" || file.ETag != `"file-version"` {
		t.Fatalf("fetch = %+v, %v", file, err)
	}
	if err := client.AcknowledgeFile(ctx, "abc", file.ETag); err != nil {
		t.Fatal(err)
	}
	_, err = client.FetchFile(ctx, "other")
	var problem *Error
	if !errors.Is(err, ErrNotFound) || !errors.As(err, &problem) || problem.Detail != "operation unavailable" {
		t.Fatalf("fetch of another operation = %v", err)
	}
	for _, request := range seen {
		if !strings.HasSuffix(request, " Bearer synthetic-token") {
			t.Fatalf("request without the token: %s", request)
		}
	}
}

func TestOpenRefusalsMatchTheirProblemTypes(t *testing.T) {
	for name, test := range map[string]struct {
		status      int
		body        string
		notServed   bool
		listMissing bool
		listFull    bool
	}{
		"the unserved namespace's problem type": {status: http.StatusForbidden, body: `{"type":"` + namespaceNotServedType + `","status":403,"detail":"not served"}`, notServed: true},
		"the missing list's problem type":       {status: http.StatusConflict, body: `{"type":"` + destinationListMissingType + `","status":409,"detail":"no list"}`, listMissing: true},
		"the full list's problem type":          {status: http.StatusConflict, body: `{"type":"` + destinationListFullType + `","status":409,"detail":"no room"}`, listFull: true},
		"another conflict":                      {status: http.StatusConflict, body: `{"status":409,"detail":"changed"}`},
		"another bad request":                   {status: http.StatusBadRequest, body: `{"status":400,"detail":"invalid credential request"}`},
		"about:blank":                           {status: http.StatusBadRequest, body: `{"type":"about:blank","status":400}`},
		"a not found":                           {status: http.StatusNotFound, body: `{"status":404}`},
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				writer.Header().Set("Content-Type", "application/problem+json")
				writer.WriteHeader(test.status)
				_, _ = writer.Write([]byte(test.body))
			}))
			t.Cleanup(server.Close)
			client, err := New(server.URL, func(context.Context) (string, error) { return "synthetic-token", nil }, server.Client())
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.Open(t.Context(), Request{RequestID: "request"})
			var problem *Error
			if !errors.As(err, &problem) || problem.Status != test.status {
				t.Fatalf("open = %v", err)
			}
			if errors.Is(err, ErrNamespaceNotServed) != test.notServed {
				t.Fatalf("errors.Is(%v, ErrNamespaceNotServed) = %v", err, !test.notServed)
			}
			if errors.Is(err, ErrDestinationListMissing) != test.listMissing {
				t.Fatalf("errors.Is(%v, ErrDestinationListMissing) = %v", err, !test.listMissing)
			}
			if errors.Is(err, ErrDestinationListFull) != test.listFull {
				t.Fatalf("errors.Is(%v, ErrDestinationListFull) = %v", err, !test.listFull)
			}
			if errors.Is(err, ErrNotFound) != (test.status == http.StatusNotFound) {
				t.Fatalf("errors.Is(%v, ErrNotFound) mismatched", err)
			}
		})
	}
}

func TestOpenAcceptsANewAndAnExistingOperation(t *testing.T) {
	for _, status := range []int{http.StatusCreated, http.StatusOK} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if request.Method != http.MethodPost || request.URL.Path != "/v1/operations" {
					t.Errorf("request = %s %s", request.Method, request.URL.Path)
				}
				writer.Header().Set("Location", "/v1/operations/abc")
				writer.WriteHeader(status)
				_, _ = writer.Write([]byte(`{"id":"abc","state":"pending","mode":"apply"}`))
			}))
			t.Cleanup(server.Close)
			client, err := New(server.URL, func(context.Context) (string, error) { return "synthetic-token", nil }, server.Client())
			if err != nil {
				t.Fatal(err)
			}
			opened, err := client.Open(t.Context(), Request{RequestID: "request", Verb: VerbCreate})
			if err != nil || opened.ID != "abc" || opened.State != StatePending {
				t.Fatalf("open = %+v, %v", opened, err)
			}
		})
	}
}

func TestOpenRefusesAnotherSuccessStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusAccepted)
		_, _ = writer.Write([]byte(`{"id":"abc","state":"pending"}`))
	}))
	t.Cleanup(server.Close)
	client, err := New(server.URL, func(context.Context) (string, error) { return "synthetic-token", nil }, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Open(t.Context(), Request{RequestID: "request"})
	var problem *Error
	if !errors.As(err, &problem) || problem.Status != http.StatusAccepted {
		t.Fatalf("open with 202 = %v", err)
	}
}

func TestNewRefusesAnInvalidBase(t *testing.T) {
	token := func(context.Context) (string, error) { return "", nil }
	for _, base := range []string{"", "credential-api:8080", "ftp://credential-api", "https://person@credential-api", "https://credential-api?token=value", "https://credential-api?", "https://credential-api#fragment"} {
		if _, err := New(base, token, nil); err == nil {
			t.Fatalf("New(%q) accepted", base)
		}
	}
	if _, err := New("http://credential-api:8080", nil, nil); err == nil {
		t.Fatal("New without a token source accepted")
	}
}

func TestFetchFileRequiresAnETag(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte("encrypted file"))
	}))
	t.Cleanup(server.Close)
	client, err := New(server.URL, func(context.Context) (string, error) { return "synthetic-token", nil }, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	file, err := client.FetchFile(t.Context(), "abc")
	if err == nil || file != nil {
		t.Fatalf("file without ETag accepted: %+v, %v", file, err)
	}
}

func TestClientRefusesRedirectsWithoutForwardingItsToken(t *testing.T) {
	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			redirected := false
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if request.URL.Path == "/elsewhere" {
					redirected = true
					writer.WriteHeader(http.StatusNoContent)
					return
				}
				http.Redirect(writer, request, "/elsewhere", status)
			}))
			t.Cleanup(server.Close)
			transport := server.Client()
			client, err := New(server.URL, func(context.Context) (string, error) { return "synthetic-token", nil }, transport)
			if err != nil {
				t.Fatal(err)
			}
			err = client.AcknowledgeFile(t.Context(), "abc", `"file-version"`)
			var problem *Error
			if !errors.As(err, &problem) || problem.Status != status || redirected {
				t.Fatalf("redirect result: error=%v, target called=%v", err, redirected)
			}
			if transport.CheckRedirect != nil {
				t.Fatal("New modified the caller's HTTP client")
			}
		})
	}
}

func TestTokenFileReadsTheRotatedToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	source := TokenFile(path)
	for _, value := range []string{"first-token", "rotated-token"} {
		if err := os.WriteFile(path, []byte(value+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		token, err := source(t.Context())
		if err != nil || token != value {
			t.Fatalf("token did not rotate: %v", err)
		}
	}
}
