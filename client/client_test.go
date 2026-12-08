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

func TestClientSendsTheTokenAndReadsTheFileFromTheStatus(t *testing.T) {
	var seen []string
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		seen = append(seen, request.Method+" "+request.URL.Path+" "+request.Header.Get("Authorization"))
		switch request.Method + " " + request.URL.Path {
		case "GET /v1/operations/abc":
			_, _ = writer.Write([]byte(`{"id":"abc","mode":"commit","name":"key-b2c4d","conditions":[{"type":"Approved","status":"True","reason":"ConfirmedByPerson","message":"m","lastTransitionTime":"2026-12-08T10:00:00Z"},{"type":"Complete","status":"True","reason":"Encrypted","message":"m","lastTransitionTime":"2026-12-08T10:00:01Z"}],"file":"apiVersion: v1\nkind: Secret\n"}`))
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
	if err != nil || status.Condition(ConditionComplete) == nil || status.Condition(ConditionComplete).Status != ConditionTrue || status.Condition(ConditionDenied) != nil || status.Mode != ModeCommit || status.Name != "key-b2c4d" || status.File != "apiVersion: v1\nkind: Secret\n" {
		t.Fatalf("status = %+v, %v", status, err)
	}
	_, err = client.Status(ctx, "other")
	var problem *Error
	if !errors.Is(err, ErrNotFound) || !errors.As(err, &problem) || problem.Detail != "operation unavailable" {
		t.Fatalf("status of another operation = %v", err)
	}
	for _, request := range seen {
		if !strings.HasSuffix(request, " Bearer synthetic-token") {
			t.Fatalf("request without the token: %s", request)
		}
	}
}

func TestRefusalsKeepTheirStatusAndDetail(t *testing.T) {
	for name, test := range map[string]struct {
		status int
		body   string
		detail string
	}{
		"a conflict":    {status: http.StatusConflict, body: `{"status":409,"detail":"changed"}`, detail: "changed"},
		"a bad request": {status: http.StatusBadRequest, body: `{"status":400,"detail":"invalid credential request"}`, detail: "invalid credential request"},
		"about:blank":   {status: http.StatusBadRequest, body: `{"type":"about:blank","status":400}`},
		"a not found":   {status: http.StatusNotFound, body: `{"status":404}`},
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
			if !errors.As(err, &problem) || problem.Status != test.status || problem.Detail != test.detail {
				t.Fatalf("open = %v", err)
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
				_, _ = writer.Write([]byte(`{"id":"abc","mode":"apply","conditions":[]}`))
			}))
			t.Cleanup(server.Close)
			client, err := New(server.URL, func(context.Context) (string, error) { return "synthetic-token", nil }, server.Client())
			if err != nil {
				t.Fatal(err)
			}
			opened, err := client.Open(t.Context(), Request{RequestID: "request", Verb: VerbCreate})
			if err != nil || opened.ID != "abc" || len(opened.Conditions) != 0 {
				t.Fatalf("open = %+v, %v", opened, err)
			}
		})
	}
}

func TestOpenRefusesAnotherSuccessStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusAccepted)
		_, _ = writer.Write([]byte(`{"id":"abc","conditions":[]}`))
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
			_, err = client.Status(t.Context(), "abc")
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
