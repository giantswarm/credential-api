package credential

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	sharedk8s "github.com/giantswarm/mcp-toolkit/k8s"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
)

func (f *protocolFixture) commitRecovery(t *testing.T) {
	values := map[string]json.RawMessage{"client_id": json.RawMessage(`"synthetic-id"`), "client_secret": json.RawMessage(`"` + sentinel + `"`), "file": json.RawMessage(`"synthetic-file"`)}
	t.Run("failed bookkeeping is retryable without an uncertain outcome", func(t *testing.T) {
		for _, failure := range []string{"receipt", "completion audit", "completion state", "release"} {
			t.Run(failure, func(t *testing.T) {
				logged := auditLog(t)
				operation := f.open(t, f.commitRequest("commit-bookkeeping-"+strings.ReplaceAll(failure, " ", "-"), "alice"))
				failures := 0
				interrupted := f.withTransport(t, func(request *http.Request) bool {
					if request.Body == nil || (!strings.HasSuffix(request.URL.Path, "/configmaps") && !strings.HasSuffix(request.URL.Path, "/credential-"+operation.ID)) {
						return false
					}
					body, err := io.ReadAll(request.Body)
					require.NoError(t, err)
					request.Body = io.NopCloser(bytes.NewReader(body))
					var item corev1.ConfigMap
					require.NoError(t, json.Unmarshal(body, &item))
					var stored Operation
					_ = json.Unmarshal([]byte(item.Data[operationKey]), &stored)
					var entry audit
					_ = json.Unmarshal([]byte(item.Data["audit"]), &entry)
					refuse := failure == "receipt" && stored.State == saving && stored.WriteResourceVersion != "" ||
						failure == "completion audit" && entry.Outcome == outcomeComplete ||
						failure == "completion state" && stored.State == complete ||
						failure == "release" && (entry.Outcome == outcomeAttempt || stored.State == pending)
					if refuse {
						failures++
					}
					return refuse
				})
				_, err := f.commitSave(t, interrupted, "alice", operation.ID, values)
				require.ErrorIs(t, err, errDependencyUnavailable)
				require.NotErrorIs(t, err, errOutcomeUncertain)
				require.Positive(t, failures)
				status, _ := problem(err)
				require.Equal(t, http.StatusServiceUnavailable, status)
				require.Empty(t, logged(operation.ID, string(outcomeUncertain)))
				require.NotEmpty(t, logged(operation.ID, string(outcomeRefused)))
				stored, err := f.service.store.read(t.Context(), operation.ID)
				require.NoError(t, err)
				stored.SavingSince = time.Now().Add(-saveBudget - time.Second)
				files := f.admin.CoreV1().Secrets(f.service.configuration.Namespace)
				if file, readError := files.Get(t.Context(), fileName(operation.ID), metav1.GetOptions{}); readError == nil {
					file.Annotations[attemptAnnotation] = stored.attempt()
					_, updateError := files.Update(t.Context(), file, metav1.UpdateOptions{})
					require.NoError(t, updateError)
				}
				require.NoError(t, f.service.store.put(t.Context(), stored))
				recovered, err := f.service.ManagerStatus(t.Context(), managerIdentity, operation.ID)
				require.NoError(t, err)
				_, fileError := f.admin.CoreV1().Secrets(f.service.configuration.Namespace).Get(t.Context(), fileName(operation.ID), metav1.GetOptions{})
				if failure == "release" {
					require.Equal(t, pending, recovered.State)
					require.True(t, apierrors.IsNotFound(fileError))
				} else {
					require.Equal(t, complete, recovered.State)
					require.NoError(t, fileError)
				}
			})
		}
	})

	t.Run("slow preparation leaves time to record a successful commit", func(t *testing.T) {
		operation := f.open(t, f.commitRequest("commit-slow-preparation", "alice"))
		person, token := Person{Issuer: f.idp.server.URL, Subject: "alice"}, f.idp.token(t, "alice", "")
		confirmation, err := f.service.Confirmation(t.Context(), person, token, operation.ID)
		require.NoError(t, err)
		delayed := false
		slow := f.withTransport(t, func(request *http.Request) bool {
			if !delayed && request.Method == http.MethodPost && request.URL.Path == "/api/v1/namespaces/tenant/secrets" {
				delayed = true
				time.Sleep(writeBudget + 100*time.Millisecond)
			}
			return false
		})
		saved, err := slow.Save(t.Context(), person, token, operation.ID, Save{Version: confirmation.Version, Confirmation: confirmation.Confirmation, Values: values})
		require.NoError(t, err)
		require.True(t, delayed)
		require.Equal(t, complete, saved.State)
	})
}

func (f *protocolFixture) withTransport(t *testing.T, unavailable func(*http.Request) bool) *Service {
	t.Helper()
	base := rest.CopyConfig(f.base)
	base.ContentType = "application/json"
	base.WrapTransport = func(next http.RoundTripper) http.RoundTripper {
		return transportFunc(func(request *http.Request) (*http.Response, error) {
			if unavailable(request) {
				return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"ServiceUnavailable","code":503}`)), Request: request}, nil
			}
			return next.RoundTrip(request)
		})
	}
	service, err := New(f.service.configuration, base)
	require.NoError(t, err)
	service.users, err = sharedk8s.NewUserClients(base, base.WrapTransport)
	require.NoError(t, err)
	return service
}
