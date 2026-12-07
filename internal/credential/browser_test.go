package credential

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/giantswarm/mcp-oauth/providers/oidc"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"
	"github.com/valkey-io/valkey-go"
	"golang.org/x/time/rate"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/giantswarm/mcp-toolkit/openapi/openapitest"
)

func TestIDTokenClaimsFollowOIDCCore(t *testing.T) {
	valid := func() *oidc.IDTokenClaims {
		return &oidc.IDTokenClaims{Claims: josejwt.Claims{Subject: "alice", Audience: josejwt.Audience{"credential-api", "kubernetes"}}, AuthorizedParty: "credential-api", Nonce: "nonce"}
	}
	require.True(t, validIDTokenClaims(valid(), "credential-api", "kubernetes", "nonce"))
	for name, change := range map[string]func(*oidc.IDTokenClaims){
		"client missing from aud while azp names it": func(claims *oidc.IDTokenClaims) { claims.Audience = josejwt.Audience{"kubernetes"} },
		"Kubernetes audience missing":                func(claims *oidc.IDTokenClaims) { claims.Audience = josejwt.Audience{"credential-api"} },
		"untrusted extra audience":                   func(claims *oidc.IDTokenClaims) { claims.Audience = append(claims.Audience, "other-client") },
		"azp absent with several audiences":          func(claims *oidc.IDTokenClaims) { claims.AuthorizedParty = "" },
		"azp names another client":                   func(claims *oidc.IDTokenClaims) { claims.AuthorizedParty = "kubernetes" },
		"nonce mismatch":                             func(claims *oidc.IDTokenClaims) { claims.Nonce = "other" },
		"nonce absent":                               func(claims *oidc.IDTokenClaims) { claims.Nonce = "" },
		"subject absent":                             func(claims *oidc.IDTokenClaims) { claims.Subject = "" },
		"delegated token":                            func(claims *oidc.IDTokenClaims) { claims.Act = &oidc.ActorClaim{Subject: "agent"} },
	} {
		t.Run(name, func(t *testing.T) {
			claims := valid()
			change(claims)
			require.False(t, validIDTokenClaims(claims, "credential-api", "kubernetes", "nonce"))
		})
	}
	require.False(t, validIDTokenClaims(valid(), "credential-api", "kubernetes", ""), "a flow without a nonce is refused")
	require.False(t, validIDTokenClaims(nil, "credential-api", "kubernetes", "nonce"))
}

func TestOperationIdentifiersNeedTheKey(t *testing.T) {
	request := Create{RequestID: "request", Person: Person{Issuer: "https://issuer.example.test", Subject: "alice"}}
	manager := Manager{Username: managerIdentity, UID: "manager-uid"}
	first := identifier([]byte(strings.Repeat("a", 32)), manager, request)
	require.Len(t, first, 48)
	require.Equal(t, first, identifier([]byte(strings.Repeat("a", 32)), manager, request))
	require.NotEqual(t, first, identifier([]byte(strings.Repeat("b", 32)), manager, request))
	require.NotEqual(t, first, digest([]any{managerIdentity, "manager-uid", request.Person, request.RequestID})[:48])
}

func TestOperationIdentifiersDifferByManagerUID(t *testing.T) {
	key := []byte(strings.Repeat("a", 32))
	request := Create{RequestID: "request", Person: Person{Issuer: "https://issuer.example.test", Subject: "alice"}}
	original := identifier(key, Manager{Username: managerIdentity, UID: "original-uid"}, request)
	recreated := identifier(key, Manager{Username: managerIdentity, UID: "recreated-uid"}, request)
	require.NotEqual(t, original, recreated, "a recreated ServiceAccount with the same name opens its own operation")
	require.Equal(t, original, identifier(key, Manager{Username: managerIdentity, UID: "original-uid", Groups: []string{"other"}}, request), "groups and extra do not name the operation")
}

func TestAuditPruningKeepsWithinRetentionAndCapacity(t *testing.T) {
	client := fake.NewClientset()
	maps := client.CoreV1().ConfigMaps("credentials")
	now := time.Now()
	for index, age := range []time.Duration{100 * time.Hour, 50 * time.Hour, 3 * time.Hour, 2 * time.Hour, time.Hour} {
		_, err := maps.Create(t.Context(), &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "audit-" + string(rune('a'+index)), CreationTimestamp: metav1.NewTime(now.Add(-age)), Labels: map[string]string{auditLabel: labelEnabled}}}, metav1.CreateOptions{})
		require.NoError(t, err)
	}
	_, err := maps.Create(t.Context(), &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "credential-other", CreationTimestamp: metav1.NewTime(now.Add(-1000 * time.Hour))}}, metav1.CreateOptions{})
	require.NoError(t, err)
	store := &Store{maps: maps, auditCapacity: 2, auditRetention: 72 * time.Hour}
	store.pruneAudit(t.Context())
	items, err := maps.List(t.Context(), metav1.ListOptions{})
	require.NoError(t, err)
	var names []string
	for _, item := range items.Items {
		names = append(names, item.Name)
	}
	require.ElementsMatch(t, []string{"audit-d", "audit-e", "credential-other"}, names)
}

func TestNumbersKeepTheirExactText(t *testing.T) {
	limit := new(float64(5))
	fields := Fields{Type: "object", Properties: map[string]Field{"count": {Type: "integer", WriteOnly: true}, "ratio": {Type: "number", WriteOnly: true, Maximum: limit}}}
	data, err := fieldValues(fields, map[string]json.RawMessage{"count": json.RawMessage(`"123456789012345678901234567890"`), "ratio": json.RawMessage(`"0.1000000000000000055511151231257827"`)})
	require.NoError(t, err)
	require.Equal(t, "123456789012345678901234567890", string(data["count"]))
	require.Equal(t, "0.1000000000000000055511151231257827", string(data["ratio"]))
	data, err = fieldValues(fields, map[string]json.RawMessage{"count": json.RawMessage(`7`), "ratio": json.RawMessage(`1e0`)})
	require.NoError(t, err)
	require.Equal(t, "7", string(data["count"]))
	for _, values := range []map[string]json.RawMessage{
		{"count": json.RawMessage(`"1.0"`)},
		{"count": json.RawMessage(`"01"`)},
		{"count": json.RawMessage(`" 1"`)},
		{"count": json.RawMessage(`"0x10"`)},
		{"ratio": json.RawMessage(`"5.0000000000000000001"`)},
		{"ratio": json.RawMessage(`"NaN"`)},
		{"ratio": json.RawMessage(`"` + strings.Repeat("1", 65) + `"`)},
	} {
		_, err := fieldValues(fields, values)
		require.ErrorIs(t, err, errMalformedRequest, values)
	}
}

func TestRetainedOutcomesStayWithinCapacity(t *testing.T) {
	client := fake.NewClientset()
	maps := client.CoreV1().ConfigMaps("credentials")
	now := time.Now()
	var retained []corev1.ConfigMap
	for index, age := range []time.Duration{3 * time.Minute, time.Minute, 2 * time.Minute, 4 * time.Minute} {
		state := complete
		if index == 3 {
			state = uncertain
		}
		body, err := json.Marshal(Operation{ID: "x", State: state, ExpiresAt: now.Add(-age)})
		require.NoError(t, err)
		item, err := maps.Create(t.Context(), &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "credential-" + string(rune('a'+index)), Labels: map[string]string{operationLabel: labelEnabled}}, Data: map[string]string{operationKey: string(body)}}, metav1.CreateOptions{})
		require.NoError(t, err)
		retained = append(retained, *item)
	}
	store := &Store{maps: maps}
	store.trimRetained(t.Context(), retained, 2)
	items, err := maps.List(t.Context(), metav1.ListOptions{})
	require.NoError(t, err)
	var kept []string
	for _, item := range items.Items {
		kept = append(kept, item.Name)
	}
	require.ElementsMatch(t, []string{"credential-b", "credential-d"}, kept, "the most recently expired outcome is kept, and an uncertain one is never removed")
}

func TestOpenAPIDocumentIsCurrent(t *testing.T) {
	openapitest.AssertDocument(t, (&Browser{}).API(http.NewServeMux()), "../../api/openapi.yaml")
}

func TestValkeyPasswordRotationNeedsNoRestart(t *testing.T) {
	server := miniredis.RunT(t)
	server.RequireUserAuth("credential-api", "first")
	file := filepath.Join(t.TempDir(), "valkey-url")
	write := func(url string) { require.NoError(t, os.WriteFile(file, []byte(url+"\n"), 0o600)) }
	write("redis://credential-api:first@" + server.Addr())
	client, err := valkey.NewClient(valkey.ClientOption{InitAddress: []string{server.Addr()}, DisableCache: true, AuthCredentialsFn: valkeyCredentials(file)})
	require.NoError(t, err)
	t.Cleanup(client.Close)
	require.NoError(t, client.Do(t.Context(), client.B().Set().Key("session").Value("kept").Build()).Error())

	rotate := func(url string) {
		server.Close()
		server.RequireUserAuth("credential-api", "second")
		write(url)
		require.NoError(t, server.Restart())
	}
	read := func() error {
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		return client.Do(ctx, client.B().Get().Key("session").Build()).Error()
	}

	rotate("redis://credential-api:second@" + server.Addr())
	require.Eventually(t, func() bool { return read() == nil }, 5*time.Second, 50*time.Millisecond, "the reconnect authenticates with the rotated password")

	rotate("redis://credential-api:%zz@" + server.Addr())
	require.Never(t, func() bool { return read() == nil }, time.Second, 50*time.Millisecond, "an unreadable URL fails the connection instead of reusing a stale password")
	err = read()
	require.Error(t, err)
	require.NotContains(t, err.Error(), "second")
}

func TestSignInLimitAsksToRetry(t *testing.T) {
	browser := &Browser{service: &Service{store: &Store{}}, signIns: rate.NewLimiter(rate.Limit(1), 1)}
	require.True(t, browser.signIns.Allow())
	recorder := httptest.NewRecorder()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, browserPrefix+"/signin?operation="+strings.Repeat("0", 48), nil)
	browser.signIn(recorder, request, "https://credentials.example.test")
	require.Equal(t, http.StatusTooManyRequests, recorder.Code)
	require.Equal(t, "1", recorder.Header().Get("Retry-After"))
}

func TestListingSignInsDoNotConsumeOperationBudget(t *testing.T) {
	browser := &Browser{service: &Service{store: &Store{}}, signIns: rate.NewLimiter(rate.Limit(1), 1), listingSignIns: rate.NewLimiter(rate.Limit(1), 1)}
	require.True(t, browser.listingSignIns.Allow())
	recorder := httptest.NewRecorder()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, browserPrefix+"/signin?namespace=org-example", nil)
	browser.signIn(recorder, request, "https://credentials.example.test")
	require.Equal(t, http.StatusTooManyRequests, recorder.Code)
	require.Equal(t, "1", recorder.Header().Get("Retry-After"))
	require.True(t, browser.signIns.Allow(), "list sign-ins never spend the operation bucket")

	recorder = httptest.NewRecorder()
	request = httptest.NewRequestWithContext(t.Context(), http.MethodGet, browserPrefix+"/signin?namespace=Not_A_Namespace", nil)
	browser.signIn(recorder, request, "https://credentials.example.test")
	require.Equal(t, http.StatusBadRequest, recorder.Code)
}

func TestSignInRequiresOneTarget(t *testing.T) {
	for _, query := range []string{
		"namespace=org-example&operation=" + strings.Repeat("0", 48),
		"namespace=org-example&namespace=org-other",
		"operation=" + strings.Repeat("0", 48) + "&operation=" + strings.Repeat("1", 48),
		"",
	} {
		t.Run(query, func(t *testing.T) {
			browser := &Browser{}
			recorder := httptest.NewRecorder()
			request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, browserPrefix+"/signin?"+query, nil)
			browser.signIn(recorder, request, "https://credentials.example.test")
			require.Equal(t, http.StatusBadRequest, recorder.Code)
			require.Empty(t, recorder.Result().Cookies())
		})
	}
}

func TestValkeyAddressReadsRotatedCredentialsFromTheirFiles(t *testing.T) {
	server := miniredis.RunT(t)
	server.RequireUserAuth("credential-api", "first")
	directory := t.TempDir()
	write := func(name, value string) {
		require.NoError(t, os.WriteFile(filepath.Join(directory, name), []byte(value+"\n"), 0o600))
	}
	write(valkeyUsernameFile, "credential-api")
	write(valkeyPasswordFile, "first")
	options, err := valkeyOptions(BrowserConfig{ValkeyAddress: server.Addr(), ValkeyCredentialsDirectory: directory})
	require.NoError(t, err)
	require.Nil(t, options.TLSConfig, "plain TCP unless ValkeyTLS is set")
	client, err := valkey.NewClient(options)
	require.NoError(t, err)
	t.Cleanup(client.Close)
	require.NoError(t, client.Do(t.Context(), client.B().Set().Key("session").Value("kept").Build()).Error())

	server.Close()
	server.RequireUserAuth("credential-api", "second")
	write(valkeyPasswordFile, "second")
	require.NoError(t, server.Restart())
	require.Eventually(t, func() bool {
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		return client.Do(ctx, client.B().Get().Key("session").Build()).Error() == nil
	}, 5*time.Second, 50*time.Millisecond, "the reconnect authenticates with the rotated password file")
}

func TestValkeyOptionsRefuseAnIncompleteConnection(t *testing.T) {
	_, err := valkeyOptions(BrowserConfig{ValkeyAddress: "valkey:6379"})
	require.ErrorIs(t, err, errMalformedRequest, "an address without its credentials directory")
	_, err = valkeyOptions(BrowserConfig{})
	require.ErrorIs(t, err, errMalformedRequest, "neither an address nor a URL")
	_, err = valkeyOptions(BrowserConfig{ValkeyAddress: "valkey:6379", ValkeyCredentialsDirectory: t.TempDir(), ValkeyRootCAs: x509.NewCertPool()})
	require.ErrorIs(t, err, errMalformedRequest, "a Valkey CA without TLS")
	options, err := valkeyOptions(BrowserConfig{ValkeyAddress: "valkey:6379", ValkeyCredentialsDirectory: t.TempDir(), ValkeyTLS: true, ValkeyRootCAs: x509.NewCertPool()})
	require.NoError(t, err)
	require.NotNil(t, options.TLSConfig.RootCAs)
	require.Equal(t, "valkey", options.TLSConfig.ServerName)
	require.Equal(t, []string{"valkey:6379"}, options.InitAddress)
}

func TestValkeyAddressFallsBackToTheURLCredentials(t *testing.T) {
	server := miniredis.RunT(t)
	server.RequireUserAuth("credential-api", "from-url")
	directory := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(directory, "valkey-url"), []byte("redis://credential-api:from-url@muster-valkey.agent-platform.svc:6379\n"), 0o600))
	options, err := valkeyOptions(BrowserConfig{ValkeyAddress: server.Addr(), ValkeyCredentialsDirectory: directory})
	require.NoError(t, err)
	client, err := valkey.NewClient(options)
	require.NoError(t, err, "the address is dialled, and the URL gives only the user name and password")
	t.Cleanup(client.Close)
	require.NoError(t, client.Do(t.Context(), client.B().Ping().Build()).Error())
}
