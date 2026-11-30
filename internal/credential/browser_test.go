package credential

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/giantswarm/mcp-oauth/providers/oidc"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"sigs.k8s.io/yaml"

	"github.com/giantswarm/credential-api/api"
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

func TestPortalReturnStaysOnTheOrigin(t *testing.T) {
	for _, target := range []string{"/agents/new", "/agents/new?step=2", "/"} {
		require.True(t, validReturn(target), target)
	}
	for _, target := range []string{"", "agents", "//evil.example.test", "/\\evil.example.test", "https://evil.example.test/", "/agents\r\nLocation: x", "/agents#fragment", "/" + strings.Repeat("a", 2048)} {
		require.False(t, validReturn(target), target)
	}
}

func TestCookiesOnThePortalStayUnderThePrefix(t *testing.T) {
	browser := &Browser{service: &Service{configuration: Config{Origin: "https://credentials.example.test", PortalOrigin: "https://portal.example.test"}}}
	name, path := browser.cookieScope("https://portal.example.test", sessionCookie)
	require.Equal(t, "__Secure-credential-session", name)
	require.Equal(t, browserPrefix, path)
	name, path = browser.cookieScope("https://credentials.example.test", sessionCookie)
	require.Equal(t, "__Host-credential-session", name)
	require.Equal(t, "/", path)
}

func TestOutcomesStayVisibleForRetention(t *testing.T) {
	now := time.Now()
	expired := now.Add(-time.Minute)
	require.False(t, visible(&Operation{State: pending, ExpiresAt: expired}, now))
	require.True(t, visible(&Operation{State: pending, ExpiresAt: now.Add(time.Minute)}, now))
	for _, state := range []string{complete, cancelled, uncertain, saving} {
		require.True(t, visible(&Operation{State: state, ExpiresAt: expired}, now), state)
		require.False(t, visible(&Operation{State: state, ExpiresAt: now.Add(-retention - time.Second)}, now), state)
	}
}

func TestOperationIdentifiersNeedTheKey(t *testing.T) {
	request := Create{RequestID: "request", Person: Person{Issuer: "https://issuer.example.test", Subject: "alice"}}
	first := identifier([]byte(strings.Repeat("a", 32)), managerIdentity, request)
	require.Len(t, first, 48)
	require.Equal(t, first, identifier([]byte(strings.Repeat("a", 32)), managerIdentity, request))
	require.NotEqual(t, first, identifier([]byte(strings.Repeat("b", 32)), managerIdentity, request))
	require.NotEqual(t, first, digest([]any{managerIdentity, request.Person, request.RequestID})[:48])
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
		require.ErrorIs(t, err, errInvalid, values)
	}
}

func TestRetainedOutcomesStayWithinCapacity(t *testing.T) {
	client := fake.NewClientset()
	maps := client.CoreV1().ConfigMaps("credentials")
	now := time.Now()
	var retained []corev1.ConfigMap
	for index, age := range []time.Duration{3 * time.Minute, time.Minute, 2 * time.Minute} {
		body, err := json.Marshal(Operation{ID: "x", State: complete, ExpiresAt: now.Add(-age)})
		require.NoError(t, err)
		item, err := maps.Create(t.Context(), &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "credential-" + string(rune('a'+index)), Labels: map[string]string{operationLabel: labelEnabled}}, Data: map[string]string{operationKey: string(body)}}, metav1.CreateOptions{})
		require.NoError(t, err)
		retained = append(retained, *item)
	}
	store := &Store{maps: maps}
	store.trimRetained(t.Context(), retained, 1)
	items, err := maps.List(t.Context(), metav1.ListOptions{})
	require.NoError(t, err)
	require.Len(t, items.Items, 1)
	require.Equal(t, "credential-b", items.Items[0].Name, "the most recently expired outcome is kept")
}

func TestOpenAPIMatchesTheRoutes(t *testing.T) {
	var document struct {
		Paths map[string]map[string]any `json:"paths"`
	}
	require.NoError(t, yaml.Unmarshal(api.OpenAPI, &document))
	documented := map[string]bool{}
	for path, item := range document.Paths {
		for method := range item {
			if method != "parameters" {
				documented[strings.ToUpper(method)+" "+path] = true
			}
		}
	}
	served := map[string]bool{}
	for _, route := range (&Browser{}).routes() {
		served[route.pattern] = true
	}
	require.Equal(t, served, documented, "api/openapi.yaml must list exactly the served routes")
}
