package credential

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-toolkit/health"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/kubernetes/fake"
)

const (
	pageHost    = "credentials.example.test"
	serviceHost = "credential-api.agent-platform-credential-api.svc"
)

func listenersBrowser(t *testing.T) *Browser {
	t.Helper()
	client := fake.NewClientset()
	service := &Service{admin: client, configuration: Config{Audience: "credential-api"}, store: &Store{maps: client.CoreV1().ConfigMaps("credentials")}}
	browser := &Browser{service: service, health: health.New(), providers: map[string]providers.JWKSProvider{"https://" + pageHost: nil}}
	browser.health.SetReady(true)
	return browser
}

func serve(handler http.Handler, method, host, path string) int {
	request := httptest.NewRequest(method, path, nil)
	request.Host = host
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response.Code
}

var managerRoutes = []struct{ method, path string }{
	{http.MethodPost, managerAPI},
	{http.MethodGet, managerAPI + "/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
	{http.MethodPost, managerAPI + "/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/cancel"},
}

func TestBrowserListenerDoesNotServeTheManagerAPI(t *testing.T) {
	handler := listenersBrowser(t).BrowserHandler()
	for _, route := range managerRoutes {
		for _, host := range []string{pageHost, serviceHost} {
			require.Equal(t, http.StatusNotFound, serve(handler, route.method, host, route.path), "%s %s on %s", route.method, route.path, host)
		}
	}
	require.Equal(t, http.StatusOK, serve(handler, http.MethodGet, pageHost, browserPrefix+"/app.css"))
	require.Equal(t, http.StatusBadRequest, serve(handler, http.MethodGet, serviceHost, browserPrefix+"/app.css"), "browser routes answer only on the credential origin's host")
	for _, probe := range []string{"/healthz", "/readyz"} {
		require.Equal(t, http.StatusOK, serve(handler, http.MethodGet, serviceHost, probe), probe)
	}
}

func TestManagerListenerServesOnlyTheManagerAPI(t *testing.T) {
	handler := listenersBrowser(t).ManagerHandler()
	for _, route := range managerRoutes {
		require.Equal(t, http.StatusUnauthorized, serve(handler, route.method, serviceHost, route.path), "%s %s reaches the manager's authentication", route.method, route.path)
	}
	for _, route := range []struct{ method, path string }{
		{http.MethodGet, browserPrefix + "/app.css"},
		{http.MethodGet, browserPrefix + "/app.js"},
		{http.MethodGet, browserPrefix + "/signin?operation=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{http.MethodGet, browserPrefix + "/callback"},
		{http.MethodGet, browserPrefix + "/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{http.MethodGet, browserAPI + "/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{http.MethodPost, browserAPI + "/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/save"},
		{http.MethodPost, browserPrefix + "/signout"},
		{http.MethodGet, "/healthz"},
		{http.MethodGet, "/readyz"},
	} {
		for _, host := range []string{pageHost, serviceHost} {
			require.Equal(t, http.StatusNotFound, serve(handler, route.method, host, route.path), "%s %s on %s", route.method, route.path, host)
		}
	}
}
