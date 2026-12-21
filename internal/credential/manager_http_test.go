package credential

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
)

func TestManagerHTTPAuthorizationRequiresOneBearerCredential(t *testing.T) {
	token := managerToken(t, 10*time.Minute)
	for name, test := range map[string]struct {
		headers []string
		valid   bool
	}{
		"canonical scheme":     {headers: []string{"Bearer " + token}, valid: true},
		"lowercase scheme":     {headers: []string{"bearer " + token}, valid: true},
		"mixed case scheme":    {headers: []string{"bEaReR " + token}, valid: true},
		"multiple spaces":      {headers: []string{"Bearer   " + token}, valid: true},
		"no header":            {},
		"no scheme":            {headers: []string{token}},
		"no token":             {headers: []string{"Bearer "}},
		"another scheme":       {headers: []string{"Basic " + token}},
		"duplicate headers":    {headers: []string{"Bearer " + token, "Bearer " + token}},
		"combined credentials": {headers: []string{"Bearer " + token + ",Bearer " + token}},
	} {
		t.Run(name, func(t *testing.T) {
			client := fake.NewClientset()
			var reviews int
			client.PrependReactor("create", "tokenreviews", func(action clienttesting.Action) (bool, runtime.Object, error) {
				reviews++
				require.Equal(t, token, action.(clienttesting.CreateAction).GetObject().(*authenticationv1.TokenReview).Spec.Token)
				return true, &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{Authenticated: true, Audiences: []string{"credential-api"}, User: testManagerUser}}, nil
			})
			browser := &Browser{service: &Service{admin: client, configuration: Config{Audience: "credential-api"}, store: &Store{maps: client.CoreV1().ConfigMaps("credentials")}}}
			mux := http.NewServeMux()
			browser.API(mux)
			request := httptest.NewRequest(http.MethodGet, "/v1/operations/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", nil)
			for _, header := range test.headers {
				request.Header.Add("Authorization", header)
			}
			response := httptest.NewRecorder()
			mux.ServeHTTP(response, request)
			if test.valid {
				require.Equal(t, http.StatusNotFound, response.Code, "authenticated, with no matching operation")
				require.Equal(t, 1, reviews)
			} else {
				require.Equal(t, http.StatusUnauthorized, response.Code)
				require.Equal(t, `Bearer realm="credential-api"`, response.Header().Get("WWW-Authenticate"), "a request without a usable token gets the scheme only")
				require.Zero(t, reviews, "malformed credentials never reach TokenReview")
			}
		})
	}
}

// chartSecretNamePrefix is the chart's default secretNamePrefix.
const chartSecretNamePrefix = "tenant-credential-"

// managerHTTP serves the manager API of a service on client, with the chart's Secret name prefix.
func managerHTTP(t *testing.T, client *fake.Clientset) *http.ServeMux {
	t.Helper()
	return managerHTTPWithPrefix(t, client, chartSecretNamePrefix)
}

// managerHTTPWithPrefix serves the manager API of a service on client writing only Secrets whose
// name starts with prefix.
func managerHTTPWithPrefix(t *testing.T, client *fake.Clientset, prefix string) *http.ServeMux {
	t.Helper()
	service := &Service{admin: client, configuration: Config{Audience: "credential-api", Namespace: "credentials", IdentifierKey: []byte(strings.Repeat("k", 32)), SecretNamePrefix: prefix}, store: &Store{maps: client.CoreV1().ConfigMaps("credentials"), capacity: 8}}
	mux := http.NewServeMux()
	(&Browser{service: service}).API(mux)
	return mux
}

func managerClient(t *testing.T, review authenticationv1.TokenReviewStatus, reviewErr error, access authorizationv1.SubjectAccessReviewStatus) *fake.Clientset {
	t.Helper()
	client := fake.NewClientset()
	client.PrependReactor("create", "tokenreviews", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, &authenticationv1.TokenReview{Status: review}, reviewErr
	})
	client.PrependReactor("create", "subjectaccessreviews", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, &authorizationv1.SubjectAccessReview{Status: access}, nil
	})
	return client
}

func openOverHTTP(t *testing.T, mux *http.ServeMux, token string, request Create) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	body, err := json.Marshal(request)
	require.NoError(t, err)
	call := httptest.NewRequest(http.MethodPost, "/v1/operations", bytes.NewReader(body))
	call.Header.Set("Content-Type", "application/json")
	if token != "" {
		call.Header.Set("Authorization", "Bearer "+token)
	}
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, call)
	var decoded map[string]any
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &decoded), response.Body.String())
	return response, decoded
}

func TestManagerHTTPAnswersAnUnauthenticatedManagerWithABearerChallenge(t *testing.T) {
	authenticated := authenticationv1.TokenReviewStatus{Authenticated: true, Audiences: []string{"credential-api"}, User: testManagerUser}
	allowed := authorizationv1.SubjectAccessReviewStatus{Allowed: true}
	for name, test := range map[string]struct {
		lifetime  time.Duration
		review    authenticationv1.TokenReviewStatus
		reviewErr error
		access    authorizationv1.SubjectAccessReviewStatus
		status    int
		challenge string
	}{
		"no token":                {status: http.StatusUnauthorized, challenge: `Bearer realm="credential-api"`},
		"a token not accepted":    {review: authenticationv1.TokenReviewStatus{Audiences: []string{"credential-api"}}, status: http.StatusUnauthorized, challenge: `Bearer realm="credential-api", error="invalid_token"`},
		"another audience":        {review: authenticationv1.TokenReviewStatus{Authenticated: true, Audiences: []string{"other"}, User: testManagerUser}, status: http.StatusUnauthorized, challenge: `Bearer realm="credential-api", error="invalid_token"`},
		"a person's token":        {review: authenticationv1.TokenReviewStatus{Authenticated: true, Audiences: []string{"credential-api"}, User: authenticationv1.UserInfo{Username: "alice", UID: "alice-uid"}}, status: http.StatusUnauthorized, challenge: `Bearer realm="credential-api", error="invalid_token"`},
		"a token above one hour":  {lifetime: 2 * time.Hour, review: authenticated, status: http.StatusUnauthorized, challenge: `Bearer realm="credential-api", error="invalid_token"`},
		"a failed token review":   {reviewErr: apierrors.NewServiceUnavailable("authentication unavailable"), status: http.StatusServiceUnavailable},
		"an access review denial": {review: authenticated, access: authorizationv1.SubjectAccessReviewStatus{Denied: true}, status: http.StatusForbidden},
		"an allowed manager":      {review: authenticated, access: allowed, status: http.StatusCreated},
	} {
		t.Run(name, func(t *testing.T) {
			token := ""
			if name != "no token" {
				lifetime := test.lifetime
				if lifetime == 0 {
					lifetime = 10 * time.Minute
				}
				token = managerToken(t, lifetime)
			}
			mux := managerHTTP(t, managerClient(t, test.review, test.reviewErr, test.access))
			response, body := openOverHTTP(t, mux, token, validRequest())
			require.Equal(t, test.status, response.Code, body)
			require.Equal(t, test.challenge, response.Header().Get("WWW-Authenticate"), "only an unauthenticated manager is challenged")
			if test.status >= http.StatusBadRequest {
				require.Equal(t, "application/problem+json", response.Header().Get("Content-Type"))
				require.InDelta(t, test.status, body["status"], 0)
				require.Equal(t, http.StatusText(test.status), body["title"])
			}
		})
	}
}

func TestOpenAnswersCreatedThenTheExistingOperation(t *testing.T) {
	mux := managerHTTP(t, managerClient(t, authenticationv1.TokenReviewStatus{Authenticated: true, Audiences: []string{"credential-api"}, User: testManagerUser}, nil, authorizationv1.SubjectAccessReviewStatus{Allowed: true}))
	token := managerToken(t, 10*time.Minute)
	first, opened := openOverHTTP(t, mux, token, validRequest())
	require.Equal(t, http.StatusCreated, first.Code, opened)
	id, _ := opened["id"].(string)
	require.Len(t, id, 48)
	require.Equal(t, "/v1/operations/"+id, first.Header().Get("Location"))
	again, replayed := openOverHTTP(t, mux, token, validRequest())
	require.Equal(t, http.StatusOK, again.Code, "a replay returns the existing operation")
	require.Equal(t, id, replayed["id"])
	require.Equal(t, "/v1/operations/"+id, again.Header().Get("Location"))
	changed := validRequest()
	changed.Description = "other"
	conflict, _ := openOverHTTP(t, mux, token, changed)
	require.Equal(t, http.StatusConflict, conflict.Code, "other metadata under the same request is refused")
	require.Empty(t, conflict.Header().Get("Location"))
}

func TestManagerHTTPOpensOnlySecretsWithTheInstallationPrefix(t *testing.T) {
	authenticated := authenticationv1.TokenReviewStatus{Authenticated: true, Audiences: []string{"credential-api"}, User: testManagerUser}
	allowed := authorizationv1.SubjectAccessReviewStatus{Allowed: true}
	create := func(generateName string) Create {
		request := validRequest()
		request.GenerateName = generateName
		return request
	}
	update := func(name string) Create {
		request := asVerb(validRequest(), verbUpdate)
		request.Name = name
		return request
	}
	for name, test := range map[string]struct {
		prefix  string
		request Create
		status  int
	}{
		"default prefix, create":                    {prefix: chartSecretNamePrefix, request: create("tenant-credential-model-sonnet-"), status: http.StatusCreated},
		"default prefix, update":                    {prefix: chartSecretNamePrefix, request: update("tenant-credential-model-sonnet"), status: http.StatusCreated},
		"default prefix, create of another name":    {prefix: chartSecretNamePrefix, request: create("platform-model-"), status: http.StatusBadRequest},
		"default prefix, update of another name":    {prefix: chartSecretNamePrefix, request: update("credential-api"), status: http.StatusBadRequest},
		"default prefix, the prefix inside":         {prefix: chartSecretNamePrefix, request: update("platform-tenant-credential-model"), status: http.StatusBadRequest},
		"default prefix, without its separator":     {prefix: chartSecretNamePrefix, request: update("tenant-credentialmodel"), status: http.StatusBadRequest},
		"custom prefix, create":                     {prefix: "acme-", request: create("acme-model-"), status: http.StatusCreated},
		"custom prefix, update":                     {prefix: "acme-", request: update("acme-model"), status: http.StatusCreated},
		"custom prefix, the default prefix refused": {prefix: "acme-", request: create("tenant-credential-model-"), status: http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			client := managerClient(t, authenticated, nil, allowed)
			response, body := openOverHTTP(t, managerHTTPWithPrefix(t, client, test.prefix), managerToken(t, 10*time.Minute), test.request)
			require.Equal(t, test.status, response.Code, body)
			if test.status == http.StatusBadRequest {
				require.Equal(t, errSecretNameOutsidePrefix.Error(), body["detail"])
				for _, action := range client.Actions() {
					require.Equal(t, "tokenreviews", action.GetResource().Resource, "refused after authentication, before the access review or any record")
				}
			}
		})
	}
}
