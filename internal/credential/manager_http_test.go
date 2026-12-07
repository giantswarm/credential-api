package credential

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	authenticationv1 "k8s.io/api/authentication/v1"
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
				require.Equal(t, http.StatusForbidden, response.Code)
				require.Zero(t, reviews, "malformed credentials never reach TokenReview")
			}
		})
	}
}
