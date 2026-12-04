package credential

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/giantswarm/credential-api/client"
	"github.com/giantswarm/credential-api/destinations"
)

// The protocol fixture runs without a namespace selector and with tenancy, the configuration of
// installations from before the selector.
func TestDeprecatedTenancyServesOrganizationNamespacesAsBefore(t *testing.T) {
	f := protocolSetup(t)
	require.Nil(t, f.service.configuration.NamespaceSelector)
	managers, err := client.New(f.standalone.URL, func(context.Context) (string, error) { return f.managerToken, nil }, f.standalone.Client())
	require.NoError(t, err)
	open := func(t *testing.T, creation Create) error {
		t.Helper()
		encoded, err := json.Marshal(creation) // #nosec G117 -- The secret field is the Secret's name, not a value.
		require.NoError(t, err)
		var request client.Request
		require.NoError(t, json.Unmarshal(encoded, &request))
		_, err = managers.Open(t.Context(), request)
		return err
	}

	t.Run("an organization namespace opens for its organization", func(t *testing.T) {
		require.NoError(t, open(t, f.request("deprecated-tenancy", "alice")))
	})
	for name, change := range map[string]func(*Create){
		"another organization":                  func(creation *Create) { creation.Organization = "other" },
		"no organization":                       func(creation *Create) { creation.Organization = "" },
		"a namespace without an organization":   func(creation *Create) { creation.Namespace, creation.Organization = "managers", "" },
		"the organization in another namespace": func(creation *Create) { creation.Namespace = "managers" },
	} {
		t.Run(name+" is not served", func(t *testing.T) {
			creation := f.request("not-served", "alice")
			change(&creation)
			err := open(t, creation)
			require.ErrorIs(t, err, client.ErrNamespaceNotServed)
			var problem *client.Error
			require.ErrorAs(t, err, &problem)
			require.Equal(t, http.StatusBadRequest, problem.Status)
			require.Equal(t, namespaceNotServedType, problem.Type)
			require.NotErrorIs(t, err, client.ErrNotFound)
		})
	}
	t.Run("organization namespaces are seeded and the namespace without one is not", func(t *testing.T) {
		f.service.lists.seed(t.Context())
		_, err := f.admin.CoreV1().ConfigMaps("tenant").Get(t.Context(), destinations.ConfigMapName, metav1.GetOptions{})
		require.NoError(t, err)
		_, err = f.admin.CoreV1().ConfigMaps("managers").Get(t.Context(), destinations.ConfigMapName, metav1.GetOptions{})
		require.Error(t, err)
	})
}
