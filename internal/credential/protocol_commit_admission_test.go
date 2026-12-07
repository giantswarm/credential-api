package credential

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func (f *protocolFixture) commitAdmission(t *testing.T) {
	values := map[string]json.RawMessage{"client_id": json.RawMessage(`"synthetic-id"`), "client_secret": json.RawMessage(`"` + sentinel + `"`), "file": json.RawMessage(`"synthetic-file"`)}
	t.Run("confirmation does not validate values before they can be entered", func(t *testing.T) {
		logged := auditLog(t)
		fail := admissionv1.Fail
		policies := f.admin.AdmissionregistrationV1().ValidatingAdmissionPolicies()
		_, err := policies.Create(t.Context(), &admissionv1.ValidatingAdmissionPolicy{ObjectMeta: metav1.ObjectMeta{Name: "credential-data-required"}, Spec: admissionv1.ValidatingAdmissionPolicySpec{FailurePolicy: &fail, MatchConstraints: &admissionv1.MatchResources{ResourceRules: []admissionv1.NamedRuleWithOperations{{RuleWithOperations: admissionv1.RuleWithOperations{Operations: []admissionv1.OperationType{admissionv1.Create, admissionv1.Update}, Rule: admissionv1.Rule{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"secrets"}}}}}}, Validations: []admissionv1.Validation{{Expression: "!object.metadata.name.startsWith('tenant-credential-model-commit-data-') || (has(object.data) && 'client_secret' in object.data)", Message: "client_secret is required"}}}}, metav1.CreateOptions{})
		require.NoError(t, err)
		_, err = f.admin.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Create(t.Context(), &admissionv1.ValidatingAdmissionPolicyBinding{ObjectMeta: metav1.ObjectMeta{Name: "credential-data-required"}, Spec: admissionv1.ValidatingAdmissionPolicyBindingSpec{PolicyName: "credential-data-required", ValidationActions: []admissionv1.ValidationAction{admissionv1.Deny}}}, metav1.CreateOptions{})
		require.NoError(t, err)
		require.Eventually(t, func() bool {
			_, err := f.admin.CoreV1().Secrets("tenant").Create(t.Context(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "tenant-credential-model-commit-data-probe"}, Type: corev1.SecretTypeOpaque}, metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
			return apierrors.IsInvalid(err)
		}, 10*time.Second, 50*time.Millisecond)
		for _, valid := range []bool{false, true} {
			name := "commit-data-invalid"
			if valid {
				name = "commit-data-valid"
			}
			creation := f.commitRequest(name, "alice")
			creation.Fields.Required = []string{"client_id"}
			operation := f.open(t, creation)
			person, token := Person{Issuer: f.idp.server.URL, Subject: "alice"}, f.idp.token(t, "alice", "")
			confirmation, err := f.service.Confirmation(t.Context(), person, token, operation.ID)
			require.NoError(t, err)
			submitted := values
			if !valid {
				submitted = map[string]json.RawMessage{"client_id": json.RawMessage(`"synthetic-id"`)}
			}
			saved, err := f.service.Save(t.Context(), person, token, operation.ID, Save{Version: confirmation.Version, Confirmation: confirmation.Confirmation, Values: submitted})
			if valid {
				require.NoError(t, err)
				require.Equal(t, complete, saved.State)
			} else {
				require.ErrorIs(t, err, errMalformedRequest)
				refusals := logged(operation.ID, string(outcomeRefused))
				require.Len(t, refusals, 1)
				require.Equal(t, "Secret write: Invalid (422)", refusals[0]["reason"])
				require.Empty(t, logged(operation.ID, string(outcomeAttempt)))
				_, err := f.admin.CoreV1().Secrets(f.service.configuration.Namespace).Get(t.Context(), fileName(operation.ID), metav1.GetOptions{})
				require.True(t, apierrors.IsNotFound(err))
			}
		}
	})

	t.Run("the request's verb is the one reviewed and dry run", func(t *testing.T) {
		for _, verb := range []string{verbCreate, verbUpdate} {
			subject := verb + "-only"
			_, err := f.admin.RbacV1().Roles("tenant").Create(t.Context(), &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: subject}, Rules: []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{verb}}}}, metav1.CreateOptions{})
			require.NoError(t, err)
			_, err = f.admin.RbacV1().RoleBindings("tenant").Create(t.Context(), &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: subject}, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: subject}, Subjects: []rbacv1.Subject{{Kind: "User", APIGroup: rbacv1.GroupName, Name: "oidc:" + subject}}}, metav1.CreateOptions{})
			require.NoError(t, err)
			creation := f.commitRequest("commit-"+subject, subject)
			creation.Verb = verb
			if verb == verbUpdate {
				_, err := f.admin.CoreV1().Secrets("tenant").Create(t.Context(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: creation.Secret}, Type: corev1.SecretTypeOpaque}, metav1.CreateOptions{})
				require.NoError(t, err)
			}
			operation := f.open(t, creation)
			saved, err := f.commitSave(t, f.service, subject, operation.ID, values)
			require.NoError(t, err)
			require.Equal(t, complete, saved.State)

			other := verbUpdate
			if verb == verbUpdate {
				other = verbCreate
			}
			creation.RequestID, creation.Verb = "commit-"+subject+"-other-verb", other
			if other == verbUpdate {
				_, err := f.admin.CoreV1().Secrets("tenant").Create(t.Context(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: creation.Secret}, Type: corev1.SecretTypeOpaque}, metav1.CreateOptions{})
				require.NoError(t, err)
			} else {
				creation.Secret = "tenant-credential-model-commit-" + subject + "-new"
			}
			operation = f.open(t, creation)
			_, err = f.commitSave(t, f.service, subject, operation.ID, values)
			require.ErrorIs(t, err, errSecretWriteDenied, "%s rights do not stand in for %s", verb, other)
		}
	})
}
