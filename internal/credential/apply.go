package credential

import (
	"context"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/client-go/kubernetes"
	typedcore "k8s.io/client-go/kubernetes/typed/core/v1"

	sharedk8s "github.com/giantswarm/mcp-toolkit/k8s"
)

// secretWrite is the person's write of one operation's Secret in apply mode. Every write
// impersonates the person on credential-api's own credentials, so the API server applies the
// person's RBAC and admission and its audit log names the person; errors come back classified,
// with errOutcomeUncertain only when the write may have happened.
type secretWrite struct {
	operation *Operation
	authz     authorizer.Authorizer
	secrets   typedcore.SecretInterface
}

func (s *Service) secretWrite(info user.Info, operation *Operation) (*secretWrite, error) {
	if info == nil || info.GetName() == "" || strings.HasPrefix(info.GetName(), "system:") {
		return nil, refused(errTokenRejected, "no Kubernetes user for the person's sign-in")
	}
	configuration, err := sharedk8s.ImpersonatedConfig(s.base, info)
	if err != nil {
		return nil, refused(errTokenRejected, "no Kubernetes user for the person's sign-in")
	}
	configuration.UserAgent = fmt.Sprintf("credential-api (operation %s; manager %s)", operation.ID, operation.Manager)
	clientset, err := kubernetes.NewForConfig(configuration)
	if err != nil {
		return nil, refused(errDependencyUnavailable, "no Kubernetes client for the person")
	}
	return &secretWrite{
		operation: operation,
		authz:     sharedk8s.SubjectAuthorizer(s.admin, info),
		secrets:   clientset.CoreV1().Secrets(operation.Namespace),
	}, nil
}

// prepareConfirmation checks that the person may write the Secret and pins the version a replacement writes
// over.
func (w *secretWrite) prepareConfirmation(ctx context.Context) (bool, error) {
	verb := "create"
	if w.operation.replacesSecret() {
		verb = "update"
	}
	if err := w.review(ctx, verb); err != nil {
		return false, err
	}
	if !w.operation.replacesSecret() || w.operation.ExpectedVersion != "" {
		return false, nil
	}
	version, err := w.pin(ctx)
	if err != nil {
		return false, err
	}
	w.operation.ExpectedVersion = version
	return true, nil
}

// review checks that the person may write the Secret at all, with the attributes the API server
// authorizes the write with: an update names the Secret, a create names none.
func (w *secretWrite) review(ctx context.Context, verb string) error {
	attributes := authorizer.AttributesRecord{Verb: verb, APIVersion: "v1", Resource: "secrets", Namespace: w.operation.Namespace, ResourceRequest: true}
	if w.operation.replacesSecret() {
		attributes.Name = w.operation.name()
	}
	decision, _, err := w.authz.Authorize(ctx, attributes)
	if decision == authorizer.DecisionAllow {
		return nil
	}
	if err != nil {
		return refused(errDependencyUnavailable, "access review failed: "+statusReason(err))
	}
	return refused(errSecretWriteDenied, "access review denied "+verb+" on the Secret")
}

// pin returns the resource version a replacement must write over. A create dry run proves the
// Secret exists without reading it, and an update dry run returns its version.
func (w *secretWrite) pin(ctx context.Context) (string, error) {
	_, err := w.secrets.Create(ctx, w.secret(nil), metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
	if !apierrors.IsAlreadyExists(err) {
		if err != nil {
			return "", writeError(err)
		}
		return "", refused(errSecretMissing, "Secret to update does not exist")
	}
	prepared, err := w.secrets.Update(ctx, w.secret(nil), metav1.UpdateOptions{DryRun: []string{metav1.DryRunAll}})
	if err != nil {
		return "", writeError(err)
	}
	if prepared.ResourceVersion == "" {
		return "", errOperationChanged
	}
	return prepared.ResourceVersion, nil
}

// check dry-runs the write, so the API server's RBAC and admission refuse it before the claim.
func (w *secretWrite) check(ctx context.Context, data map[string][]byte) error {
	secret, err := w.pinned(data)
	if err != nil {
		return err
	}
	if w.operation.replacesSecret() {
		_, err = w.secrets.Update(ctx, secret, metav1.UpdateOptions{DryRun: []string{metav1.DryRunAll}})
	} else {
		_, err = w.secrets.Create(ctx, secret, metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
	}
	if err != nil {
		return writeError(err)
	}
	return nil
}

// write writes the Secret and returns its resource version as the receipt.
func (w *secretWrite) write(ctx context.Context, data map[string][]byte) (string, error) {
	secret, err := w.pinned(data)
	if err != nil {
		return "", err
	}
	var written *corev1.Secret
	if w.operation.replacesSecret() {
		written, err = w.secrets.Update(ctx, secret, metav1.UpdateOptions{})
	} else {
		written, err = w.secrets.Create(ctx, secret, metav1.CreateOptions{})
	}
	if err != nil {
		return "", writeError(err)
	}
	return written.ResourceVersion, nil
}

// pinned is the Secret to write; a replacement carries the confirmed version, so a write to the
// Secret since the confirmation conflicts.
func (w *secretWrite) pinned(data map[string][]byte) (*corev1.Secret, error) {
	secret := w.secret(data)
	if w.operation.replacesSecret() {
		if w.operation.ExpectedVersion == "" {
			return nil, errOperationChanged
		}
		secret.ResourceVersion = w.operation.ExpectedVersion
	}
	return secret, nil
}

// secret is the operation's Secret, annotated with the operation's ID for correlation with the
// service log.
func (w *secretWrite) secret(data map[string][]byte) *corev1.Secret {
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: w.operation.name(), Namespace: w.operation.Namespace, Annotations: map[string]string{operationAnnotation: w.operation.ID}}, Type: corev1.SecretTypeOpaque, Data: data}
}

// writeError classifies a refused write. Only an answer that does not say the write was refused
// is uncertain.
func writeError(err error) error {
	reason := "Secret write: " + statusReason(err)
	switch {
	case apierrors.IsUnauthorized(err):
		return refused(errTokenRejected, reason)
	case apierrors.IsForbidden(err):
		return refused(errSecretWriteDenied, reason)
	case apierrors.IsConflict(err) || apierrors.IsAlreadyExists(err) || apierrors.IsNotFound(err):
		return refused(errOperationChanged, reason)
	case apierrors.IsInvalid(err) || apierrors.IsBadRequest(err):
		return refused(errMalformedRequest, reason)
	}
	return refused(errOutcomeUncertain, reason)
}
