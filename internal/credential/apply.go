package credential

import (
	"context"
	"maps"
	"strings"

	sharedk8s "github.com/giantswarm/mcp-toolkit/k8s"
	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	typedcore "k8s.io/client-go/kubernetes/typed/core/v1"
)

// secretWrite is the person's write of one operation's Secret in apply mode. Every call runs as
// the person; errors come back classified, with errOutcomeUncertain only when the write may have
// happened.
type secretWrite struct {
	operation   *Operation
	person      kubernetes.Interface
	secrets     typedcore.SecretInterface
	labels      map[string]string
	annotations map[string]string
}

func (s *Service) secretWrite(token string, operation *Operation) (*secretWrite, error) {
	caller, err := s.users.ForToken(token)
	if err != nil {
		return nil, refused(errTokenRejected, "no Kubernetes client for the person's token")
	}
	labels, annotations, err := credentialMetadata(operation)
	if err != nil {
		return nil, err
	}
	return &secretWrite{
		operation:   operation,
		person:      caller.Clientset,
		secrets:     caller.Clientset.CoreV1().Secrets(operation.Namespace),
		labels:      labels,
		annotations: annotations,
	}, nil
}

// prepareConfirmation checks that the person may write the Secret and pins the version a replacement writes
// over.
func (w *secretWrite) prepareConfirmation(ctx context.Context) (bool, error) {
	verb := "create"
	if w.operation.Replace {
		verb = "update"
	}
	if err := w.review(ctx, verb); err != nil {
		return false, err
	}
	if !w.operation.Replace || w.operation.ExpectedVersion != "" {
		return false, nil
	}
	version, err := w.pin(ctx)
	if err != nil {
		return false, err
	}
	w.operation.ExpectedVersion = version
	return true, nil
}

// review checks that the person may write the Secret at all.
func (w *secretWrite) review(ctx context.Context, verb string) error {
	allowed, err := sharedk8s.ReviewAccess(ctx, w.person, authorizationv1.ResourceAttributes{Verb: verb, Resource: "secrets", Namespace: w.operation.Namespace, Name: w.operation.Secret})
	if apierrors.IsUnauthorized(err) {
		return refused(errTokenRejected, "access review: "+statusReason(err))
	}
	if err != nil {
		return refused(errDependencyUnavailable, "access review failed: "+statusReason(err))
	}
	if !allowed {
		return refused(errSecretWriteDenied, "access review denied "+verb+" on the Secret")
	}
	return nil
}

// pin returns the resource version a replacement must write over. A create dry run proves the
// Secret exists without reading it, and an update dry run returns its version.
func (w *secretWrite) pin(ctx context.Context) (string, error) {
	_, err := w.secrets.Create(ctx, w.secret(nil), metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
	if !apierrors.IsAlreadyExists(err) {
		if err != nil {
			return "", writeError(err)
		}
		return "", errOperationChanged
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

// check dry-runs the write.
func (w *secretWrite) check(ctx context.Context, data map[string][]byte) error {
	secret, err := w.pinned(data)
	if err != nil {
		return err
	}
	if w.operation.Replace {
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
	if w.operation.Replace {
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
	if w.operation.Replace {
		if w.operation.ExpectedVersion == "" {
			return nil, errOperationChanged
		}
		secret.ResourceVersion = w.operation.ExpectedVersion
	}
	return secret, nil
}

// secret carries the credential metadata and the confirmed namespace's identity, which the chart's
// admission policy compares with the namespace at write time, so a namespace recreated under the
// same name after the confirmation refuses the write.
func (w *secretWrite) secret(data map[string][]byte) *corev1.Secret {
	namespaceUID, organizationUID, _ := strings.Cut(w.operation.NamespaceUID, ":")
	annotations := map[string]string{operationAnnotation: w.operation.ID, namespaceUIDAnnotation: namespaceUID}
	maps.Copy(annotations, w.annotations)
	if organizationUID != "" {
		annotations[organizationUIDAnnotation] = organizationUID
	}
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: w.operation.Secret, Namespace: w.operation.Namespace, Labels: maps.Clone(w.labels), Annotations: annotations}, Type: corev1.SecretTypeOpaque, Data: data}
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
