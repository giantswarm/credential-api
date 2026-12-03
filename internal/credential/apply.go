package credential

import (
	"context"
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
//
// The credential's entry in the namespace's destination list is written first, as credential-api,
// so the Secret never exists with a destination the list does not hold.
type secretWrite struct {
	operation *Operation
	person    kubernetes.Interface
	secrets   typedcore.SecretInterface
	lists     *lists
}

func (s *Service) secretWrite(token string, operation *Operation) (*secretWrite, error) {
	caller, err := s.users.ForToken(token)
	if err != nil {
		return nil, refused(errTokenRejected, "no Kubernetes client for the person's token")
	}
	return &secretWrite{
		operation: operation,
		person:    caller.Clientset,
		secrets:   caller.Clientset.CoreV1().Secrets(operation.Namespace),
		lists:     s.lists,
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
	allowed, err := sharedk8s.ReviewAccess(ctx, w.person, authorizationv1.ResourceAttributes{Verb: verb, Resource: "secrets", Namespace: w.operation.Namespace, Name: w.operation.name()})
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

// write writes the credential's list entry, then the Secret, and returns the Secret's resource
// version as the receipt. A refused list write leaves the Secret unwritten.
func (w *secretWrite) write(ctx context.Context, data map[string][]byte) (string, error) {
	secret, err := w.pinned(data)
	if err != nil {
		return "", err
	}
	entry, _, err := w.lists.allow(ctx, w.operation)
	if err != nil {
		return "", err
	}
	w.operation.Destinations = entry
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

// secret carries the confirmed namespace's identity, which the chart's admission policy compares
// with the namespace at write time, so a namespace recreated under the same name after the
// confirmation refuses the write.
func (w *secretWrite) secret(data map[string][]byte) *corev1.Secret {
	namespaceUID, organizationUID, _ := strings.Cut(w.operation.NamespaceUID, ":")
	annotations := map[string]string{operationAnnotation: w.operation.ID, namespaceUIDAnnotation: namespaceUID}
	if organizationUID != "" {
		annotations[organizationUIDAnnotation] = organizationUID
	}
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: w.operation.name(), Namespace: w.operation.Namespace, Annotations: annotations}, Type: corev1.SecretTypeOpaque, Data: data}
}

// destinationWrite only allows new destinations for a Secret the person may update: it keeps the
// value, reads nothing of the Secret and writes only the credential's list entry, as
// credential-api, after the person's own save.
type destinationWrite struct {
	*secretWrite
}

func (w *destinationWrite) prepareConfirmation(ctx context.Context) (bool, error) {
	return false, w.review(ctx, "update")
}

func (w *destinationWrite) check(ctx context.Context, _ map[string][]byte) error {
	return w.review(ctx, "update")
}

// write returns the list's resource version as the receipt.
func (w *destinationWrite) write(ctx context.Context, _ map[string][]byte) (string, error) {
	entry, version, err := w.lists.allow(ctx, w.operation)
	if err != nil {
		return "", err
	}
	w.operation.Destinations = entry
	return version, nil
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
