package credential

import (
	"context"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	typedcore "k8s.io/client-go/kubernetes/typed/core/v1"
)

// secretWrite is the person's write of one operation's Secret in apply mode. Every call runs as
// the person; errors come back classified, with errOutcomeUncertain only when the write may have
// happened.
//
// The Secret is written first and the credential's entry in the namespace's destination list after
// it, as credential-api, when the save finishes: a value never has a destination it was not
// confirmed for, and a lost entry write leaves a value that is refused, not exposed.
type secretWrite struct {
	operation *Operation
	authz     authorizer.Authorizer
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
		authz:     caller.Authorizer(),
		secrets:   caller.Clientset.CoreV1().Secrets(operation.Namespace),
		lists:     s.lists,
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

// review checks that the person may write the Secret at all.
func (w *secretWrite) review(ctx context.Context, verb string) error {
	decision, _, err := w.authz.Authorize(ctx, authorizer.AttributesRecord{Verb: verb, Resource: "secrets", Namespace: w.operation.Namespace, Name: w.operation.name(), ResourceRequest: true})
	if decision == authorizer.DecisionAllow {
		return nil
	}
	if apierrors.IsUnauthorized(err) {
		return refused(errTokenRejected, "access review: "+statusReason(err))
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

// check dry-runs the write, and refuses before it a value whose entry would not fit the list, so
// no Secret is written that its entry cannot follow.
func (w *secretWrite) check(ctx context.Context, data map[string][]byte) error {
	secret, err := w.pinned(data)
	if err != nil {
		return err
	}
	if err := w.lists.fits(ctx, w.operation); err != nil {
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

// write writes the Secret and returns its resource version as the receipt. The save's finish adds
// the destinations to the credential's entry.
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

// secret carries the confirmed namespace's UID, which the chart's admission policy compares with
// the namespace at write time, so a namespace recreated under the same name after the
// confirmation refuses the write.
func (w *secretWrite) secret(data map[string][]byte) *corev1.Secret {
	annotations := map[string]string{operationAnnotation: w.operation.ID, namespaceUIDAnnotation: w.operation.NamespaceUID}
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: w.operation.name(), Namespace: w.operation.Namespace, Annotations: annotations}, Type: corev1.SecretTypeOpaque, Data: data}
}

// destinationWrite only adds destinations for an existing Secret the person may update: it keeps
// the value, reads nothing of the Secret and writes only the credential's list entry, as
// credential-api, after the person's own save.
type destinationWrite struct {
	*secretWrite
}

func (w *destinationWrite) prepareConfirmation(ctx context.Context) (bool, error) {
	return false, w.existing(ctx)
}

func (w *destinationWrite) check(ctx context.Context, _ map[string][]byte) error {
	return w.existing(ctx)
}

// existing checks that the person may update the Secret and that it exists, with an update dry run
// that sends no value and reads none: a missing Secret answers NotFound.
func (w *secretWrite) existing(ctx context.Context) error {
	if err := w.review(ctx, "update"); err != nil {
		return err
	}
	_, err := w.secrets.Update(ctx, w.secret(nil), metav1.UpdateOptions{DryRun: []string{metav1.DryRunAll}})
	if apierrors.IsNotFound(err) {
		return refused(errSecretMissing, "Secret to update does not exist")
	}
	if err != nil {
		return writeError(err)
	}
	return nil
}

// write returns the list's resource version as the receipt.
func (w *destinationWrite) write(ctx context.Context, _ map[string][]byte) (string, error) {
	entry, version, err := w.lists.writeEntry(ctx, w.operation)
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
