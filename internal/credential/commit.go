package credential

import (
	"context"
	"errors"
	"slices"

	"github.com/giantswarm/gitops-commit/sopsenc"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// writer is one operation's save in its mode. prepareConfirmation checks the person's rights when the
// confirmation is shown and reports whether it changed the operation; check runs every refusal
// that needs no claim; write runs once after the claim and returns the receipt.
type writer interface {
	prepareConfirmation(ctx context.Context) (changed bool, err error)
	check(ctx context.Context, data map[string][]byte) error
	write(ctx context.Context, data map[string][]byte) (string, error)
}

func (s *Service) writer(token string, operation *Operation) (writer, error) {
	apply, err := s.secretWrite(token, operation)
	switch {
	case err != nil:
		return nil, err
	case operation.Mode == modeCommit && operation.addsDestinations():
		return &commitDestinations{secretWrite: apply}, nil
	case operation.Mode == modeCommit:
		return &commitWrite{secretWrite: apply, store: s.store}, nil
	case operation.addsDestinations():
		return &destinationWrite{secretWrite: apply}, nil
	}
	return apply, nil
}

// commitWrite encrypts one operation's values for a pull request and keeps the file in the
// service's namespace for its manager. The Secret in the person's namespace is not written: the
// person's dry runs prove they could write it, so a pull request cannot carry a credential its
// person may not set.
type commitWrite struct {
	*secretWrite
	store *Store
	file  []byte
}

func (w *commitWrite) prepareConfirmation(ctx context.Context) (bool, error) {
	err := w.review(ctx, "create")
	if err == nil || !w.operation.replacesSecret() || !errors.Is(err, errSecretWriteDenied) {
		return false, err
	}
	return false, w.review(ctx, "update")
}

// check proves the person's rights with the values, then encrypts them and checks the file. The
// credential's list entry goes to the manager with the file, so the pull request carries both.
func (w *commitWrite) check(ctx context.Context, data map[string][]byte) error {
	if err := w.rights(ctx, data); err != nil {
		return err
	}
	file, err := seal(w.operation, data)
	if err != nil {
		return err
	}
	w.file = file
	w.operation.Destinations = nextEntry(w.operation, nil)
	return nil
}

func (w *commitWrite) write(ctx context.Context, _ map[string][]byte) (string, error) {
	return w.store.keepFile(ctx, w.operation, w.file)
}

// rights dry-runs, as the person, the write the merged pull request makes: a create, or an update
// of a Secret already in the cluster. Without replace, a Secret already in the cluster is a
// conflict. A person who may update but not create is checked with the update.
func (w *commitWrite) rights(ctx context.Context, data map[string][]byte) error {
	dryRun := []string{metav1.DryRunAll}
	_, err := w.secrets.Create(ctx, w.secret(data), metav1.CreateOptions{DryRun: dryRun})
	switch {
	case err == nil:
		return nil
	case apierrors.IsAlreadyExists(err) && !w.operation.replacesSecret():
		return refused(errSecretExists, "Secret exists and the request does not replace it")
	case apierrors.IsAlreadyExists(err), apierrors.IsForbidden(err) && w.operation.replacesSecret():
		_, updateErr := w.secrets.Update(ctx, w.secret(data), metav1.UpdateOptions{DryRun: dryRun})
		if updateErr == nil {
			return nil
		}
		if apierrors.IsNotFound(updateErr) {
			return writeError(err)
		}
		return writeError(updateErr)
	}
	return writeError(err)
}

// seal encrypts the values as the operation's Secret for its recipients and checks the result
// without decrypting it: every value encrypted, for exactly the operation's recipients, with
// exactly the values' keys, and small enough to be kept as one Secret.
func seal(operation *Operation, data map[string][]byte) ([]byte, error) {
	file, err := sopsenc.EncryptSecret(sopsenc.Secret{Name: operation.name(), Namespace: operation.Namespace, Data: data}, operation.Recipients)
	if err != nil {
		return nil, refused(errDependencyUnavailable, "encryption failed")
	}
	if err := inspect(operation, data, file); err != nil {
		return nil, err
	}
	return file, nil
}

// inspect checks an encrypted file against the operation and the values it must hold.
func inspect(operation *Operation, data map[string][]byte, file []byte) error {
	if len(file) > corev1.MaxSecretSize {
		return refused(errFileTooLarge, "encrypted file above the Secret size limit")
	}
	found, err := sopsenc.InspectSecret(file)
	if err != nil {
		return refused(errDependencyUnavailable, "encrypted file refused: "+err.Error())
	}
	keys := make([]string, 0, len(data))
	for key := range data {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	if found.Name != operation.name() || found.Namespace != operation.Namespace || !slices.Equal(found.Keys, keys) || !sameRecipients(found.Recipients, operation.Recipients) {
		return refused(errDependencyUnavailable, "encrypted file does not match the operation")
	}
	return nil
}

func sameRecipients(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(slices.Compact(a), slices.Compact(b))
}

// commitDestinations only allows new destinations in commit mode: the person's save checks they
// may update the Secret, and the manager commits the entry, joined with the one the cluster's list
// holds, for GitOps to apply. Nothing is written or kept.
type commitDestinations struct {
	*secretWrite
}

func (w *commitDestinations) prepareConfirmation(ctx context.Context) (bool, error) {
	return false, w.review(ctx, "update")
}

func (w *commitDestinations) check(ctx context.Context, _ map[string][]byte) error {
	if err := w.review(ctx, "update"); err != nil {
		return err
	}
	current, err := w.lists.current(ctx, w.operation)
	if err != nil {
		return err
	}
	w.operation.Destinations = nextEntry(w.operation, current)
	return nil
}

// write has nothing to write; the receipt names the claim it completes.
func (w *commitDestinations) write(context.Context, map[string][]byte) (string, error) {
	return w.operation.attempt(), nil
}
