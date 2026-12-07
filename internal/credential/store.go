package credential

import (
	"context"
	"encoding/json"
	"log/slog"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	typedcore "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/metadata/metadatainformer"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/retry"
)

// Store owns every object in the service namespace: operations, the capacity ledger, audit
// records and commit operations' encrypted files. Operations hold metadata only; resource
// versions serialize transitions across replicas.
type Store struct {
	maps           typedcore.ConfigMapInterface
	secrets        typedcore.SecretInterface
	namespace      string
	operations     cache.SharedIndexInformer
	capacity       int64
	auditCapacity  int64
	auditRetention time.Duration
}

func newStore(admin kubernetes.Interface, names metadata.Interface, configuration Config) (*Store, error) {
	operations := metadatainformer.NewFilteredMetadataInformer(names, corev1.SchemeGroupVersion.WithResource("configmaps"), configuration.Namespace, 0, cache.Indexers{}, func(options *metav1.ListOptions) {
		options.LabelSelector = operationLabel + "=" + labelEnabled
	}).Informer()
	if err := operations.SetTransform(func(object any) (any, error) {
		if item, ok := object.(*metav1.PartialObjectMetadata); ok {
			item.ManagedFields, item.Annotations = nil, nil
		}
		return object, nil
	}); err != nil {
		return nil, errDependencyUnavailable
	}
	return &Store{maps: admin.CoreV1().ConfigMaps(configuration.Namespace), secrets: admin.CoreV1().Secrets(configuration.Namespace), namespace: configuration.Namespace, operations: operations, capacity: configuration.Capacity, auditCapacity: configuration.AuditCapacity, auditRetention: configuration.AuditRetention}, nil
}

// Run keeps the names of stored operations in memory and removes expired operations and audit
// records every interval, until ctx ends.
func (s *Store) Run(ctx context.Context, interval time.Duration) {
	go s.operations.RunWithContext(ctx)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.expireOperations(ctx)
			s.pruneAudit(ctx)
		}
	}
}

func validOperationID(id string) bool {
	if len(id) != 48 {
		return false
	}
	for _, letter := range id {
		if (letter < 'a' || letter > 'f') && (letter < '0' || letter > '9') {
			return false
		}
	}
	return true
}

// watchLag bounds how long known waits for the watch to deliver a just-created operation.
const watchLag = time.Second

// known reports whether the watched operations hold id, waiting up to watchLag for the watch to
// catch up. Until the watch has synced it reports true, so callers fall back to the live read.
func (s *Store) known(ctx context.Context, id string) bool {
	if s.operations == nil || !s.operations.HasSynced() {
		return true
	}
	key := s.namespace + "/credential-" + id
	ctx, cancel := context.WithTimeout(ctx, watchLag)
	defer cancel()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, exists, err := s.operations.GetStore().GetByKey(key); err != nil || exists {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
		}
	}
}

func (s *Store) read(ctx context.Context, id string) (*Operation, error) {
	if !validOperationID(id) {
		return nil, errOperationGone
	}
	item, err := s.maps.Get(ctx, "credential-"+id, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, errOperationGone
	}
	if err != nil {
		return nil, errDependencyUnavailable
	}
	var operation Operation
	if json.Unmarshal([]byte(item.Data[operationKey]), &operation) != nil || operation.ID != id || item.Labels[operationLabel] != labelEnabled {
		return nil, errDependencyUnavailable
	}
	operation.Version = item.ResourceVersion
	return &operation, nil
}

func (s *Store) put(ctx context.Context, operation *Operation) error {
	body, err := json.Marshal(operation)
	if err != nil || len(body) > 128*1024 {
		return errMalformedRequest
	}
	item := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "credential-" + operation.ID, ResourceVersion: operation.Version, Labels: map[string]string{operationLabel: labelEnabled}}, Data: map[string]string{operationKey: string(body)}}
	if operation.Version == "" {
		item, err = s.maps.Create(ctx, item, metav1.CreateOptions{})
	} else {
		item, err = s.maps.Update(ctx, item, metav1.UpdateOptions{})
	}
	if apierrors.IsAlreadyExists(err) || apierrors.IsConflict(err) {
		return errOperationChanged
	}
	if err != nil {
		return errDependencyUnavailable
	}
	operation.Version = item.ResourceVersion
	return nil
}

func (s *Store) prepare(ctx context.Context, operation *Operation) (*Operation, error) {
	previous, err := s.read(ctx, operation.ID)
	if err == nil {
		if previous.Manager != operation.Manager || previous.ManagerUID != operation.ManagerUID || digest(previous.Create) != digest(operation.Create) {
			return nil, errOperationChanged
		}
		if !previous.removable(time.Now()) {
			return previous, nil
		}
		operation.Version = previous.Version
	} else if err != errOperationGone {
		return nil, err
	}
	if err := s.reserve(ctx, operation); err != nil {
		return nil, err
	}
	items, err := s.maps.List(ctx, metav1.ListOptions{LabelSelector: operationLabel + "=true", Limit: (1+retainedPerCapacity)*s.capacity + 2})
	if err != nil {
		return nil, errDependencyUnavailable
	}
	active := int64(0)
	var retained []corev1.ConfigMap
	for _, item := range items.Items {
		if item.Name == "credential-"+operation.ID {
			continue
		}
		var existing Operation
		if json.Unmarshal([]byte(item.Data[operationKey]), &existing) != nil || existing.active(time.Now()) {
			active++
			continue
		}
		if !existing.removable(time.Now()) {
			retained = append(retained, item)
			continue
		}
		version := item.ResourceVersion
		_ = s.maps.Delete(ctx, item.Name, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{ResourceVersion: &version}})
	}
	s.trimRetained(ctx, retained, retainedPerCapacity*s.capacity)
	if active >= s.capacity || items.Continue != "" {
		return nil, errRateLimited
	}
	if err := s.put(ctx, operation); err != nil {
		if err == errOperationChanged {
			stored, err := s.read(ctx, operation.ID)
			if err != nil {
				return nil, err
			}
			if stored.Manager != operation.Manager || stored.ManagerUID != operation.ManagerUID || digest(stored.Create) != digest(operation.Create) {
				return nil, errOperationChanged
			}
			return stored, nil
		}
		return nil, err
	}
	return operation, nil
}

func (s *Store) reserve(ctx context.Context, operation *Operation) error {
	err := retry.OnError(retry.DefaultRetry, func(err error) bool { return apierrors.IsConflict(err) || apierrors.IsAlreadyExists(err) }, func() error {
		item, err := s.maps.Get(ctx, "credential-capacity", metav1.GetOptions{})
		fresh := apierrors.IsNotFound(err)
		if err != nil && !fresh {
			return errDependencyUnavailable
		}
		reservations := map[string]time.Time{}
		if fresh {
			item = &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "credential-capacity"}}
		} else if json.Unmarshal([]byte(item.Data["reservations"]), &reservations) != nil {
			return errDependencyUnavailable
		}
		for id, expires := range reservations {
			if !time.Now().Before(expires) {
				delete(reservations, id)
			}
		}
		if _, held := reservations[operation.ID]; !held && int64(len(reservations)) >= s.capacity {
			return errRateLimited
		}
		reservations[operation.ID] = operation.ExpiresAt
		body, _ := json.Marshal(reservations)
		item.Data = map[string]string{"reservations": string(body)}
		if fresh {
			_, err = s.maps.Create(ctx, item, metav1.CreateOptions{})
		} else {
			_, err = s.maps.Update(ctx, item, metav1.UpdateOptions{})
		}
		return err
	})
	if err == errRateLimited {
		return errRateLimited
	}
	if err != nil {
		return errDependencyUnavailable
	}
	return nil
}

// trimRetained is a safety net for the ConfigMap quota. The capacity ledger admits capacity
// operations per lifetime and outcomes stay for the retention after it, so retainedPerCapacity
// times capacity outcomes fit without trimming; anything beyond is removed longest expired
// first. Saving and uncertain records are never removed: they guard against a second write. Nor
// is a record whose file may exist: the file is deleted by the name the record gives.
func (s *Store) trimRetained(ctx context.Context, retained []corev1.ConfigMap, limit int64) {
	var finished []corev1.ConfigMap
	expiry := map[string]time.Time{}
	for _, item := range retained {
		var operation Operation
		if json.Unmarshal([]byte(item.Data[operationKey]), &operation) != nil || operation.guarded() || operation.FileState == fileWaiting {
			continue
		}
		expiry[item.Name] = operation.ExpiresAt
		finished = append(finished, item)
	}
	excess := int64(len(retained)) - limit
	if excess <= 0 {
		return
	}
	slices.SortFunc(finished, func(a, b corev1.ConfigMap) int { return expiry[a.Name].Compare(expiry[b.Name]) })
	for _, item := range finished[:min(excess, int64(len(finished)))] {
		version := item.ResourceVersion
		_ = s.maps.Delete(ctx, item.Name, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{ResourceVersion: &version}})
	}
}

func (s *Store) expireOperations(ctx context.Context) {
	items, err := s.maps.List(ctx, metav1.ListOptions{LabelSelector: operationLabel + "=true"})
	if err != nil {
		slog.Warn("list credential operations", "error", err)
		return
	}
	for _, item := range items.Items {
		var operation Operation
		if json.Unmarshal([]byte(item.Data[operationKey]), &operation) != nil {
			continue
		}
		if operation.fileDue(time.Now()) {
			operation.Version = item.ResourceVersion
			s.expireFile(ctx, &operation)
			continue
		}
		if !operation.removable(time.Now()) {
			continue
		}
		version := item.ResourceVersion
		_ = s.maps.Delete(ctx, item.Name, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{ResourceVersion: &version}})
	}
}

// expireFile deletes an operation's file by name and records that it is gone. A failure leaves
// the record waiting, so the next pass tries again.
func (s *Store) expireFile(ctx context.Context, operation *Operation) {
	if err := s.deleteFile(ctx, operation); err != nil {
		slog.Warn("delete expired credential file", "operation", operation.ID, "error", reasonOf(err))
		return
	}
	operation.FileState = fileExpired
	_ = s.put(ctx, operation)
}

func fileName(id string) string { return "credential-file-" + id }

// keepFile stores a commit operation's encrypted file for its current attempt and returns the
// file's resource version as the receipt. The file is immutable. A file an earlier attempt left
// was never handed out, since only a complete operation's file is, and is replaced. When the API
// server's answer leaves the create open, reading the file decides; it never leaves the outcome
// uncertain, as an absent file lets the operation go back to pending.
func (s *Store) keepFile(ctx context.Context, operation *Operation, file []byte) (string, error) {
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: fileName(operation.ID), Annotations: map[string]string{
			operationAnnotation: operation.ID,
			attemptAnnotation:   operation.attempt(),
			expiresAtAnnotation: operation.fileExpiresAt().UTC().Format(time.RFC3339),
		}},
		Immutable: new(true),
		Type:      corev1.SecretTypeOpaque,
		Data:      map[string][]byte{fileKey: file},
	}
	created, err := s.secrets.Create(ctx, secret, metav1.CreateOptions{})
	if apierrors.IsAlreadyExists(err) {
		version, found, readErr := s.fileOf(ctx, operation)
		if readErr != nil || found {
			return version, readErr
		}
		if err := s.deleteFile(ctx, operation); err != nil {
			return "", err
		}
		created, err = s.secrets.Create(ctx, secret, metav1.CreateOptions{})
	}
	if err == nil {
		return created.ResourceVersion, nil
	}
	reason := "file write: " + statusReason(err)
	if apierrors.IsForbidden(err) || apierrors.IsInvalid(err) || apierrors.IsBadRequest(err) || apierrors.IsUnauthorized(err) {
		return "", refused(errDependencyUnavailable, reason)
	}
	if version, found, readErr := s.fileOf(ctx, operation); readErr == nil && found {
		return version, nil
	}
	return "", refused(errDependencyUnavailable, reason)
}

// fileOf reads whether the operation's current attempt stored its file, and the file's version.
// A file of an earlier attempt is not this attempt's.
func (s *Store) fileOf(ctx context.Context, operation *Operation) (version string, found bool, err error) {
	secret, err := s.secrets.Get(ctx, fileName(operation.ID), metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return "", false, nil
	}
	if err != nil {
		return "", false, refused(errDependencyUnavailable, "file read: "+statusReason(err))
	}
	if secret.Annotations[attemptAnnotation] != operation.attempt() {
		return "", false, nil
	}
	return secret.ResourceVersion, true, nil
}

// readFile returns the operation's file stored by its attempt.
func (s *Store) readFile(ctx context.Context, operation *Operation) ([]byte, error) {
	secret, err := s.secrets.Get(ctx, fileName(operation.ID), metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, refused(errOperationGone, "file not found")
	}
	if err != nil {
		return nil, refused(errDependencyUnavailable, "file read: "+statusReason(err))
	}
	if secret.Annotations[attemptAnnotation] != operation.attempt() || len(secret.Data[fileKey]) == 0 {
		return nil, refused(errOperationGone, "file of another attempt")
	}
	return secret.Data[fileKey], nil
}

// deleteFile fences the operation record and the file instance, so a stale caller cannot delete
// a file belonging to a later save under the same operation ID.
func (s *Store) deleteFile(ctx context.Context, operation *Operation) error {
	secret, err := s.secrets.Get(ctx, fileName(operation.ID), metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return refused(errDependencyUnavailable, "file read before delete: "+statusReason(err))
	}
	current, err := s.read(ctx, operation.ID)
	if err != nil {
		return err
	}
	if current.Version != operation.Version {
		return refused(errDependencyUnavailable, "operation changed before file deletion")
	}
	err = s.secrets.Delete(ctx, secret.Name, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &secret.UID, ResourceVersion: &secret.ResourceVersion}})
	if err != nil && !apierrors.IsNotFound(err) {
		return refused(errDependencyUnavailable, "file delete: "+statusReason(err))
	}
	return nil
}

// pruneAudit keeps the audit records within their retention and their count within the share of
// the namespace's ConfigMap quota reserved for them, so audit growth never blocks operations.
// Every record is also in the service log, which is the durable trail.
func (s *Store) pruneAudit(ctx context.Context) {
	items, err := s.maps.List(ctx, metav1.ListOptions{LabelSelector: auditLabel + "=true"})
	if err != nil {
		slog.Warn("list credential audit records", "error", err)
		return
	}
	records := items.Items
	slices.SortFunc(records, func(a, b corev1.ConfigMap) int { return a.CreationTimestamp.Compare(b.CreationTimestamp.Time) })
	cutoff := time.Now().Add(-s.auditRetention)
	excess := int64(len(records)) - s.auditCapacity
	for index, item := range records {
		if int64(index) >= excess && item.CreationTimestamp.After(cutoff) {
			break
		}
		if err := s.maps.Delete(ctx, item.Name, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			slog.Warn("delete credential audit record", "error", err)
		}
	}
}

// keepAudit stores a claimed write's audit event.
func (s *Store) keepAudit(ctx context.Context, entry audit) error {
	body, _ := json.Marshal(entry)
	_, err := s.maps.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{GenerateName: "audit-", Labels: map[string]string{auditLabel: labelEnabled, auditOperationLabel: entry.Operation}}, Immutable: new(true), Data: map[string]string{"audit": string(body)}}, metav1.CreateOptions{})
	if err != nil {
		return errDependencyUnavailable
	}
	return nil
}
