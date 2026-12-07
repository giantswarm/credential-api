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

// Store owns every object in the service namespace: operation records and the capacity ledger. A
// record holds its operation's metadata and, for a complete commit operation, the encrypted file;
// never a value or a token. Resource versions serialize transitions across replicas.
type Store struct {
	maps       typedcore.ConfigMapInterface
	namespace  string
	operations cache.SharedIndexInformer
	capacity   int64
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
	return &Store{maps: admin.CoreV1().ConfigMaps(configuration.Namespace), namespace: configuration.Namespace, operations: operations, capacity: configuration.Capacity}, nil
}

// Run keeps the names of stored operations in memory and removes expired operations every
// interval, until ctx ends.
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
	operation.Version, operation.File = item.ResourceVersion, item.Data[fileKey]
	return &operation, nil
}

const (
	// maxOperation bounds an operation's JSON in its record.
	maxOperation = 128 * 1024
	// recordSlack leaves room in a record for its metadata and what a save adds to the operation
	// after recordFits checked it.
	recordSlack = 16 * 1024
)

// recordFits refuses an operation whose record, its JSON and file, would not stay within the
// 1 MiB limit the API server sets on a ConfigMap, as on a Secret.
func recordFits(operation *Operation, file []byte) error {
	body, err := json.Marshal(operation)
	if err != nil || len(body) > maxOperation {
		return errMalformedRequest
	}
	if len(body)+len(file)+recordSlack > corev1.MaxSecretSize {
		return refused(errFileTooLarge, "operation record with the encrypted file above the ConfigMap size limit")
	}
	return nil
}

func (s *Store) put(ctx context.Context, operation *Operation) error {
	if err := recordFits(operation, []byte(operation.File)); err != nil {
		return err
	}
	body, err := json.Marshal(operation)
	if err != nil {
		return errMalformedRequest
	}
	data := map[string]string{operationKey: string(body)}
	if operation.File != "" {
		data[fileKey] = operation.File
	}
	item := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "credential-" + operation.ID, ResourceVersion: operation.Version, Labels: map[string]string{operationLabel: labelEnabled}}, Data: data}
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
	active, records := int64(0), int64(0)
	var retained []corev1.ConfigMap
	err = s.eachOperation(ctx, func(item corev1.ConfigMap) {
		records++
		if item.Name == "credential-"+operation.ID {
			return
		}
		var existing Operation
		if json.Unmarshal([]byte(item.Data[operationKey]), &existing) != nil || existing.active(time.Now()) {
			active++
			return
		}
		if !existing.removable(time.Now()) {
			// Only the operation is kept for trimming, not the file beside it.
			retained = append(retained, corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: item.Name, ResourceVersion: item.ResourceVersion}, Data: map[string]string{operationKey: item.Data[operationKey]}})
			return
		}
		version := item.ResourceVersion
		_ = s.maps.Delete(ctx, item.Name, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{ResourceVersion: &version}})
	})
	if err != nil {
		return nil, errDependencyUnavailable
	}
	s.trimRetained(ctx, retained, retainedPerCapacity*s.capacity)
	if active >= s.capacity || records > (1+retainedPerCapacity)*s.capacity+2 {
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

// operationPage bounds the records one list call returns, since each can hold a file of up to
// 1 MiB.
const operationPage = 32

// eachOperation visits every operation record, a page at a time.
func (s *Store) eachOperation(ctx context.Context, visit func(corev1.ConfigMap)) error {
	options := metav1.ListOptions{LabelSelector: operationLabel + "=" + labelEnabled, Limit: operationPage}
	for {
		items, err := s.maps.List(ctx, options)
		if err != nil {
			return err
		}
		for _, item := range items.Items {
			visit(item)
		}
		if items.Continue == "" {
			return nil
		}
		options.Continue = items.Continue
	}
}

// trimRetained is a safety net for the ConfigMap quota. The capacity ledger admits capacity
// operations per lifetime and outcomes stay for the retention after it, so retainedPerCapacity
// times capacity outcomes fit without trimming; anything beyond is removed longest expired
// first. Saving and uncertain records are never removed: they guard against a second write.
func (s *Store) trimRetained(ctx context.Context, retained []corev1.ConfigMap, limit int64) {
	var finished []corev1.ConfigMap
	expiry := map[string]time.Time{}
	for _, item := range retained {
		var operation Operation
		if json.Unmarshal([]byte(item.Data[operationKey]), &operation) != nil || operation.guarded() {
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
	err := s.eachOperation(ctx, func(item corev1.ConfigMap) {
		var operation Operation
		if json.Unmarshal([]byte(item.Data[operationKey]), &operation) != nil || !operation.removable(time.Now()) {
			return
		}
		version := item.ResourceVersion
		_ = s.maps.Delete(ctx, item.Name, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{ResourceVersion: &version}})
	})
	if err != nil {
		slog.Warn("list credential operations", "error", err)
	}
}
