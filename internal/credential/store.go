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
	typedcore "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/util/retry"
)

// Store holds metadata only. Resource versions serialize transitions across replicas.
type Store struct {
	maps           typedcore.ConfigMapInterface
	capacity       int64
	auditCapacity  int64
	auditRetention time.Duration
}

// removable reports whether a stored operation may be deleted: a pending one once it expired,
// any other once its outcome has been visible to the manager for the retention period.
func removable(operation *Operation, now time.Time) bool {
	return !visible(operation, now)
}

func (s *Store) read(ctx context.Context, id string) (*Operation, error) {
	if len(id) != 48 {
		return nil, errNotFound
	}
	for _, letter := range id {
		if (letter < 'a' || letter > 'f') && (letter < '0' || letter > '9') {
			return nil, errNotFound
		}
	}
	item, err := s.maps.Get(ctx, "credential-"+id, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, errNotFound
	}
	if err != nil {
		return nil, errUnavailable
	}
	var operation Operation
	if json.Unmarshal([]byte(item.Data[operationKey]), &operation) != nil || operation.ID != id || item.Labels[operationLabel] != labelEnabled {
		return nil, errUnavailable
	}
	operation.Version = item.ResourceVersion
	return &operation, nil
}

func (s *Store) put(ctx context.Context, operation *Operation) error {
	body, err := json.Marshal(operation)
	if err != nil || len(body) > 128*1024 {
		return errInvalid
	}
	item := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "credential-" + operation.ID, ResourceVersion: operation.Version, Labels: map[string]string{operationLabel: labelEnabled}}, Data: map[string]string{operationKey: string(body)}}
	if operation.Version == "" {
		item, err = s.maps.Create(ctx, item, metav1.CreateOptions{})
	} else {
		item, err = s.maps.Update(ctx, item, metav1.UpdateOptions{})
	}
	if apierrors.IsAlreadyExists(err) || apierrors.IsConflict(err) {
		return errConflict
	}
	if err != nil {
		return errUnavailable
	}
	operation.Version = item.ResourceVersion
	return nil
}

func (s *Store) prepare(ctx context.Context, operation *Operation) (*Operation, error) {
	previous, err := s.read(ctx, operation.ID)
	if err == nil {
		if previous.Manager != operation.Manager || digest(previous.Create) != digest(operation.Create) {
			return nil, errConflict
		}
		if !removable(previous, time.Now()) {
			return previous, nil
		}
		operation.Version = previous.Version
	} else if err != errNotFound {
		return nil, err
	}
	if err := s.reserve(ctx, operation); err != nil {
		return nil, err
	}
	items, err := s.maps.List(ctx, metav1.ListOptions{LabelSelector: operationLabel + "=true", Limit: 2*s.capacity + 2})
	if err != nil {
		return nil, errUnavailable
	}
	active := int64(0)
	var retained []corev1.ConfigMap
	for _, item := range items.Items {
		if item.Name == "credential-"+operation.ID {
			continue
		}
		var existing Operation
		if json.Unmarshal([]byte(item.Data[operationKey]), &existing) != nil || (existing.State == pending && time.Now().Before(existing.ExpiresAt)) {
			active++
			continue
		}
		if !removable(&existing, time.Now()) {
			retained = append(retained, item)
			continue
		}
		version := item.ResourceVersion
		_ = s.maps.Delete(ctx, item.Name, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{ResourceVersion: &version}})
	}
	s.trimRetained(ctx, retained, s.capacity-1)
	if active >= s.capacity || items.Continue != "" {
		return nil, errConflict
	}
	if err := s.put(ctx, operation); err != nil {
		if err == errConflict {
			stored, err := s.read(ctx, operation.ID)
			if err != nil {
				return nil, err
			}
			if stored.Manager != operation.Manager || digest(stored.Create) != digest(operation.Create) {
				return nil, errConflict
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
			return errUnavailable
		}
		reservations := map[string]time.Time{}
		if fresh {
			item = &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "credential-capacity"}}
		} else if json.Unmarshal([]byte(item.Data["reservations"]), &reservations) != nil {
			return errUnavailable
		}
		for id, expires := range reservations {
			if !time.Now().Before(expires) {
				delete(reservations, id)
			}
		}
		if _, held := reservations[operation.ID]; !held && int64(len(reservations)) >= s.capacity {
			return errConflict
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
	if err == errConflict {
		return errConflict
	}
	if err != nil {
		return errUnavailable
	}
	return nil
}

// trimRetained keeps finished operations, held for their outcome, to at most limit records by
// removing the longest expired first, so retention cannot grow past the ConfigMap quota.
func (s *Store) trimRetained(ctx context.Context, retained []corev1.ConfigMap, limit int64) {
	excess := int64(len(retained)) - limit
	if excess <= 0 {
		return
	}
	expiry := func(item corev1.ConfigMap) time.Time {
		var operation Operation
		_ = json.Unmarshal([]byte(item.Data[operationKey]), &operation)
		return operation.ExpiresAt
	}
	slices.SortFunc(retained, func(a, b corev1.ConfigMap) int { return expiry(a).Compare(expiry(b)) })
	for _, item := range retained[:excess] {
		version := item.ResourceVersion
		_ = s.maps.Delete(ctx, item.Name, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{ResourceVersion: &version}})
	}
}

func (s *Store) auditRecords(ctx context.Context, id string) (int, error) {
	items, err := s.maps.List(ctx, metav1.ListOptions{LabelSelector: auditOperationLabel + "=" + id, Limit: maxAuditRecords + 1})
	if err != nil {
		return 0, errUnavailable
	}
	return len(items.Items), nil
}

func (s *Store) Expire(ctx context.Context, interval time.Duration) {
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

func (s *Store) expireOperations(ctx context.Context) {
	items, err := s.maps.List(ctx, metav1.ListOptions{LabelSelector: operationLabel + "=true"})
	if err != nil {
		slog.Warn("list credential operations", "error", err)
		return
	}
	for _, item := range items.Items {
		var operation Operation
		if json.Unmarshal([]byte(item.Data[operationKey]), &operation) != nil || !removable(&operation, time.Now()) {
			continue
		}
		version := item.ResourceVersion
		_ = s.maps.Delete(ctx, item.Name, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{ResourceVersion: &version}})
	}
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
