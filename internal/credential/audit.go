package credential

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

// outcome names an audit event. The service log is the durable trail of every outcome; only a
// claimed write's outcomes are also kept as audit records.
type outcome string

const (
	outcomeAttempt          outcome = "attempt"
	outcomeComplete         outcome = complete
	outcomeUncertain        outcome = uncertain
	outcomeCancelled        outcome = cancelled
	outcomeWithdrawn        outcome = "withdrawn"
	outcomeFileFetched      outcome = "file-fetched"
	outcomeFileAcknowledged outcome = "file-acknowledged"
	outcomeRefused          outcome = "refused"
	outcomeRefusedOwner     outcome = "refused-owner"
	outcomeRefusedManager   outcome = "refused-manager"
	outcomeListed           outcome = "listed"
)

// Browser steps a refusal can answer.
const (
	stepSignIn  = "signin"
	stepPage    = "page"
	stepConfirm = "confirm"
	stepSave    = "save"
	stepCancel  = "cancel"
	stepList    = "list"
)

type audit struct {
	Operation string    `json:"operation"`
	At        time.Time `json:"at"`
	Person    Person    `json:"person"`
	Manager   string    `json:"manager"`
	// ManagerUID tells a recreated ServiceAccount from the one it replaced.
	ManagerUID string  `json:"managerUid,omitempty"`
	Namespace  string  `json:"namespace"`
	Name       string  `json:"name"`
	Mode       string  `json:"mode"`
	Outcome    outcome `json:"outcome"`
	// Step names the browser step a refusal answered; records of a claimed write have none.
	Step string `json:"step,omitempty"`
}

// refusal keeps why a call was refused for the log. Callers and people see only answer, so the
// reason may name Kubernetes status reasons and checks but never a value or token.
type refusal struct {
	answer error
	reason string
}

func (r *refusal) Error() string { return r.answer.Error() }
func (r *refusal) Unwrap() error { return r.answer }

func refused(answer error, reason string) error { return &refusal{answer: answer, reason: reason} }

func reasonOf(err error) string {
	if r, ok := errors.AsType[*refusal](err); ok {
		return r.reason
	}
	return err.Error()
}

// statusReason names a Kubernetes API error by its status reason and code, never its message,
// which may repeat request content.
func statusReason(err error) string {
	var status apierrors.APIStatus
	if errors.As(err, &status) {
		return fmt.Sprintf("%s (%d)", status.Status().Reason, status.Status().Code)
	}
	return "no API status"
}

func eventFor(operation *Operation, person Person, outcome outcome) audit {
	return audit{Operation: operation.ID, At: time.Now(), Person: person, Manager: operation.Manager, ManagerUID: operation.ManagerUID, Namespace: operation.Namespace, Name: operation.name(), Mode: operation.Mode, Outcome: outcome}
}

// logEvent writes an event that needs no audit record.
func logEvent(operation *Operation, person Person, outcome outcome) {
	logAudit(eventFor(operation, person, outcome), "")
}

// record logs a claimed write's outcome and keeps it as an audit record.
func (s *Service) record(ctx context.Context, operation *Operation, person Person, outcome outcome) error {
	entry := eventFor(operation, person, outcome)
	logAudit(entry, "")
	return s.store.keepAudit(ctx, entry)
}

// refuseManager logs a refused manager call. request is nil when the refusal came before the
// request was read.
func refuseManager(manager Manager, request *Create, err error) {
	entry := audit{At: time.Now(), Manager: manager.Username, ManagerUID: manager.UID, Outcome: outcomeRefusedManager}
	if request != nil {
		entry.Person, entry.Namespace, entry.Name, entry.Mode = request.Person, request.Namespace, request.Secret, request.Mode
	}
	logAudit(entry, reasonOf(err))
}

// refuse logs a refused browser step with its reason, reading the operation when the caller has
// not. Refusals keep no audit record, so an unauthenticated caller cannot fill the audit quota.
func (s *Service) refuse(ctx context.Context, operation *Operation, id string, person Person, step string, err error) {
	if operation == nil {
		operation, _ = s.store.read(ctx, id)
	}
	entry := audit{Operation: id, At: time.Now(), Person: person, Outcome: outcomeRefused}
	if operation != nil {
		entry = eventFor(operation, person, outcomeRefused)
	}
	if errors.Is(err, errSignInMismatch) {
		entry.Outcome = outcomeRefusedOwner
	}
	entry.Step = step
	logAudit(entry, reasonOf(err))
}

// logAudit writes the event; reason is set only for refusals.
func logAudit(entry audit, reason string) {
	attributes := []any{"operation", entry.Operation, "outcome", string(entry.Outcome), "person_issuer", entry.Person.Issuer, "person_subject", entry.Person.Subject, "manager", entry.Manager, "manager_uid", entry.ManagerUID, "namespace", entry.Namespace, "secret", entry.Name, "mode", entry.Mode}
	if entry.Step != "" {
		attributes = append(attributes, "step", entry.Step)
	}
	if reason != "" {
		attributes = append(attributes, "reason", reason)
	}
	slog.Info("credential audit", attributes...)
	auditEvents.WithLabelValues(string(entry.Outcome)).Inc()
}
