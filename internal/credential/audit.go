package credential

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

// outcome names an audit event. The service log is the only trail credential-api keeps: one
// structured event per outcome, never a value.
type outcome string

const (
	outcomeAttempt        outcome = "attempt"
	outcomeComplete       outcome = complete
	outcomeUncertain      outcome = uncertain
	outcomeCancelled      outcome = cancelled
	outcomeWithdrawn      outcome = "withdrawn"
	outcomeRefused        outcome = "refused"
	outcomeRefusedOwner   outcome = "refused-owner"
	outcomeRefusedManager outcome = "refused-manager"
)

// Browser steps a refusal can answer.
const (
	stepSignIn  = "signin"
	stepPage    = "page"
	stepConfirm = "confirm"
	stepSave    = "save"
	stepCancel  = "cancel"
)

// audit is one logged event: who, through which manager, wrote what where, and the outcome.
type audit struct {
	Operation string
	Person    Person
	Actor     *Actor
	Manager   string
	// ManagerUID tells a recreated ServiceAccount from the one it replaced.
	ManagerUID string
	Namespace  string
	Name       string
	Verb       string
	Mode       string
	Outcome    outcome
	// Consumers are the objects the request names as using the Secret.
	Consumers []Consumer
	// Description is the request's description. Only its hash is logged.
	Description string
	// Step names the browser step a refusal answered; events of a claimed write have none.
	Step string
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
	return audit{Operation: operation.ID, Person: person, Actor: operation.Actor, Manager: operation.Manager, ManagerUID: operation.ManagerUID, Namespace: operation.Namespace, Name: operation.name(), Verb: operation.Verb, Mode: operation.Mode, Consumers: operation.Consumers, Description: operation.Description, Outcome: outcome}
}

func logEvent(operation *Operation, person Person, outcome outcome) {
	logAudit(eventFor(operation, person, outcome), "")
}

// refuseManager logs a refused manager call. request is nil when the refusal came before the
// request was read.
func refuseManager(manager Manager, request *Create, err error) {
	entry := audit{Manager: manager.Username, ManagerUID: manager.UID, Outcome: outcomeRefusedManager}
	if request != nil {
		entry.Person, entry.Actor, entry.Namespace, entry.Name, entry.Verb, entry.Mode = request.Person, request.Actor, request.Namespace, request.requestedName(), request.Verb, request.Mode
		entry.Consumers, entry.Description = request.Consumers, request.Description
	}
	logAudit(entry, reasonOf(err))
}

// refuse logs a refused browser step with its reason, reading the operation when the caller has
// not.
func (s *Service) refuse(ctx context.Context, operation *Operation, id string, person Person, step string, err error) {
	if operation == nil {
		operation, _ = s.store.read(ctx, id)
	}
	entry := audit{Operation: id, Person: person, Outcome: outcomeRefused}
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
	attributes := []any{"operation", entry.Operation, "outcome", string(entry.Outcome), "person_issuer", entry.Person.Issuer, "person_subject", entry.Person.Subject, "manager", entry.Manager, "manager_uid", entry.ManagerUID, "namespace", entry.Namespace, "secret", entry.Name, "verb", entry.Verb, "mode", entry.Mode}
	if entry.Actor != nil {
		attributes = append(attributes, "actor_issuer", entry.Actor.Issuer, "actor_subject", entry.Actor.Subject)
	}
	if len(entry.Consumers) > 0 {
		consumers := make([]string, 0, len(entry.Consumers))
		for _, consumer := range entry.Consumers {
			consumers = append(consumers, consumer.Kind+"/"+consumer.Name)
		}
		attributes = append(attributes, "consumers", consumers)
	}
	if entry.Description != "" {
		sum := sha256.Sum256([]byte(entry.Description))
		attributes = append(attributes, "description_sha256", hex.EncodeToString(sum[:]))
	}
	if entry.Step != "" {
		attributes = append(attributes, "step", entry.Step)
	}
	if reason != "" {
		attributes = append(attributes, "reason", reason)
	}
	slog.Info("credential audit", attributes...)
	auditEvents.WithLabelValues(string(entry.Outcome)).Inc()
}
