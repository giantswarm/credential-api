package credential

import "time"

// saveCutoff is how long before expiry an operation stops accepting a new write, so a write that
// starts always finishes inside the operation's lifetime.
const saveCutoff = 45 * time.Second

// The operation lifecycle: every state change and every time rule goes through these methods,
// which take the current time instead of reading the clock.
//
//	pending ──claim──▶ saving ──complete──▶ complete
//	   │  ▲              │  │
//	   │  └───release────┘  └─markUncertain─▶ uncertain ──complete──▶ complete
//	   └──cancel──▶ cancelled
//
// An apply operation whose write budget has passed while saving reads as uncertain without being
// stored so. A commit operation is never uncertain: its record holds the file exactly when it holds
// the receipt, which decides between complete and pending (settle).

// stateAt is the state a manager or person sees.
func (o *Operation) stateAt(now time.Time) string {
	if o.Mode != modeCommit && o.stalled(now) {
		return uncertain
	}
	return o.State
}

// stalled reports whether a claimed write has outlived its budget without an outcome. A write
// with its receipt has one: finishing it needs no second write.
func (o *Operation) stalled(now time.Time) bool {
	return o.State == saving && o.WriteResourceVersion == "" && now.Sub(o.SavingSince) > writeBudget
}

// abandoned reports whether a claimed write has outlived the whole save, so no replica can still
// be writing for it.
func (o *Operation) abandoned(now time.Time) bool {
	return o.State == saving && now.Sub(o.SavingSince) > saveBudget
}

// expired reports whether the person may no longer act on the operation.
func (o *Operation) expired(now time.Time) bool { return !now.Before(o.ExpiresAt) }

// savable reports whether a new write may still start.
func (o *Operation) savable(now time.Time) bool {
	return o.State == pending && o.ExpiresAt.Sub(now) >= saveCutoff
}

// active reports whether the operation holds a place in the capacity: pending and not expired.
func (o *Operation) active(now time.Time) bool { return o.State == pending && !o.expired(now) }

// visible reports whether the manager may still read the operation: a pending one until it
// expires, any other state for the retention period after expiry, so a late poll or a retry
// still learns the outcome.
func (o *Operation) visible(now time.Time) bool {
	if o.State == pending {
		return !o.expired(now)
	}
	return now.Before(o.ExpiresAt.Add(retention))
}

// removable reports whether the stored operation may be deleted.
func (o *Operation) removable(now time.Time) bool { return !o.visible(now) }

// guarded reports whether the record must outlive any trimming: a saving or uncertain record is
// what stops its link from writing a second time.
func (o *Operation) guarded() bool { return o.State == saving || o.State == uncertain }

// recoverable reports whether a claimed write recorded its receipt, so completing it needs no
// second write.
func (o *Operation) recoverable() bool { return o.guarded() && o.WriteResourceVersion != "" }

// attempt names the current claim; a commit write's receipt.
func (o *Operation) attempt() string { return o.SavingSince.UTC().Format(time.RFC3339Nano) }

func (o *Operation) startSave(now time.Time) { o.State, o.SavingSince = saving, now }

func (o *Operation) release() { o.State, o.SavingSince, o.File = pending, time.Time{}, "" }

func (o *Operation) markUncertain() { o.State = uncertain }

func (o *Operation) receipt(version string) { o.WriteResourceVersion = version }

func (o *Operation) complete(now time.Time) { o.State, o.EndedAt = complete, now }

// cancel ends a pending operation. A finished one keeps its outcome and reports done; a saving or
// uncertain one cannot be cancelled.
func (o *Operation) cancel(by string, now time.Time) (changed bool, err error) {
	switch o.State {
	case pending:
		o.State, o.CancelledBy, o.EndedAt = cancelled, by, now
		return true, nil
	case complete, cancelled:
		return false, nil
	}
	if o.Mode == modeCommit {
		return false, errOperationChanged
	}
	return false, errOutcomeUncertain
}

// Condition types and reasons, as in Kubernetes CertificateSigningRequest conditions.
const (
	conditionApproved  = "Approved"
	conditionDenied    = "Denied"
	conditionComplete  = "Complete"
	conditionTrue      = "True"
	conditionUnknown   = "Unknown"
	reasonConfirmed    = "ConfirmedByPerson"
	reasonByPerson     = "CancelledByPerson"
	reasonByManager    = "CancelledByManager"
	reasonSaved        = "Saved"
	reasonEncrypted    = "Encrypted"
	reasonUncertain    = "OutcomeUncertain"
	cancelledByPerson  = "person"
	cancelledByManager = "manager"
)

// conditions describes the operation at now: none while pending; Approved once the person's save
// began; Complete, True when saved or Unknown when an apply save's outcome is uncertain; Denied
// when cancelled.
func (o *Operation) conditions(now time.Time) []Condition {
	ended := o.EndedAt
	if ended.IsZero() {
		ended = o.SavingSince
	}
	if ended.IsZero() {
		ended = o.ExpiresAt.Add(-lifetime)
	}
	approved := Condition{Type: conditionApproved, Status: conditionTrue, Reason: reasonConfirmed, Message: "The person confirmed the Secret and saved the values.", LastTransitionTime: o.SavingSince}
	if approved.LastTransitionTime.IsZero() {
		approved.LastTransitionTime = ended
	}
	switch o.stateAt(now) {
	case saving:
		return []Condition{approved}
	case uncertain:
		return []Condition{approved, {Type: conditionComplete, Status: conditionUnknown, Reason: reasonUncertain, Message: "The write may or may not have happened; it is never retried unconditionally.", LastTransitionTime: o.SavingSince.Add(writeBudget)}}
	case complete:
		done := Condition{Type: conditionComplete, Status: conditionTrue, Reason: reasonSaved, Message: "The values are saved in the Secret.", LastTransitionTime: ended}
		if o.Mode == modeCommit {
			done.Reason, done.Message = reasonEncrypted, "The Secret is encrypted for the pull request."
		}
		return []Condition{approved, done}
	case cancelled:
		denied := Condition{Type: conditionDenied, Status: conditionTrue, Reason: reasonByPerson, Message: "The person cancelled the operation; nothing was saved.", LastTransitionTime: ended}
		if o.CancelledBy == cancelledByManager {
			denied.Reason, denied.Message = reasonByManager, "The manager cancelled the operation; nothing was saved."
		}
		return []Condition{denied}
	}
	return []Condition{}
}

// hasCondition reports whether conditions hold one of the type with the status.
func hasCondition(conditions []Condition, conditionType, status string) bool {
	for _, condition := range conditions {
		if condition.Type == conditionType && condition.Status == status {
			return true
		}
	}
	return false
}
