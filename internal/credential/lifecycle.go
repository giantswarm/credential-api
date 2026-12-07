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
// stored so. A commit operation is never uncertain: its file's presence decides between complete
// and pending (settle).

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

// removable reports whether the stored operation may be deleted. A record whose file may still
// exist stays, so the expiry loop can find the file by name.
func (o *Operation) removable(now time.Time) bool {
	return !o.visible(now) && o.FileState != fileWaiting
}

// guarded reports whether the record must outlive any trimming: a saving or uncertain record is
// what stops its link from writing a second time.
func (o *Operation) guarded() bool { return o.State == saving || o.State == uncertain }

// recoverable reports whether a claimed write recorded its receipt, so completing it needs no
// second write.
func (o *Operation) recoverable() bool { return o.guarded() && o.WriteResourceVersion != "" }

// attempt names the current claim; a commit file carries it, so a file left by an earlier claim
// is told apart from this one's.
func (o *Operation) attempt() string { return o.SavingSince.UTC().Format(time.RFC3339Nano) }

// fileExpiresAt is when a waiting file becomes unavailable and due for cleanup.
func (o *Operation) fileExpiresAt() time.Time { return o.ExpiresAt.Add(fileGrace) }

// fileDue reports whether the operation's file may exist and must now be deleted.
func (o *Operation) fileDue(now time.Time) bool {
	return o.FileState == fileWaiting && !now.Before(o.fileExpiresAt())
}

// fileAt is the state of a complete commit operation's file its manager sees; empty for any other
// operation.
func (o *Operation) fileAt(now time.Time) string {
	if o.Mode != modeCommit || o.State != complete {
		return ""
	}
	if o.FileState == fileWaiting && !now.Before(o.fileExpiresAt()) {
		return fileExpired
	}
	return o.FileState
}

// startSave starts a write. A commit claim with values marks the file as waiting before it can
// exist, so every file has a record that deletes it.
func (o *Operation) startSave(now time.Time) {
	o.State, o.SavingSince = saving, now
	if o.Mode == modeCommit && !o.addsDestinations() {
		o.FileState = fileWaiting
	}
}

func (o *Operation) release() { o.State, o.SavingSince = pending, time.Time{} }

func (o *Operation) markUncertain() { o.State = uncertain }

func (o *Operation) receipt(version string) { o.WriteResourceVersion = version }

func (o *Operation) complete() { o.State = complete }

// cancel ends a pending operation. A finished one keeps its outcome and reports done; a saving or
// uncertain one cannot be cancelled.
func (o *Operation) cancel() (changed bool, err error) {
	switch o.State {
	case pending:
		o.State = cancelled
		return true, nil
	case complete, cancelled:
		return false, nil
	}
	if o.Mode == modeCommit {
		return false, errOperationChanged
	}
	return false, errOutcomeUncertain
}
