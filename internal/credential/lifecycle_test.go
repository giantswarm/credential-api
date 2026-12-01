package credential

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestOutcomesStayVisibleForRetention(t *testing.T) {
	now := time.Now()
	expired := now.Add(-time.Minute)
	require.False(t, (&Operation{State: pending, ExpiresAt: expired}).visible(now))
	require.True(t, (&Operation{State: pending, ExpiresAt: now.Add(time.Minute)}).visible(now))
	for _, state := range []string{complete, cancelled, uncertain, saving} {
		require.True(t, (&Operation{State: state, ExpiresAt: expired}).visible(now), state)
		require.False(t, (&Operation{State: state, ExpiresAt: now.Add(-retention - time.Second)}).visible(now), state)
		require.True(t, (&Operation{State: state, ExpiresAt: now.Add(-retention - time.Second)}).removable(now), state)
	}
}

func TestSavingReadsAsUncertainAfterTheWriteBudget(t *testing.T) {
	now := time.Now()
	operation := &Operation{State: pending, ExpiresAt: now.Add(lifetime)}
	operation.startSave(now)
	require.Equal(t, saving, operation.stateAt(now.Add(writeBudget)))
	require.Equal(t, uncertain, operation.stateAt(now.Add(writeBudget+time.Second)))
	require.Equal(t, saving, operation.State, "the derived state is never stored")
}

func TestWritesStopBeforeExpiry(t *testing.T) {
	now := time.Now()
	operation := &Operation{State: pending, ExpiresAt: now.Add(saveCutoff)}
	require.True(t, operation.savable(now))
	require.False(t, operation.savable(now.Add(time.Nanosecond)))
	require.False(t, (&Operation{State: cancelled, ExpiresAt: now.Add(lifetime)}).savable(now))
}

func TestOnlyUnexpiredPendingOperationsHoldCapacity(t *testing.T) {
	now := time.Now()
	require.True(t, (&Operation{State: pending, ExpiresAt: now.Add(time.Second)}).active(now))
	require.False(t, (&Operation{State: pending, ExpiresAt: now}).active(now))
	for _, state := range []string{saving, uncertain, complete, cancelled} {
		require.False(t, (&Operation{State: state, ExpiresAt: now.Add(lifetime)}).active(now), state)
	}
}

func TestAClaimedWriteIsGuardedUntilItCompletes(t *testing.T) {
	now := time.Now()
	operation := &Operation{State: pending, ExpiresAt: now.Add(lifetime)}
	require.False(t, operation.guarded())

	operation.startSave(now)
	require.True(t, operation.guarded())
	require.False(t, operation.recoverable(), "no receipt yet")
	operation.release()
	require.Equal(t, pending, operation.State)
	require.True(t, operation.SavingSince.IsZero())

	operation.startSave(now)
	operation.markUncertain()
	require.True(t, operation.guarded())
	require.False(t, operation.recoverable())
	operation.receipt("42")
	require.True(t, operation.recoverable())
	operation.complete()
	require.False(t, operation.guarded())
	require.False(t, operation.recoverable())
}

func TestCancelEndsOnlyPendingOperations(t *testing.T) {
	for state, want := range map[string]struct {
		changed bool
		err     error
		after   string
	}{
		pending:   {true, nil, cancelled},
		complete:  {false, nil, complete},
		cancelled: {false, nil, cancelled},
		saving:    {false, errOutcomeUncertain, saving},
		uncertain: {false, errOutcomeUncertain, uncertain},
	} {
		operation := &Operation{State: state}
		changed, err := operation.cancel()
		require.Equal(t, want.changed, changed, state)
		require.ErrorIs(t, err, want.err, state)
		require.Equal(t, want.after, operation.State, state)
	}
}

func TestCommitOperationsAreNeverUncertain(t *testing.T) {
	now := time.Now()
	operation := &Operation{Create: Create{Mode: modeCommit}, State: pending, ExpiresAt: now.Add(lifetime)}
	operation.startSave(now)
	require.Equal(t, fileWaiting, operation.FileState, "the file is waiting before it can exist")
	require.Equal(t, saving, operation.stateAt(now.Add(time.Hour)))
	require.False(t, operation.abandoned(now.Add(saveBudget)))
	require.True(t, operation.abandoned(now.Add(saveBudget+time.Second)))
	operation.release()
	require.Equal(t, fileWaiting, operation.FileState, "a released attempt may have left a file")
	require.NotEqual(t, (&Operation{SavingSince: now}).attempt(), (&Operation{SavingSince: now.Add(time.Nanosecond)}).attempt())
	operation.startSave(now)
	changed, err := operation.cancel()
	require.False(t, changed)
	require.ErrorIs(t, err, errOperationChanged)
}

func TestAWaitingFileExpiresAfterTheGraceAndHoldsItsRecord(t *testing.T) {
	now := time.Now()
	operation := &Operation{Create: Create{Mode: modeCommit}, State: complete, FileState: fileWaiting, ExpiresAt: now.Add(-retention - time.Second)}
	require.False(t, operation.removable(now), "the record names the file the expiry loop deletes")
	operation.FileState = fileExpired
	require.True(t, operation.removable(now))
	operation = &Operation{FileState: fileWaiting, ExpiresAt: now}
	require.False(t, operation.fileDue(now.Add(fileGrace-time.Nanosecond)))
	require.True(t, operation.fileDue(now.Add(fileGrace)))
	require.False(t, (&Operation{ExpiresAt: now}).fileDue(now.Add(time.Hour)))
}
