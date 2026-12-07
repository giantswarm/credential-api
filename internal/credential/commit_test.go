package credential

import (
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/giantswarm/gitops-commit/sopsenc"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
)

func commitOperation(t *testing.T, recipients ...string) *Operation {
	t.Helper()
	return &Operation{Create: Create{Namespace: "tenant", Secret: "tenant-credential-model-example", Mode: modeCommit, Recipients: recipients}}
}

func commitIdentity(t *testing.T) *age.X25519Identity {
	t.Helper()
	key, err := age.GenerateX25519Identity() //nolint:staticcheck // Commit fixtures exercise the chart's X25519-only SOPS key contract.
	require.NoError(t, err)
	return key
}

func TestSealEncryptsEveryValueForTheOperationsRecipients(t *testing.T) {
	key := commitIdentity(t)
	operation := commitOperation(t, key.Recipient().String())
	data := map[string][]byte{"client_id": []byte("synthetic-id"), "client_secret": []byte(sentinel)}
	file, err := seal(operation, data)
	require.NoError(t, err)
	require.NotContains(t, string(file), sentinel)
	found, err := sopsenc.InspectSecret(file)
	require.NoError(t, err)
	require.Equal(t, []string{"client_id", "client_secret"}, found.Keys)
	require.Equal(t, []string{key.Recipient().String()}, found.Recipients)
}

func TestInspectRefusesAFileThatDoesNotMatchTheOperation(t *testing.T) {
	key := commitIdentity(t)
	other := commitIdentity(t)
	operation := commitOperation(t, key.Recipient().String())
	data := map[string][]byte{"client_id": []byte("synthetic-id")}
	encrypted, err := sopsenc.EncryptSecret(sopsenc.Secret{Name: operation.Secret, Namespace: operation.Namespace, Data: data}, operation.Recipients)
	require.NoError(t, err)
	forOther, err := sopsenc.EncryptSecret(sopsenc.Secret{Name: operation.Secret, Namespace: operation.Namespace, Data: data}, []string{other.Recipient().String()})
	require.NoError(t, err)
	clearText := []byte("apiVersion: v1\nkind: Secret\nmetadata:\n  name: " + operation.Secret + "\n  namespace: tenant\ntype: Opaque\ndata:\n  client_id: c3ludGhldGljLWlk\n")
	for name, test := range map[string]struct {
		file   []byte
		data   map[string][]byte
		answer error
		reason string
	}{
		"clear text":       {file: clearText, data: data, answer: errDependencyUnavailable, reason: "encrypted file refused"},
		"other recipients": {file: forOther, data: data, answer: errDependencyUnavailable, reason: "does not match the operation"},
		"other keys":       {file: encrypted, data: map[string][]byte{"client_id": nil, "extra": nil}, answer: errDependencyUnavailable, reason: "does not match the operation"},
		"over the limit":   {file: []byte(strings.Repeat("x", 1<<20+1)), data: data, answer: errFileTooLarge, reason: "above the Secret size limit"},
	} {
		t.Run(name, func(t *testing.T) {
			err := inspect(operation, test.data, test.file)
			require.ErrorIs(t, err, test.answer)
			require.Contains(t, reasonOf(err), test.reason)
		})
	}
	require.NoError(t, inspect(operation, data, encrypted))
}

func TestRecordFitsBoundsTheWholeRecord(t *testing.T) {
	operation := commitOperation(t)
	require.NoError(t, recordFits(operation, make([]byte, 512*1024)))
	err := recordFits(operation, make([]byte, corev1.MaxSecretSize-recordSlack))
	require.ErrorIs(t, err, errFileTooLarge, "the operation's JSON counts with the file")
	operation.Description = strings.Repeat("d", maxOperation)
	require.ErrorIs(t, recordFits(operation, nil), errMalformedRequest, "the operation alone stays within its own bound")
}
