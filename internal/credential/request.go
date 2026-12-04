package credential

import (
	"crypto/rand"
	"reflect"
	"slices"

	"k8s.io/apimachinery/pkg/util/validation"
)

const (
	modeApply  = "apply"
	modeCommit = "commit"
	// actionEnter creates a new Secret, actionReplace writes new values over an existing one and
	// actionAllow only adds destinations to an existing Secret's entry.
	actionEnter   = "enter"
	actionReplace = "replace"
	actionAllow   = "allow"
	// suffixLength random characters and a dash follow a new credential's stem, which leaves the
	// stem maxStem of a Secret name's 253.
	suffixLength = 5
	maxStem      = validation.DNS1123SubdomainMaxLength - suffixLength - 1
	// suffixAlphabet has no vowels, so a suffix spells no word, and only characters a DNS label
	// allows.
	suffixAlphabet = "bcdfghjklmnpqrstvwxz2456789"
)

// new reports whether the request creates a credential, whose name credential-api completes.
func (c Create) new() bool { return c.Action == actionEnter }

// replaces reports whether the request writes new values over an existing Secret.
func (c Create) replaces() bool { return c.Action == actionReplace }

// allows reports whether the request only adds destinations to an existing Secret's entry.
func (c Create) allows() bool { return c.Action == actionAllow }

// secretName is the Secret an operation for the request writes: a new credential's stem followed
// by a random suffix, so nothing can name the credential before its save, or the existing Secret.
func secretName(request Create) string {
	if !request.new() {
		return request.Secret
	}
	return request.Secret + "-" + randomSuffix()
}

// randomSuffix draws each character uniformly: bytes at or above the largest multiple of the
// alphabet's length are drawn again.
func randomSuffix() string {
	limit := byte(256 - 256%len(suffixAlphabet))
	suffix := make([]byte, 0, suffixLength)
	draw := make([]byte, 1)
	for len(suffix) < suffixLength {
		_, _ = rand.Read(draw)
		if draw[0] < limit {
			suffix = append(suffix, suffixAlphabet[int(draw[0])%len(suffixAlphabet)])
		}
	}
	return string(suffix)
}

// validateMode accepts apply mode, and commit mode on an installation with commit recipients when
// the manager names only those: a manager cannot have a secret encrypted for a key of its own.
func validateMode(request Create, commitRecipients []string) error {
	switch request.Mode {
	case modeApply:
		if len(request.Recipients) > 0 {
			return errMalformedRequest
		}
		return nil
	case modeCommit:
		if len(commitRecipients) == 0 {
			return errUnsupportedMode
		}
		if len(request.Recipients) == 0 || len(request.Recipients) > 16 {
			return errMalformedRequest
		}
		for _, recipient := range request.Recipients {
			if !slices.Contains(commitRecipients, recipient) {
				return refused(errManagerRefused, "recipient not on the installation's list")
			}
		}
		return nil
	}
	return errUnsupportedMode
}

// validateCreate checks a manager's request against the contract before any API call.
func validateCreate(request Create) error {
	if request.RequestID == "" || len(request.RequestID) > 256 || !validIssuer(request.Person.Issuer) || request.Person.Subject == "" || len(request.Person.Subject) > 512 || len(request.Description) > 2048 || len(request.Consumers) == 0 || len(request.Consumers) > 64 || len(validation.IsDNS1123Subdomain(request.Secret)) > 0 || len(validation.IsDNS1123Label(request.Namespace)) > 0 {
		return errMalformedRequest
	}
	if request.Actor != nil && (!validIssuer(request.Actor.Issuer) || request.Actor.Subject == "" || len(request.Actor.Subject) > 512) {
		return errMalformedRequest
	}
	switch request.Action {
	case actionEnter:
		if len(request.Secret) > maxStem {
			return errMalformedRequest
		}
	case actionReplace:
	case actionAllow:
		if !reflect.ValueOf(request.Fields).IsZero() {
			return errMalformedRequest
		}
	default:
		return errMalformedRequest
	}
	if !request.allows() {
		if err := validateFields(request.Fields); err != nil {
			return err
		}
	}
	for _, consumer := range request.Consumers {
		if !printable(consumer.Kind, 128) || !printable(consumer.Name, 253) || len(consumer.Destinations) == 0 || len(consumer.Destinations) > 64 {
			return errMalformedRequest
		}
		if slices.ContainsFunc(consumer.Destinations, func(destination string) bool { return !validDestination(destination) }) {
			return errMalformedRequest
		}
	}
	return nil
}
