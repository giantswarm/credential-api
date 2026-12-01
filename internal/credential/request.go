package credential

import (
	"net/url"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"
)

const (
	modeApply  = "apply"
	modeCommit = "commit"
)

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

// validateCreate checks a manager's request against the contract and the manager's prefixes,
// before any API call.
func validateCreate(request Create, prefixes []string) error {
	if request.RequestID == "" || len(request.RequestID) > 256 || !validIssuer(request.Person.Issuer) || request.Person.Subject == "" || len(request.Person.Subject) > 512 || len(request.Description) > 2048 || len(request.Consumers) == 0 || len(request.Consumers) > 64 || len(validation.IsDNS1123Subdomain(request.Secret)) > 0 || len(validation.IsDNS1123Label(request.Namespace)) > 0 {
		return errMalformedRequest
	}
	if request.Actor != nil && (!validIssuer(request.Actor.Issuer) || request.Actor.Subject == "" || len(request.Actor.Subject) > 512) {
		return errMalformedRequest
	}
	if !ownsSecret(prefixes, request.Secret) {
		return refused(errManagerRefused, "Secret name outside the manager's prefixes")
	}
	if err := validateFields(request.Fields); err != nil {
		return err
	}
	for _, consumer := range request.Consumers {
		if consumer.Kind == "" || len(consumer.Kind) > 128 || consumer.Name == "" || len(consumer.Name) > 253 || len(consumer.Destinations) == 0 || len(consumer.Destinations) > 64 {
			return errMalformedRequest
		}
		for _, destination := range consumer.Destinations {
			parsed, err := url.Parse(destination)
			if err != nil || parsed.Scheme != httpsScheme || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
				return errMalformedRequest
			}
		}
	}
	return nil
}

// ownsSecret reports whether name starts with one of the prefixes and has more after it.
func ownsSecret(prefixes []string, name string) bool {
	return slices.ContainsFunc(prefixes, func(prefix string) bool {
		return strings.HasPrefix(name, prefix) && len(name) > len(prefix)
	})
}
