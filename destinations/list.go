package destinations

import (
	"errors"
	"slices"
	"strings"
)

// ConfigMapName is the name of an organization namespace's list: a value-less ConfigMap that the
// admission policy takes as its parameter.
const ConfigMapName = "credential-destinations"

// maxEntry bounds one entry, so a list holds many credentials within the 1 MiB ConfigMap limit.
const maxEntry = 64 << 10

// ErrEntryTooLong refuses destinations that do not fit in one entry.
var ErrEntryTooLong = errors.New("credential destination entry above 64 KiB")

// List is the data of a namespace's list: for each credential Secret, its entry of the
// destinations it may be sent to.
type List map[string]string

// ListOf is the list that objects need: every Secret they send, allowed where they send it. A
// Secret sent only to addresses without an origin gets an empty entry.
func ListOf(objects []map[string]any) List {
	sent := map[string][]string{}
	for _, object := range objects {
		for _, reference := range References(object) {
			sent[reference.Secret] = append(sent[reference.Secret], reference.Destination)
		}
	}
	list := make(List, len(sent))
	for secret, destinations := range sent {
		list[secret] = formatEntry(destinations)
	}
	return list
}

// Entry is the destinations secret may be sent to.
func (l List) Entry(secret string) []string { return ParseEntry(l[secret]) }

// Allows reports whether secret may be sent to every one of destinations, as admission decides.
func (l List) Allows(secret string, destinations []string) bool {
	entry := l.Entry(secret)
	for _, destination := range destinations {
		if !slices.Contains(entry, destination) {
			return false
		}
	}
	return true
}

// Set makes destinations, in stored form, the entry of secret.
func (l List) Set(secret string, destinations []string) error {
	entry, err := FormatEntry(destinations)
	if err != nil {
		return err
	}
	l[secret] = entry
	return nil
}

// ParseEntry is the destinations of an entry, without blanks.
func ParseEntry(entry string) []string {
	var destinations []string
	for destination := range strings.SplitSeq(entry, ",") {
		if destination = strings.TrimSpace(destination); destination != "" {
			destinations = append(destinations, destination)
		}
	}
	return destinations
}

// FormatEntry is the entry of destinations, in stored form: sorted, without blanks or duplicates.
func FormatEntry(destinations []string) (string, error) {
	entry := formatEntry(destinations)
	if len(entry) > maxEntry {
		return "", ErrEntryTooLong
	}
	return entry, nil
}

func formatEntry(destinations []string) string {
	destinations = slices.DeleteFunc(slices.Clone(destinations), func(destination string) bool { return destination == "" })
	slices.Sort(destinations)
	return strings.Join(slices.Compact(destinations), ",")
}
