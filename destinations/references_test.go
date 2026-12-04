package destinations

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

type referenceCase struct {
	Name       string         `json:"name"`
	Object     map[string]any `json:"object"`
	References []Reference    `json:"references"`
}

func referenceCases(t *testing.T) []referenceCase {
	t.Helper()
	raw, err := os.ReadFile("testdata/references.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []referenceCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	return cases
}

func TestReferencesReadsEachKindAsTheAdmissionPolicy(t *testing.T) {
	for _, test := range referenceCases(t) {
		t.Run(test.Name, func(t *testing.T) {
			if got := References(test.Object); !reflect.DeepEqual(got, test.References) {
				t.Fatalf("References() = %#v, want %#v", got, test.References)
			}
		})
	}
}

func TestConsumerKindsCannotBeChangedByACaller(t *testing.T) {
	ConsumerKinds()[0].Kind = "Changed"
	if got := ConsumerKinds()[0].Kind; got != "MCPServer" {
		t.Fatalf("ConsumerKinds()[0].Kind = %q after a caller changed its copy", got)
	}
}

func TestOriginSpellsTheAdmissionPolicysOrigin(t *testing.T) {
	for raw, want := range map[string]string{
		"https://API.example.com/v1":     "https://api.example.com",
		"https://api.example.com:443":    "https://api.example.com",
		"https://api.example.com:8443/x": "https://api.example.com:8443",
		"http://api.example.com:443":     "http://api.example.com:443",
		"HTTP://api.example.com":         "http://api.example.com",
		"https://[2001:DB8::1]:8443/x":   "https://[2001:db8::1]:8443",
		"":                               "",
		"api.example.com":                "",
		"https:///path":                  "",
	} {
		if got := origin(raw); got != want {
			t.Errorf("origin(%q) = %q, want %q", raw, got, want)
		}
	}
}
