package destinations

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func model(name, provider, secret string) map[string]any {
	return map[string]any{"apiVersion": "api.kagent.dev/v1alpha2", "kind": "ModelConfig", "metadata": map[string]any{"name": name, "namespace": "tenant"}, "spec": map[string]any{"provider": provider, "apiKeySecret": secret}}
}

func TestListOfHoldsEverySecretOnce(t *testing.T) {
	list := ListOf([]map[string]any{
		model("a", "Anthropic", "claude-key"),
		model("b", "Anthropic", "claude-key"),
		model("c", "OpenAI", "claude-key"),
		{"apiVersion": "api.kagent.dev/v1alpha2", "kind": "EgressPolicy", "spec": map[string]any{"destinations": []any{map[string]any{"authentication": map[string]any{"secretKeyRef": map[string]any{"name": "no-origin"}}}}}},
	})
	want := List{"claude-key": "provider:Anthropic,provider:OpenAI", "no-origin": ""}
	if !reflect.DeepEqual(list, want) {
		t.Fatalf("ListOf() = %#v, want %#v", list, want)
	}
	if list := ListOf(nil); len(list) != 0 {
		t.Fatalf("ListOf(nil) = %#v, want an empty list", list)
	}
}

func TestEntryReadsOneSecret(t *testing.T) {
	list := List{"a": " https://api.example.com , provider:Anthropic,,", "b": "endpoint:acme"}
	if got, want := list.Entry("a"), []string{"https://api.example.com", "provider:Anthropic"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Entry(a) = %#v, want %#v", got, want)
	}
	if got := list.Entry("c"); got != nil {
		t.Fatalf("Entry(c) = %#v, want nil", got)
	}
	if got := List(nil).Entry("a"); got != nil {
		t.Fatalf("a nil list's Entry(a) = %#v, want nil", got)
	}
}

func TestAllowsNeedsEveryDestination(t *testing.T) {
	list := List{"key": "https://api.example.com,provider:Anthropic"}
	for _, test := range []struct {
		secret       string
		destinations []string
		want         bool
	}{
		{"key", []string{"provider:Anthropic"}, true},
		{"key", []string{"provider:Anthropic", "https://api.example.com"}, true},
		{"key", []string{"provider:Anthropic", "provider:OpenAI"}, false},
		{"key", []string{""}, false},
		{"other", []string{"provider:Anthropic"}, false},
		{"other", nil, true},
	} {
		if got := list.Allows(test.secret, test.destinations); got != test.want {
			t.Errorf("Allows(%q, %q) = %v, want %v", test.secret, test.destinations, got, test.want)
		}
	}
}

func TestSetStoresASortedEntry(t *testing.T) {
	list := List{}
	destinations := []string{"provider:OpenAI", "", "endpoint:acme", "provider:OpenAI"}
	if err := list.Set("key", destinations); err != nil {
		t.Fatal(err)
	}
	if got, want := list["key"], "endpoint:acme,provider:OpenAI"; got != want {
		t.Fatalf("entry = %q, want %q", got, want)
	}
	if destinations[0] != "provider:OpenAI" {
		t.Fatal("Set changed the caller's destinations")
	}
}

func TestSetRefusesAnEntryAboveItsLimit(t *testing.T) {
	list := List{"key": "provider:Anthropic"}
	err := list.Set("key", []string{"https://" + strings.Repeat("a", maxEntry) + ".example.com"})
	if !errors.Is(err, ErrEntryTooLong) {
		t.Fatalf("Set() error = %v, want ErrEntryTooLong", err)
	}
	if list["key"] != "provider:Anthropic" {
		t.Fatal("a refused Set changed the entry")
	}
}
