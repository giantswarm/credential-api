package client

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestRequestEncodesTheActionAndTheContentVocabulary(t *testing.T) {
	request := Request{
		RequestID: "request", Person: Person{Issuer: "https://issuer.example.test", Subject: "alice"}, Namespace: "tenant", Secret: "key", Mode: ModeApply, Action: ActionCreate,
		Fields: Fields{Type: "object", Properties: map[string]Field{"key": {
			Type: "file", WriteOnly: true, ContentMediaType: MediaTypeJSON,
			ContentSchema: json.RawMessage(`{"type":"object","required":["type"],"properties":{"type":{"const":"service_account"}}}`),
		}}, Required: []string{"key"}},
		Consumers: []Consumer{{Kind: "Example", Name: "x", Destinations: []string{"https://api.example.test", "opaque:value"}}},
	}
	encoded, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	var sent map[string]any
	if err := json.Unmarshal(encoded, &sent); err != nil {
		t.Fatal(err)
	}
	if sent["action"] != "create" {
		t.Fatalf("action = %v", sent["action"])
	}
	for _, removed := range []string{"replace", "destinationsOnly", "organization"} {
		if _, found := sent[removed]; found {
			t.Fatalf("%s is not part of the request", removed)
		}
	}
	field := sent["fields"].(map[string]any)["properties"].(map[string]any)["key"].(map[string]any)
	if field["contentMediaType"] != "application/json" {
		t.Fatalf("contentMediaType = %v", field["contentMediaType"])
	}
	if want := map[string]any{"type": "object", "required": []any{"type"}, "properties": map[string]any{"type": map[string]any{"const": "service_account"}}}; !reflect.DeepEqual(field["contentSchema"], want) {
		t.Fatalf("contentSchema = %v", field["contentSchema"])
	}
	var decoded Request
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	again, err := json.Marshal(decoded)
	if err != nil {
		t.Fatal(err)
	}
	if string(again) != string(encoded) {
		t.Fatalf("round trip changed the request:\n%s\n%s", encoded, again)
	}
}

func TestAFieldWithoutContentVocabularyOmitsIt(t *testing.T) {
	encoded, err := json.Marshal(Field{Type: "string", WriteOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) != `{"type":"string","writeOnly":true}` {
		t.Fatalf("field = %s", encoded)
	}
}
