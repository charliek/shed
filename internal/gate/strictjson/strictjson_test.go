package strictjson

import (
	"strings"
	"testing"
)

func TestMembers(t *testing.T) {
	m, err := Members([]byte(` {"a":1, "b":{"c":2}} `), "a", "b")
	if err != nil || string(m["a"]) != "1" || string(m["b"]) != `{"c":2}` {
		t.Fatalf("%v %v", m, err)
	}
	if m, err := Members([]byte(`{"x":1,"y":2}`)); err != nil || len(m) != 2 {
		t.Fatalf("any names: %v %v", m, err)
	}
	for in, want := range map[string]string{
		`{"a":1,"a":2}`:               `member "a" given twice`,
		`{"SENTINEL":1,"SENTINEL":2}`: "a member given twice",
		`{"A":1}`:                     "an unknown member",
		`{"SENTINEL":1}`:              "an unknown member",
		`["SENTINEL"]`:                "not a JSON object",
		`{"a":SENTINEL}`:              "malformed JSON",
		`{"a":1} {"SENTINEL":1}`:      "malformed JSON",
		`{"a":1}]`:                    "malformed JSON",
		``:                            "malformed JSON",
	} {
		allowed := []string{"a", "b"}
		if strings.HasPrefix(in, `{"SENTINEL":1,"SENTINEL"`) {
			allowed = nil
		}
		_, err := Members([]byte(in), allowed...)
		if err == nil || err.Error() != want {
			t.Errorf("%s: %v, want %q", in, err, want)
		}
		if err != nil && strings.Contains(err.Error(), "SENTINEL") {
			t.Errorf("%s: the error quotes the input", in)
		}
	}
}

func TestString(t *testing.T) {
	if s, err := String([]byte(` "x" `)); err != nil || s != "x" {
		t.Fatal(s, err)
	}
	for _, in := range []string{`null`, `1`, `"SENTINEL" "x"`, `{"SENTINEL":1}`} {
		if _, err := String([]byte(in)); err == nil || strings.Contains(err.Error(), "SENTINEL") {
			t.Errorf("%s: %v", in, err)
		}
	}
}
