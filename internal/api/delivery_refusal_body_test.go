package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/charliek/shed/internal/delivery"
)

// TestUnknownMemberRefusalBody (branch review #9, kept from version 2's
// gate-member case): an answer with a member the contract does not define
// is refused 422 answer_refused, rule unknown_member, and the member's
// name, the sender's text, is written * in the message, never as sent.
func TestUnknownMemberRefusalBody(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	const sentinel = "SENTINELmemberNameQQQQ"
	for name, body := range map[string]string{
		"top level": `{"version":3,"id":"` + id + `","items":[],"problems":[],"` + sentinel + `":"SENTINELvalueQQQQ"}`,
		"in a gate credential": `{"version":3,"id":"` + id + `","items":[],"problems":[],"gate":[{"name":"forge","value":"SENTINELgateValueQQQQ",` +
			`"` + sentinel + `":1,"rules":[{"host":"api.example.test","header":"Authorization","scheme":"bearer"}]}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, refusal := delivery.ParseAnswer([]byte(body), &delivery.Request{ID: id, Version: delivery.Version})
			if refusal == nil || refusal.Rule != delivery.RuleUnknownMember {
				t.Fatalf("refusal %v, want unknown_member", refusal)
			}
			w := httptest.NewRecorder()
			writeAnswerRefused(w, refusal.Rule, refusal.Where)
			if w.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status %d", w.Code)
			}
			got := w.Body.String()
			if strings.Contains(got, "SENTINEL") {
				t.Fatalf("the body holds the sender's text: %s", got)
			}
			if !strings.HasPrefix(got, `{"error":{"code":"answer_refused","message":"the answer breaks the rule unknown_member at `) ||
				!strings.HasSuffix(got, `; the request is over"},"rule":"unknown_member"}`+"\n") {
				t.Fatalf("body %s", got)
			}
		})
	}
	// The top-level case exactly, as version 2's test held it.
	_, refusal := delivery.ParseAnswer([]byte(`{"version":3,"id":"`+id+`","items":[],"problems":[],"`+sentinel+`":1}`),
		&delivery.Request{ID: id, Version: delivery.Version})
	w := httptest.NewRecorder()
	writeAnswerRefused(w, refusal.Rule, refusal.Where)
	if want := `{"error":{"code":"answer_refused","message":"the answer breaks the rule unknown_member at *; the request is over"},"rule":"unknown_member"}` + "\n"; w.Body.String() != want {
		t.Fatalf("body\n%s\nwant\n%s", w.Body.String(), want)
	}
}
