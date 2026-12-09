package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/charliek/shed/internal/delivery"
)

// TestVersion2GateRefusalBody (branch review #9): an answer to a version 2
// request that carries a gate member is refused exactly as before version
// 3 existed: 422 answer_refused, rule unknown_member, and the member's
// name, which version 2 does not define, written * in the message.
func TestVersion2GateRefusalBody(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	body := `{"version":2,"id":"` + id + `","items":[],"problems":[],"gate":[{"name":"forge","value":"SENTINELgateValueQQQQ",` +
		`"rules":[{"host":"api.example.test","header":"Authorization","scheme":"bearer"}]}]}`
	_, refusal := delivery.ParseAnswer([]byte(body), &delivery.Request{ID: id, Version: delivery.Version})
	if refusal == nil {
		t.Fatal("a version 2 answer with a gate member was accepted")
	}
	w := httptest.NewRecorder()
	writeAnswerRefused(w, refusal.Rule, refusal.Where)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status %d", w.Code)
	}
	want := `{"error":{"code":"answer_refused","message":"the answer breaks the rule unknown_member at *; the request is over"},"rule":"unknown_member"}` + "\n"
	if got := w.Body.String(); got != want {
		t.Fatalf("body\n%s\nwant\n%s", got, want)
	}
}
