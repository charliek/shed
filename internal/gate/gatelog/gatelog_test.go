package gatelog_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/charliek/shed/internal/audit"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/gatelog"
)

// The lines are written as the gate writes them (gate.Record through its
// own audit log), so the reader is held to the gate's line shape.

var created = time.Date(2026, 12, 3, 9, 0, 0, 123456789, time.UTC)

func rec(name string, at time.Time, verdict, host string) gate.Record {
	return gate.Record{Event: gate.EventDecision, Shed: name, ShedCreatedAt: at.UTC().Format(time.RFC3339Nano),
		Protocol: gate.ProtoHTTP, Verdict: verdict, Reason: "not_in_rules", Host: host, Port: 80}
}

func write(t *testing.T, path string, recs ...gate.Record) {
	t.Helper()
	l, err := gate.OpenAuditLog(path, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, r := range recs {
		if err := l.Record(r); err != nil {
			t.Fatal(err)
		}
	}
}

func hostsOf(lines []config.NetworkLogLine) []string {
	var out []string
	for _, l := range lines {
		out = append(out, l.Host)
	}
	return out
}

func TestReadByIncarnation(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	write(t, path,
		rec("box", created, "deny", "a"),
		rec("box", created.Add(-time.Hour), "deny", "earlier"),
		rec("box", created.Truncate(time.Second), "deny", "truncated-time"),
		rec("box2", created, "deny", "other"),
		rec("box", created, "allow", "b"),
	)
	q := gatelog.Query{Shed: gatelog.Incarnation{Name: "box", CreatedAt: created}, Limit: 10}
	lines, truncated, newest, err := gatelog.Read(ctx, path, q, gatelog.Budget)
	if err != nil || truncated || newest != 5 {
		t.Fatalf("err %v truncated %v newest %d", err, truncated, newest)
	}
	if got := hostsOf(lines); !slices.Equal(got, []string{"b", "a"}) {
		t.Errorf("lines %v", got)
	}
	// The same instant in another zone is the same incarnation.
	q.Shed.CreatedAt = created.In(time.FixedZone("x", 3600))
	if lines, _, _, _ := gatelog.Read(ctx, path, q, gatelog.Budget); len(lines) != 2 {
		t.Errorf("another zone: %v", hostsOf(lines))
	}
	q.Verdicts = []string{"deny"}
	if lines, _, _, _ := gatelog.Read(ctx, path, q, gatelog.Budget); !slices.Equal(hostsOf(lines), []string{"a"}) {
		t.Errorf("deny: %v", hostsOf(lines))
	}
}

func TestReadMissing(t *testing.T) {
	lines, truncated, newest, err := gatelog.Read(context.Background(), filepath.Join(t.TempDir(), "nope", "audit.jsonl"), gatelog.Query{Limit: 5}, gatelog.Budget)
	if err != nil || truncated || newest != 0 || lines == nil || len(lines) != 0 {
		t.Errorf("%v %v %d %v", lines, truncated, newest, err)
	}
}

func TestNewer(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	q := gatelog.Query{Shed: gatelog.Incarnation{Name: "box", CreatedAt: created}}
	lines, newest, _, err := gatelog.Newer(ctx, path, q, 0, 0, gatelog.Budget)
	if err != nil || len(lines) != 0 || newest != 0 {
		t.Fatalf("empty: %v %d %v", lines, newest, err)
	}
	write(t, path, rec("box", created, "deny", "a"), rec("box2", created, "deny", "x"), rec("box", created, "deny", "b"))
	lines, newest, _, _ = gatelog.Newer(ctx, path, q, 0, 0, gatelog.Budget)
	if !slices.Equal(hostsOf(lines), []string{"a", "b"}) || newest != 3 {
		t.Fatalf("from the start: %v %d", hostsOf(lines), newest)
	}
	write(t, path, rec("box", created, "deny", "c"))
	lines, newest, _, _ = gatelog.Newer(ctx, path, q, 3, 0, gatelog.Budget)
	if !slices.Equal(hostsOf(lines), []string{"c"}) || newest != 4 {
		t.Fatalf("after 3: %v %d", hostsOf(lines), newest)
	}
	if lines, newest, _, _ = gatelog.Newer(ctx, path, q, 4, 0, gatelog.Budget); len(lines) != 0 || newest != 4 {
		t.Fatalf("nothing new: %v %d", hostsOf(lines), newest)
	}
	// The log removed and started again: its seq starts over, and every
	// line in it is new.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	write(t, path, rec("box", created, "deny", "d"))
	if lines, newest, _, _ = gatelog.Newer(ctx, path, q, 4, 0, gatelog.Budget); !slices.Equal(hostsOf(lines), []string{"d"}) || newest != 1 {
		t.Fatalf("restarted: %v %d", hostsOf(lines), newest)
	}
}

func TestKeepIsTheGates(t *testing.T) {
	if gate.DefaultAuditKeep != gatelog.Keep {
		t.Fatalf("the gate keeps %d files, the reader reads %d", gate.DefaultAuditKeep, gatelog.Keep)
	}
}

// since is applied to each line: after the host's clock stepped back, a
// line written later with an earlier time does not end the read.
func TestReadSinceAfterAClockRollback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	noon := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	writeAt(t, path, []time.Time{noon.Add(5 * time.Minute), noon.Add(-5 * time.Minute), noon.Add(6 * time.Minute)},
		rec("box", created, "deny", "at-12:05"), rec("box", created, "deny", "at-11:55"), rec("box", created, "deny", "at-12:06"))
	q := gatelog.Query{Shed: gatelog.Incarnation{Name: "box", CreatedAt: created}, Since: noon, Limit: 10}
	lines, _, _, err := gatelog.Read(context.Background(), path, q, gatelog.Budget)
	if err != nil || !slices.Equal(hostsOf(lines), []string{"at-12:06", "at-12:05"}) {
		t.Fatalf("%v %v", hostsOf(lines), err)
	}
}

// writeAt writes recs with the times given, in that order (the audit log
// stamps the current time, so the lines are written by hand here).
func writeAt(t *testing.T, path string, at []time.Time, recs ...gate.Record) {
	t.Helper()
	var b []byte
	for i, r := range recs {
		body, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		b = append(b, fmt.Sprintf(`{"ts":%q,"seq":%d,%s`+"\n", at[i].Format(time.RFC3339Nano), i+1, body[1:])...)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A follow's batch is bounded: past maxLines the oldest new lines are
// returned and the rest on the next call, none lost.
func TestNewerBounded(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	q := gatelog.Query{Shed: gatelog.Incarnation{Name: "box", CreatedAt: created}}
	var recs []gate.Record
	for _, h := range []string{"a", "b", "c", "d", "e"} {
		recs = append(recs, rec("box", created, "deny", h), rec("other", created, "deny", "x"))
	}
	write(t, path, recs...)
	var all []string
	after := uint64(0)
	for i := 0; i < 5; i++ {
		lines, next, gap, err := gatelog.Newer(ctx, path, q, after, 2, gatelog.Budget)
		if err != nil || len(lines) > 2 || gap {
			t.Fatalf("%v %v gap %v", hostsOf(lines), err, gap)
		}
		all = append(all, hostsOf(lines)...)
		after = next
	}
	if !slices.Equal(all, []string{"a", "b", "c", "d", "e"}) || after != 10 {
		t.Fatalf("%v after %d", all, after)
	}
	// A log started again, bounded too.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	write(t, path, rec("box", created, "deny", "f"), rec("box", created, "deny", "g"), rec("box", created, "deny", "h"))
	lines, next, _, _ := gatelog.Newer(ctx, path, q, after, 2, gatelog.Budget)
	more, next2, _, _ := gatelog.Newer(ctx, path, q, next, 2, gatelog.Budget)
	if got := append(hostsOf(lines), hostsOf(more)...); !slices.Equal(got, []string{"f", "g", "h"}) || next2 != 3 {
		t.Fatalf("restarted: %v %d", got, next2)
	}
}

// A read whose request has gone stops with its context's error.
func TestReadCancelled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	var recs []gate.Record
	for i := 0; i < 2000; i++ {
		recs = append(recs, rec("other", created, "deny", "x"))
	}
	write(t, path, recs...)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	q := gatelog.Query{Shed: gatelog.Incarnation{Name: "box", CreatedAt: created}, Limit: 1}
	if _, _, _, err := gatelog.Read(ctx, path, q, gatelog.Budget); err == nil {
		t.Error("a cancelled read went on")
	}
	if _, _, _, err := gatelog.Newer(ctx, path, q, 0, 0, gatelog.Budget); err == nil {
		t.Error("a cancelled follow read went on")
	}
}

// A follow that cannot get back to its place is told: a burst past the
// read's bound, lines rotated away, or a log started again is a gap; a read
// that reaches its place, or the start of a log that begins just past it,
// is not.
func TestNewerGap(t *testing.T) {
	ctx := context.Background()
	q := gatelog.Query{Shed: gatelog.Incarnation{Name: "box", CreatedAt: created}}
	many := func(n int) []gate.Record {
		var recs []gate.Record
		for i := 0; i < n; i++ {
			recs = append(recs, rec("box", created, "deny", fmt.Sprintf("h%d", i)))
		}
		return recs
	}
	t.Run("reached", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		write(t, path, many(5)...)
		if _, _, gap, _ := gatelog.Newer(ctx, path, q, 2, 0, gatelog.Budget); gap {
			t.Error("gap after 2")
		}
		if _, _, gap, _ := gatelog.Newer(ctx, path, q, 0, 0, gatelog.Budget); gap {
			t.Error("gap from the start of a log that starts at 1")
		}
	})
	t.Run("the read's bound", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		write(t, path, many(20)...)
		lines, next, gap, _ := gatelog.Newer(ctx, path, q, 2, 0, audit.Budget{Lines: 5, Bytes: 1})
		if !gap || len(lines) != 5 || next != 20 || lines[4].Host != "h19" {
			t.Errorf("bounded: %v next %d gap %v", hostsOf(lines), next, gap)
		}
	})
	t.Run("rotated away", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		l, err := gate.OpenAuditLog(path, 600, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range many(60) {
			if err := l.Record(r); err != nil {
				t.Fatal(err)
			}
		}
		l.Close()
		lines, _, gap, _ := gatelog.Newer(ctx, path, q, 2, 0, gatelog.Budget)
		if !gap || len(lines) == 0 || lines[len(lines)-1].Host != "h59" {
			t.Errorf("rotated: %d lines gap %v", len(lines), gap)
		}
	})
	t.Run("started again", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		write(t, path, many(3)...)
		if _, _, gap, _ := gatelog.Newer(ctx, path, q, 10, 0, gatelog.Budget); !gap {
			t.Error("no gap for a log started again")
		}
	})
}

// A terminated request's method, credential names and rule (plan 045 G12)
// reach the API's line.
func TestTerminatedRequestFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	r := rec("box", created, "allow", "api.example.test")
	r.Protocol, r.Port, r.Reason = gate.ProtoTLS, 443, gate.ReasonInRules
	r.Method, r.Credential, r.Rule = "POST", "forge,model", "/acme/*"
	write(t, path, r)
	q := gatelog.Query{Shed: gatelog.Incarnation{Name: "box", CreatedAt: created}, Limit: 10}
	lines, _, _, err := gatelog.Read(context.Background(), path, q, gatelog.Budget)
	if err != nil || len(lines) != 1 {
		t.Fatalf("%v %d", err, len(lines))
	}
	if l := lines[0]; l.Method != "POST" || l.Credential != "forge,model" || l.Rule != "/acme/*" {
		t.Fatalf("line %+v", l)
	}
}

// The rule sets an allow line names (plan 048a F8) reach the API's line,
// and its JSON as rule_set; a line that names none has no such member.
func TestRuleSetField(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	allow := rec("box", created, gate.VerdictAllow, "api.example.test")
	allow.Protocol, allow.Port, allow.Reason, allow.RuleSet = gate.ProtoTLS, 443, gate.ReasonInRules, "github,staging"
	deny := rec("box", created, gate.VerdictDeny, "other.example.test")
	write(t, path, allow, deny)
	q := gatelog.Query{Shed: gatelog.Incarnation{Name: "box", CreatedAt: created}, Limit: 10}
	lines, _, _, err := gatelog.Read(context.Background(), path, q, gatelog.Budget)
	if err != nil || len(lines) != 2 {
		t.Fatalf("%v %d", err, len(lines))
	}
	// Newest first.
	if lines[1].Host != "api.example.test" || lines[1].RuleSet != "github,staging" || lines[0].RuleSet != "" {
		t.Fatalf("lines %+v", lines)
	}
	a, _ := json.Marshal(lines[1])
	d, _ := json.Marshal(lines[0])
	if !strings.Contains(string(a), `"rule_set":"github,staging"`) || strings.Contains(string(d), "rule_set") {
		t.Fatalf("json %s / %s", a, d)
	}
}
