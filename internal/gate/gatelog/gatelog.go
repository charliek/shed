// Package gatelog reads the gate's audit log back for one shed (plan 043
// §3.6, GET /api/sheds/{name}/network/log). The gate (cmd/shed-gate) writes
// the log through internal/audit: one JSON object per line, each with "ts"
// and "seq", size-rotated into path.1 to path.Keep. The server reads it here
// without loading it: from the newest line back, a bounded number of lines
// and bytes per read (internal/audit's ReadBackFunc).
//
// A line belongs to a shed by its incarnation, never by its name alone (plan
// 043 R17 and M7): the shed's name and created_at. A shed deleted and its
// name taken again never shows the earlier shed's lines.
//
// This package has no dependency on the gate itself, so the API server
// links it on every platform.
package gatelog

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/charliek/shed/internal/audit"
	"github.com/charliek/shed/internal/config"
)

// Keep is how many rotated files the gate keeps beside its current audit
// file (internal/gate's DefaultAuditKeep is this constant).
const Keep = 3

// Budget is what one read looks at, at most. The gate's files hold at most
// (Keep+1) times its rotation size (10 MiB), so a read can reach the start
// of a full log; one that cannot says so (Truncated).
var Budget = audit.Budget{Lines: 250_000, Bytes: 48 << 20}

// Incarnation is the shed whose lines are read.
type Incarnation struct {
	Name      string
	CreatedAt time.Time
}

// Query selects lines.
type Query struct {
	Shed Incarnation
	// Verdicts, when set, keeps only decision lines with one of these
	// verdicts (a close line repeats its decision's verdict and is never
	// kept by this filter). Empty keeps every line.
	Verdicts []string
	// Since, when set, keeps only lines written at or after it. It is
	// applied to each line: a log is in the order lines were written, not
	// always in time order (the host's clock can step back), so a read
	// never stops at the first older line.
	Since time.Time
	// Limit is the most lines a Read returns (below 1 is 1).
	Limit int
}

// record is the part of an audit line the reader uses (the gate's
// gate.Record with the log's ts and seq).
type record struct {
	TS            time.Time `json:"ts"`
	Event         string    `json:"event"`
	Shed          string    `json:"shed"`
	ShedCreatedAt string    `json:"shed_created_at"`
	Protocol      string    `json:"protocol"`
	Verdict       string    `json:"verdict"`
	Reason        string    `json:"reason"`
	Host          string    `json:"host"`
	Port          int       `json:"port"`
	Address       string    `json:"address"`
	QType         string    `json:"qtype"`
	RCode         string    `json:"rcode"`
	BytesUp       *int64    `json:"bytes_up"`
	BytesDown     *int64    `json:"bytes_down"`
	DurationMS    *int64    `json:"duration_ms"`
	Method        string    `json:"method"`
	Credential    string    `json:"credential"`
	Rule          string    `json:"rule"`
	RuleSet       string    `json:"rule_set"`
}

// matcher decides whether a line is the shed's and passes the filters.
type matcher struct {
	q      Query
	needle []byte
}

func newMatcher(q Query) *matcher {
	// A cheap first test: the shed's name as the line's "shed" member. A
	// shed name needs no JSON escaping; the decoded record is checked
	// again below in any case.
	name, _ := json.Marshal(q.Shed.Name)
	return &matcher{q: q, needle: append([]byte(`"shed":`), name...)}
}

// match decodes line and reports whether it is the incarnation's and passes
// the filters.
func (m *matcher) match(line []byte) (record, bool) {
	if !bytes.Contains(line, m.needle) {
		return record{}, false
	}
	var r record
	if json.Unmarshal(line, &r) != nil || r.Shed != m.q.Shed.Name {
		return record{}, false
	}
	created, err := time.Parse(time.RFC3339Nano, r.ShedCreatedAt)
	if err != nil || !created.Equal(m.q.Shed.CreatedAt) {
		return record{}, false
	}
	if len(m.q.Verdicts) > 0 && (r.Event != config.NetworkEventDecision || !slices.Contains(m.q.Verdicts, r.Verdict)) {
		return record{}, false
	}
	if !m.q.Since.IsZero() && r.TS.Before(m.q.Since) {
		return record{}, false
	}
	return r, true
}

// line is the record as the API reports it. The log's seq is not in it: it
// counts every shed's lines, so two of one shed's lines would tell how much
// the others did between them.
func (r record) line() config.NetworkLogLine {
	return config.NetworkLogLine{
		TS: r.TS, Event: r.Event, Protocol: r.Protocol,
		Verdict: r.Verdict, Reason: r.Reason, Host: r.Host, Port: r.Port,
		Address: r.Address, QType: r.QType, RCode: r.RCode,
		BytesUp: r.BytesUp, BytesDown: r.BytesDown, DurationMS: r.DurationMS,
		Method: r.Method, Credential: r.Credential, Rule: r.Rule, RuleSet: r.RuleSet,
	}
}

// cancelEvery is how many lines a read takes between two looks at its
// context: a read whose request has gone stops.
const cancelEvery = 512

// Read returns the newest q.Limit lines of the log at path that match q,
// newest first. truncated says the read stopped at b before the start of
// the log with fewer lines than asked for. newest is the highest seq in the
// log (0 when it holds none): a follow goes on from it (Newer); it is
// never reported to a client. A log that does not exist is empty. A read
// whose ctx ends stops, with ctx's error.
func Read(ctx context.Context, path string, q Query, b audit.Budget) (lines []config.NetworkLogLine, truncated bool, newest uint64, err error) {
	limit := max(q.Limit, 1)
	m := newMatcher(q)
	lines = []config.NetworkLogLine{}
	stopped, n := false, 0
	_, more, err := audit.Reader(path, Keep).ReadBackFunc(audit.Cursor{}, b, func(_ audit.Cursor, seq uint64, line []byte) bool {
		if newest == 0 {
			newest = seq
		}
		if n++; n%cancelEvery == 0 && ctx.Err() != nil {
			return true
		}
		if r, ok := m.match(line); ok {
			lines = append(lines, r.line())
		}
		if len(lines) >= limit {
			stopped = true
			return true
		}
		return false
	})
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return nil, false, 0, err
	}
	return lines, more && !stopped, newest, nil
}

// Newer returns the lines of the log at path newer than after (seq above
// it) that match q, oldest first, at most maxLines of them (below 1: no
// bound), and the seq to go on from: the highest in the log, or, when more
// than maxLines are new, the last one returned, so the next call returns
// the rest. q.Limit is not applied.
//
// gap says lines newer than after may be missing before the ones returned:
// the read did not get back to after, because b ran out (a burst larger
// than b), or the lines just after it were rotated away, or the log was
// started again (removed and recreated: its highest seq is below after,
// and every line in it is newer). A read whose ctx ends stops, with ctx's
// error.
func Newer(ctx context.Context, path string, q Query, after uint64, maxLines int, b audit.Budget) (lines []config.NetworkLogLine, next uint64, gap bool, err error) {
	type found struct {
		seq  uint64
		line config.NetworkLogLine
	}
	m := newMatcher(q)
	// Newest first, as read; past maxLines the newest are dropped, so the
	// oldest new lines are kept and the rest wait for the next call.
	var got []found
	var newest, oldest uint64
	restarted, dropped, reached := false, false, false
	n := 0
	_, more, err := audit.Reader(path, Keep).ReadBackFunc(audit.Cursor{}, b, func(_ audit.Cursor, seq uint64, line []byte) bool {
		if newest == 0 {
			newest = seq
			restarted = seq < after
		}
		if !restarted && seq <= after {
			reached = true
			return true
		}
		oldest = seq
		if n++; n%cancelEvery == 0 && ctx.Err() != nil {
			return true
		}
		if r, ok := m.match(line); ok {
			got = append(got, found{seq, r.line()})
			if maxLines > 0 && len(got) > maxLines {
				got, dropped = got[1:], true
			}
		}
		return false
	})
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return nil, after, false, err
	}
	if newest == 0 {
		// An empty log: nothing new, and a log started again later is read
		// from its start. One that had lines past after is gone with them.
		return nil, 0, after > 0, nil
	}
	switch {
	case restarted:
		gap = true
	case !reached:
		// The read ended before after: at its bound, or at the start of
		// what the log keeps, which is complete only if it starts just past
		// after.
		gap = more || oldest > after+1
	}
	next = newest
	if dropped {
		// Bounded: go on after the newest line returned.
		next = got[0].seq
	}
	lines = make([]config.NetworkLogLine, 0, len(got))
	for i := len(got) - 1; i >= 0; i-- {
		lines = append(lines, got[i].line)
	}
	return lines, next, gap, nil
}
