package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/charliek/shed/internal/config"
)

// The Rules line of `shed users status` on a directory server (plan 047
// §3.5), in each of its forms, and nothing at all from a server that sends no
// rules block.
func TestRulesLineForms(t *testing.T) {
	for _, tt := range []struct {
		name string
		in   config.DirectoryRulesStatus
		want string
	}{
		{"in force", config.DirectoryRulesStatus{State: "in_force", Revision: 7, Sets: 3, RevisionAccepted: 7, RevisionInForce: 7, StatedVersion: 1, Received: true},
			"revision 7 in force (accepted 7), 3 sets; this server states version 1"},
		{"accepted, not yet in force", config.DirectoryRulesStatus{State: "in_force", Revision: 8, Sets: 1, RevisionAccepted: 8, RevisionInForce: 0, StatedVersion: 1, Received: true},
			"revision 8 accepted, not yet in force, 1 set; this server states version 1"},
		{"none published", config.DirectoryRulesStatus{State: "none", StatedVersion: 1},
			"none published"},
		{"not trusted", config.DirectoryRulesStatus{State: "not_trusted", Received: true, RevisionAccepted: 7, StatedVersion: 1},
			"not trusted: people's sheds do not launch"},
		{"refused, rules kept", config.DirectoryRulesStatus{State: "refused", Revision: 7, Sets: 3, RevisionAccepted: 7, RevisionInForce: 7, Refused: "rules_refused:entry", Received: true, StatedVersion: 1},
			"refused (rules_refused:entry); revision 7 kept and enforced"},
		{"refused, kept but not yet in force", config.DirectoryRulesStatus{State: "refused", Revision: 7, Sets: 3, RevisionAccepted: 7, RevisionInForce: 6, Refused: "rules_refused:entry", Received: true, StatedVersion: 1},
			"refused (rules_refused:entry); revision 7 accepted, not yet in force"},
		{"refused, none kept", config.DirectoryRulesStatus{State: "marker", MarkerReason: "rules_refused:entry", Received: true, StatedVersion: 1},
			"refused (rules_refused:entry), no rules kept: people's sheds do not launch (rules-refused.json)"},
		{"trust ended", config.DirectoryRulesStatus{State: "marker", MarkerReason: "trust_ended", RevisionAccepted: 7, Received: true, StatedVersion: 1},
			"trust ended at revision 7: people's sheds do not launch until a good pull"},
		{"marker unreadable", config.DirectoryRulesStatus{State: "marker", MarkerReason: "marker_unusable", Received: true, StatedVersion: 1},
			"its refusal marker (rules-refused.json) cannot be read: people's sheds do not launch"},
		{"a reason with control characters is escaped", config.DirectoryRulesStatus{State: "marker", MarkerReason: "rules_refused:a\nb\x1b[2J", Received: true},
			`refused (rules_refused:a\nb\x1b[2J), no rules kept: people's sheds do not launch (rules-refused.json)`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := rulesLine(tt.in); got != tt.want {
				t.Errorf("rulesLine = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestUsersStatusPrintsTheRulesLineOnlyWhenSent(t *testing.T) {
	const line = "Rules:            revision 7 in force (accepted 7), 3 sets; this server states version 1\n"
	render := func(rules *config.DirectoryRulesStatus) string {
		st := statusFixtures()["trusted"]
		d := *st.Directory
		d.Rules = rules
		st.Directory = &d
		var buf bytes.Buffer
		renderUsersStatus(&buf, st, statusNow)
		return buf.String()
	}
	for _, tt := range []struct {
		name  string
		rules *config.DirectoryRulesStatus
		check func(t *testing.T, got string)
	}{
		{"no rules block: no Rules line", nil, func(t *testing.T, got string) {
			if strings.Contains(got, "Rules:") {
				t.Errorf("a server that sends no rules block prints a Rules line:\n%s", got)
			}
		}},
		{"a rules block: its line, and nothing else changes",
			&config.DirectoryRulesStatus{State: "in_force", Revision: 7, Sets: 3, RevisionAccepted: 7, RevisionInForce: 7, StatedVersion: 1, Received: true},
			func(t *testing.T, got string) {
				if !strings.Contains(got, line) {
					t.Fatalf("no Rules line:\n%s", got)
				}
				if strings.Replace(got, line, "", 1) != render(nil) {
					t.Errorf("the Rules line changed more than itself")
				}
			}},
	} {
		t.Run(tt.name, func(t *testing.T) { tt.check(t, render(tt.rules)) })
	}
}
