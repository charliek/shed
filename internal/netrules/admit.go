package netrules

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
)

// Action is what Admit decides on for a shed.
type Action int

// The actions Admit takes. Reset is not one: it leaves a shed stopped, and
// the start that follows is decided. An assignment is AdmitAssign's: it is
// decided for the user the shed is given to, never for the user it has.
const (
	// ActionCreate: a shed is being made (at the API, and again at its
	// launch).
	ActionCreate Action = iota + 1
	// ActionStart: a stopped shed is being started.
	ActionStart
	// actionAssign: a shed is being given to a user (AdmitAssign).
	actionAssign
)

// Bound reports whether sh's network is bound by the organization's
// settings for people: it is not a service client's (Owner empty), it has a
// user, and that user is the account service's by the shed's stored origin
// or by the server's config now, or the stored origin is empty or unknown
// (a shed with a user whose origin is not recorded binds: fail closed).
// The implicit user (""), a local admin's shed whose origin is recorded as
// local, and a service client's shed are never bound. Whether the server
// has received published rules is Admit's question, not this one.
func Bound(s *Snapshot, sh *config.Shed) bool {
	if sh == nil || sh.Owner != "" || sh.User == "" {
		return false
	}
	switch sh.UserOrigin {
	case delivery.OriginDirectory:
		return true
	case delivery.OriginLocal:
		return s.UserOrigin(sh.User) == delivery.OriginDirectory
	default:
		return true
	}
}

// Settings are the organization's settings for people that sh must keep,
// and the refusal of the decision table's first rows (plan 047 §3.3.5, rows
// in order, the first that matches decides):
//
//   - sh is not bound, or the server has not received published rules
//     (ruling B1.1: it holds published rules, or the refusal marker exists):
//     no settings (nil, nil), today's order;
//   - the refusal marker exists: ErrNetworkSettingsUnknownSentinel;
//   - the list is not trusted: ErrNetworkSettingsUnknownSentinel;
//   - the shed's user is not in the list: ErrForbiddenSentinel;
//   - the published settings for people are empty: no settings (nil, nil),
//     today's order with the published layer in the catalog;
//   - otherwise the settings, which sh's mode and rule sets must keep.
//
// A trusted list that holds no published member on a server that has
// received published rules is no row of the table (a good pull of such a
// server always holds one): it is refused as settings unknown.
func Settings(s *Snapshot, sh *config.Shed) (*People, error) {
	if !received(s) || !Bound(s, sh) {
		return nil, nil
	}
	switch {
	case s.Marker:
		return nil, fmt.Errorf("%w: its last pull's rules were refused and no rules are kept: people's sheds do not launch until a good pull", config.ErrNetworkSettingsUnknownSentinel)
	case !s.Trusted:
		return nil, fmt.Errorf("%w: its list from the account service is not trusted now: people's sheds do not launch until a good pull", config.ErrNetworkSettingsUnknownSentinel)
	case !s.HasUser(sh.User):
		return nil, fmt.Errorf("%w: user %s is not in the account service's list", config.ErrForbiddenSentinel, sh.User)
	}
	p := s.People()
	if p == nil {
		return nil, fmt.Errorf("%w: it holds no published rules", config.ErrNetworkSettingsUnknownSentinel)
	}
	if p.empty() {
		return nil, nil
	}
	return p, nil
}

// empty reports whether p sets nothing: any mode, the server's defaults,
// any rule set.
func (p *People) empty() bool {
	return len(p.Modes) == 0 && p.DefaultMode == "" && len(p.DefaultRuleSets) == 0 && !p.PublishedRuleSetsOnly
}

// AllowsMode reports whether p lets a person's shed have mode (any mode
// when p names none).
func (p *People) AllowsMode(mode string) bool {
	return p == nil || p.Modes == nil || slices.Contains(p.Modes, mode)
}

// Admit decides act (ActionCreate or ActionStart) for sh by the decision
// table (Settings), then whether
// sh keeps the settings: its mode is one people may have, and, under
// published rule sets only, it stores no operator or built-in rule-set name
// (NetworkRules). A removed organization set is missing (it gives nothing),
// not outside. Outside the settings, a create is refused with the create's
// own codes (ErrNetworkModeNotAllowedSentinel, then
// ErrNetworkRulesNotAllowedSentinel), and a start or an assign with
// ErrNetworkOutsideSettingsSentinel. nil: act may go on.
func Admit(s *Snapshot, sh *config.Shed, act Action) error {
	return admit(s, sh, act)
}

// AdmitAssign decides giving sh to the user target: the decision table and
// the settings are the target's, whoever sh's user is now (the implicit
// user's shed, with none, included). The shed is bound when target is the
// account service's by the server's config, the origin the assignment
// records for it. Outside the settings is ErrNetworkOutsideSettingsSentinel.
//
// Before the table (ruling B4): on a server that has received published
// rules, a running gated shed is not given to a person at all
// (ErrShedNotStoppedSentinel, 409 SHED_NOT_STOPPED): its policy at the gate
// is its old user's, and is not handed over live. Stopped, it is decided by
// the table; a running shed in another mode is too.
func AdmitAssign(s *Snapshot, sh *config.Shed, target string) error {
	if sh == nil {
		return nil
	}
	as := *sh
	as.Owner, as.User, as.UserOrigin = "", target, s.UserOrigin(target)
	if received(s) && Bound(s, &as) && sh.Status == config.StatusRunning &&
		config.EffectiveNetworkProfile(sh.NetworkProfile) == config.NetworkProfileGated {
		return fmt.Errorf("%w: shed %s is running with network gated: stop it first, then assign it", config.ErrShedNotStoppedSentinel, sh.Name)
	}
	return admit(s, &as, actionAssign)
}

// Outside reports whether sh is outside the organization's settings in
// force: it is bound, the settings are known, and its mode or its names do
// not keep them (a start would be refused with
// ErrNetworkOutsideSettingsSentinel). It is a record's
// network_outside_settings. Settings that are not known now (not trusted,
// the marker, the user not listed) say nothing either way: false.
func Outside(s *Snapshot, sh *config.Shed) bool {
	return errors.Is(admit(s, sh, ActionStart), config.ErrNetworkOutsideSettingsSentinel)
}

// AuditOff reports whether the operator's audit mode (network.gate.audit,
// which admits every public host) is off for sh's gate policy whatever the
// config says: on a server that has received published rules, a bound
// shed's never has it (plan 047 §3.3.7, ruling A6). Having received them
// outlasts a trust end (the marker) and a restart, so this does too. A
// local admin's and a service client's sheds keep the operator's audit.
func AuditOff(s *Snapshot, sh *config.Shed) bool {
	return received(s) && Bound(s, sh)
}

// received reports whether the server has received published rules
// (ruling B1.1): its kept copy holds a member of version 1, or the refusal
// marker exists.
func received(s *Snapshot) bool {
	return s.Received || s.Marker
}

func admit(s *Snapshot, sh *config.Shed, act Action) error {
	p, err := Settings(s, sh)
	if err != nil || p == nil {
		return err
	}
	mode := config.EffectiveNetworkProfile(sh.NetworkProfile)
	modeOK := p.AllowsMode(mode)
	rulesOK := !p.PublishedRuleSetsOnly || len(sh.NetworkRules) == 0
	if modeOK && rulesOK {
		return nil
	}
	if act == ActionCreate {
		if !modeOK {
			return ModeNotAllowed(p, mode)
		}
		return RulesNotAllowed(sh.NetworkRules)
	}
	var why []string
	if !modeOK {
		why = append(why, fmt.Sprintf("network %s is not one of %s", mode, config.JoinChoices(p.Modes)))
	}
	if !rulesOK {
		why = append(why, fmt.Sprintf("it names %s, and only the organization's rule sets are allowed", strings.Join(config.NormalizeRuleNames(sh.NetworkRules), ", ")))
	}
	return fmt.Errorf("%w: shed %s: %s: recreate it", config.ErrNetworkOutsideSettingsSentinel, sh.Name, strings.Join(why, "; "))
}

// ModeNotAllowed is a create's refusal of a mode p does not allow.
func ModeNotAllowed(p *People, mode string) error {
	return fmt.Errorf("%w: network %s is not allowed for people on this server (allowed: %s)", config.ErrNetworkModeNotAllowedSentinel, mode, config.JoinChoices(p.Modes))
}

// RulesNotAllowed is a create's refusal of rule-set names that are not the
// organization's under published rule sets only.
func RulesNotAllowed(names []string) error {
	return fmt.Errorf("%w: network_rules: %s: only the rule sets the organization publishes may be named", config.ErrNetworkRulesNotAllowedSentinel, strings.Join(config.NormalizeRuleNames(names), ", "))
}
