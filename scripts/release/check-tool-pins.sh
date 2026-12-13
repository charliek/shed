#!/usr/bin/env bash
# check-tool-pins.sh: the linter and goreleaser versions must be the same
# everywhere they are pinned: .mise.toml (local runs), ci.yml (every pull
# request) and publish-images.yaml (the release). Go has one source of truth,
# go.mod's `go` line: every workflow reads it (go-version-file), and
# .mise.toml must name the same version. Node is .mise.toml's node, and
# every setup-node step names it as its node-version. The release job lints
# and builds with its own pins, on a tag, where a failure costs a version:
# v0.10.0 was tagged with CI green and stopped at the release job's lint step,
# whose golangci-lint was older than CI's and could not read the Go version.
#
# Offline; awk, sed and grep only (it runs on macOS too: BSD awk, bash 3.2).
# Exits 1 on any drift, and on a pin it cannot find: a check that compares
# two empty strings passes nothing.
#
# Usage: check-tool-pins.sh [ROOT]. ROOT (default: this repository) is for
# the script's own negative controls, run on a copy laid out like the repo.
set -euo pipefail

cd "${1:-$(dirname "${BASH_SOURCE[0]}")/../..}"

fail=0
note() { echo "check-tool-pins: $*" >&2; fail=1; }

# mise_pin TOOL: the version .mise.toml pins, without quotes.
mise_pin() {
	awk -F'"' -v tool="$1" '$0 ~ "^" tool " *= *\"" { print $2; exit }' .mise.toml
}

# action_pins FILE ACTION: each `version:` that follows a `uses: ACTION@...`
# step in FILE, one a line (the first `version:` before the next `uses:`).
action_pins() {
	awk -v action="$2" '
		/uses:/ { want = (index($0, "uses: " action "@") > 0) }
		want && /^[[:space:]]*version:/ { sub(/^[[:space:]]*version:[[:space:]]*/, ""); print; want = 0 }
	' "$1"
}

check() { # TOOL ACTION
	local tool="$1" action="$2" want file pins pin
	want="$(mise_pin "$tool")"
	if [ -z "$want" ]; then
		note ".mise.toml pins no $tool"
		return
	fi
	for file in .github/workflows/ci.yml .github/workflows/publish-images.yaml; do
		pins="$(action_pins "$file" "$action")"
		if [ -z "$pins" ]; then
			note "$file has no pinned $action step"
			continue
		fi
		while IFS= read -r pin; do
			if [ "$pin" != "v$want" ]; then
				note "$file pins $action at $pin, but .mise.toml pins $tool $want"
			fi
		done <<<"$pins"
	done
}

check golangci-lint golangci/golangci-lint-action
check goreleaser goreleaser/goreleaser-action

# Go: go.mod's `go` line is the toolchain every workflow uses (setup-go's
# go-version-file); .mise.toml pins the same, sdk/go.mod carries the same
# minimum, and no workflow names a version of its own.
go_line() { awk '$1 == "go" { print $2; exit }' "$1"; }
go_want="$(go_line go.mod)"
if ! printf '%s\n' "$go_want" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+$'; then
	note "go.mod's go line is \"$go_want\", not a full X.Y.Z version"
fi
go_mise="$(mise_pin go)"
if [ -z "$go_mise" ]; then
	note ".mise.toml pins no go"
elif [ "$go_mise" != "$go_want" ]; then
	note ".mise.toml pins go $go_mise, but go.mod says go $go_want"
fi
go_sdk="$(go_line sdk/go.mod)"
if [ -z "$go_sdk" ]; then
	note "sdk/go.mod has no go line"
elif [ "$go_sdk" != "$go_want" ]; then
	note "sdk/go.mod says go $go_sdk, but go.mod says go $go_want"
fi

# action_steps FILE ACTION FLAG_KEY VALUE_KEY: one line per `uses: ACTION@...`
# step in FILE, tab-separated: `LINE HAS_FLAG_KEY VALUE`, where HAS_FLAG_KEY
# is 1 when the step names FLAG_KEY and VALUE is the step's VALUE_KEY (`-`
# when it has none or it is empty), last so that whitespace inside it stays
# in it. A key is matched bare, double- or single-quoted, with or without a
# leading `- `. A value is the rest of its line, less a trailing ` # comment`,
# trailing whitespace and one pair of surrounding quotes. A step's keys are
# read until the next `uses:` or the next step (`- key:`).
action_steps() {
	awk -v sq="'" -v action="$2" -v flag_key="$3" -v value_key="$4" '
		function key(k) { return "^[[:space:]]*(-[[:space:]]+)?(\"" k "\"|" sq k sq "|" k ")[[:space:]]*:([[:space:]]|$)" }
		function value(re,   v) {
			match($0, re)
			v = substr($0, RSTART + RLENGTH)
			sub(/^[[:space:]]+/, "", v)
			sub(/[[:space:]]+#.*$/, "", v)
			sub(/[[:space:]]+$/, "", v)
			if (length(v) >= 2 && ((v ~ /^".*"$/) || (substr(v, 1, 1) == sq && substr(v, length(v), 1) == sq)))
				v = substr(v, 2, length(v) - 2)
			return v
		}
		function flush() { if (in_step) printf "%s\t%s\t%s\n", line, hasflag, (val == "" ? "-" : val); in_step = 0 }
		BEGIN {
			uses_re = key("uses"); flag_re = key(flag_key); val_re = key(value_key)
			step_re = "^[[:space:]]*-[[:space:]]+[\"" sq "]?[A-Za-z_-]+[\"" sq "]?[[:space:]]*:([[:space:]]|$)"
		}
		$0 ~ uses_re {
			flush()
			v = value(uses_re)
			if (index(v, action "@") == 1) { in_step = 1; line = NR; val = ""; hasflag = 0 }
			next
		}
		in_step && $0 ~ step_re { flush(); next }
		in_step && $0 ~ val_re { val = value(val_re) }
		in_step && $0 ~ flag_re { hasflag = 1 }
		END { flush() }
	' "$1"
}

# setup_go_steps FILE: action_steps for setup-go: `LINE HAS_GO_VERSION
# GO_VERSION_FILE`.
setup_go_steps() { action_steps "$1" actions/setup-go go-version go-version-file; }

# check_setup_go FILE WANT: every setup-go step in FILE reads exactly WANT
# and names no go-version of its own; adds the steps it read to
# setup_go_count. (Not run in a command substitution: note must set fail in
# this shell.)
setup_go_count=0
check_setup_go() {
	local file="$1" want="$2" line vfile hasver
	while IFS=$'\t' read -r line hasver vfile; do
		[ -n "$line" ] || continue
		setup_go_count=$((setup_go_count + 1))
		if [ "$hasver" = 1 ]; then
			note "$file:$line: setup-go names a go-version; use go-version-file: $want"
		fi
		case "$vfile" in
		*[[:space:]]*) note "$file:$line: setup-go go-version-file \"$vfile\" has whitespace, want $want" ;;
		"$want") ;;
		*) note "$file:$line: setup-go reads go-version-file ${vfile}, want $want" ;;
		esac
	done <<<"$(setup_go_steps "$file")"
}

for file in .github/workflows/*.yml .github/workflows/*.yaml; do
	[ -f "$file" ] || continue
	check_setup_go "$file" go.mod
done
if [ "$setup_go_count" -eq 0 ]; then
	note "no workflow has an actions/setup-go step; CI would use a runner's Go"
fi

# Composite actions read go.mod too, with one exception: craze-binaries
# builds craze, a separately pinned project (craze-pin.env) with its own
# toolchain, so it reads craze-src/go.mod (and asserts that version itself).
for file in .github/actions/*/action.yml .github/actions/*/action.yaml; do
	[ -f "$file" ] || continue
	want=go.mod
	if [ "$file" = .github/actions/craze-binaries/action.yml ]; then
		want=craze-src/go.mod
	fi
	check_setup_go "$file" "$want"
done

if grep -nE '^[[:space:]]*(-[[:space:]]+)?("go-version"|'"'"'go-version'"'"'|go-version)[[:space:]]*:([[:space:]]|$)' \
	.github/workflows/*.yml .github/workflows/*.yaml >&2; then
	note "a workflow names its own go-version; use go-version-file: go.mod"
fi

# Node: every setup-node step (workflows and composite actions) names a
# node-version, and it is .mise.toml's node, so a local npm run uses what CI
# and the release use. A step without one would use the runner's Node; none
# reads a node-version-file.
node_want="$(mise_pin node)"
node_count=0
check_setup_node() { # FILE
	local file="$1" line hasfile pin
	while IFS=$'\t' read -r line hasfile pin; do
		[ -n "$line" ] || continue
		node_count=$((node_count + 1))
		if [ "$hasfile" = 1 ]; then
			note "$file:$line: setup-node reads a node-version-file; use node-version: $node_want"
		fi
		if [ "$pin" = - ]; then
			note "$file:$line: setup-node names no node-version; it would use the runner's Node, want $node_want"
		elif [ "$pin" != "$node_want" ]; then
			note "$file:$line: node-version is \"$pin\", but .mise.toml pins node $node_want"
		fi
	done <<<"$(action_steps "$file" actions/setup-node node-version-file node-version)"
}
if [ -z "$node_want" ]; then
	note ".mise.toml pins no node"
else
	for file in .github/workflows/*.yml .github/workflows/*.yaml .github/actions/*/action.yml .github/actions/*/action.yaml; do
		[ -f "$file" ] || continue
		check_setup_node "$file"
	done
	if [ "$node_count" -eq 0 ]; then
		note "no workflow or composite action has an actions/setup-node step"
	fi
fi

if [ "$fail" -ne 0 ]; then
	echo "check-tool-pins: move every pin together (go.mod, sdk/go.mod, .mise.toml, ci.yml, publish-images.yaml)" >&2
	exit 1
fi
echo "tool pins OK: go $go_want (go-version-file in $setup_go_count setup-go steps), golangci-lint $(mise_pin golangci-lint), goreleaser $(mise_pin goreleaser), node $node_want (node-version in $node_count setup-node steps)"
