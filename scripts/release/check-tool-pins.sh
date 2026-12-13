#!/usr/bin/env bash
# check-tool-pins.sh: the linter and goreleaser versions must be the same
# everywhere they are pinned: .mise.toml (local runs), ci.yml (every pull
# request) and publish-images.yaml (the release). Go has one source of truth,
# go.mod's `go` line: every workflow reads it (go-version-file), and
# .mise.toml must name the same version. The release job lints and
# builds with its own pins, on a tag, where a failure costs a version: v0.10.0
# was tagged with CI green and stopped at the release job's lint step, whose
# golangci-lint was older than CI's and could not read the Go version.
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

# setup_go_steps FILE: one line per `uses: actions/setup-go@...` step in
# FILE: `LINE GO_VERSION_FILE HAS_GO_VERSION`, where GO_VERSION_FILE is the
# step's go-version-file (unquoted, `-` when it has none) and HAS_GO_VERSION
# is 1 when it names a go-version. A step's keys are read until the next
# `uses:` or the next step (`- key:`).
setup_go_steps() {
	awk '
		function flush() { if (in_step) print line, (vfile == "" ? "-" : vfile), hasver; in_step = 0 }
		/^[[:space:]]*(-[[:space:]]+)?uses:/ {
			flush()
			if ($0 ~ /uses:[[:space:]]*["'"'"']?actions\/setup-go@/) { in_step = 1; line = NR; vfile = ""; hasver = 0 }
			next
		}
		in_step && /^[[:space:]]*-[[:space:]]+[A-Za-z_-]+:/ { flush(); next }
		in_step && /^[[:space:]]*go-version-file:/ {
			v = $0
			sub(/^[[:space:]]*go-version-file:[[:space:]]*/, "", v)
			sub(/[[:space:]]+#.*$/, "", v)
			gsub(/["'"'"']/, "", v)
			sub(/[[:space:]]+$/, "", v)
			vfile = v
		}
		in_step && /^[[:space:]]*go-version:/ { hasver = 1 }
		END { flush() }
	' "$1"
}

# check_setup_go FILE WANT: every setup-go step in FILE reads WANT and names
# no go-version of its own; adds the steps it read to setup_go_count. (Not
# run in a command substitution: note must set fail in this shell.)
setup_go_count=0
check_setup_go() {
	local file="$1" want="$2" line vfile hasver
	while read -r line vfile hasver; do
		[ -n "$line" ] || continue
		setup_go_count=$((setup_go_count + 1))
		if [ "$hasver" = 1 ]; then
			note "$file:$line: setup-go names a go-version; use go-version-file: $want"
		fi
		if [ "$vfile" != "$want" ]; then
			note "$file:$line: setup-go reads go-version-file ${vfile}, want $want"
		fi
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

if grep -nE '^[[:space:]]*go-version:' .github/workflows/*.yml .github/workflows/*.yaml >&2; then
	note "a workflow names its own go-version; use go-version-file: go.mod"
fi

if [ "$fail" -ne 0 ]; then
	echo "check-tool-pins: move every pin together (go.mod, sdk/go.mod, .mise.toml, ci.yml, publish-images.yaml)" >&2
	exit 1
fi
echo "tool pins OK: go $go_want (go-version-file in $setup_go_count setup-go steps), golangci-lint $(mise_pin golangci-lint), goreleaser $(mise_pin goreleaser)"
