#!/usr/bin/env bash
# Plan 045 criterion 12 (G16, A8): a release build carries no gate test
# seam. Builds the release manifest's whole server matrix the way the release
# does: every build in .goreleaser.server.yaml (shed, shed-server, shed-gate,
# shed-agent), for every goos/goarch it ships (darwin/amd64 included), with
# that build's own env (CGO_ENABLED=0, GOFLAGS=, GOENV=off) and no build
# tags; without -s -w, which would strip the symbol table this reads. It
# asserts with `go tool nm` that none holds:
#
#   - the active gatetest seam (internal/gate/gatetest's testSeam, decode,
#     parseTarget: the files built only with the gatetest tag);
#   - the fake upstream package (internal/gate/fakeupstream);
#   - the no-substitution switch (internal/delivery's noSubstitutionSwitch,
#     M12's, built only with the tag).
#
# It refuses to run with a non-empty GOFLAGS, in the environment or in
# `go env` (an empty variable falls back to the `go env -w` file), fails a
# build whose env does not set both GOFLAGS= and GOENV=off (which stops the
# build reading that file), and refuses a build entry with a key it
# does not apply (flags, tags, targets, ignore, ...): the matrix it checks
# must be the one the release builds.
#
# It also reads `make -n release` (the local cross-compile): every go build
# there must set GOFLAGS= and GOENV=off as well.
#
# The controls, so the check cannot pass on a name that never matches (all
# required): shed-server and shed-gate built WITH the tag hold the seam,
# shed-server built with it holds the switch, and the fake's own command
# holds its package.
#
#   scripts/check-release-symbols.sh      (make check-release-symbols)
set -euo pipefail
cd "$(dirname "$0")/.."

MANIFEST=.goreleaser.server.yaml
MOD=github.com/charliek/shed
SEAM=(
	"$MOD/internal/gate/gatetest.(*testSeam)."
	"$MOD/internal/gate/gatetest.decode"
	"$MOD/internal/gate/gatetest.parseTarget"
)
FAKE="$MOD/internal/gate/fakeupstream."
SWITCH="$MOD/internal/delivery.(*noSubstitutionSwitch)."

if [ -n "${GOFLAGS:-}" ]; then
	echo "REFUSED: GOFLAGS is set ($GOFLAGS): the release builds set GOFLAGS= ($MANIFEST); unset it"
	exit 2
fi
if [ -n "$(GOFLAGS= go env GOFLAGS)" ]; then
	echo "REFUSED: \`go env GOFLAGS\` is $(GOFLAGS= go env GOFLAGS) (the go env file): a release build would read it; clear it (go env -u GOFLAGS)"
	exit 2
fi

# The manifest's builds, one line each: <id>|<main>|<env,...>|<goos,...>|<goarch,...>
# (a small reader for the shape this file has; anything else is refused).
matrix=$(awk '
	function flush() {
		if (id != "") print id "|" main "|" env "|" goos "|" goarch
		id = main = env = goos = goarch = ""
	}
	function bad(why) { print "BAD " why; err = 1; exit 1 }
	/^builds:/ { inb = 1; next }
	inb && /^[^ #]/ { flush(); inb = 0 }
	!inb { next }
	/^[ ]*#/ || /^[ ]*$/ { next }
	/^  - id: / { flush(); id = $3; key = ""; next }
	/^    [a-z_]+:/ {
		key = $1; sub(":", "", key)
		if (key == "main") { main = $2 }
		else if (key == "binary" || key == "ldflags" || key == "hooks" || key == "env" || key == "goos" || key == "goarch") { }
		else bad("build " id " has key " key ", which this check does not apply")
		next
	}
	/^      - / && (key == "env" || key == "goos" || key == "goarch") {
		v = $0; sub(/^      - /, "", v); sub(/[ ]+#.*$/, "", v)
		if (key == "env") env = env (env == "" ? "" : ",") v
		if (key == "goos") goos = goos (goos == "" ? "" : ",") v
		if (key == "goarch") goarch = goarch (goarch == "" ? "" : ",") v
		next
	}
	END { if (!err) flush() }
' "$MANIFEST") || true
if [ -z "$matrix" ] || grep -q '^BAD ' <<<"$matrix"; then
	echo "REFUSED: $MANIFEST's builds could not be read: ${matrix:-none found}"
	exit 2
fi

out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
fail=0
built=0

build() { # <goos/goarch> <package> <output> <env,...> [tags]
	local goos=${1%/*} goarch=${1#*/} envs=()
	local args=(build -o "$3")
	if [ -n "${5:-}" ]; then args+=(-tags "$5"); fi
	if [ -n "$4" ]; then IFS=, read -r -a envs <<<"$4"; fi
	env "${envs[@]}" GOOS="$goos" GOARCH="$goarch" go "${args[@]}" "$2"
}

symbols() { # <binary> -> its symbol names, one per line
	go tool nm "$1" | awk '{print $NF}'
}

holds() { # <symbol file> <prefix>
	grep -qF -- "$2" "$1"
}

while IFS='|' read -r id main envs goos_list goarch_list; do
	if [ -z "$main" ] || [ -z "$goos_list" ] || [ -z "$goarch_list" ]; then
		echo "FAIL $MANIFEST build $id: no main, goos or goarch read"
		fail=1
		continue
	fi
	case ",$envs," in
	*,GOFLAGS=,*) ;;
	*)
		echo "FAIL $MANIFEST build $id: its env does not set GOFLAGS= ($envs)"
		fail=1
		;;
	esac
	case ",$envs," in
	*,GOENV=off,*) ;;
	*)
		echo "FAIL $MANIFEST build $id: its env does not set GOENV=off ($envs): the go env file would be read"
		fail=1
		;;
	esac
	IFS=, read -r -a oses <<<"$goos_list"
	IFS=, read -r -a arches <<<"$goarch_list"
	for os in "${oses[@]}"; do
		for arch in "${arches[@]}"; do
			t="$os/$arch"
			bin="$out/$id-$os-$arch"
			build "$t" "$main" "$bin" "$envs"
			built=$((built + 1))
			symbols "$bin" > "$bin.syms"
			if [ ! -s "$bin.syms" ]; then
				echo "FAIL $id $t: no symbols read (stripped?): the check would pass vacuously"
				fail=1
				continue
			fi
			bad=0
			for s in "${SEAM[@]}" "$FAKE" "$SWITCH"; do
				if holds "$bin.syms" "$s"; then
					echo "FAIL $id $t (release build) holds $s"
					bad=1
				fi
			done
			if [ "$bad" -ne 0 ]; then
				fail=1
			else
				echo "ok   $id $t: no gatetest seam, fake upstream or no-substitution switch"
			fi
		done
	done
done <<<"$matrix"
for need in shed shed-server shed-gate shed-agent; do
	if ! grep -q "^$need|" <<<"$matrix"; then
		echo "FAIL $MANIFEST has no build $need: the matrix read is not the release's"
		fail=1
	fi
done
if ! grep -q '^shed-server|.*|.*darwin.*|.*amd64' <<<"$matrix"; then
	echo "FAIL $MANIFEST: shed-server darwin/amd64 is not in the matrix read"
	fail=1
fi
echo "built $built release targets from $MANIFEST"

# The controls (linux/amd64), every one required.
for m in shed-server shed-gate; do
	bin="$out/$m-tagged"
	build linux/amd64 "./cmd/$m" "$bin" CGO_ENABLED=0,GOFLAGS=,GOENV=off gatetest
	symbols "$bin" > "$bin.syms"
	bad=0
	for s in "${SEAM[@]}"; do
		if ! holds "$bin.syms" "$s"; then
			echo "FAIL control: $m built with the gatetest tag lacks $s"
			bad=1
		fi
	done
	if [ "$bad" -ne 0 ]; then
		fail=1
	else
		echo "ok   control: $m with the tag holds the seam"
	fi
done
if ! holds "$out/shed-server-tagged.syms" "$SWITCH"; then
	echo "FAIL control: shed-server built with the gatetest tag lacks $SWITCH"
	fail=1
else
	echo "ok   control: shed-server with the tag holds the no-substitution switch"
fi
bin="$out/shed-fake-upstream"
build linux/amd64 ./internal/gate/fakeupstream/cmd/shed-fake-upstream "$bin" CGO_ENABLED=0,GOFLAGS=,GOENV=off
symbols "$bin" > "$bin.syms"
if ! holds "$bin.syms" "$FAKE"; then
	echo "FAIL control: shed-fake-upstream lacks $FAKE"
	fail=1
else
	echo "ok   control: shed-fake-upstream holds its package"
fi

# `make release` (the local cross-compile) builds the same binaries outside
# GoReleaser: each of its builds must clear GOFLAGS and read no go env file
# too. Read from the recipe make would run (make -n builds nothing).
recipe=$(make -s -n release 2>&1) || {
	echo "FAIL make -n release: $recipe"
	fail=1
	recipe=""
}
nbuilds=0
while IFS= read -r line; do
	case "$line" in
	*"go build"*) ;;
	*) continue ;;
	esac
	nbuilds=$((nbuilds + 1))
	case " $line" in
	*" GOFLAGS= "*"GOENV=off "*"go build"*) ;;
	*)
		echo "FAIL make release: a build does not set GOFLAGS= and GOENV=off: ${line%% -ldflags*}"
		fail=1
		;;
	esac
done <<<"$recipe"
if [ "$nbuilds" -eq 0 ] && [ -n "$recipe" ]; then
	echo "FAIL make -n release shows no go build: the recipe read is not the release's"
	fail=1
elif [ "$nbuilds" -gt 0 ]; then
	echo "ok   make release: its $nbuilds builds set GOFLAGS= and GOENV=off"
fi

if [ "$fail" -ne 0 ]; then
	echo "release symbol check FAILED"
	exit 1
fi
echo "release symbol check passed"
