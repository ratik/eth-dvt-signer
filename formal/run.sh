#!/usr/bin/env bash
# The formal checks of slashing protection and of leanXMSS leaves (docs/formal.md), in containers on any Docker host:
#
#   run.sh kani [HARNESS]   the Kani proofs (formal/kani), all or one
#   run.sh quint [MODULE]   the Quint models (formal/quint): their scenarios, then TLC on every
#                           property that must hold; all configurations, one, or one model's
#                           (`slashing`, days; `leaves`, minutes); `induction`: the proofs by
#                           induction only, minutes
#
#   FORMAL_HOME  work directory on the host (default: ~/eth-mpc-formal): cargo, rustup, target, logs
#   KANI_JOBS    proofs at once (default 1); KANI_MEMORY  the Kani container's memory (default 16g);
#   KANI_TIMEOUT seconds before the run is stopped (default 7200)
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/.." && pwd)"
# shellcheck source=../integration/ethereum/config/versions.env
source "$repo/integration/ethereum/config/versions.env"
# shellcheck source=versions.env
source "$here/versions.env"

FORMAL_HOME="${FORMAL_HOME:-$HOME/eth-mpc-formal}"
log() { printf '%s formal: %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }

kani() {
	mkdir -p "$FORMAL_HOME/cargo-home" "$FORMAL_HOME/rustup" "$FORMAL_HOME/kani-home" "$FORMAL_HOME/target"
	# A memory cap: a proof that outgrows it fails alone instead of swapping the host.
	local run=(docker run --rm -u "$(id -u):$(id -g)" --memory "${KANI_MEMORY:-16g}"
		--memory-swap "${KANI_MEMORY:-16g}"
		-v "$FORMAL_HOME:/f" -v "$repo:/f/src:ro" -w /f/src
		-e CARGO_HOME=/f/cargo-home -e RUSTUP_HOME=/f/rustup -e KANI_HOME=/f/kani-home
		-e CARGO_TARGET_DIR=/f/target -e PATH=/f/cargo-home/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
		"$RUST_IMAGE")
	if ! "${run[@]}" sh -c "cargo-kani --version 2>/dev/null | grep -q $KANI_VERSION"; then
		log "installing Kani $KANI_VERSION under $FORMAL_HOME"
		# The image's rustup and toolchain, copied once: Kani adds its own nightly next to them.
		"${run[@]}" sh -c "
			cp -rn /usr/local/rustup/. /f/rustup/ && cp -rn /usr/local/cargo/bin/. /f/cargo-home/bin/ &&
			cargo install --locked kani-verifier --version $KANI_VERSION && cargo kani setup"
	fi
	local harness=()
	[ $# -gt 0 ] && harness=(--harness "$1")
	log "cargo kani --lib ${harness[*]}"
	"${run[@]}" timeout "${KANI_TIMEOUT:-7200}" cargo kani --lib --features pq -Z unstable-options \
		--jobs "${KANI_JOBS:-1}" --output-format terse "${harness[@]}" \
		--cbmc-args --unwindset memcmp.0:33 # a signing root's comparison: 32 bytes
}

quint() {
	mkdir -p "$FORMAL_HOME/quint"
	local image="eth-mpc-formal-quint:$QUINT_VERSION-jre21"
	if ! docker image inspect "$image" >/dev/null 2>&1; then
		log "building $image"
		docker build -t "$image" --build-arg "QUINT_VERSION=$QUINT_VERSION" \
			--build-arg "NODE_IMAGE=$NODE_IMAGE" --build-arg "JRE_IMAGE=$JRE_IMAGE" \
			-f "$here/quint/Dockerfile" "$here/quint"
	fi
	local run=(docker run --rm -u "$(id -u):$(id -g)" -e HOME=/f -v "$FORMAL_HOME/quint:/f"
		-v "$here/quint:/spec:ro" -w /f "$image")
	# The scenarios (`run ...Test`): each violation the model admits, and how the stricter
	# configurations refuse it.
	local module
	for module in rollbackNoFloor rollbackFloorExempt rollbackFloor rollbackAnchorExempt rollbackAnchor; do
		[ $# -gt 0 ] && [ "$1" != "$module" ] && [ "$1" != slashing ] && continue
		log "quint test --main=$module"
		"${run[@]}" quint test --main="$module" /spec/slashing.qnt
	done
	if [ $# -eq 0 ] || [ "$1" = quorums ] || [ "$1" = leaves ]; then
		log "quint test --main=quorums"
		"${run[@]}" quint test --main=quorums /spec/leaves.qnt
	fi
	# By induction (Apalache): the first state has the invariant, and one step from any state that
	# has it, reachable or not, keeps it. So it holds after any number of steps. The `Exempt` one
	# is the code before BUG-11's fix: its step must break the invariant.
	local apalache=("quint verify --init=first --step=once --max-steps=0 --invariant=inductive"
		"quint verify --init=from --step=once --max-steps=1 --invariant=kept")
	for module in anchorAnyPair anchorInductive anchorInductiveExempt; do
		[ $# -gt 0 ] && [ "$1" != "$module" ] && [ "$1" != induction ] && [ "$1" != slashing ] && continue
		local query out="$FORMAL_HOME/quint/$module.log"
		for query in "${apalache[@]}"; do
			log "$query --main=$module"
			"${run[@]}" sh -c "mkdir -p work/$module && cd work/$module && cp /spec/slashing.qnt . &&
				$query --main=$module slashing.qnt" >"$out" 2>&1 || true
			grep -E '^\[(ok|violation)' "$out" || { tail -20 "$out" >&2; return 1; }
			case "$module:$query" in
			*Exempt:*from*) grep -q '^\[violation' "$out" || return 1 ;;
			*) grep -q '^\[ok' "$out" || return 1 ;;
			esac
		done
	done
	# Exhaustive (TLC): every reachable state of the configuration, for the properties that must
	# hold there (docs/formal.md), in one search (`safety` is both). `!`: a configuration without
	# one of the rules, whose property must fail: the rule is what holds it.
	local check spec invariant fails status
	for check in slashing:faultModel:safety slashing:rollbackFloor:noDoubleSignature \
		leaves:oneNode:nodeSafety leaves:oneNodeReserve2:nodeSafety leaves:clones:nodeSafety \
		leaves:diskBack:nodeSafety leaves:bound:oncePerLeaf \
		leaves:diskBackBefore:!oncePerNode leaves:unbound:!oncePerLeaf \
		leaves:noMarks:!oncePerNode leaves:closeForgets:!oncePerNode \
		leaves:handoverAsBuilt:oneHolderPerLeaf leaves:handoverNoSince:!oneHolderPerLeaf \
		leaves:handoverNoStop:!oneHolderPerLeaf; do
		IFS=: read -r spec module invariant <<<"$check"
		[ $# -gt 0 ] && [ "$1" != "$module" ] && [ "$1" != "$spec" ] && continue
		fails=0
		[ "${invariant#!}" = "$invariant" ] || fails=1
		invariant="${invariant#!}"
		log "quint verify --backend=tlc --main=$module --invariant=$invariant (fails: $fails)"
		status=0
		"${run[@]}" sh -c "mkdir -p work/$module-$invariant && cd work/$module-$invariant &&
			cp /spec/$spec.qnt . &&
			quint verify --backend=tlc --main=$module --invariant=$invariant $spec.qnt" \
			>"$FORMAL_HOME/quint/$module.log" 2>&1 || status=$?
		grep -E 'distinct states found, 0|depth of the complete|^\[(ok|violation)' "$FORMAL_HOME/quint/$module.log" || true
		# A tool that breaks is no violation: the log must say which of the two it was.
		if [ "$fails" = 1 ]; then
			grep -q '^\[violation\]' "$FORMAL_HOME/quint/$module.log" || return 1
		else
			[ "$status" = 0 ] || return "$status"
		fi
	done
}

case "${1:-}" in
kani | quint)
	cmd="$1"
	shift
	"$cmd" "$@"
	;;
*)
	sed -n '2,12p' "$0" >&2
	exit 2
	;;
esac
