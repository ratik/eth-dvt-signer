# shellcheck shell=bash
# `gcp.sh pq IMAGE [MPC-ADMIN]`: research (cargo feature `pq`). A leanXMSS dealer ceremony on four
# sealed nodes on GCP Confidential VMs (Intel TDX): a key of 2^PQ_LOG_LEAVES leaves (default 18)
# and the validator's whole VRF tree, with Google's real attestation of the dealer checked by
# every other node (`--pq-dealer-policy`, Google's key set fetched by the node). All the while
# one attestation an epoch (32 s) is signed with a BLS key of the same nodes, in turn through
# the dealer and through another node, and timed.
# Sourced by gcp.sh after cluster.sh. Everything it creates is deleted on any exit.
#
# Needs: IMAGE admitted, its signer built with `pq`; MPC-ADMIN (default /it/gcp/bin/mpc-admin)
# built with `pq` too. Writes RUN/pq-phases, RUN/pq-duties.tsv and RUN/pq-report.txt.

PQ_CEREMONY=approved.pq-gcp
PQ_DEALER="${PQ_DEALER:-2}"
# A trial only: a VRF tree of this depth, not the validator's (32).
PQ_VRF_DEPTH="${PQ_VRF_DEPTH:-}"
PQ_LOG_LEAVES="${PQ_LOG_LEAVES:-18}"
# Until when the ceremony may run, in seconds: on 4 vCPUs the two VRF trees take hours.
PQ_DEADLINE="${PQ_DEADLINE:-18000}"
PQ_PHASE=before

pq_status() { api_body "$1" GET "/pq/status/$PQ_CEREMONY"; }

# pq_duty VIA: an attestation of the next epoch through node VIA, timed: one line of
# RUN/pq-duties.tsv (time, phase, node, milliseconds, HTTP status).
pq_duty() {
	local via="$1" target start answer
	until target=$(($(date +%s) / 32)) && [ "$target" -gt "$LAST_TARGET" ]; do sleep 1; done
	LAST_TARGET=$target
	start=$(date +%s%N)
	answer="$(api "$via" POST "/api/v1/eth2/sign/$VALIDATOR_KEY" "$(duty_body "$target")")"
	printf '%s\t%s\t%s\t%s\t%s\n' "$(date -u +%H:%M:%S)" "$PQ_PHASE" "$via" \
		$((($(date +%s%N) - start) / 1000000)) "$(echo "$answer" | tail -n 1)" >>"$run/pq-duties.tsv"
}

# pq_phase NAME: the ceremony is in phase NAME from now.
pq_phase() {
	PQ_PHASE="$1"
	echo "$(date -u +%H:%M:%S) $(date +%s) $1" | tee -a "$run/pq-phases" >&2
}

# pq_start: the approved start of the ceremony, through `mpc-admin` as an operator does it.
pq_start() {
	local nca="$run/admin/node-cas.pem" request i
	request="$("$PY" - "$run" "$NODES" "$PQ_CEREMONY" "$PQ_DEALER" "$PQ_LOG_LEAVES" "${PQ_VRF_DEPTH:-}" <<'PY'
import json, sys
run, n, ceremony, dealer, leaves = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
keys = [json.load(open(f"{run}/statements/{i}.json"))["keys"]["identity"] for i in range(n)]
request = {"ceremony_id": ceremony, "participants": keys, "dealer": keys[dealer],
           "log_leaves": leaves, "withdrawal_credentials": "0x01" + "00" * 11 + "11" * 20}
if len(sys.argv) > 6 and sys.argv[6]:
    request["vrf_depth"] = int(sys.argv[6])
print(json.dumps(request))
PY
	)"
	{
		admin --tls-node-ca "$nca" draft pq-start --output "$run/admin/pq-start.json" \
			--request "$request" &&
			for i in 0 1; do
				"$ADMIN" sign --command "$run/admin/pq-start.json" \
					--key "$run/approvers/$i.key" --output "$run/admin/pq-start-$i.json" --yes ||
					return 1
			done &&
			admin --tls-node-ca "$nca" submit --command "$run/admin/pq-start-0.json" \
				--command "$run/admin/pq-start-1.json"
	} >"$run/admin/pq-start.txt" 2>&1
}

# pq_installed INDEX: node INDEX has the key installed, the same one as node 0.
pq_installed() {
	local mine first
	mine="$(pq_status "$1" | "$PY" -c 'import json, sys; s = json.load(sys.stdin); print(s["installed"], s["public_key"], s["vrf_root"], s["leaves_remaining"])')"
	first="$(cat "$run/pq-installed" 2>/dev/null || echo "$mine" | tee "$run/pq-installed")"
	echo "node $1: $mine" >&2
	[ "$mine" = "$first" ] && [[ "$mine" == True\ 0x* ]]
}

# pq_attested INDEX: node INDEX's console says that the dealer's attestation verified.
pq_attested() {
	# Not `grep -q`: it stops at the first match, and the pipe's writer then fails (pipefail).
	serial "$(instance "$1")" | tr -d '\r' |
		grep -a "the dealer's attestation of the manifest verifies" >/dev/null
}

pq_report() {
	"$PY" - "$run/pq-duties.tsv" "$run/pq-phases" "$PQ_DEALER" <<'PY'
import sys
rows = [line.split("\t") for line in open(sys.argv[1]).read().splitlines()]
phases = [line.split() for line in open(sys.argv[2]).read().splitlines()]
dealer = sys.argv[3]
print("phase            seconds  via       n  failed      p50      p95      max  (milliseconds)")
for at, (_, start, name) in enumerate(phases):
    lasted = int(phases[at + 1][1]) - int(start) if at + 1 < len(phases) else 0
    for label, pick in (("dealer", lambda via: via == dealer), ("other", lambda via: via != dealer)):
        mine = [row for row in rows if row[1] == name and pick(row[2])]
        times = sorted(int(row[3]) for row in mine)
        if not times:
            continue
        failed = sum(row[4] != "200" for row in mine)
        at_q = lambda q: times[min(len(times) - 1, len(times) * q // 100)]
        print(f"{name:<15} {lasted:>8}  {label:<6} {len(times):>4} {failed:>7} {at_q(50):>8} {at_q(95):>8} {times[-1]:>8}")
PY
}

# pq_ceremony: the ceremony from its approved start until every node installed the key, with a BLS
# duty an epoch signed and timed all the while, in turn through the dealer and through node 0.
pq_ceremony() {
	local i deadline state
	pq_phase before
	for i in 1 2 3 4 5; do
		pq_duty "$PQ_DEALER"
		pq_duty 0
	done
	check "the leanXMSS ceremony's start drafted, signed by two approvers and submitted" pq_start
	pq_phase keys
	deadline=$((SECONDS + PQ_DEADLINE))
	while [ $SECONDS -lt $deadline ]; do
		pq_duty "$PQ_DEALER"
		pq_duty 0
		state="$(pq_status 0 | "$PY" -c '
import json, sys
s = json.load(sys.stdin)
print("done" if s["installed"] or s["failed"] else "keyholders" if s["manifest_digest"] else "dealer" if all(s["recipients"]) else "keys")' 2>/dev/null || echo "$PQ_PHASE")"
		[ "$state" = "$PQ_PHASE" ] || pq_phase "$state"
		[ "$state" != done ] || break
	done
	pq_status 0 >"$run/pq-status.json"
	for ((i = 0; i < NODES; i++)); do
		check "node $i: the leanXMSS key is installed, the same on every node" pq_installed "$i"
		[ "$i" = "$PQ_DEALER" ] ||
			check "node $i: the dealer's attestation verified (console)" pq_attested "$i"
	done
	check "a duty signed after the ceremony" duty 1 0 1 2 3
	check "anchor: every node read and wrote it without degrading (consoles)" anchor_answered
}

pq() {
	local image="$1" i
	[ -z "${2:-}" ] || ADMIN="$2"
	admitted "$image" || die "$image is not admitted: run \`gcp.sh admit $image\` first"
	[ -x "$ADMIN" ] || die "no $ADMIN"
	run="/it/gcp/runs/pq-$(date -u +%Y%m%dT%H%M%SZ)"
	mkdir -p "$run/operator" "$run/statements" "$run/approvers" "$run/admin" "$run/node-files"
	: >"$run/summary"
	failed=0
	hold "$CLUSTER_BUSY"
	trap cluster_teardown EXIT
	# A leanXMSS key needs the anchor (docs/anchor.md): the test bucket, made if missing.
	[ -s "$ANCHOR_FILE" ] || anchor_up
	ANCHOR="$(cat "$ANCHOR_FILE")/${run##*/}"
	log "run $run: image $image, a leanXMSS key of 2^$PQ_LOG_LEAVES leaves, dealer node $PQ_DEALER, anchor $ANCHOR"

	operator_certificates
	approver_set
	printf '%s\n' "${CHAIN_ARGS[@]}" >"$run/chain-args"
	# Every node checks a dealer against the admitted images' policy. Not each node's
	# configuration (RTMR3): the policy is a file of that configuration.
	cp "$ADMITTED_POLICY" "$run/node-files/pq-dealer-policy"
	for ((i = 0; i < NODES; i++)); do
		echo "--pq-dealer-policy=$CONFIG_DIR/pq-dealer-policy" >"$run/node-$i-args"
	done

	boot_vaults "$image"
	boot_sealed "$run/chain-args" "$run/approvers/approvers.json"
	run_policy "$ADMITTED_POLICY"
	check "mpc-admin attest: every node verifies" attest_all "$run/policy.json"
	validator_ceremony
	check "a duty signed through node 1 over mTLS" duty 1 0 1 2 3

	pq_ceremony
	for ((i = 0; i < NODES; i++)); do serial "$(instance "$i")" >/dev/null; done
	pq_report | tee "$run/pq-report.txt" >&2

	cluster_teardown
	trap - EXIT
	[ "$failed" -eq 0 ] || die "some checks failed: $run/summary"
	log "all checks passed: $run/summary"
}
