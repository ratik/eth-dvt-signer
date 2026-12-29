# shellcheck shell=bash
# Research (cargo feature `pq`): a lost keyholder of a leanXMSS key is replaced on sealed nodes
# (docs/resharing.md). One scenario for the harness under QEMU (qemu-pq.sh, against the fake of
# Google's services) and for GCP Confidential VMs (gcp/pq-replace.sh): the same steps, no test
# hook in the nodes.
#
# The cluster is up: nodes 0 to 3 are the committee, node 4 is a follower; every node has the
# image's policy for a dealer and for a new keyholder, an anchor, and its operator's approval
# file, which approves nothing yet. `pq_scenario` then: the committee makes a 3-of-4 key by a
# dealer ceremony. Node 3 is powered down for good. The operators of nodes 0 to 2 approve the
# key's new holders: the approval file is a file of the node's configuration, so each node boots
# with a new one. The approvers replace node 3 by node 4 with `mpc-admin`. Node 4 attests the
# attempt, takes the share and gives the validator's VRF proofs. Then node 2 is powered down and
# the key signs: with nodes 0, 1 and 4, the only quorum left.
#
# The harness gives: `run`, `check`, `log`, `jget`, `api_body`, `api_status`; PQ_ADMIN
# (`mpc-admin`, built with `pq`) and PQ_PY (python3); and
#   pq_url INDEX            the node's mTLS API
#   pq_console INDEX TEXT   how many lines of the node's console, since its last boot, have TEXT
#   pq_down INDEX           the VM powered down
#   pq_up INDEX             the VM started again: its node unseals and answers
#   pq_approve INDEX LINE   the node boots with LINE in its approval file, unseals and answers

PQ_CEREMONY=approved.pq-replace
PQ_VOTERS=4
PQ_DEALER="${PQ_DEALER:-2}"
PQ_LOST=3
PQ_NEW=4
PQ_HELPERS=(0 1 2)
# The nodes `mpc-admin` asks: the lost one is taken out.
PQ_NODES=(0 1 2 3 4)
# The key: 2^PQ_LOG_LEAVES leaves, and a VRF tree of 2^PQ_VRF_DEPTH slots (the validator's
# whole tree is 32, and takes hours on four cores). The ceremony may take PQ_DEADLINE seconds.
PQ_LOG_LEAVES="${PQ_LOG_LEAVES:-5}"
PQ_VRF_DEPTH="${PQ_VRF_DEPTH:-10}"
PQ_DEADLINE="${PQ_DEADLINE:-600}"
# A slot of the key's VRF tree.
PQ_SLOT=700

pq_status() { api_body "$1" GET "/pq/status/$PQ_CEREMONY"; }
pq_identity() { jget keys identity <"$run/statements/$1.json"; }

pq_admin() {
	local nodes=() i
	for i in "${PQ_NODES[@]}"; do nodes+=("$(pq_url "$i")"); done
	"$PQ_ADMIN" --nodes "$(
		IFS=,
		echo "${nodes[*]}"
	)" --tls-cert "$run/operator/client.pem" --tls-key "$run/operator/client-key.pem" "$@"
}

# pq_approved KIND NAME REQUEST: the operation KIND drafted, signed by two approvers and submitted;
# its files are RUN/admin/NAME*.
pq_approved() {
	local kind="$1" name="$run/admin/$2" nca="$run/admin/node-cas.pem" i
	{
		pq_admin --tls-node-ca "$nca" draft "$kind" --output "$name.json" --request "$3" &&
			for i in 0 1; do
				"$PQ_ADMIN" sign --command "$name.json" --key "$run/approvers/$i.key" \
					--output "$name-$i.json" --yes || return 1
			done &&
			pq_admin --tls-node-ca "$nca" submit --command "$name-0.json" --command "$name-1.json"
	} >"$name.txt" 2>&1
}

# pq_wait SECONDS COMMAND...: until COMMAND succeeds.
pq_wait() {
	local deadline=$((SECONDS + $1))
	shift
	until "$@"; do
		[ $SECONDS -lt $deadline ] || return 1
		sleep 3
	done
}

# pq_field INDEX EXPRESSION: a Python expression over node INDEX's status `s` of the key, printed.
pq_field() {
	pq_status "$1" | "$PQ_PY" -c "
import json, sys
s = json.load(sys.stdin)
print($2)" 2>/dev/null
}
# pq_is INDEX EXPRESSION VALUE: the expression over node INDEX's status is VALUE.
pq_is() { [ "$(pq_field "$1" "$2")" = "$3" ]; }
pq_installed() { pq_is "$1" 's["installed"], s["public_key"], s["vrf_root"]' "$(cat "$run/pq-installed")"; }
# pq_holder INDEX SHARE NODE: node INDEX's state has node NODE as the holder of the share SHARE.
pq_holder() { pq_is "$1" "s['holders'][$2]" "$(pq_identity "$3")"; }
# pq_leaves LEFT INDEX...: each of the nodes has LEFT leaves of the key left.
pq_leaves() {
	local left="$1" i
	shift
	for i in "$@"; do pq_wait 120 pq_is "$i" 's["leaves_remaining"]' "$left" || return 1; done
}
pq_height() { api_body "$1" GET /status | jget height; }
# pq_above INDEX HEIGHT: the node has applied a block above HEIGHT.
pq_above() { [ "$(pq_height "$1")" -gt "$2" ] 2>/dev/null; }
pq_proves() {
	[ "$(api_body "$1" GET "/pq/vrf/$PQ_CEREMONY/$PQ_SLOT" | "$PQ_PY" -c '
import json, sys
print(len(json.load(sys.stdin)["proof"]))' 2>/dev/null)" = 33 ]
}

# pq_signed VIA ROOT LEAF: node VIA gives the key's signature of ROOT, a leanXMSS signature (2,264
# bytes) at the leaf LEAF.
pq_signed() {
	local file="$run/admin/signature-$3.json"
	pq_wait 180 pq_answers "$1" "/pq/signature/$PQ_CEREMONY/$2" || return 1
	api_body "$1" GET "/pq/signature/$PQ_CEREMONY/$2" >"$file"
	[[ "$(jget signature <"$file")" =~ ^0x[0-9a-f]{4528}$ ]] && [ "$(jget leaf <"$file")" = "$3" ]
}
pq_answers() { [ "$(api_status "$1" GET "$2")" = 200 ]; }
pq_root() { printf '0x%064d' "$1"; }
pq_sign() { pq_approved pq-sign "sign-$1" "{\"ceremony_id\": \"$PQ_CEREMONY\", \"signing_root\": \"$(pq_root "$1")\"}"; }


pq_scenario() {
	local i share before line
	# The key: a dealer ceremony of the four voters.
	check "the leanXMSS ceremony's start drafted, signed by two approvers and submitted" \
		pq_approved pq-start start "$("$PQ_PY" - "$run" "$PQ_VOTERS" "$PQ_CEREMONY" "$PQ_DEALER" "$PQ_LOG_LEAVES" "$PQ_VRF_DEPTH" <<'PY'
import json, sys
run, n, ceremony, dealer, leaves, depth = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4]), int(sys.argv[5]), int(sys.argv[6])
keys = [json.load(open(f"{run}/statements/{i}.json"))["keys"]["identity"] for i in range(n)]
print(json.dumps({"ceremony_id": ceremony, "participants": keys, "dealer": keys[dealer], "log_leaves": leaves,
                  "vrf_depth": depth, "withdrawal_credentials": "0x01" + "00" * 11 + "11" * 20}))
PY
		)"
	pq_wait "$PQ_DEADLINE" pq_is 0 's["installed"]' True || true
	pq_field 0 's["installed"], s["public_key"], s["vrf_root"]' >"$run/pq-installed"
	for i in "${PQ_NODES[@]}"; do
		check "node $i: the leanXMSS key is installed, the same on every node" pq_wait 120 pq_installed "$i"
	done
	for ((i = 0; i < PQ_VOTERS; i++)); do
		[ "$i" = "$PQ_DEALER" ] ||
			check "node $i: the dealer's attestation of the manifest verified (console)" \
				test "$(pq_console "$i" "the dealer's attestation of the manifest verifies")" -ge 1
	done
	share="$(pq_field 0 "s['holders'].index('$(pq_identity "$PQ_LOST")')")"
	check "the key signs (leaf 1)" eval 'pq_sign 1 && pq_signed 1 "$(pq_root 1)" 1'

	# The keyholder is lost.
	pq_down "$PQ_LOST"
	PQ_NODES=("${PQ_HELPERS[@]}" "$PQ_NEW")
	log "node $PQ_LOST is powered down for good: it holds the share $share"

	# Each helper's operator approves the key's holders after the replacement: a new
	# configuration, and the node boots with it. Two voters are down meanwhile, and no block
	# is made until the node is back.
	line="$("$PQ_PY" - "$run" "$(jget public_key <<<"$(pq_status 0)")" "${PQ_HELPERS[@]}" "$PQ_NEW" <<'PY'
import json, sys
run, key, after = sys.argv[1], sys.argv[2], sys.argv[3:]
keys = [json.load(open(f"{run}/statements/{i}.json"))["keys"]["identity"] for i in after]
print("0x" + "00" * 8 + key.removeprefix("0x"), ",".join(keys))
PY
	)"
	for i in "${PQ_HELPERS[@]}"; do
		check "node $i: boots with its operator's approval in its configuration, and unseals" \
			pq_approve "$i" "$line"
	done
	before="$(pq_height 0)"
	check "consensus finalizes again with the three voters (above height ${before:-none})" \
		pq_wait 180 pq_above 0 "${before:-0}"

	# The replacement, drafted by a node for the approvers.
	check "the replacement drafted by a node, signed by two approvers and submitted" \
		pq_approved pq-replace replace \
		"{\"ceremony_id\": \"$PQ_CEREMONY\", \"old\": \"$(pq_identity "$PQ_LOST")\", \"new\": \"$(pq_identity "$PQ_NEW")\"}"
	# The new keyholder builds the key's VRF tree before it holds the share.
	pq_wait "$PQ_DEADLINE" pq_holder 0 "$share" "$PQ_NEW" || true
	for i in "${PQ_NODES[@]}"; do
		check "node $i: the share $share is the follower's (node $PQ_NEW)" pq_wait 120 pq_holder "$i" "$share" "$PQ_NEW"
	done
	pq_status 0 >"$run/pq-status.json"
	check "the follower holds the share from the key's next leaf (2), and the attempt is closed" \
		test "$(pq_field 0 "s['since'][$share], s['attempt'], len(s['installed_attempts'])")" = "2 None 1"
	for i in "${PQ_HELPERS[@]}"; do
		check "node $i: the new keyholder's attestation of the attempt verified (console)" \
			test "$(pq_console "$i" "the new keyholder's attestation of the attempt verifies")" -ge 1
		check "node $i: sealed its part once (console)" \
			test "$(pq_console "$i" "this node's part is sealed")" = 1
	done
	check "node $PQ_NEW: gives a VRF proof of the validator (slot $PQ_SLOT)" pq_proves "$PQ_NEW"

	# A helper is down: the only quorum left has the follower. The root gets its leaf while
	# three voters are up, and is signed after.
	before="$(pq_field 0 's["leaves_remaining"]')"
	check "a signing root approved" pq_sign 2
	check "the root has a leaf on the nodes that will sign" pq_leaves "$((before - 1))" 0 1 "$PQ_NEW"
	pq_down 2
	check "the key signs with node 2 down: nodes 0, 1 and $PQ_NEW (leaf 2)" pq_signed 0 "$(pq_root 2)" 2
	check "node 2: back, unseals and answers" pq_up 2

	# The follower boots again: it unseals its share, proves and signs.
	pq_down "$PQ_NEW"
	check "node $PQ_NEW: boots again and unseals" pq_up "$PQ_NEW"
	check "node $PQ_NEW: gives a VRF proof after its reboot" pq_wait 120 pq_proves "$PQ_NEW"
	check "the key signs after the reboot (leaf 3)" eval 'pq_sign 3 && pq_signed 1 "$(pq_root 3)" 3'
}
