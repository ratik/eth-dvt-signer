# shellcheck shell=bash
# Research (cargo feature `pq`): a lost keyholder of a leanXMSS key is replaced on sealed nodes
# (docs/resharing.md). One scenario for the harness under QEMU (qemu-pq.sh, against the fake of
# Google's services), for GCP Confidential VMs (gcp/pq-replace.sh) and for SEV-SNP guests
# (snp/pq-replace.sh): the same steps, no test hook in the nodes.
#
# The cluster is up: the first PQ_VOTERS nodes are the committee, the nodes after them follow,
# one for each keyholder that will be lost; every node has the image's policy for a dealer and
# for a new keyholder, an anchor, and its operator's approval file, which approves nothing yet.
#
# PQ_VOTERS=4 (default): nodes 0 to 3 make a 3-of-4 key by a dealer ceremony. Node 3 is powered
# down for good. The operators of nodes 0 to 2 approve the key's new holders: the approval file
# is a file of the node's configuration, so each node boots with a new one. The approvers
# replace node 3 by node 4 with `mpc-admin`. Node 4 attests the attempt, takes the share and
# gives the validator's VRF proofs. Then node 2 is powered down and the key signs: with nodes 0,
# 1 and 4, the only quorum left.
#
# PQ_VOTERS=7: nodes 0 to 6 make a 5-of-7 key. Nodes 5 and 6 are powered down for good, and
# replaced one after the other. Node 7 takes node 5's share from nodes 0 to 4, which the request
# names: node 6 is a holder still, and the attempt would wait for it. Nodes 7 and 6 then have no
# mask keys for their pair. Node 8 takes node 6's share from nodes 0 to 4 and node 7, and the
# pair of the two new nodes gets its mask keys. Then nodes 3 and 4 are powered down and the key
# signs: with nodes 0, 1, 2, 7 and 8.
#
# The harness gives: `run`, `check`, `log`, `jget`, `api_body`, `api_status`; PQ_ADMIN
# (`mpc-admin`, built with `pq`) and PQ_PY (python3); and
#   pq_url INDEX            the node's mTLS API
#   pq_console INDEX TEXT   how many lines of the node's console have TEXT: of its last boot, or
#                           of every boot
#   pq_down INDEX           the VM powered down
#   pq_up INDEX             the VM started again: its node unseals and answers
#   pq_approve INDEX LINE   the node boots with LINE in its approval file, unseals and answers

PQ_CEREMONY=approved.pq-replace
PQ_VOTERS="${PQ_VOTERS:-4}"
PQ_DEALER="${PQ_DEALER:-2}"
# The keyholders lost, the followers that take their shares in that order, the helpers of the
# first replacement, and the helpers powered down at the end: the only quorum left then has
# every new keyholder.
case "$PQ_VOTERS" in
4) PQ_LOST=(3) PQ_NEW=(4) PQ_HELPERS=(0 1 2) PQ_DOWN=(2) ;;
7) PQ_LOST=(5 6) PQ_NEW=(7 8) PQ_HELPERS=(0 1 2 3 4) PQ_DOWN=(3 4) ;;
*)
	echo "PQ_VOTERS: 4 or 7, not $PQ_VOTERS" >&2
	exit 1
	;;
esac
# The nodes `mpc-admin` asks: the lost ones are taken out.
PQ_NODES=("${PQ_HELPERS[@]}" "${PQ_LOST[@]}" "${PQ_NEW[@]}")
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
# pq_signs LEAF: the approvers give a root its leaf, LEAF, and node 1 gets it signed.
pq_signs() { pq_sign "$1" && pq_signed 1 "$(pq_root "$1")" "$1"; }

# pq_request OLD NEW [HELPER...]: the request that replaces node OLD by node NEW, with the
# helpers named if any is given.
pq_request() {
	"$PQ_PY" - "$run" "$PQ_CEREMONY" "$@" <<'PY'
import json, sys
run, ceremony, old, new, helpers = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5:]
def key(i):
    return json.load(open(f"{run}/statements/{i}.json"))["keys"]["identity"]
request = {"ceremony_id": ceremony, "old": key(old), "new": key(new)}
if helpers:
    request["helpers"] = [key(i) for i in helpers]
print(json.dumps(request))
PY
}
# pq_pairs SHARE [SHARE...]: the first share's pairs with each of the others, as a status
# prints them.
pq_pairs() {
	"$PQ_PY" -c '
import sys
share, rest = int(sys.argv[1]), [int(x) for x in sys.argv[2:]]
print(sorted([min(share, x), max(share, x)] for x in rest))' "$@"
}

pq_scenario() {
	local i r old new share before line leaf=1 shares=() helpers=() rest=() named=() signers=()
	# The key: a dealer ceremony of the voters.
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
	for i in "${PQ_LOST[@]}"; do
		shares+=("$(pq_field 0 "s['holders'].index('$(pq_identity "$i")')")")
	done
	check "the key signs (leaf 1)" pq_signs 1

	# The keyholders are lost.
	for i in "${PQ_LOST[@]}"; do pq_down "$i"; done
	PQ_NODES=("${PQ_HELPERS[@]}" "${PQ_NEW[@]}")
	log "powered down for good: node(s) ${PQ_LOST[*]}, which hold the share(s) ${shares[*]}"

	for ((r = 0; r < ${#PQ_LOST[@]}; r++)); do
		old="${PQ_LOST[r]}" new="${PQ_NEW[r]}" share="${shares[r]}"
		# The new keyholders so far help; the keyholders still lost stay holders.
		helpers=("${PQ_HELPERS[@]}" "${PQ_NEW[@]:0:r}")
		rest=("${PQ_LOST[@]:r+1}")
		# Each helper's operator approves the key's holders after the replacement: a new
		# configuration, and the node boots with it. One voter more is down meanwhile, and
		# no block is made until the node is back.
		line="$("$PQ_PY" - "$run" "$(jget public_key <<<"$(pq_status 0)")" "${helpers[@]}" "$new" "${rest[@]}" <<'PY'
import json, sys
run, key, after = sys.argv[1], sys.argv[2], sys.argv[3:]
keys = [json.load(open(f"{run}/statements/{i}.json"))["keys"]["identity"] for i in after]
print("0x" + "00" * 8 + key.removeprefix("0x"), ",".join(keys))
PY
		)"
		for i in "${helpers[@]}"; do
			check "node $i: boots with its operator's approval in its configuration, and unseals" \
				pq_approve "$i" "$line"
		done
		before="$(pq_height 0)"
		check "consensus finalizes again with ${#PQ_HELPERS[@]} voters (above height ${before:-none})" \
			pq_wait 180 pq_above 0 "${before:-0}"

		# The replacement, drafted by a node for the approvers. With a holder still lost the
		# helpers are named: the attempt would wait for it.
		named=()
		[ ${#rest[@]} = 0 ] || named=("${helpers[@]}")
		check "the replacement of node $old by node $new drafted by a node, signed by two approvers and submitted" \
			pq_approved pq-replace "replace-$r" "$(pq_request "$old" "$new" "${named[@]}")"
		# The new keyholder builds the key's VRF tree before it holds the share.
		pq_wait "$PQ_DEADLINE" pq_holder 0 "$share" "$new" || true
		for i in "${PQ_NODES[@]}"; do
			check "node $i: the share $share is the follower's (node $new)" pq_wait 120 pq_holder "$i" "$share" "$new"
		done
		pq_status 0 >"$run/pq-status-$r.json"
		check "node $new holds the share from the key's next leaf ($((leaf + 1))), and the attempt is closed" \
			test "$(pq_field 0 "s['since'][$share], s['attempt'], len(s['installed_attempts'])")" = "$((leaf + 1)) None $((r + 1))"
		if [ ${#PQ_LOST[@]} -gt 1 ]; then
			check "the pairs without mask keys: node $new's with each keyholder still lost (${#rest[@]})" \
				test "$(pq_field 0 's["unmasked"]')" = "$(pq_pairs "$share" "${shares[@]:r+1}")"
		fi
		for i in "${helpers[@]}"; do
			check "node $i: the new keyholder's attestation of the attempt verified (console)" \
				test "$(pq_console "$i" "the new keyholder's attestation of the attempt verifies")" -ge 1
			check "node $i: sealed its part of the attempt $r once (console)" \
				test "$(pq_console "$i" "this node's part is sealed to the new keyholder ceremony=$PQ_CEREMONY attempt=$r")" = 1
		done
		check "node $new: gives a VRF proof of the validator (slot $PQ_SLOT)" pq_proves "$new"
		if [ ${#rest[@]} -gt 0 ]; then
			leaf=$((leaf + 1))
			check "the key signs before the next replacement (leaf $leaf)" pq_signs "$leaf"
		fi
	done

	# Helpers are down: the only quorum left has every new keyholder. The root gets its leaf
	# while the voters are up, and is signed after.
	for i in "${PQ_HELPERS[@]}"; do
		[[ " ${PQ_DOWN[*]} " == *" $i "* ]] || signers+=("$i")
	done
	signers+=("${PQ_NEW[@]}")
	leaf=$((leaf + 1))
	before="$(pq_field 0 's["leaves_remaining"]')"
	check "a signing root approved" pq_sign "$leaf"
	check "the root has a leaf on the nodes that will sign" pq_leaves "$((before - 1))" "${signers[@]}"
	for i in "${PQ_DOWN[@]}"; do pq_down "$i"; done
	check "the key signs with node(s) ${PQ_DOWN[*]} down: nodes ${signers[*]} (leaf $leaf)" \
		pq_signed 0 "$(pq_root "$leaf")" "$leaf"
	for i in "${PQ_DOWN[@]}"; do check "node $i: back, unseals and answers" pq_up "$i"; done

	# Each new keyholder boots again: it unseals its share and proves; then the key signs.
	for i in "${PQ_NEW[@]}"; do
		pq_down "$i"
		check "node $i: boots again and unseals" pq_up "$i"
		check "node $i: gives a VRF proof after its reboot" pq_wait 120 pq_proves "$i"
	done
	leaf=$((leaf + 1))
	check "the key signs after the reboot (leaf $leaf)" pq_signs "$leaf"
}
