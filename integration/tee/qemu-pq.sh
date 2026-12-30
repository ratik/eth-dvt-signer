# shellcheck shell=bash
# `qemu.sh pq-replace FAKE RUN`: research (cargo feature `pq`). A lost keyholder of a leanXMSS key
# is replaced on sealed nodes (docs/resharing.md): five VMs of FAKE, built with `pq` too, against
# the fake of Google's services. Nodes 0 to 3 are the committee and hold a 3-of-4 key; node 4 is
# a follower. Every node has the image's policy for a dealer and for a new keyholder, an anchor
# on its data disk, and its operator's approval file, empty at first.
#
# Node 3 is powered down for good. The operators of nodes 0 to 2 approve the key's new holders:
# the approval file is a file of the node's configuration, so each node boots again with a new
# one. The approvers replace node 3 by node 4 with `mpc-admin`. Node 4 attests the attempt, takes
# the share and gives the validator's VRF proofs. Then node 2 is powered down and the key signs:
# with nodes 0, 1 and 4, the only quorum left. No test hook is in the nodes.
# Sourced by qemu.sh.

PQ_CEREMONY=approved.pq-replace
PQ_VOTERS=4
PQ_DEALER=2
PQ_LOST=3
PQ_NEW=4
PQ_HELPERS=(0 1 2)
# The nodes `mpc-admin` asks: the lost one is taken out.
PQ_NODES=(0 1 2 3 4)
# A slot of the key's VRF tree, which has 2^10.
PQ_SLOT=700

pq_status() { api_body "$1" GET "/pq/status/$PQ_CEREMONY"; }
pq_identity() { jget keys identity <"$run/statements/$1.json"; }

pq_admin() {
	local nodes=() i
	for i in "${PQ_NODES[@]}"; do nodes+=("https://127.0.0.1:$(api_port "$i")"); done
	"$HOSTBIN/mpc-admin" --nodes "$(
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
				"$HOSTBIN/mpc-admin" sign --command "$name.json" --key "$run/approvers/$i.key" \
					--output "$name-$i.json" --yes || return 1
			done &&
			pq_admin --tls-node-ca "$nca" submit --command "$name-0.json" --command "$name-1.json"
	} >"$name.txt" 2>&1
}

# pq_config INDEX NAME [LINE]: VM INDEX's configuration NAME of a sealed node, its operator's
# approval file holding LINE.
pq_config() {
	local i="$1" config="$run/vm$1/config-$2" vault=()
	mapfile -t vault <"$run/gcp/node-$i.args"
	mkdir -p "$config"
	cp "$run/peers.json" "$config/peers"
	cp "$run/operator/ca.pem" "$config/client-ca"
	cp "$run/approvers/approvers.json" "$config/approvers"
	cp "$run/gcp/policy.json" "$config/pq-policy"
	cp "$run/gcp/jwks.json" "$config/pq-jwks"
	echo "# <validator key> <the key's holders after a replacement>${3:+$'\n'$3}" >"$config/approved-reshares"
	vm_config "$i" "$2" "--id=$i" "--participants=$PQ_VOTERS" --followers=1 "--peers=$CONFIG/peers" \
		--p2p-listen=0.0.0.0:3000 --https-listen=0.0.0.0:8443 "--client-ca=$CONFIG/client-ca" \
		--no-http "--approvers=$CONFIG/approvers" "--pq-dealer-policy=$CONFIG/pq-policy" \
		"--pq-dealer-jwks=$CONFIG/pq-jwks" "--approved-reshares=$CONFIG/approved-reshares" \
		--anchor=file:///var/lib/mpc/anchor "${CHAIN_ARGS[@]}" "${vault[@]}"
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
	pq_status "$1" | python3 -c "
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
# pq_console INDEX TEXT: VM INDEX's console said TEXT, in any of its boots.
pq_console() { grep -aqF "$2" "$run/vm$1/serial.log"; }
pq_proves() {
	[ "$(api_body "$1" GET "/pq/vrf/$PQ_CEREMONY/$PQ_SLOT" | python3 -c '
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

# pq_reboot INDEX NAME: VM INDEX powers down and boots with its configuration NAME.
pq_reboot() {
	vm_stop "$1"
	echo "$2" >"$run/vm$1/config.current"
	vm_start "$1"
	vm_ready "$1" 300 && rebooted_with "$1" "$2"
}

pq_replace() {
	local fake="$1" i vault=() share before line
	run="$2"
	cluster=$((PQ_VOTERS + 1))
	prepare

	# Boot 1: each VM makes its sealed vault and prints its statement.
	for ((i = 0; i < cluster; i++)); do
		mapfile -t vault <"$run/gcp/node-$i.args"
		vm_disks "$i" "$fake"
		vm_config "$i" identity identity "--id=$i" --tls-san=127.0.0.1 "${vault[@]}"
		vm_start "$i"
	done
	log "boot 1: $cluster VMs make their vaults; consoles in $run/vm*/serial.log"
	for ((i = 0; i < cluster; i++)); do
		wait_serial "$i" 'eth-mpc-identity: ' 300 || die "VM $i printed no statement: $run/vm$i/serial.log"
		for _ in 1 2 3 4 5 6 7 8 9 10; do
			! statement "$i" || break
			sleep 1
		done
		check "VM $i: a sealed vault (gcp-tdx) with evidence" sealed_statement "$i"
	done

	# Boot 2: the sealed cluster, four voters and a follower.
	python3 - "$run" "$cluster" <<'PY'
import json, sys
run, cluster = sys.argv[1], int(sys.argv[2])
nodes = [{"identity": json.load(open(f"{run}/statements/{i}.json"))["keys"]["identity"],
          "address": f"10.0.2.2:{13000 + i}"} for i in range(cluster)]
json.dump({"format": "eth-mpc-signer/peers", "version": 1, "nodes": nodes},
          open(f"{run}/peers.json", "w"), indent=2)
PY
	for ((i = 0; i < cluster; i++)); do vm_stop "$i"; done
	for ((i = 0; i < cluster; i++)); do
		pq_config "$i" sealed
		vm_start "$i"
	done
	log "boot 2: the sealed cluster, $PQ_VOTERS voters and a follower"
	for ((i = 0; i < cluster; i++)); do
		check "VM $i: the sealed node answers /upcheck over mTLS" vm_ready "$i" 300
	done
	check "mpc-admin attest: every node's evidence and served TLS key verify" attest_all

	# The key: a dealer ceremony of the four voters.
	check "the leanXMSS ceremony's start drafted, signed by two approvers and submitted" \
		pq_approved pq-start start "$(python3 - "$run" "$PQ_VOTERS" "$PQ_CEREMONY" "$PQ_DEALER" <<'PY'
import json, sys
run, n, ceremony, dealer = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
keys = [json.load(open(f"{run}/statements/{i}.json"))["keys"]["identity"] for i in range(n)]
print(json.dumps({"ceremony_id": ceremony, "participants": keys, "dealer": keys[dealer], "log_leaves": 5,
                  "vrf_depth": 10, "withdrawal_credentials": "0x01" + "00" * 11 + "11" * 20}))
PY
		)"
	pq_wait 600 pq_is 0 's["installed"]' True || true
	pq_field 0 's["installed"], s["public_key"], s["vrf_root"]' >"$run/pq-installed"
	for ((i = 0; i < cluster; i++)); do
		check "VM $i: the leanXMSS key is installed, the same on every node" pq_wait 120 pq_installed "$i"
	done
	for ((i = 0; i < PQ_VOTERS; i++)); do
		[ "$i" = "$PQ_DEALER" ] ||
			check "VM $i: the dealer's attestation of the manifest verified (console)" \
				pq_console "$i" "the dealer's attestation of the manifest verifies"
	done
	share="$(pq_field 0 "s['holders'].index('$(pq_identity "$PQ_LOST")')")"
	check "the key signs (leaf 1)" eval 'pq_sign 1 && pq_signed 1 "$(pq_root 1)" 1'

	# The keyholder is lost.
	vm_stop "$PQ_LOST"
	PQ_NODES=("${PQ_HELPERS[@]}" "$PQ_NEW")
	log "VM $PQ_LOST is powered down for good: it holds the share $share"

	# Each helper's operator approves the key's holders after the replacement: a new
	# configuration, and the node boots with it. Two voters are down meanwhile, and no block
	# is made until the node is back.
	line="$(python3 - "$run" "$(jget public_key <<<"$(pq_status 0)")" "${PQ_HELPERS[@]}" "$PQ_NEW" <<'PY'
import json, sys
run, key, after = sys.argv[1], sys.argv[2], sys.argv[3:]
keys = [json.load(open(f"{run}/statements/{i}.json"))["keys"]["identity"] for i in after]
print("0x" + "00" * 8 + key.removeprefix("0x"), ",".join(keys))
PY
	)"
	for i in "${PQ_HELPERS[@]}"; do
		pq_config "$i" approved "$line"
		check "VM $i: boots with its operator's approval in its configuration, and unseals" \
			pq_reboot "$i" approved
	done
	before="$(vm_height 0)"
	check "consensus finalizes again with the three voters (above height ${before:-none})" \
		eval 'vm_height_above 0 "${before:-0}" 180 >/dev/null'

	# The replacement, drafted by a node for the approvers.
	check "the replacement drafted by a node, signed by two approvers and submitted" \
		pq_approved pq-replace replace \
		"{\"ceremony_id\": \"$PQ_CEREMONY\", \"old\": \"$(pq_identity "$PQ_LOST")\", \"new\": \"$(pq_identity "$PQ_NEW")\"}"
	for i in "${PQ_NODES[@]}"; do
		check "VM $i: the share $share is the follower's (VM $PQ_NEW)" pq_wait 300 pq_holder "$i" "$share" "$PQ_NEW"
	done
	pq_status 0 >"$run/pq-status.json"
	check "the follower holds the share from the key's next leaf (2), and the attempt is closed" \
		test "$(pq_field 0 "s['since'][$share], s['attempt'], len(s['installed_attempts'])")" = "2 None 1"
	for i in "${PQ_HELPERS[@]}"; do
		check "VM $i: the new keyholder's attestation of the attempt verified (console)" \
			pq_console "$i" "the new keyholder's attestation of the attempt verifies"
		check "VM $i: sealed its part once (console)" \
			test "$(grep -acF "this node's part is sealed" "$run/vm$i/serial.log")" = 1
	done
	check "VM $PQ_NEW: gives a VRF proof of the validator (slot $PQ_SLOT)" pq_proves "$PQ_NEW"

	# A helper is down: the only quorum left has the follower. The root gets its leaf while
	# three voters are up, and is signed after.
	before="$(pq_field 0 's["leaves_remaining"]')"
	check "a signing root approved" pq_sign 2
	check "the root has a leaf on the nodes that will sign" pq_leaves "$((before - 1))" 0 1 "$PQ_NEW"
	vm_stop 2
	check "the key signs with VM 2 down: VMs 0, 1 and $PQ_NEW (leaf 2)" pq_signed 0 "$(pq_root 2)" 2
	vm_start 2
	check "VM 2: back, unseals and answers" vm_ready 2 300

	# The follower boots again: it unseals its share, proves and signs.
	check "VM $PQ_NEW: boots again and unseals" pq_reboot "$PQ_NEW" sealed
	check "VM $PQ_NEW: gives a VRF proof after its reboot" pq_wait 120 pq_proves "$PQ_NEW"
	check "the key signs after the reboot (leaf 3)" eval 'pq_sign 3 && pq_signed 1 "$(pq_root 3)" 3'

	log "powering every VM down"
	for i in "${PQ_NODES[@]}"; do vm_stop "$i"; done
	[ "$failed" -eq 0 ] || die "some checks failed: $run/summary"
	log "all checks passed: $run/summary"
}
