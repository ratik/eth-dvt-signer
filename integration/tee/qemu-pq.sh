# shellcheck shell=bash
# `qemu.sh pq-replace FAKE RUN`: research (cargo feature `pq`). A lost keyholder of a leanXMSS key
# is replaced on sealed nodes: the scenario of lib/pq_replace.sh on five VMs of FAKE, built with
# `pq` too, against the fake of Google's services. A node's anchor is a directory of its data
# disk. With PQ_VOTERS=7: nine VMs, a 5-of-7 key and two keyholders replaced. Sourced by qemu.sh.

# shellcheck source=lib/pq_replace.sh
source "$lib/pq_replace.sh"
PQ_ADMIN="$HOSTBIN/mpc-admin"
PQ_PY=python3

pq_url() { echo "https://127.0.0.1:$(api_port "$1")"; }
# The lines of the VM's current boot: a helper boots again for each approval, so what it says of
# an earlier replacement does not count for the next.
pq_console() { serial_boot "$1" | grep -acF -- "$2" || true; }
pq_down() { vm_stop "$1"; }
pq_up() {
	vm_start "$1"
	vm_ready "$1" 300 && rebooted_with "$1" "$(cat "$run/vm$1/config.current")"
}
# An approval after the first makes the configuration `approved` again: its disk is made anew.
pq_approve() {
	vm_stop "$1"
	rm -f "$run/vm$1/config-approved.img"
	pq_config "$1" approved "$2"
	pq_up "$1"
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
	vm_config "$i" "$2" "--id=$i" "--participants=$PQ_VOTERS" "--followers=$((cluster - PQ_VOTERS))" "--peers=$CONFIG/peers" \
		--p2p-listen=0.0.0.0:3000 --https-listen=0.0.0.0:8443 "--client-ca=$CONFIG/client-ca" \
		--no-http "--approvers=$CONFIG/approvers" "--pq-dealer-policy=$CONFIG/pq-policy" \
		"--pq-dealer-jwks=$CONFIG/pq-jwks" "--approved-reshares=$CONFIG/approved-reshares" \
		--anchor=file:///var/lib/mpc/anchor "${CHAIN_ARGS[@]}" "${vault[@]}"
}


pq_replace() {
	local fake="$1" i vault=()
	run="$2"
	cluster=${#PQ_NODES[@]}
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

	# Boot 2: the sealed cluster, the voters and the followers.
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
	log "boot 2: the sealed cluster, $PQ_VOTERS voters and $((cluster - PQ_VOTERS)) following"
	for ((i = 0; i < cluster; i++)); do
		check "VM $i: the sealed node answers /upcheck over mTLS" vm_ready "$i" 300
	done
	check "mpc-admin attest: every node's evidence and served TLS key verify" attest_all

	pq_scenario

	log "powering every VM down"
	for i in "${PQ_NODES[@]}"; do vm_stop "$i"; done
	[ "$failed" -eq 0 ] || die "some checks failed: $run/summary"
	log "all checks passed: $run/summary"
}
