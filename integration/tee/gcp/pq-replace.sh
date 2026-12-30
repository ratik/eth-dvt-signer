# shellcheck shell=bash
# `gcp.sh pq-replace IMAGE [MPC-ADMIN]`: research (cargo feature `pq`). A lost keyholder of a
# leanXMSS key is replaced on sealed nodes on GCP Confidential VMs (Intel TDX): the scenario of
# lib/pq_replace.sh on five VMs, four voters and a follower, with Google's real attestation of
# the dealer and of the new keyholder checked by the nodes (`--pq-dealer-policy`, Google's key set
# fetched by the node), and the anchor in the test bucket, where a helper binds the new
# keyholder to the share. The key's VRF tree has 2^PQ_VRF_DEPTH slots (default 10: a trial; the
# validator's whole tree, 32, takes hours on four cores and needs a PQ_DEADLINE to match).
# With PQ_VOTERS=7: nine VMs, a 5-of-7 key and two keyholders replaced; the test project's
# quota of a region (8 addresses) does not hold nine, so NODE_ZONES puts some in another, and
# its quota of CPUs in all regions must hold 36.
# Sourced by gcp.sh after cluster.sh. Everything it creates is deleted on any exit.
#
# Needs: IMAGE admitted, its signer built with `pq`; MPC-ADMIN (default /it/gcp/bin/mpc-admin)
# built with `pq` too, of a version that drafts `pq-replace`; every node's key (`gcp.sh setup`).

# shellcheck source=../lib/pq_replace.sh
source "$here/../lib/pq_replace.sh"
PQ_PY="$PY"

pq_url() { echo "https://$(ip "$1"):8443"; }
# A stopped VM's console starts again with its next boot: the lines of the current one.
pq_console() { serial "$(instance "$1")" | tr -d '\r' | grep -acF -- "$2" || true; }
pq_down() { gcloud compute instances stop "$(instance "$1")" --zone="$(zone_of "$(instance "$1")")" --format=none; }
pq_up() {
	local name
	name="$(instance "$1")"
	rm -f "$run/$name.from"
	gcloud compute instances start "$name" --zone="$(zone_of "$name")" --format=none
	ready "$1" 900
}
# The approval is a file of the node's configuration: new metadata, and the VM boots with it. A
# step that fails fails the approval (`check` runs it with errexit off): a VM that boots with
# its old metadata answers too.
pq_approve() {
	local name
	name="$(instance "$1")"
	printf '%s\n' "$2" >>"$run/config-$1-sealed/approved-reshares"
	vm_config "$name" "$run/config-$1-sealed" && restart_vm "$name" && ready "$1" 900
}

pq_replace() {
	local image="$1" i
	[ -z "${2:-}" ] || ADMIN="$2"
	PQ_ADMIN="$ADMIN"
	NODES=${#PQ_NODES[@]}
	VOTERS=$PQ_VOTERS
	admitted "$image" || die "$image is not admitted: run \`gcp.sh admit $image\` first"
	[ -x "$ADMIN" ] || die "no $ADMIN"
	for i in "${PQ_NEW[@]}"; do
		gcloud kms keys describe "node-$i" --keyring="$KEYRING" --location="$KEYS_LOCATION" \
			>/dev/null 2>&1 || die "no key node-$i for the follower: run \`gcp.sh setup\` first"
	done
	run="/it/gcp/runs/pq-replace-$(date -u +%Y%m%dT%H%M%SZ)"
	mkdir -p "$run/operator" "$run/statements" "$run/approvers" "$run/admin" "$run/node-files"
	: >"$run/summary"
	failed=0
	hold "$CLUSTER_BUSY"
	trap cluster_teardown EXIT
	# A leanXMSS key needs the anchor (docs/anchor.md): the test bucket, made if missing.
	[ -s "$ANCHOR_FILE" ] || anchor_up
	ANCHOR="$(cat "$ANCHOR_FILE")/${run##*/}"
	log "run $run: image $image, $VOTERS voters and ${#PQ_NEW[@]} following, a leanXMSS key of 2^$PQ_LOG_LEAVES leaves and 2^$PQ_VRF_DEPTH slots, anchor $ANCHOR"

	operator_certificates
	approver_set
	printf '%s\n' "${CHAIN_ARGS[@]}" >"$run/chain-args"
	# Every node checks a dealer and a new keyholder against the admitted images' policy (not
	# each node's configuration: the policy is a file of it), and has its operator's approval
	# file, which approves nothing yet.
	cp "$ADMITTED_POLICY" "$run/node-files/pq-dealer-policy"
	echo "# <validator key> <the key's holders after a replacement>" >"$run/node-files/approved-reshares"
	for ((i = 0; i < NODES; i++)); do
		printf '%s\n' "--pq-dealer-policy=$CONFIG_DIR/pq-dealer-policy" \
			"--approved-reshares=$CONFIG_DIR/approved-reshares" >"$run/node-$i-args"
	done

	boot_vaults "$image"
	boot_sealed "$run/chain-args" "$run/approvers/approvers.json"
	run_policy "$ADMITTED_POLICY"
	check "mpc-admin attest: every node verifies" attest_all "$run/policy.json"

	pq_scenario
	check "anchor: every node read and wrote it without degrading (consoles)" anchor_answered
	for ((i = 0; i < NODES; i++)); do serial "$(instance "$i")" >/dev/null; done

	cluster_teardown
	trap - EXIT
	[ "$failed" -eq 0 ] || die "some checks failed: $run/summary"
	log "all checks passed: $run/summary"
}
