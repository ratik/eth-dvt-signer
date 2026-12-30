# shellcheck shell=bash
# Research (cargo feature `pq`): a lost keyholder of a leanXMSS key is replaced on SEV-SNP
# guests: the scenario of lib/pq_replace.sh on the guests of cluster.sh, four voters and a
# follower, with the chip's attestation of the dealer and of the new keyholder checked by the
# nodes (the VCEK from AMD's KDS). Sourced by cluster.sh when SNP_PQ_REPLACE is set, with five
# guests; then boot 2 gives every guest the anchor, a dealer policy and its operator's approval
# file, and after `mpc-admin attest` the run is this scenario, not the BLS checks. HOSTBIN's
# mpc-admin must be built with `pq`. With PQ_VOTERS=7: nine guests, a 5-of-7 key and two
# keyholders replaced. The guests may be on two hosts (SNP_REMOTE), on two chips then.
#
#   SNP_PQ_REPLACE=1
#   SNP_ANCHOR           the anchor's bucket and prefix, gs://... (required: a leanXMSS key needs it)
#   SNP_ANCHOR_KEY       a service account key that writes it, JSON (required)
#   PQ_VOTERS            4 (default) or 7
#   PQ_LOG_LEAVES        the key's leaves, log2 (default 5; 18 is a real key's 3 years)
#   PQ_VRF_DEPTH         the VRF tree's depth (default 10; 32 is the validator's whole tree)
#   PQ_DEADLINE          seconds the ceremony, and the new keyholder's tree, may take (default 600)

: "${SNP_ANCHOR:?the anchor (gs://...): a leanXMSS key needs one}"
[ -s "${SNP_ANCHOR_KEY:?a key that writes the anchor}" ] || die "no $SNP_ANCHOR_KEY"
# shellcheck source=../lib/pq_replace.sh
source "$lib/pq_replace.sh"
PQ_ADMIN="$hostbin/mpc-admin"
PQ_PY=python3
[ "$cluster" = "${#PQ_NODES[@]}" ] ||
	die "SNP_PQ_REPLACE needs ${#PQ_NODES[@]} guests: $PQ_VOTERS voters and ${#PQ_NEW[@]} following"

# pq_sealed DIR: into guest's configuration DIR, the anchor's key, the dealer policy (the build's
# measurement and every guest's chip: the policy cannot pin a node's configuration, being a file
# of it) and the operator's approval file, which approves nothing yet; prints the arguments that
# name them.
pq_sealed() {
	python3 - "$run" "$measurement" "$cluster" >"$1/pq-dealer-policy" <<'PY'
import json, sys
run, measurement, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
print(json.dumps({"platform": "sev-snp", "products": ["Milan", "Genoa", "Turin"], "measurements": [measurement],
                  "min_tcb": {"boot_loader": 0, "tee": 0, "snp": 0, "microcode": 0},
                  "chip_ids": {str(i): [open(f"{run}/vm{i}/chip").read().strip()] for i in range(n)}}))
PY
	install -m 600 "$SNP_ANCHOR_KEY" "$1/anchor-key"
	echo "# <validator key> <the key's holders after a replacement>" >"$1/approved-reshares"
	echo "--anchor=$SNP_ANCHOR/${run##*/}" "--anchor-service-account=$CONFIG/anchor-key" \
		"--pq-dealer-policy=$CONFIG/pq-dealer-policy" "--approved-reshares=$CONFIG/approved-reshares"
}

pq_url() { echo "https://$(host_ip "$1"):$(api_port "$1")"; }
# The lines of the guest's current boot.
pq_console() { serial_boot "$1" | grep -acF -- "$2" || true; }
# Down is QEMU's exit, asked of its host: `stop` also fails after it quit a guest that would not
# power down, so its own result does not say.
pq_down() {
	stop "$1" || true
	stopped "$1" || {
		log "guest $1 is not down"
		return 1
	}
}
# The guest launched again with its current configuration: the vault opens, and the node reports
# that configuration.
pq_up() {
	local name
	name="$(cat "$run/vm$1/config.current")"
	start "$1"
	ready "$1" 600 &&
		grep_boot "$1" "SEV-SNP: the node reports configuration $(cat "$run/vm$1/config-$name.configuration")"
}
# The approval is a file of the node's configuration: another configuration, the sealed one's
# files and arguments with LINE in the approval file, and the guest is launched with it.
pq_approve() {
	local dir="$run/vm$1" args=()
	pq_down "$1" || return 1
	rm -rf "$dir/config-approved"
	cp -r "$dir/config-sealed" "$dir/config-approved"
	printf '%s\n' "$2" >>"$dir/config-approved/approved-reshares"
	mapfile -t args < <(grep -v '^#' "$dir/config-sealed/args")
	config "$1" approved "${args[@]}"
	pq_up "$1"
}
