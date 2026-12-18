# shellcheck shell=bash
# Research (cargo feature `pq`): the leanXMSS load of `gcp.sh pq-load` on the SEV-SNP guests of
# cluster.sh. Sourced by cluster.sh when SNP_PQ_LOAD is set; then boot 2 gives every guest the
# anchor and a dealer policy, and after `mpc-admin attest` the run is this load, not the BLS
# checks. HOSTBIN's mpc-admin must be built with `pq`.
#
#   SNP_PQ_LOAD          validators (e.g. 150), at least the largest level
#   SNP_PQ_LEVELS        attestations per burst (default 25,50,100,150)
#   SNP_PQ_REPEATS       bursts per level, one an epoch (default 3)
#   SNP_ANCHOR           the anchor's bucket and prefix, gs://... (required: a leanXMSS key needs it)
#   SNP_ANCHOR_KEY       a service account key that writes it, JSON (required)
#
# Writes RUN/load.tsv (lib/pq_load.py) and RUN/load-report.txt.

SNP_PQ_LEVELS="${SNP_PQ_LEVELS:-25,50,100,150}"
SNP_PQ_REPEATS="${SNP_PQ_REPEATS:-3}"
: "${SNP_ANCHOR:?the anchor (gs://...): a leanXMSS key needs one}"
[ -s "${SNP_ANCHOR_KEY:?a key that writes the anchor}" ] || die "no $SNP_ANCHOR_KEY"

# pq_sealed DIR: into guest's configuration DIR, the anchor's key and the dealer policy (the
# build's measurement and every guest's chip: a dealer's policy cannot pin its configuration,
# the policy being a file of it); prints the arguments that name them.
pq_sealed() {
	python3 - "$run" "$measurement" "$cluster" >"$1/pq-dealer-policy" <<'PY'
import json, sys
run, measurement, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
print(json.dumps({"platform": "sev-snp", "products": ["Milan", "Genoa", "Turin"], "measurements": [measurement],
                  "min_tcb": {"boot_loader": 0, "tee": 0, "snp": 0, "microcode": 0},
                  "chip_ids": {str(i): [open(f"{run}/vm{i}/chip").read().strip()] for i in range(n)}}))
PY
	install -m 600 "$SNP_ANCHOR_KEY" "$1/anchor-key"
	echo "--anchor=$SNP_ANCHOR/${run##*/}" "--anchor-service-account=$CONFIG/anchor-key" \
		"--pq-dealer-policy=$CONFIG/pq-dealer-policy"
}

# approved KIND REQUEST: a command drafted, signed by two approvers and submitted.
approved() {
	local nca="$run/admin/node-cas.pem" i
	{
		admin --tls-node-ca "$nca" draft "$1" --output "$run/admin/$1.json" --request "$2" &&
			for i in 0 1; do
				"$hostbin/mpc-admin" sign --command "$run/admin/$1.json" --key "$run/approvers/$i.key" \
					--output "$run/admin/$1-$i.json" --yes || return 1
			done &&
			admin --tls-node-ca "$nca" submit --command "$run/admin/$1-0.json" --command "$run/admin/$1-1.json"
	} >>"$run/admin/$1.txt" 2>&1
}

# load_keys: SNP_PQ_LOAD ceremonies (2^5 leaves, a VRF tree of depth 10: the signing cost depends
# on neither), the dealers in turn, each started once the one before is (an approval's nonce
# comes from the committed state); then every node installs every key. Keys in RUN/load-keys.
load_keys() {
	local k request deadline id
	for ((k = 0; k < SNP_PQ_LOAD; k++)); do
		request="$(python3 - "$run" "$cluster" "approved.load-$k" $((k % cluster)) <<'PY'
import json, sys
run, n, ceremony, dealer = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
keys = [json.load(open(f"{run}/statements/{i}.json"))["keys"]["identity"] for i in range(n)]
print(json.dumps({"ceremony_id": ceremony, "participants": keys, "dealer": keys[dealer], "log_leaves": 5,
                  "vrf_depth": 10, "withdrawal_credentials": "0x01" + "00" * 11 + "11" * 20}))
PY
		)"
		approved pq-start "$request" || return 1
		deadline=$((SECONDS + 120))
		until [ "$(api_status 0 GET "/pq/status/approved.load-$k")" = 200 ]; do
			[ $SECONDS -lt $deadline ] || return 1
			sleep 1
		done
	done
	: >"$run/load-keys"
	for ((k = 0; k < SNP_PQ_LOAD; k++)); do
		id="approved.load-$k"
		deadline=$((SECONDS + 600))
		until api_body 0 GET "/pq/status/$id" | python3 -c 'import json, sys; sys.exit(0 if json.load(sys.stdin)["installed"] else 1)' 2>/dev/null; do
			[ $SECONDS -lt $deadline ] || return 1
			sleep 2
		done
		echo "0x0000000000000000$(api_body 0 GET "/pq/status/$id" | jget public_key | sed 's/^0x//')" >>"$run/load-keys"
	done
	[ "$(sort -u "$run/load-keys" | wc -l)" -eq "$SNP_PQ_LOAD" ]
}

# load_active INDEX: how many of the validators node INDEX has active.
load_active() {
	api_body "$1" GET /validators | python3 -c '
import json, sys
keys = set(open(sys.argv[1]).read().split())
print(sum(v.get("public_key") in keys and v.get("status") == "active" for v in json.load(sys.stdin)))' "$run/load-keys" 2>/dev/null || echo 0
}

# load_activate: the validators activated in batches of 50; then active on every node.
load_activate() {
	local at=0 i deadline
	while [ $at -lt "$SNP_PQ_LOAD" ]; do
		approved activate-batch "$(tail -n "+$((at + 1))" "$run/load-keys" | head -n 50 | python3 -c '
import json, sys
print(json.dumps({"genesis_validators_root": sys.argv[1], "validators": [{"public_key": k} for k in sys.stdin.read().split()]}))' "$CHAIN")" || return 1
		at=$((at + 50))
		deadline=$((SECONDS + 120))
		until [ "$(load_active 0)" -ge "$((at < SNP_PQ_LOAD ? at : SNP_PQ_LOAD))" ]; do
			[ $SECONDS -lt $deadline ] || return 1
			sleep 2
		done
	done
	for ((i = 0; i < cluster; i++)); do
		deadline=$((SECONDS + 180))
		until [ "$(load_active "$i")" -eq "$SNP_PQ_LOAD" ]; do
			[ $SECONDS -lt $deadline ] || return 1
			sleep 2
		done
	done
}

# load_signed LEVEL: every attestation of the level's bursts was signed.
load_signed() {
	awk -F'\t' -v level="$1" '$1 == level { n++; if ($6 == 200) ok++ } END { exit !(n > 0 && n == ok) }' "$run/load.tsv"
}

# no_anchor_trouble: no guest's console says the anchor did not answer.
no_anchor_trouble() {
	local i
	for ((i = 0; i < cluster; i++)); do
		! serial_boot "$i" | grep -aE 'anchor unreachable at start|anchor: record not written' || return 1
	done
}

pq_load() {
	local started i nodes=()
	started=$SECONDS
	check "$SNP_PQ_LOAD leanXMSS keys made, every node installs each" load_keys
	echo "keys: $SNP_PQ_LOAD in $((SECONDS - started)) s" | tee "$run/load-keys-time" >&2
	started=$SECONDS
	check "$SNP_PQ_LOAD validators activated (batches), active on every node" load_activate
	echo "activation: $((SECONDS - started)) s" | tee -a "$run/load-keys-time" >&2
	[ "$failed" -eq 0 ] || return 0
	: >"$run/load.tsv"
	for ((i = 0; i < cluster; i++)); do
		nodes+=("$(host_ip "$i"):$(api_port "$i")=$run/statements/$i.chain.pem")
	done
	python3 "$lib/pq_load.py" bursts "$run" "$CHAIN" "$SNP_PQ_LEVELS" "$SNP_PQ_REPEATS" "${nodes[@]}"
	for level in ${SNP_PQ_LEVELS//,/ }; do
		[ "$level" -gt 100 ] || check "$level at once: every attestation signed" load_signed "$level"
	done
	check "anchor: every node read and wrote it without degrading (consoles)" no_anchor_trouble
	{
		cat "$run/load-keys-time"
		python3 "$lib/pq_load.py" report "$run/load.tsv"
	} | tee "$run/load-report.txt" >&2
}
