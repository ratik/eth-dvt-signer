# shellcheck shell=bash
# `gcp.sh pq-load IMAGE [MPC-ADMIN]`: research (cargo feature `pq`). The capacity of four sealed
# nodes (Intel TDX) for leanXMSS attestations: PQ_LOAD_KEYS validators with small keys (2^5
# leaves, a VRF tree of depth 10: the signing cost does not depend on either), then, at the start
# of an epoch, bursts of attestations at once, each by another validator, through the four nodes
# in turn. Each level of PQ_LOAD_LEVELS runs PQ_LOAD_REPEATS epochs in a row. The nodes have the
# anchor (a leanXMSS key needs it), so each signature also binds its leaf in GCS.
# Sourced by gcp.sh after cluster.sh and pq.sh. The VMs, their disks and addresses are deleted on
# any exit.
#
#   PQ_LOAD_KEYS     validators (default 150), at least the largest level
#   PQ_LOAD_LEVELS   attestations per burst (default 25,50,100,150)
#   PQ_LOAD_REPEATS  bursts per level, one an epoch (default 3)
#
# Writes RUN/summary, RUN/load.tsv (level, burst, request, node, milliseconds, HTTP status) and
# RUN/load-report.txt.

PQ_LOAD_KEYS="${PQ_LOAD_KEYS:-150}"
PQ_LOAD_LEVELS="${PQ_LOAD_LEVELS:-25,50,100,150}"
PQ_LOAD_REPEATS="${PQ_LOAD_REPEATS:-3}"

# load_keys: PQ_LOAD_KEYS ceremonies started one after the other (an approval's nonce comes from
# the committed state, so each waits for the one before), the dealers in turn; then every node
# installs every key. The validators' keys go to RUN/load-keys.
load_keys() {
	local k deadline
	PQ_LOG_LEAVES=5
	PQ_VRF_DEPTH=10
	for ((k = 0; k < PQ_LOAD_KEYS; k++)); do
		PQ_CEREMONY="approved.pq-load-$k"
		PQ_DEALER=$((k % NODES))
		pq_start || return 1
		deadline=$((SECONDS + 120))
		until [ "$(api_status 0 GET "/pq/status/$PQ_CEREMONY")" = 200 ]; do
			[ $SECONDS -lt $deadline ] || return 1
			sleep 1
		done
	done
	: >"$run/load-keys"
	for ((k = 0; k < PQ_LOAD_KEYS; k++)); do
		PQ_CEREMONY="approved.pq-load-$k"
		deadline=$((SECONDS + 600))
		until pq_status 0 | "$PY" -c 'import json, sys; sys.exit(0 if json.load(sys.stdin)["installed"] else 1)' 2>/dev/null; do
			[ $SECONDS -lt $deadline ] || return 1
			sleep 2
		done
		echo "0x0000000000000000$(pq_status 0 | jget public_key | sed 's/^0x//')" >>"$run/load-keys"
	done
	[ "$(sort -u "$run/load-keys" | wc -l)" -eq "$PQ_LOAD_KEYS" ]
}

# load_activate: the validators activated in batches of 50, through `mpc-admin` as an operator
# does it; then active on every node.
load_activate() {
	local nca="$run/admin/node-cas.pem" at=0 batch i deadline
	while [ $at -lt "$PQ_LOAD_KEYS" ]; do
		batch="$(tail -n "+$((at + 1))" "$run/load-keys" | head -n 50 | "$PY" -c '
import json, sys
keys = sys.stdin.read().split()
print(json.dumps({"genesis_validators_root": sys.argv[1], "validators": [{"public_key": k} for k in keys]}))' "$CHAIN")"
		{
			admin --tls-node-ca "$nca" draft activate-batch --output "$run/admin/activate-batch.json" \
				--request "$batch" &&
				for i in 0 1; do
					"$ADMIN" sign --command "$run/admin/activate-batch.json" \
						--key "$run/approvers/$i.key" --output "$run/admin/activate-batch-$i.json" --yes ||
						return 1
				done &&
				admin --tls-node-ca "$nca" submit --command "$run/admin/activate-batch-0.json" \
					--command "$run/admin/activate-batch-1.json"
		} >>"$run/admin/activate-batch.txt" 2>&1 || return 1
		at=$((at + 50))
		# The next batch's nonce comes from the committed state.
		deadline=$((SECONDS + 120))
		until [ "$(load_active 0)" -ge "$(min "$at" "$PQ_LOAD_KEYS")" ]; do
			[ $SECONDS -lt $deadline ] || return 1
			sleep 2
		done
	done
	for ((i = 0; i < NODES; i++)); do
		deadline=$((SECONDS + 180))
		until [ "$(load_active "$i")" -eq "$PQ_LOAD_KEYS" ]; do
			[ $SECONDS -lt $deadline ] || return 1
			sleep 2
		done
	done
}
min() { if [ "$1" -lt "$2" ]; then echo "$1"; else echo "$2"; fi; }
# load_active INDEX: how many of the validators node INDEX has active.
load_active() {
	api_body "$1" GET /validators | "$PY" -c '
import json, sys
keys = set(open(sys.argv[1]).read().split())
print(sum(v.get("public_key") in keys and v.get("status") == "active" for v in json.load(sys.stdin)))' "$run/load-keys" 2>/dev/null || echo 0
}

# load_bursts: for each level, PQ_LOAD_REPEATS epochs: at the start of the epoch, that many
# attestations of it at once, by the first validators, request I through node I mod 4. One TLS
# connection per request, opened in the 5 s before the burst. Lines of RUN/load.tsv.
load_bursts() {
	local i addresses=()
	for ((i = 0; i < NODES; i++)); do addresses+=("$(ip "$i")"); done
	"$PY" - "$run" "$CHAIN" "$PQ_LOAD_LEVELS" "$PQ_LOAD_REPEATS" "${addresses[@]}" <<'PY'
import http.client, json, ssl, sys, threading, time
run, chain, levels, repeats, addresses = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5:]
keys = open(f"{run}/load-keys").read().split()
contexts = []
for i in range(len(addresses)):
    context = ssl.create_default_context(cafile=f"{run}/statements/{i}.chain.pem")
    context.load_cert_chain(f"{run}/operator/client.pem", f"{run}/operator/client-key.pem")
    # The node's certificate has no Authority Key Identifier: strict X.509 (Python 3.13) refuses it, curl does not.
    context.verify_flags &= ~ssl.VERIFY_X509_STRICT
    contexts.append(context)

def body(target):
    root = "0x%02x%s" % (target % 256, "0" * 62)
    return json.dumps({"type": "ATTESTATION",
        "fork_info": {"fork": {"previous_version": "0x05000000", "current_version": "0x06000000", "epoch": "411392"},
                      "genesis_validators_root": chain},
        "attestation": {"slot": str(target * 32), "index": "0", "beacon_block_root": root,
                        "source": {"epoch": str(target - 1), "root": "0x" + "0" * 64},
                        "target": {"epoch": str(target), "root": root}}})

out = open(f"{run}/load.tsv", "a")
last = int(time.time()) // 32
for level in map(int, levels.split(",")):
    for burst in range(repeats):
        # The next epoch's start, at least 5 s away; the connections in those 5 s, at once.
        start = (max(last, int(time.time() + 5) // 32) + 1) * 32
        time.sleep(max(0, start - 5 - time.time()))
        connections = [None] * level
        def connect(i):
            node = i % len(addresses)
            connection = http.client.HTTPSConnection(addresses[node], 8443, context=contexts[node], timeout=30)
            try:
                connection.connect()
            except Exception as error:
                print(f"connection {i} to node {node}: {error}", file=sys.stderr)
            connections[i] = (node, connection)
        openers = [threading.Thread(target=connect, args=(i,)) for i in range(level)]
        for opener in openers:
            opener.start()
        for opener in openers:
            opener.join()
        while time.time() < start:
            time.sleep(0.01)
        target = last = int(time.time()) // 32
        request = body(target)
        results = [None] * level
        def sign(i):
            node, connection = connections[i]
            sent = time.monotonic()
            try:
                connection.request("POST", f"/api/v1/eth2/sign/{keys[i]}", request,
                                   {"Content-Type": "application/json", "Accept": "application/json"})
                status = connection.getresponse()
                status.read()
                code = status.status
            except Exception as error:
                print(f"request {i} through node {node}: {error}", file=sys.stderr)
                code = 0
            results[i] = (node, (time.monotonic() - sent) * 1000, code)
        threads = [threading.Thread(target=sign, args=(i,)) for i in range(level)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        for i, (node, ms, code) in enumerate(results):
            out.write(f"{level}\t{burst}\t{i}\t{node}\t{ms:.0f}\t{code}\n")
        out.flush()
        signed = sum(code == 200 for _, _, code in results)
        print(f"{time.strftime('%H:%M:%S')} {level} at once (epoch {target}): {signed} signed, slowest {max(ms for _, ms, _ in results):.0f} ms", file=sys.stderr)
        for _, connection in connections:
            connection.close()
PY
}

# load_signed LEVEL: every attestation of the level's bursts was signed.
load_signed() {
	awk -F'\t' -v level="$1" '$1 == level { n++; if ($6 == 200) ok++ } END { exit !(n > 0 && n == ok) }' "$run/load.tsv"
}

# load_bound: the anchor binds a leaf for every attestation signed.
load_bound() {
	local signed bound
	signed="$(awk -F'\t' '$6 == 200' "$run/load.tsv" | wc -l)"
	bound="$(gcloud storage ls "$ANCHOR/*/leaves/*/*" 2>/dev/null | wc -l)"
	echo "anchor: $bound leaves bound, $signed attestations signed" >&2
	[ "$signed" -gt 0 ] && [ "$bound" -ge "$signed" ]
}

load_report() {
	"$PY" - "$run/load.tsv" <<'PY'
import sys
rows = [line.split("\t") for line in open(sys.argv[1]).read().splitlines()]
print("burst  epoch    n  signed  within 4 s      p50      p95      max  (milliseconds)")
for level in sorted({int(row[0]) for row in rows}):
    for burst in sorted({int(row[1]) for row in rows if int(row[0]) == level}):
        mine = [row for row in rows if int(row[0]) == level and int(row[1]) == burst]
        times = sorted(float(row[4]) for row in mine)
        at = lambda q: times[min(len(times) - 1, len(times) * q // 100)]
        signed = sum(row[5] == "200" for row in mine)
        in_time = sum(float(row[4]) <= 4000 and row[5] == "200" for row in mine)
        print(f"{level:>5}  {burst + 1:>5}  {len(mine):>3}  {signed:>6}  {in_time:>10}  {at(50):>7.0f}  {at(95):>7.0f}  {times[-1]:>7.0f}")
PY
}

pq_load() {
	local image="$1" i level started
	[ -z "${2:-}" ] || ADMIN="$2"
	admitted "$image" || die "$image is not admitted: run \`gcp.sh admit $image\` first"
	[ -x "$ADMIN" ] || die "no $ADMIN"
	run="/it/gcp/runs/pq-load-$(date -u +%Y%m%dT%H%M%SZ)"
	mkdir -p "$run/operator" "$run/statements" "$run/approvers" "$run/admin" "$run/node-files"
	: >"$run/summary"
	failed=0
	hold "$CLUSTER_BUSY"
	trap cluster_teardown EXIT
	[ -s "$ANCHOR_FILE" ] || anchor_up
	ANCHOR="$(cat "$ANCHOR_FILE")/${run##*/}"
	log "run $run: image $image, $PQ_LOAD_KEYS leanXMSS validators, bursts of $PQ_LOAD_LEVELS, $PQ_LOAD_REPEATS each; anchor $ANCHOR"

	operator_certificates
	approver_set
	printf '%s\n' "${CHAIN_ARGS[@]}" >"$run/chain-args"
	cp "$ADMITTED_POLICY" "$run/node-files/pq-dealer-policy"
	for ((i = 0; i < NODES; i++)); do
		echo "--pq-dealer-policy=$CONFIG_DIR/pq-dealer-policy" >"$run/node-$i-args"
	done
	boot_vaults "$image"
	boot_sealed "$run/chain-args" "$run/approvers/approvers.json"
	run_policy "$ADMITTED_POLICY"
	check "mpc-admin attest: every node verifies" attest_all "$run/policy.json"
	cat "$run"/statements/*.chain.pem >"$run/admin/node-cas.pem"

	started=$SECONDS
	check "$PQ_LOAD_KEYS leanXMSS keys made, every node installs each" load_keys
	echo "keys: $PQ_LOAD_KEYS in $((SECONDS - started)) s" | tee "$run/load-keys-time" >&2
	started=$SECONDS
	check "$PQ_LOAD_KEYS validators activated (batches), active on every node" load_activate
	echo "activation: $((SECONDS - started)) s" | tee -a "$run/load-keys-time" >&2
	: >"$run/load.tsv"
	load_bursts
	for level in ${PQ_LOAD_LEVELS//,/ }; do
		[ "$level" -gt 100 ] || check "$level at once: every attestation signed" load_signed "$level"
	done
	check "anchor: a leaf bound for every attestation signed" load_bound
	check "anchor: every node read and wrote it without degrading (consoles)" anchor_answered
	for ((i = 0; i < NODES; i++)); do serial "$(instance "$i")" >/dev/null; done
	{
		cat "$run/load-keys-time"
		load_report
	} | tee "$run/load-report.txt" >&2

	cluster_teardown
	trap - EXIT
	[ "$failed" -eq 0 ] || die "some checks failed: $run/summary"
	log "all checks passed: $run/summary"
}
