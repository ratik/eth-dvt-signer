# shellcheck shell=bash
# `gcp.sh mixed IMAGE MEASUREMENTS [MPC-ADMIN]`: research (cargo feature `pq`). One sealed cluster
# on two platforms and three machines: nodes 0 and 1 on GCP Confidential VMs (Intel TDX, as
# `gcp.sh pq`), nodes 2 and 3 as SEV-SNP guests of the same build, one on each of two servers the
# operator controls (snp/launch.sh). A leanXMSS dealer ceremony with a dealer on one platform
# whose attestation the nodes of the other check; then the key signs a validator's duties through
# a coordinator of either platform, a signing root and the registration of EIP-8483, and a node
# of each platform restarts.
# Sourced by gcp.sh after cluster.sh and pq.sh. The VMs, their disks and addresses and the
# firewall rule are deleted on any exit, and the guests stopped; the servers stay.
#
# Needs: IMAGE admitted, its signer built with `pq`; MEASUREMENTS, that build's `measurements`
# file; MPC-ADMIN (default /it/gcp/bin/mpc-admin) built with `pq`. On each server of SNP_HOSTS:
# SNP host support, QEMU 9.1 or later, python3, mtools, dosfstools; a first nameserver in
# /etc/resolv.conf that answers (QEMU's user network asks it alone); user `ubuntu` with sudo and
# the public key of SNP_KEY; this repository at SNP_DIR/src and the build at SNP_DIR/build.
# The servers must reach the VMs' p2p port and AMD's KDS, and the VMs the servers'.
# The anchor (a leanXMSS key needs one): the test bucket (`anchor-up`, made if missing); the
# guests write to it with ANCHOR_KEY, a key of ANCHOR_SA that the project's owner made
# (docs/tee.md), given to them in their configuration.
#
#   SNP_HOSTS      the two servers' addresses, node 2's then node 3's (required)
#   SNP_KEY        the SSH key (default /it/gcp/snp/key)
#   SNP_DIR        the work directory on each server (default /home/ubuntu/eth-mpc-snp)
#   PQ_DEALER      the dealer's node (default 2, on SEV-SNP; 0 or 1: on TDX)
#   PQ_LOG_LEAVES, PQ_VRF_DEPTH, PQ_DEADLINE   as for `gcp.sh pq`
#   ANCHOR_KEY     the key of ANCHOR_SA, JSON (default /it/gcp/anchor-key.json)
#
# Writes RUN/summary, RUN/pq-report.txt, RUN/mixed-duties.tsv and RUN/mixed-report.txt.

SNP_KEY="${SNP_KEY:-/it/gcp/snp/key}"
SNP_DIR="${SNP_DIR:-/home/ubuntu/eth-mpc-snp}"
SNP_FIRST=2
ANCHOR_KEY="${ANCHOR_KEY:-/it/gcp/anchor-key.json}"
MIXED_RULE=mpc-tee-mixed-p2p

# A query for storage.googleapis.com to the first nameserver of /etc/resolv.conf, answered.
SNP_FIRST_NAMESERVER_ANSWERS="python3 -c 'import socket
ns = next(l.split()[1] for l in open(\"/etc/resolv.conf\") if l.startswith(\"nameserver\"))
q = bytes.fromhex(\"123401000001000000000000\") + bytes.fromhex(\"0773746f726167650a676f6f676c656170697303636f6d00\") + bytes.fromhex(\"00010001\")
s = socket.socket(socket.AF_INET6 if \":\" in ns else socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
s.sendto(q, (ns, 53))
s.recv(512)'"
is_snp() { [ "${1##*-}" -ge "$SNP_FIRST" ]; }
snp_ssh() {
	local index="$1" hosts
	read -r -a hosts <<<"$SNP_HOSTS"
	ssh -i "$SNP_KEY" -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=20 \
		-o ServerAliveInterval=30 "ubuntu@${hosts[$((index - SNP_FIRST))]}" \
		"sudo bash -c $(printf '%q' "$2")"
}
# snp_start INDEX: the guest of node INDEX launched (in the background) with the configuration
# RUN/NAME.config names; what its console showed before belongs to the previous boot.
snp_start() {
	local index="$1" name vm
	name="$(instance "$1")"
	vm="$SNP_DIR/runs/$(basename "$run")"
	tar -C "$(cat "$run/$name.config")" -c . |
		snp_ssh "$index" "rm -rf $vm/config && mkdir -p $vm/config && tar -C $vm/config -x --no-same-owner"
	snp_ssh "$index" "
		[ -f $vm/data.raw ] || truncate -s 10G $vm/data.raw
		rm -f $vm/monitor.sock
		touch $vm/serial.log
		wc -l <$vm/serial.log" >"$run/$name.from"
	snp_ssh "$index" "
		SNP_API_LISTEN=0.0.0.0:8443 SNP_P2P_LISTEN=0.0.0.0:3000 SNP_MEMORY=16G \
			SNP_MONITOR=$vm/monitor.sock setsid bash $SNP_DIR/src/integration/tee/snp/launch.sh \
			$SNP_DIR/build $vm/config $vm/data.raw $name >>$vm/serial.log 2>>$vm/launch.log </dev/null &
		echo \$! >$vm/launch.pid"
}
# snp_stop INDEX: the guest powered down (ACPI: the node gets SIGTERM); QEMU quit after 120 s.
snp_stop() {
	local vm monitor
	vm="$SNP_DIR/runs/$(basename "$run")"
	monitor="python3 $SNP_DIR/src/integration/tee/lib/vm.py monitor $vm/monitor.sock"
	snp_ssh "$1" "
		[ -f $vm/launch.pid ] || exit 0
		$monitor system_powerdown >/dev/null 2>&1
		for _ in \$(seq 120); do kill -0 \$(cat $vm/launch.pid) 2>/dev/null || exit 0; sleep 1; done
		$monitor quit >/dev/null 2>&1
		sleep 2"
}

# The VM helpers of gcp.sh and cluster.sh, for a node of either platform.
eval "gcp_$(declare -f serial)"
eval "gcp_$(declare -f vm_config)"
eval "gcp_$(declare -f restart_vm)"
eval "gcp_$(declare -f vault_args)"
serial() {
	if is_snp "$1"; then
		snp_ssh "${1##*-}" "cat $SNP_DIR/runs/$(basename "$run")/serial.log" >"$run/$1.serial" 2>/dev/null || true
		cat "$run/$1.serial"
	else
		gcp_serial "$@"
	fi
}
# A guest's configuration has the anchor's key if its flags name it: a guest has no metadata
# server for credentials. The VMs' configurations do not.
vm_config() {
	if is_snp "$1"; then
		! grep -q -- '^--anchor-service-account=' "$2/args" || cp "$ANCHOR_KEY" "$2/anchor-key"
		echo "$2" >"$run/$1.config"
	else
		gcp_vm_config "$@"
	fi
}
restart_vm() {
	if is_snp "$1"; then
		snp_stop "${1##*-}"
		snp_start "${1##*-}"
	else
		gcp_restart_vm "$@"
	fi
}
vault_args() { if is_snp "$1"; then echo --vault=sev-snp; else gcp_vault_args "$@"; fi; }

mixed_teardown() {
	local i
	for ((i = SNP_FIRST; i < NODES; i++)); do snp_stop "$i" || true; done
	gcloud compute firewall-rules delete "$MIXED_RULE" --quiet --format=none 2>/dev/null || true
	cluster_teardown
}

# snp_policy FILE [CONFIGURATION]: an sev-snp policy of the build's launch measurement and each
# guest's chip; with CONFIGURATION, each guest's sealed configuration too (a dealer's policy
# cannot pin it: the policy is a file of that configuration).
snp_policy() {
	"$PY" - "$run" "$SNP_MEASUREMENT" "$SNP_FIRST" "$NODES" "${2:-}" >"$1" <<'PY'
import json, sys
run, measurement, first, n, configuration = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
read = lambda name: open(f"{run}/{name}").read().strip()
policy = {"platform": "sev-snp", "products": ["Milan", "Genoa", "Turin"], "measurements": [measurement],
          "min_tcb": {"boot_loader": 0, "tee": 0, "snp": 0, "microcode": 0},
          "chip_ids": {str(i): [read(f"chip-{i}")] for i in range(first, n)}}
if configuration:
    policy["configuration"] = {str(i): [read(f"snp-configuration-{i}")] for i in range(first, n)}
print(json.dumps(policy, indent=2))
PY
}

# attests POLICY LABEL PLATFORM: `mpc-admin attest` with POLICY verifies the two nodes of PLATFORM
# and refuses the two of the other, by their evidence's platform.
attests() {
	! attest_all "$1" "$2" &&
		[ "$(grep -c " attested ($3" "$run/admin/attest-$2.txt")" -eq 2 ] &&
		[ "$(grep -c "the evidence is .*, the policy $3's" "$run/admin/attest-$2.txt")" -eq 2 ]
}

# approved KIND REQUEST: a command drafted, signed by two approvers and submitted.
approved() {
	local kind="$1" nca="$run/admin/node-cas.pem" i
	{
		admin --tls-node-ca "$nca" draft "$kind" --output "$run/admin/$kind.json" --request "$2" &&
			for i in 0 1; do
				"$ADMIN" sign --command "$run/admin/$kind.json" --key "$run/approvers/$i.key" \
					--output "$run/admin/$kind-$i.json" --yes || return 1
			done &&
			admin --tls-node-ca "$nca" submit --command "$run/admin/$kind-0.json" \
				--command "$run/admin/$kind-1.json"
	} >"$run/admin/$kind.txt" 2>&1
}
# answered INDEX PATH FILE SECONDS: node INDEX answers GET PATH with 200; the body in RUN/FILE.
answered() {
	local deadline=$((SECONDS + $4))
	until [ "$(api_status "$1" GET "$2")" = 200 ]; do
		[ $SECONDS -lt $deadline ] || return 1
		sleep 3
	done
	api_body "$1" GET "$2" >"$run/$3"
}
lean_signature() { [[ "$(jget signature <"$run/$1")" =~ ^0x[0-9a-f]{4528}$ ]]; }

# lean_duty VIA PHASE: an attestation of the next epoch signed with the leanXMSS key through node
# VIA, timed: a line of RUN/mixed-duties.tsv (time, phase, node, milliseconds, HTTP status).
lean_duty() {
	local via="$1" target start answer
	until target=$(($(date +%s) / 32)) && [ "$target" -gt "$LAST_TARGET" ]; do sleep 1; done
	LAST_TARGET=$target
	start=$(date +%s%N)
	answer="$(api "$via" POST "/api/v1/eth2/sign/$LEAN_KEY" "$(duty_body "$target")")"
	printf '%s\t%s\t%s\t%s\t%s\n' "$(date -u +%H:%M:%S)" "$2" "$via" \
		$((($(date +%s%N) - start) / 1000000)) "$(echo "$answer" | tail -n 1)" >>"$run/mixed-duties.tsv"
	echo "$answer" | sed '$d' >"$run/lean-duty.json"
	[ "$(echo "$answer" | tail -n 1)" = 200 ] && lean_signature lean-duty.json
}

# anchor_leaves: the anchor binds at least one leaf of the leanXMSS key for each duty it signed
# (docs/anchor.md): the keyholders of either platform wrote there.
anchor_leaves() {
	local signed bound
	signed="$(awk -F'\t' '$5 == 200' "$run/mixed-duties.tsv" | wc -l)"
	bound="$(gcloud storage ls "$ANCHOR/*/leaves/*/*" 2>/dev/null | wc -l)"
	echo "anchor: $bound leaves bound, $signed duties signed" >&2
	[ "$signed" -gt 0 ] && [ "$bound" -ge "$signed" ]
}

mixed_report() {
	"$PY" - "$run/mixed-duties.tsv" "$SNP_FIRST" <<'PY'
import sys
rows = [line.split("\t") for line in open(sys.argv[1]).read().splitlines()]
first = int(sys.argv[2])
print("leanXMSS duties  via      n  failed      p50      max  (milliseconds)")
for phase in dict.fromkeys(row[1] for row in rows):
    for label, pick in (("tdx", lambda via: int(via) < first), ("sev-snp", lambda via: int(via) >= first)):
        mine = [row for row in rows if row[1] == phase and pick(row[2])]
        times = sorted(int(row[3]) for row in mine)
        if times:
            failed = sum(row[4] != "200" for row in mine)
            print(f"{phase:<16} {label:<7} {len(times):>2} {failed:>7} {times[len(times) // 2]:>8} {times[-1]:>8}")
PY
}

mixed() {
	local image="$1" measurements="$2" i name hosts reported root key policy
	[ -z "${3:-}" ] || ADMIN="$3"
	read -r -a hosts <<<"${SNP_HOSTS:?the two servers of the SEV-SNP guests}"
	[ "${#hosts[@]}" -eq $((NODES - SNP_FIRST)) ] || die "SNP_HOSTS: $((NODES - SNP_FIRST)) addresses"
	admitted "$image" || die "$image is not admitted: run \`gcp.sh admit $image\` first"
	[ -x "$ADMIN" ] || die "no $ADMIN"
	SNP_MEASUREMENT="$(sed -n 's/^snp.measurement //p' "$measurements")"
	[ -n "$SNP_MEASUREMENT" ] || die "no snp.measurement in $measurements"
	run="/it/gcp/runs/mixed-$(date -u +%Y%m%dT%H%M%SZ)"
	mkdir -p "$run/operator" "$run/statements" "$run/approvers" "$run/admin" "$run/node-files"
	: >"$run/summary"
	failed=0
	[ -s "$ANCHOR_KEY" ] || die "no $ANCHOR_KEY: the SEV-SNP guests' key to the anchor (docs/tee.md)"
	for ((i = SNP_FIRST; i < NODES; i++)); do
		snp_ssh "$i" "test -e /dev/sev && test -f $SNP_DIR/src/integration/tee/snp/launch.sh && grep -qx 'snp.measurement $SNP_MEASUREMENT' $SNP_DIR/build/measurements" ||
			die "server of node $i: no /dev/sev, no $SNP_DIR/src or another build in $SNP_DIR/build"
		# QEMU's user network sends the guest's DNS queries to the host's first nameserver only
		# (Scaleway's images list 127.0.0.1 first, where nothing answers): the guest would not
		# reach the anchor.
		snp_ssh "$i" "$SNP_FIRST_NAMESERVER_ANSWERS" ||
			die "server of node $i: the first nameserver of /etc/resolv.conf does not answer (QEMU's user network asks it alone)"
	done
	hold "$CLUSTER_BUSY"
	trap mixed_teardown EXIT
	# The bindings of ANCHOR_SA too, if it was made after the bucket.
	anchor_up
	ANCHOR="$(cat "$ANCHOR_FILE")/${run##*/}"
	log "run $run: image $image; nodes 0 and 1 on TDX VMs, 2 and 3 SEV-SNP guests on ${hosts[*]}; a leanXMSS key of 2^$PQ_LOG_LEAVES leaves, dealer node $PQ_DEALER; anchor $ANCHOR"

	operator_certificates
	approver_set
	printf '%s\n' "${CHAIN_ARGS[@]}" >"$run/chain-args"

	# Boot 1: every node makes its sealed vault. The VMs first (boot_vaults), then the guests.
	NODES=$SNP_FIRST
	boot_vaults "$image"
	NODES=4
	for ((i = SNP_FIRST; i < NODES; i++)); do
		name="$(instance "$i")"
		echo "${hosts[$((i - SNP_FIRST))]}" >"$run/address-$i"
		config "$run/config-$i-identity" identity "--id=$i" "--tls-san=$(ip "$i")" --vault=sev-snp
		vm_config "$name" "$run/config-$i-identity"
		snp_start "$i"
	done
	echo '{"platform": "sev-snp", "products": ["Milan", "Genoa", "Turin"], "measurements": ["'"$(printf '%096d' 0)"'"], "min_tcb": {"boot_loader": 0, "tee": 0, "snp": 0, "microcode": 0}}' \
		>"$run/snp-probe.json"
	for ((i = SNP_FIRST; i < NODES; i++)); do
		name="$(instance "$i")"
		wait_serial "$name" 'eth-mpc-identity: ' 600 && statement "$i" ||
			die "$name printed no valid statement: $run/$name.serial"
		check "node $i: a sealed vault (sev-snp)" test "$(jget vault <"$run/statements/$i.json")" = sev-snp
		# The report's fields as the chip signed them: a policy of another measurement refuses and
		# names them.
		"$ADMIN" check-statement "$run/statements/$i.json" --policy "$run/snp-probe.json" \
			>"$run/snp-report-$i.txt" 2>&1 || true
		sed -n 's/.* chip \([0-9a-f]\{128\}\).*/\1/p' "$run/snp-report-$i.txt" | head -1 >"$run/chip-$i"
		reported="$(sed -n 's/.*measurement \([0-9a-f]\{96\}\).*/\1/p' "$run/snp-report-$i.txt" | head -1)"
		[ -s "$run/chip-$i" ] || die "no report in statement $i: $run/snp-report-$i.txt"
		check "node $i: the chip's launch measurement is the build's ($SNP_MEASUREMENT)" \
			test "$reported" = "$SNP_MEASUREMENT"
	done
	check "two servers, two chips" test "$(cat "$run"/chip-* | sort -u | wc -l)" -eq $((NODES - SNP_FIRST))

	# The peers reach each other at public addresses: a VM's reserved one, a guest's server's.
	for ((i = 0; i < SNP_FIRST; i++)); do cp "$run/address-$i" "$run/internal-$i"; done
	for ((i = SNP_FIRST; i < NODES; i++)); do echo "$(ip "$i")" >"$run/internal-$i"; done
	gcloud compute firewall-rules create "$MIXED_RULE" --network=default --direction=INGRESS \
		--allow=tcp:3000 --target-tags="$TAG" --format=none \
		--source-ranges="$(for ((i = 0; i < NODES; i++)); do printf '%s/32,' "$(ip "$i")"; done | sed 's/,$//')" \
		--description="eth-dvt-signer mixed run: p2p from the run's own nodes"

	# Every node checks the dealer against the policy of the dealer's platform.
	if is_snp "$PQ_DEALER"; then
		snp_policy "$run/node-files/pq-dealer-policy"
	else
		cp "$ADMITTED_POLICY" "$run/node-files/pq-dealer-policy"
	fi
	for ((i = 0; i < NODES; i++)); do
		echo "--pq-dealer-policy=$CONFIG_DIR/pq-dealer-policy" >"$run/node-$i-args"
		! is_snp "$i" || echo "--anchor-service-account=$CONFIG_DIR/anchor-key" >>"$run/node-$i-args"
	done
	boot_sealed "$run/chain-args" "$run/approvers/approvers.json"
	cat "$run"/statements/*.chain.pem >"$run/admin/node-cas.pem"

	run_policy "$ADMITTED_POLICY"
	for ((i = SNP_FIRST; i < NODES; i++)); do
		"$ADMIN" config-rtmr3 "$run/config-$i-sealed" | awk '$1 == "snp_configuration" { print $2 }' \
			>"$run/snp-configuration-$i"
	done
	snp_policy "$run/snp-policy.json" configuration
	check "mpc-admin attest, the gcp-tdx policy: nodes 0 and 1 verify, 2 and 3 are another platform's" \
		attests "$run/policy.json" tdx gcp-tdx
	check "mpc-admin attest, the sev-snp policy: nodes 2 and 3 verify (VCEK from AMD), 0 and 1 are another platform's" \
		attests "$run/snp-policy.json" snp sev-snp

	validator_ceremony
	check "a BLS duty signed through node 1 (TDX)" duty 1 0 1 2 3
	check "a BLS duty signed through node 3 (SEV-SNP)" duty 3 0 1 2 3

	pq_ceremony
	pq_report | tee "$run/pq-report.txt" >&2

	# The leanXMSS key as a validator: its duties through a coordinator of either platform.
	key="$(jget public_key <"$run/pq-status.json")"
	LEAN_KEY="0x0000000000000000${key#0x}"
	BLS_KEY="$VALIDATOR_KEY"
	VALIDATOR_KEY="$LEAN_KEY"
	check "the leanXMSS key's activation drafted, signed by two approvers and submitted" activate_validator
	for ((i = 0; i < NODES; i++)); do
		check "node $i: the leanXMSS key is an active validator" wait_activated "$i" "$LEAN_KEY" 180
	done
	VALIDATOR_KEY="$BLS_KEY"
	for i in 1 2 3 4 5; do
		check "leanXMSS duty $i through node 0 (TDX)" lean_duty 0 first
		check "leanXMSS duty $i through node 2 (SEV-SNP)" lean_duty 2 first
	done

	# A signing root the approvers approve, and the registration of EIP-8483.
	root="0x$(printf '%064d' 5)"
	check "a signing root approved" approved pq-sign "{\"ceremony_id\": \"$PQ_CEREMONY\", \"signing_root\": \"$root\"}"
	check "node 1 (TDX) gives its signature" answered 1 "/pq/signature/$PQ_CEREMONY/$root" pq-signature-1.json 120
	check "node 3 (SEV-SNP) gives the same signature" answered 3 "/pq/signature/$PQ_CEREMONY/$root" pq-signature-3.json 120
	check "the signature is leanXMSS's (2,264 bytes), the same from both" \
		eval 'lean_signature pq-signature-1.json && cmp -s "$run/pq-signature-1.json" "$run/pq-signature-3.json"'
	check "the registration of EIP-8483 approved" approved pq-register \
		"{\"ceremony_id\": \"$PQ_CEREMONY\", \"chain_id\": 560048, \"validator_pubkey\": \"$BLS_KEY\"}"
	check "node 3 gives the registration's proof of possession" \
		answered 3 "/pq/registration/$PQ_CEREMONY/560048/$BLS_KEY" pq-registration.json 120

	# A node of each platform restarts: the guest by a power-down (the node stops in good order).
	restart_vm "$(instance 1)"
	restart_vm "$(instance 3)"
	check "node 1 (TDX) unseals after its restart" ready 1 900
	check "node 3 (SEV-SNP) unseals after its restart" ready 3 600
	check "a BLS duty signed after the restarts, through node 3" duty 3 0 1 2 3
	for i in 1 2 3; do
		check "after the restarts: leanXMSS duty $i through node 1 (TDX)" lean_duty 1 restarted
		check "after the restarts: leanXMSS duty $i through node 3 (SEV-SNP)" lean_duty 3 restarted
	done
	pq_status 0 >"$run/pq-status-end.json"
	check "anchor: a leaf bound for every leanXMSS duty signed" anchor_leaves
	check "anchor: every node read and wrote it without degrading (consoles)" anchor_answered
	for ((i = 0; i < NODES; i++)); do serial "$(instance "$i")" >/dev/null; done
	mixed_report | tee "$run/mixed-report.txt" >&2

	mixed_teardown
	trap - EXIT
	[ "$failed" -eq 0 ] || die "some checks failed: $run/summary"
	log "all checks passed: $run/summary"
}
