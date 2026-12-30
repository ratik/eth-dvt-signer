#!/usr/bin/env bash
# A sealed cluster of SEV-SNP guests on one SNP host (docs/tee.md, "The sev-snp platform"): each
# node is a guest of the release image launched by launch.sh, with its vault sealed to the chip.
# Runs as root on the host (launch.sh needs /dev/sev and /dev/kvm):
#
#   cluster.sh BUILD HOSTBIN RUN [NODES]
#
#   BUILD    a release image build with its SNP boot (`qemu.sh build release OUT`)
#   HOSTBIN  a directory with mpc-admin (default features)
#   RUN      a new directory for the logs, configurations, disks and `summary`
#   NODES    the number of guests (default 4)
#
# Two hosts (optional): the guests SNP_REMOTE_NODES names (indices, e.g. "2 3") run on SNP_REMOTE
# (an ssh destination with passwordless sudo, with this repository, BUILD and RUN at the same
# paths). Then every guest's p2p and API ports listen on all addresses, and peers and clients
# reach a guest at its host's address: SNP_LOCAL_IP for this host's, SNP_REMOTE_IP for the other's.
#
# Boot 1: every guest makes its vault (`identity`); each statement is checked against a policy
# that pins the build's predicted launch measurement, the configuration the node reports in
# REPORT_DATA and the chip. Boot 2: every guest with another configuration (its vault still
# opens: HOST_DATA, which the chip mixes into the sealing key, stays zero), the sealed cluster
# over mTLS: `mpc-admin attest`, a validator DKG, activation by two approvers and signed duties;
# a guest's reboot (it unseals and signs), a guest with another image and one with a debuggable
# policy (their vaults do not open; the others keep signing), and the shares sealed on the data
# disks. Needs on the host: QEMU 9.1 or later on a kernel with
# SNP host support, python3, curl, openssl, mtools, dosfstools, e2fsprogs; AMD's KDS reachable
# (mpc-admin fetches the VCEK).
#
# SNP_PQ_LOAD (research, `pq`): the leanXMSS load of pq-load.sh after `mpc-admin attest`, instead
# of the DKG, the reboot and the refused launches.
# SNP_PQ_REPLACE (research, `pq`): a lost keyholder of a leanXMSS key is replaced by a follower
# (pq-replace.sh), on five guests, instead of the same checks; with PQ_VOTERS=7 two keyholders
# of a 5-of-7 key, on nine.
# SNP_DATA_SIZE: each guest's data disk, a sparse file (default 2G; a leanXMSS key of 2^18 leaves
# keeps about 1.3 GB of `cpk` on every node).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
lib="$here/../lib"

log() { printf '%s snp-cluster: %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
die() {
	log "error: $*"
	exit 1
}

[ "$#" -ge 3 ] || die "usage: cluster.sh BUILD HOSTBIN RUN [NODES]"
build="$(realpath "$1")" hostbin="$(realpath "$2")" run="$3" cluster="${4:-4}"
[ "$(id -u)" = 0 ] || die "run as root (launch.sh needs /dev/sev)"
[ -e /dev/sev ] || die "no /dev/sev: SNP host support is off"
[ "$(cat /sys/module/kvm_amd/parameters/sev_snp)" = Y ] || die "kvm_amd sev_snp is off"
[ -x "$hostbin/mpc-admin" ] || die "no $hostbin/mpc-admin"
[ ! -e "$run" ] || die "$run exists"
mkdir -p "$run"/{operator,approvers,admin,statements,policy}
run="$(realpath "$run")"
: >"$run/summary"
failed=0

api_port() { echo $((19000 + $1)); }
p2p_port() { echo $((13000 + $1)); }
q() { printf '%q' "$1"; }
ssh_opts=(-o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ServerAliveInterval=30)
remote_nodes=" ${SNP_REMOTE_NODES:-} "
if [ -n "${SNP_REMOTE:-}" ]; then
	: "${SNP_LOCAL_IP:?SNP_REMOTE needs SNP_LOCAL_IP}" "${SNP_REMOTE_IP:?SNP_REMOTE needs SNP_REMOTE_IP}"
	ssh "${ssh_opts[@]}" "$SNP_REMOTE" "sudo test -e /dev/sev && sudo test -x $(q "$here/launch.sh") && sudo test -f $(q "$build/measurements")" ||
		die "$SNP_REMOTE: no /dev/sev, $here/launch.sh or $build"
else
	remote_nodes=" "
fi
is_remote() { [[ "$remote_nodes" == *" $1 "* ]]; }
# The address clients reach guest INDEX's API at (its TLS name), and the one its peers reach its
# p2p port at: on one host, QEMU's address of the host (10.0.2.2) from the other guests.
host_ip() {
	if [ -z "${SNP_REMOTE:-}" ]; then
		echo 127.0.0.1
	elif is_remote "$1"; then
		echo "$SNP_REMOTE_IP"
	else
		echo "$SNP_LOCAL_IP"
	fi
}
peer_address() {
	if [ -z "${SNP_REMOTE:-}" ]; then
		echo "10.0.2.2:$(p2p_port "$1")"
	else
		echo "$(host_ip "$1"):$(p2p_port "$1")"
	fi
}
listen() { if [ -z "${SNP_REMOTE:-}" ]; then echo 127.0.0.1; else echo 0.0.0.0; fi; }
# on INDEX SCRIPT: run the bash SCRIPT as root on guest INDEX's host.
on() {
	if is_remote "$1"; then
		ssh "${ssh_opts[@]}" "$SNP_REMOTE" "sudo bash -c $(q "$2")"
	else
		bash -c "$2"
	fi
}
# sync_to INDEX DIR: DIR (under RUN) to guest INDEX's host, if that is the other one.
sync_to() {
	is_remote "$1" || return 0
	rsync -a -e "ssh ${ssh_opts[*]}" --rsync-path="sudo mkdir -p $(q "$2") && sudo rsync" "$2/" \
		"$SNP_REMOTE:$2/"
}
CONFIG=/run/eth-mpc-signer/config
# The test chain of the QEMU harness (qemu.sh): genesis at 0, 1-second slots, mainnet's forks.
CHAIN=0x04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673
CHAIN_ARGS=(
	--eth-genesis-time=0 --eth-seconds-per-slot=1 "--eth-genesis-validators-root=$CHAIN"
	--eth-fork-schedule=phase0=0x00000000@0,altair=0x01000000@74240,bellatrix=0x02000000@144896,capella=0x03000000@194048,deneb=0x04000000@269568,electra=0x05000000@364032,fulu=0x06000000@411392
)
measurement="$(sed -n 's/^snp.measurement //p' "$build/measurements")"
[ -n "$measurement" ] || die "no snp.measurement in $build/measurements"
# shellcheck source=pq-load.sh
[ -z "${SNP_PQ_LOAD:-}" ] || source "$here/pq-load.sh"
[ -z "${SNP_PQ_REPLACE:-}" ] || source "$here/pq-replace.sh"

check() {
	local name="$1"
	shift
	if "$@"; then
		echo "pass $name" | tee -a "$run/summary" >&2
	else
		echo "FAIL $name" | tee -a "$run/summary" >&2
		failed=1
	fi
}

jget() {
	python3 -c '
import json, sys
value = json.load(sys.stdin)
for key in sys.argv[1:]:
    value = value[int(key)] if isinstance(value, list) else value.get(key) if value is not None else None
print(value if isinstance(value, str) else "" if value is None else json.dumps(value))' "$@" 2>/dev/null || true
}

# config INDEX NAME ARGS...: guest INDEX's configuration NAME (a directory launch.sh takes): ARGS
# as `args`, with the files already in vmINDEX/config-NAME/ (peers, CAs). The configuration the
# node reports (the digest's first 32 bytes, as the image computes it) in config-NAME.configuration.
config() {
	local index="$1" name="$2" dir="$run/vm$1"
	shift 2
	mkdir -p "$dir/config-$name"
	printf '%s\n' "# eth-dvt-signer arguments of guest $index ($name), one per line" "$@" \
		>"$dir/config-$name/args"
	(cd "$dir/config-$name" && LC_ALL=C find . -maxdepth 1 -type f -printf '%f\n' | LC_ALL=C sort |
		while IFS= read -r file; do sha384sum -- "$file"; done) | sha384sum | cut -c1-64 \
		>"$dir/config-$name.configuration"
	echo "$name" >"$dir/config.current"
}

# start INDEX [BUILD]: launch guest INDEX (launch.sh, in the background) with its current
# configuration; its console is appended to vmINDEX/serial.log.
start() {
	local index="$1" image="${2:-$build}" dir="$run/vm$1"
	sync_to "$index" "$dir"
	on "$index" "
		[ -f $(q "$dir/data.raw") ] || truncate -s $(q "${SNP_DATA_SIZE:-2G}") $(q "$dir/data.raw")
		rm -f $(q "$dir/monitor.sock")
		echo $(q "=== boot $(date -u +%FT%TZ) with configuration $(cat "$dir/config.current") image $image") >>$(q "$dir/serial.log")
		wc -l <$(q "$dir/serial.log") >$(q "$dir/boot.line")
		SNP_API_LISTEN=$(listen):$(api_port "$index") SNP_P2P_LISTEN=$(listen):$(p2p_port "$index") \
			SNP_MONITOR=$(q "$dir/monitor.sock") SNP_POLICY=$(q "${SNP_POLICY:-0x30000}") \
			setsid $(q "$here/launch.sh") $(q "$image") $(q "$dir/config-$(cat "$dir/config.current")") \
			$(q "$dir/data.raw") snp-node$index >>$(q "$dir/serial.log") 2>>$(q "$dir/launch.log") </dev/null &
		echo \$! >$(q "$dir/launch.pid")"
}
running() { on "$1" "kill -0 \$(cat $(q "$run/vm$1/launch.pid")) 2>/dev/null"; }
# stopped INDEX: the guest's QEMU has exited, as its host says. Not `! running`, which is also
# true when the other host does not answer.
stopped() { on "$1" "! kill -0 \$(cat $(q "$run/vm$1/launch.pid")) 2>/dev/null"; }
serial_boot() { on "$1" "tail -n +\$((\$(cat $(q "$run/vm$1/boot.line")) + 1)) $(q "$run/vm$1/serial.log")"; }
monitor() { on "$1" "python3 $(q "$lib/vm.py") monitor $(q "$run/vm$1/monitor.sock") $2 >/dev/null 2>&1" || true; }
wait_serial() {
	local deadline=$((SECONDS + $3))
	until serial_boot "$1" | grep -aqF "$2"; do
		[ $SECONDS -lt $deadline ] || return 1
		running "$1" || return 1
		sleep 2
	done
}
# stop INDEX: power the guest down (ACPI) and wait for QEMU to exit; quit it after 120 s.
stop() {
	local index="$1" deadline=$((SECONDS + 120))
	monitor "$index" system_powerdown
	while running "$index"; do
		if [ $SECONDS -ge $deadline ]; then
			monitor "$index" quit
			sleep 2
			log "guest $index did not power down within 120 s: quit"
			return 1
		fi
		sleep 1
	done
}
quit() { monitor "$1" quit; }

# statement INDEX: the vault statement the guest's current boot printed, checked against its
# SHA-256, as statements/INDEX.json, and its TLS chain as INDEX.chain.pem.
statement() {
	local index="$1" line encoded sum
	while IFS= read -r line; do
		encoded="$(echo "$line" | cut -d' ' -f2)"
		sum="$(echo "$line" | cut -d' ' -f4)"
		echo "$encoded" | base64 -d >"$run/statements/$index.json" 2>/dev/null || continue
		if [ "$(sha256sum <"$run/statements/$index.json" | cut -d' ' -f1)" = "$sum" ]; then
			jget tls_certificate <"$run/statements/$index.json" >"$run/statements/$index.chain.pem"
			return 0
		fi
	done < <(serial_boot "$index" | tr -d '\r' |
		grep -a -o 'eth-mpc-identity: [A-Za-z0-9+/=]* sha256 [0-9a-f]*')
	return 1
}

api() {
	local index="$1" method="$2" path="$3" data=()
	[ -z "${4:-}" ] || data=(-H 'Content-Type: application/json' -H 'Accept: application/json' --data "$4")
	curl -s --max-time 30 --cacert "$run/statements/$index.chain.pem" \
		--cert "$run/operator/client.pem" --key "$run/operator/client-key.pem" \
		-X "$method" "${data[@]}" -w '\n%{http_code}\n' \
		"https://$(host_ip "$index"):$(api_port "$index")$path" 2>/dev/null || printf '\n000\n'
}
api_status() { api "$@" | tail -n 1; }
api_body() { api "$@" | sed '$d'; }
ready() {
	local index="$1" deadline=$((SECONDS + $2))
	while [ $SECONDS -lt $deadline ]; do
		running "$index" || return 1
		[ "$(api_body "$index" GET /upcheck)" != OK ] || return 0
		sleep 2
	done
	return 1
}
no_answer() { [ "$(api_status "$1" GET /upcheck)" = 000 ]; }
height() { api_body "$1" GET /status | jget height; }
height_above() {
	local deadline=$((SECONDS + $3)) h
	while [ $SECONDS -lt $deadline ]; do
		h="$(height "$1")"
		if [ -n "$h" ] && [ "$h" -gt "$2" ]; then
			echo "$h"
			return 0
		fi
		sleep 2
	done
	return 1
}

admin() {
	local nodes=() i
	for ((i = 0; i < cluster; i++)); do nodes+=("https://$(host_ip "$i"):$(api_port "$i")"); done
	"$hostbin/mpc-admin" --nodes "$(
		IFS=,
		echo "${nodes[*]}"
	)" --tls-cert "$run/operator/client.pem" --tls-key "$run/operator/client-key.pem" "$@"
}

# policy FILE MEASUREMENT CONFIG-NAME CHIP: an sev-snp policy pinning the measurement, every
# node's configuration CONFIG-NAME (or "other": a wrong one for node 0) and chip: CHIP for every
# node, `own` for each its own (vmINDEX/chip), `swap` for each its own but the last node node 0's.
policy() {
	local file="$1" m="$2" name="$3" chip="$4" i configs=() chips=()
	for ((i = 0; i < cluster; i++)); do
		if [ "$name" = other ] && [ "$i" = 0 ]; then
			configs+=("\"$i\": [\"$(printf '%064d' 0)\"]")
		else
			configs+=("\"$i\": [\"$(cat "$run/vm$i/config-${name/other/sealed}.configuration")\"]")
		fi
		case "$chip" in
		own) chips+=("\"$i\": [\"$(cat "$run/vm$i/chip")\"]") ;;
		swap) chips+=("\"$i\": [\"$(cat "$run/vm$([ "$i" = $((cluster - 1)) ] && echo 0 || echo "$i")/chip")\"]") ;;
		*) chips+=("\"$i\": [\"$chip\"]") ;;
		esac
	done
	printf '{"platform": "sev-snp", "products": ["Milan", "Genoa", "Turin"], "measurements": ["%s"], "min_tcb": {"boot_loader": 0, "tee": 0, "snp": 0, "microcode": 0}, "configuration": {%s}, "chip_ids": {%s}}\n' \
		"$m" "$(
			IFS=,
			echo "${configs[*]}"
		)" "$(
			IFS=,
			echo "${chips[*]}"
		)" >"$file"
}

CEREMONY=snp-cluster
ceremony_stored() {
	local status
	status="$(api_body "$1" GET "/dkg/status/$CEREMONY")"
	[ "$(echo "$status" | jget status)" = completed ] && [ "$(echo "$status" | jget share)" = stored ] &&
		[ "$(echo "$status" | jget public_key)" = "$2" ]
}
wait_stored() {
	local deadline=$((SECONDS + $3))
	until ceremony_stored "$1" "$2"; do
		[ $SECONDS -lt $deadline ] || return 1
		sleep 3
	done
}
activated() {
	api_body "$1" GET /validators | python3 -c '
import json, sys
print(any(v.get("public_key") == sys.argv[1] and v.get("status") == "active" for v in json.load(sys.stdin)))' "$2" 2>/dev/null | grep -qx True
}
wait_activated() {
	local deadline=$((SECONDS + $3))
	until activated "$1" "$2"; do
		[ $SECONDS -lt $deadline ] || return 1
		sleep 3
	done
}
floor_epoch() {
	serial_boot "$1" | tr -d '\r' | grep -a -o 'restart floor: .* epoch=[0-9]*' | tail -n 1 |
		sed 's/.*epoch=//'
}
# duty VIA SIGNERS...: an attestation of the test chain's current epoch (above every signer's
# restart floor and the last duty's target) signed through node VIA: 200 with a BLS signature.
LAST_TARGET=0
duty() {
	local via="$1" floor=$LAST_TARGET deadline=$((SECONDS + 120)) i epoch target root body answer
	shift
	for i in "$@"; do
		epoch="$(floor_epoch "$i")"
		[ "${epoch:-0}" -le "$floor" ] || floor="$epoch"
	done
	until target=$(($(date +%s) / 32)) && [ "$target" -gt "$floor" ]; do
		[ $SECONDS -lt $deadline ] || return 1
		sleep 2
	done
	LAST_TARGET=$target
	root="0x$(printf '%02x' $((target % 256)))$(printf '%062d' 0)"
	body="{\"type\":\"ATTESTATION\",\"fork_info\":{\"fork\":{\"previous_version\":\"0x05000000\",\"current_version\":\"0x06000000\",\"epoch\":\"411392\"},\"genesis_validators_root\":\"$CHAIN\"},\"attestation\":{\"slot\":\"$((target * 32))\",\"index\":\"0\",\"beacon_block_root\":\"$root\",\"source\":{\"epoch\":\"$((target - 1))\",\"root\":\"0x$(printf '%064d' 0)\"},\"target\":{\"epoch\":\"$target\",\"root\":\"$root\"}}}"
	answer="$(api "$via" POST "/api/v1/eth2/sign/$VALIDATOR_KEY" "$body")"
	echo "duty target $target (floors up to $floor) via guest $via: $answer" | tr '\n' ' ' >>"$run/duties.log"
	echo >>"$run/duties.log"
	[ "$(echo "$answer" | tail -n 1)" = 200 ] &&
		[[ "$(echo "$answer" | sed '$d' | jget signature)" =~ ^0x[0-9a-f]{192}$ ]]
}
activate_validator() {
	local nca="$run/admin/node-cas.pem" i
	{
		admin --tls-node-ca "$nca" draft activate --output "$run/admin/activate.json" \
			--request "{\"public_key\": \"$VALIDATOR_KEY\", \"genesis_validators_root\": \"$CHAIN\"}" &&
			for i in 0 1; do
				"$hostbin/mpc-admin" sign --command "$run/admin/activate.json" \
					--key "$run/approvers/$i.key" --output "$run/admin/activate-$i.json" --yes ||
					return 1
			done &&
			admin --tls-node-ca "$nca" submit --command "$run/admin/activate-0.json" \
				--command "$run/admin/activate-1.json"
	} >"$run/admin/activate.txt" 2>&1
}
# The sealed share-encryption key holds no `secret_key` in the clear, nor does the data disk.
no_clear_share_key() {
	local disk="$run/vm$1/data.raw" out="$run/vm$1/share-key.dump"
	on "$1" "debugfs -R $(q "dump /node-$1/vault/share-key $out") $(q "$disk") >/dev/null 2>&1
		[ -s $(q "$out") ] && ! grep -aq secret_key $(q "$out") && ! grep -aq secret_key $(q "$disk")"
}
not() { ! "$@"; }
grep_boot() { serial_boot "$1" | grep -aqF "$2"; }
sealed_boot() {
	serial_boot "$1" | grep -aq 'eth-mpc-data: data disk .*: existing file system' &&
		grep_boot "$1" "SEV-SNP: the node reports configuration $(cat "$run/vm$1/config-sealed.configuration")"
}
admin_configuration() {
	"$hostbin/mpc-admin" config-rtmr3 "$run/vm$1/config-sealed" |
		grep -qxF "snp_configuration $(cat "$run/vm$1/config-sealed.configuration")"
}
# attest_with POLICY [FLAGS...]: mpc-admin attest against policy/POLICY.json, its output in
# admin/attest-POLICY.txt.
attest_with() {
	local name="$1"
	shift
	admin attest --policy "$run/policy/$name.json" "$@" >"$run/admin/attest-$name.txt" 2>&1
}
# The vault refuses this launch: the console says so and the API never answers.
vault_refused() {
	wait_serial "$1" 'does not open with this guest' 300 && no_answer "$1"
}

cleanup() {
	local i
	for dir in "$run"/vm*; do
		[ -f "$dir/config.current" ] || continue
		i="${dir##*/vm}"
		running "$i" && quit "$i"
	done
	return 0
}
trap cleanup EXIT
# A signal exits through the EXIT trap: no guest left running.
trap 'exit 130' INT TERM

# The operator's CA and client certificate (mTLS), and three approvers (any two sign).
op="$run/operator"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 \
	-subj /CN=eth-mpc-snp-operator-ca -keyout "$op/ca-key.pem" -out "$op/ca.pem" \
	-addext basicConstraints=critical,CA:true -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
	-subj /CN=eth-mpc-snp-operator -keyout "$op/client-key.pem" -out "$op/client.csr" 2>/dev/null
printf 'basicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n' \
	>"$op/client.ext"
openssl x509 -req -in "$op/client.csr" -CA "$op/ca.pem" -CAkey "$op/ca-key.pem" \
	-CAcreateserial -days 7 -extfile "$op/client.ext" -out "$op/client.pem" 2>/dev/null
approvers=()
for i in 0 1 2; do
	approvers+=("\"$("$hostbin/mpc-admin" approver-key --output "$run/approvers/$i.key")\"")
done
echo "{\"threshold\": 2, \"approvers\": [$(
	IFS=,
	echo "${approvers[*]}"
)]}" >"$run/approvers/approvers.json"

# Boot 1: every guest makes its sealed vault and prints its statement.
for ((i = 0; i < cluster; i++)); do
	mkdir -p "$run/vm$i"
	config "$i" identity identity "--id=$i" "--tls-san=$(host_ip "$i")" --vault=sev-snp
	start "$i"
done
log "boot 1: $cluster SNP guests make their vaults (on the other host:${remote_nodes% }); consoles in $run/vm*/serial.log"
for ((i = 0; i < cluster; i++)); do
	wait_serial "$i" 'eth-mpc-identity: ' 300 || die "guest $i printed no statement: $run/vm$i/serial.log"
	for _ in 1 2 3 4 5 6 7 8 9 10; do
		! statement "$i" || break
		sleep 1
	done
	statement "$i" || die "guest $i printed no intact statement: $run/vm$i/serial.log"
done
check "boot 1: every guest printed its vault statement ($cluster guests)" true
for ((i = 0; i < cluster; i++)); do
	check "guest $i: an sev-snp vault" test "$(jget vault <"$run/statements/$i.json")" = sev-snp
	check "guest $i: the image wrote its configuration's digest for REPORT_DATA" \
		grep_boot "$i" "SEV-SNP: the node reports configuration $(cat "$run/vm$i/config-identity.configuration")"
	check "guest $i: data disk formatted on first boot" \
		grep_boot "$i" 'eth-mpc-data: data disk /dev/vdb: formatted'
done

# Each report's fields as its chip signed them; the policy pins the build's predicted measurement
# and each node's chip.
policy "$run/policy/probe.json" "$(printf '%096d' 0)" identity "$(printf '%0128d' 0)"
for ((i = 0; i < cluster; i++)); do
	"$hostbin/mpc-admin" check-statement "$run/statements/$i.json" --policy "$run/policy/probe.json" \
		>"$run/vm$i/report.txt" 2>&1 || true
	sed -n 's/.* chip \([0-9a-f]\{128\}\).*/\1/p' "$run/vm$i/report.txt" | head -1 >"$run/vm$i/chip"
	reported="$(sed -n 's/.*measurement \([0-9a-f]\{96\}\).*/\1/p' "$run/vm$i/report.txt" | head -1)"
	log "guest $i report: $(head -1 "$run/vm$i/report.txt")"
	[ -s "$run/vm$i/chip" ] || die "no report in statement $i: $run/vm$i/report.txt"
	check "guest $i: the chip's launch measurement is the build's predicted snp.measurement ($measurement)" \
		test "$reported" = "$measurement"
done
chip_count="$(sort -u "$run"/vm*/chip | wc -l)"
if [ -n "${SNP_REMOTE:-}" ]; then
	check "two hosts, two chips: node 0's $(cut -c1-16 "$run/vm0/chip")…, node $((cluster - 1))'s $(cut -c1-16 "$run/vm$((cluster - 1))/chip")…" \
		test "$chip_count" = 2
fi
policy "$run/policy/identity.json" "$measurement" identity own
policy "$run/policy/other-chip.json" "$measurement" identity "$(printf '%0128d' 0)"
for ((i = 0; i < cluster; i++)); do
	check "guest $i: mpc-admin check-statement accepts the statement (measurement, configuration, chip; VCEK from AMD's KDS)" \
		"$hostbin/mpc-admin" check-statement "$run/statements/$i.json" --policy "$run/policy/identity.json"
done
check "mpc-admin check-statement refuses another chip" \
	bash -c "! '$hostbin/mpc-admin' check-statement '$run/statements/0.json' --policy '$run/policy/other-chip.json' >/dev/null 2>&1"

# Boot 2: the sealed cluster. The peers file names each attested identity at the address the other
# guests reach it (peer_address): its host's and its forwarded p2p port.
addresses=()
for ((i = 0; i < cluster; i++)); do addresses+=("$(peer_address "$i")"); done
python3 - "$run" "${addresses[@]}" <<'PY'
import json, sys
run, addresses = sys.argv[1], sys.argv[2:]
nodes = [{"identity": json.load(open(f"{run}/statements/{i}.json"))["keys"]["identity"],
          "address": address} for i, address in enumerate(addresses)]
json.dump({"format": "eth-mpc-signer/peers", "version": 1, "nodes": nodes},
          open(f"{run}/peers.json", "w"), indent=2)
PY
for ((i = 0; i < cluster; i++)); do stop "$i" || true; done
for ((i = 0; i < cluster; i++)); do
	mkdir -p "$run/vm$i/config-sealed"
	cp "$run/peers.json" "$run/vm$i/config-sealed/peers"
	cp "$op/ca.pem" "$run/vm$i/config-sealed/client-ca"
	cp "$run/approvers/approvers.json" "$run/vm$i/config-sealed/approvers"
	pq_args=()
	[ -z "${SNP_PQ_LOAD:-}${SNP_PQ_REPLACE:-}" ] ||
		read -r -a pq_args <<<"$(pq_sealed "$run/vm$i/config-sealed")"
	# With SNP_PQ_REPLACE, and only then, the first PQ_VOTERS guests are the committee and the
	# others follow it.
	voters="$cluster"
	if [ -n "${SNP_PQ_REPLACE:-}" ]; then
		voters="$PQ_VOTERS"
		pq_args+=("--followers=$((cluster - PQ_VOTERS))")
	fi
	config "$i" sealed "--id=$i" "--participants=$voters" "--peers=$CONFIG/peers" \
		--p2p-listen=0.0.0.0:3000 --https-listen=0.0.0.0:8443 "--client-ca=$CONFIG/client-ca" \
		--no-http "--approvers=$CONFIG/approvers" --vault=sev-snp "${CHAIN_ARGS[@]}" "${pq_args[@]}"
	start "$i"
done
log "boot 2: the sealed cluster of $cluster SNP guests"
for ((i = 0; i < cluster; i++)); do
	ready "$i" 300 || {
		serial_boot "$i" | tail -n 40 >&2
		die "guest $i: no mTLS /upcheck answer within 300 s"
	}
	log "guest $i: the sealed node answers /upcheck over mTLS on port $(api_port "$i")"
done
check "boot 2: every vault opens under its new configuration, and every sealed node answers /upcheck over mTLS ($cluster guests)" true
for ((i = 0; i < cluster; i++)); do
	check "guest $i: boot 2 found its data disk and reports the sealed configuration" \
		sealed_boot "$i"
	check "guest $i: mpc-admin config-rtmr3 gives the configuration the image computed" \
		admin_configuration "$i"
done

# mpc-admin attest: fresh evidence from every node, against the policy, from the TLS key that
# answered; and refused when the policy pins another configuration or chip.
policy "$run/policy/sealed.json" "$measurement" sealed own
policy "$run/policy/sealed-other-configuration.json" "$measurement" other own
policy "$run/policy/sealed-other-chip.json" "$measurement" sealed "$(printf '%0128d' 0)"
policy "$run/policy/sealed-swapped-chip.json" "$measurement" sealed swap
check "mpc-admin attest: every node's fresh evidence and served TLS key verify (VCEK from AMD's KDS)" \
	attest_with sealed --committee "$run/admin/committee.json" --certificates "$run/admin/node-cas.pem"
check "mpc-admin attest refuses a policy with another configuration for node 0" \
	not attest_with sealed-other-configuration
check "mpc-admin attest refuses a policy with another chip" not attest_with sealed-other-chip
if [ "$chip_count" = 2 ]; then
	check "mpc-admin attest refuses node $((cluster - 1)) where the policy pins it to the other host's chip" \
		not attest_with sealed-swapped-chip
fi
check "the committee file holds every node's SNP evidence with its VCEK" \
	python3 -c "
import json, sys
c = json.load(open('$run/admin/committee.json'))
text = json.dumps(c)
sys.exit(0 if text.count('vcek') >= $cluster else 1)"

# SNP_PQ_LOAD: the leanXMSS load (pq-load.sh) instead of the checks below. SNP_PQ_REPLACE: the
# replacement of a lost keyholder (pq-replace.sh).
if [ -n "${SNP_PQ_LOAD:-}${SNP_PQ_REPLACE:-}" ]; then
	if [ -n "${SNP_PQ_REPLACE:-}" ]; then pq_scenario; else pq_load; fi
	log "powering every guest down"
	for ((i = 0; i < cluster; i++)); do stop "$i" || true; done
	log "$(grep -c '^pass' "$run/summary") passed, $(grep -c '^FAIL' "$run/summary" || true) failed: $run/summary"
	exit "$failed"
fi

# A validator key by DKG over mTLS, stored on every node; activated; a duty signed.
check "DKG started through guest 0 over mTLS" \
	test "$(api_status 0 POST /dkg/start "{\"ceremony_id\":\"$CEREMONY\",\"validator\":true}")" = 200
deadline=$((SECONDS + 300))
VALIDATOR_KEY=
until [ -n "$VALIDATOR_KEY" ] || [ $SECONDS -ge $deadline ]; do
	VALIDATOR_KEY="$(api_body 0 GET "/dkg/status/$CEREMONY" | python3 -c '
import json, sys
s = json.load(sys.stdin)
print(s.get("public_key", "") if s.get("status") == "completed" else "")' 2>/dev/null || true)"
	[ -n "$VALIDATOR_KEY" ] || sleep 3
done
[ -n "$VALIDATOR_KEY" ] || die "the DKG did not complete within 300 s"
echo "validator $VALIDATOR_KEY" >"$run/admin/validator"
for ((i = 0; i < cluster; i++)); do
	check "guest $i: the ceremony completed and its share is stored" wait_stored "$i" "$VALIDATOR_KEY" 120
done
check "activation drafted, signed by two approvers and submitted" activate_validator
for ((i = 0; i < cluster; i++)); do
	check "guest $i: the validator key is active" wait_activated "$i" "$VALIDATOR_KEY" 120
done
all=()
for ((i = 0; i < cluster; i++)); do all+=("$i"); done
check "a duty signed through guest 1 over mTLS" duty 1 "${all[@]}"

# Reboot: guest 1 powers down and launches again on the same disks: the chip derives the same
# sealing key, the node unseals and signs.
r=1
before="$(height_above "$r" 0 120)" || before=0
check "guest $r: consensus finalizes blocks (height $before)" test "$before" -gt 0
before="$(height "$r")"
check "guest $r: powers down cleanly" stop "$r"
start "$r"
check "guest $r: unseals and answers /upcheck after the reboot" ready "$r" 300
after="$(height_above "$r" "$before" 180)" || after="$(height "$r")"
check "guest $r: finalizes past $before after the reboot (height ${after:-none})" test "${after:-0}" -gt "$before"
check "guest $r: not formatted again" not grep_boot "$r" 'formatting (first boot)'
check "guest $r: the ceremony is still stored after the reboot" ceremony_stored "$r" "$VALIDATOR_KEY"
check "guest $r: signs a duty after the reboot" duty "$r" "${all[@]}"

# Another image on the last guest: the same disks, its kernel command line one word longer, so
# another launch measurement and another sealing key: its vault does not open; the others sign.
other=$((cluster - 1))
rest=("${all[@]:0:$other}")
alt="$run/alt-image"
mkdir -p "$alt/snp"
for file in vmlinuz initrd OVMF.amdsev.fd; do ln -s "$build/snp/$file" "$alt/snp/$file"; done
ln -s "$build/image" "$alt/image"
printf '%s quiet\n' "$(cat "$build/snp/cmdline")" >"$alt/snp/cmdline"
sync_to "$other" "$alt"
stop "$other" || true
start "$other" "$alt"
check "guest $other with another image (measurement): its vault does not open, no mTLS API" vault_refused "$other"
check "the other $other nodes sign a duty through guest 0" duty 0 "${rest[@]}"
quit "$other"
sleep 3
# A debuggable launch of the release image (policy bit 19): another sealing key, refused too.
SNP_POLICY=0xB0000 start "$other"
check "guest $other launched debuggable (policy 0xB0000): its vault does not open, no mTLS API" vault_refused "$other"
quit "$other"
sleep 3
start "$other"
check "guest $other back on the release image and policy: unseals and answers" ready "$other" 300
check "guest $other: the ceremony is still stored" wait_stored "$other" "$VALIDATOR_KEY" 60
check "every node signs a duty again, through guest $other" duty "$other" "${all[@]}"

log "powering every guest down"
for ((i = 0; i < cluster; i++)); do stop "$i" || true; done
for ((i = 0; i < cluster; i++)); do
	check "guest $i: vault/share-key sealed, no secret_key in the clear on the data disk" no_clear_share_key "$i"
done
{
	echo "snp.measurement $measurement"
	for ((i = 0; i < cluster; i++)); do
		echo "guest $i chip $(cat "$run/vm$i/chip") configuration identity $(cat "$run/vm$i/config-identity.configuration") sealed $(cat "$run/vm$i/config-sealed.configuration")"
	done
} >"$run/measurements"
log "$(grep -c '^pass' "$run/summary") passed, $(grep -c '^FAIL' "$run/summary" || true) failed: $run/summary"
[ "$failed" -eq 0 ]
