# Quick start: a leanXMSS validator on SEV-SNP

Research, cargo feature `pq`: never for a key that holds value. This page goes from a checkout to
a validator whose post-quantum key four sealed nodes hold (3 of 4), and Lodestar attesting with
it. Every step names the document that explains it.

One SNP server runs the four guests here, which is enough to try everything and protects against
nothing that takes the whole server. Two servers: [below](#on-more-than-one-server).

These commands ran as they are written on 2026-12-31, by a script made of this page's own `sh`
blocks, on a rented server (Scaleway EM-I320E-NVME: EPYC 8224P, Siena; Linux 7.0, QEMU 10.2.1), with
Lodestar's `orb-devnet-1` (Izar with PQ Orbit). Not as written: step 1, whose image and tools were
built elsewhere, a shorter wait for the genesis, and `attest` tried again until the guests are up.
From the first boot to an active key took under 4 minutes. The chain paid the validator's vote of
epoch 2 and has blocks of it. Through the gateway an attestation took 0.49 to 0.73 s, a PTC vote
0.32 to 0.78 s, a block 0.45 s, the envelope of its payload 0.32 to 0.33 s, proposer preferences
0.42 to 0.78 s. After step 8 the guests came back with the key, the same count of leaves, and the
VRF tree.

The same day with a real key (step 6, `log_leaves` 18 and no `vrf_depth`): the ceremony took 2
hours 32 minutes on these guests of 4 vCPUs, 77 minutes for the dealer and 75 for the three other
keyholders at once. The rest went the same way: the vote of epoch 2 paid, a block of the
validator, every kind of request signed in 0.27 to 0.89 s, and after a restart the same 262,134
leaves and a VRF proof of the tree of 2^32 slots.

No SNP server? [integration/lodestar](../integration/lodestar/README.md) runs the same devnet
against four plain processes, by one test.

## 0. What you need

- **The SNP server**, root on it: EPYC Milan, Genoa, Siena or Turin as bare metal, with SNP on in
  the BIOS, Linux 6.11 or later and QEMU 9.1 or later ([tee.md](tee.md#the-sev-snp-platform)).
  `mtools`, `dosfstools`, `openssl`, `python3`, `curl`, Docker. 16 GB of memory for the guests.
- **An anchor**: a bucket the nodes can add to and nobody can delete from, and a key that writes
  it. A leanXMSS key does not work without one ([anchor.md](anchor.md#the-bucket)).
- **The Internet from the guests**: the anchor and AMD's key service (`kdsintf.amd.com`). The
  guests ask the host's first `nameserver` of `/etc/resolv.conf`: it must answer.

Check the server:

```sh
cat /sys/module/kvm_amd/parameters/sev_snp   # Y
ls /dev/sev /dev/kvm
qemu-system-x86_64 --version                 # 9.1 or later
```

Run everything below as root, in one shell, from the repository. The variables:

```sh
export RUN=$HOME/pq-snp                 # everything this page makes
export ANCHOR=gs://my-anchor-bucket/pq  # s3:// works too, see anchor.md
export ANCHOR_KEY=$HOME/anchor-key.json # a service account key that writes it
export PEER_HOST=10.0.2.2               # the host, as QEMU's guests see it
export CONFIG=/run/eth-mpc-signer/config # where a guest finds its configuration
mkdir -p $RUN/operator $RUN/approvers $RUN/admin $RUN/statements
```

## 1. Build

The sealed image with `pq`, on any Docker host with `/dev/kvm` (15 to 40 minutes; it also tests the
image under QEMU), then the operator's tools:

```sh
TEE_FEATURES=pq TEE_REPRO=0 TEE_GOTPM=0 integration/ethereum/scripts/env.sh tee-qemu
cargo build --locked --release --features pq --bin mpc-admin --bin mpc-gateway
```

The run's directory (`~/eth-mpc-it/tee/runs/<time>/`) has the build in `release-a/`. If it was made
elsewhere, copy `release-a/` and the two tools to the server. Then:

```sh
export BUILD=$(ls -d $HOME/eth-mpc-it/tee/runs/*/release-a | tail -1)
export BIN=$PWD/target/release
export MEASUREMENT=$(sed -n 's/^snp.measurement //p' $BUILD/measurements)
echo $MEASUREMENT    # what every guest of this image must report
```

## 2. The devnet's genesis

A node pins its network for good at its first sealed start, so the network comes first. This one is
Lodestar's, with the post-quantum fork (Izar) at epoch 1. For another network take its values and
skip `run.sh`.

```sh
integration/lodestar/run.sh tools $RUN/lodestar
export GENESIS_TIME=$(($(date +%s) + 2400))    # 40 minutes to do steps 3 to 6
export BLS=0xaf61f263addfb41c46d66e60ecfb598a5942f648f58718b6b4e4c92019fdb12328efbff98703134bcf28e9c1fab4bb60
export CREDENTIALS=0x0200000000000000000000001111111111111111111111111111111111111111
validator() { echo "$BLS:$CREDENTIALS::$1:$2"; }    # leanXMSS key, VRF root
export GENESIS_ROOT=$(integration/lodestar/run.sh genesis $RUN/lodestar $GENESIS_TIME \
  "$(validator 0x$(printf '01%.0s' {1..40}) 0x$(printf '02%.0s' {1..40}))")
echo $GENESIS_ROOT
```

The leanXMSS key does not exist yet: the genesis is made again with it in step 6. Its root does
not change, because it covers the BLS keys only. `BLS` is the key the validator has before the
fork; nobody signs with it.

## 3. Operator and approvers

The operator's CA and client certificate open the nodes' API. Any two of the three approvers
authorize what changes trust ([administration.md](administration.md)). Real approvers keep their
keys on machines of their own.

```sh
cd $RUN/operator
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj /CN=operator-ca \
  -keyout ca-key.pem -out ca.pem -addext basicConstraints=critical,CA:true \
  -addext keyUsage=critical,keyCertSign,cRLSign
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=operator \
  -keyout client-key.pem -out client.csr
printf 'basicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n' >client.ext
openssl x509 -req -in client.csr -CA ca.pem -CAkey ca-key.pem -CAcreateserial -days 30 \
  -extfile client.ext -out client.pem
cd -
keys=$(for i in 0 1 2; do $BIN/mpc-admin approver-key --output $RUN/approvers/$i.key; done)
python3 -c 'import json, sys
print(json.dumps({"threshold": 2, "approvers": sys.argv[1].split()}))' "$keys" >$RUN/approvers/approvers.json
```

## 4. First boot: each guest makes its keys

`launch.sh` starts one guest: the image, a directory with its configuration, its data disk. The
first configuration only makes the vault, sealed to this chip and this image, and prints the
node's public statement on the console.

```sh
start() {    # start NODE CONFIGURATION: the guest in the background, its console in serial.log
  SNP_API_LISTEN=127.0.0.1:$((19000 + $1)) SNP_P2P_LISTEN=127.0.0.1:$((13000 + $1)) \
    SNP_MONITOR=$RUN/vm$1/monitor.sock setsid integration/tee/snp/launch.sh $BUILD \
    $RUN/vm$1/$2 $RUN/vm$1/data.raw snp-node$1 >>$RUN/vm$1/serial.log 2>&1 </dev/null &
}
stop() {     # stop NODE: a clean power-down, which keeps the node's leaves
  python3 integration/tee/lib/vm.py monitor $RUN/vm$1/monitor.sock system_powerdown >/dev/null
  while pgrep -f "name snp-node$1 " >/dev/null; do sleep 1; done
}
for i in 0 1 2 3; do
  mkdir -p $RUN/vm$i/identity
  truncate -s 8G $RUN/vm$i/data.raw
  printf '%s\n' identity --id=$i --tls-san=127.0.0.1 --vault=sev-snp >$RUN/vm$i/identity/args
  start $i identity
done
```

After about a minute each console has the statement:

```sh
statement() {
  tr -d '\r' <$RUN/vm$1/serial.log | grep -ao 'eth-mpc-identity: [A-Za-z0-9+/=]*' | tail -1 |
    cut -d' ' -f2 | base64 -d >$RUN/statements/$1.json
}
for i in 0 1 2 3; do
  until statement $i && [ -s $RUN/statements/$i.json ]; do sleep 3; done
  python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["keys"]["identity"])' $RUN/statements/$i.json
  stop $i
done
```

## 5. The sealed cluster

**What to trust.** `check-statement` shows what the chip signed: the chip's ID, the firmware's
versions (TCB) and the measurement. A policy pins them ([tee.md](tee.md#the-sev-snp-platform)).
The first one is refused on purpose, it only shows the report:

```sh
policy() {   # policy [CONFIGURATIONS]: the policy of this image on these chips
  python3 - "$MEASUREMENT" "$RUN" "${1:-}" <<'PY'
import json, sys
measurement, run, configurations = sys.argv[1:]
policy = {"platform": "sev-snp", "products": ["Milan", "Genoa", "Turin"], "measurements": [measurement],
          "min_tcb": {"boot_loader": 0, "tee": 0, "snp": 0, "microcode": 0},
          "chip_ids": {str(i): [open(f"{run}/vm{i}/chip").read().strip()] for i in range(4)}}
if configurations:
    policy["configuration"] = {str(i): [c] for i, c in enumerate(configurations.split())}
print(json.dumps(policy))
PY
}
for i in 0 1 2 3; do printf '%0128d' 0 >$RUN/vm$i/chip; done
policy >$RUN/probe.json
for i in 0 1 2 3; do
  $BIN/mpc-admin check-statement $RUN/statements/$i.json --policy $RUN/probe.json >$RUN/vm$i/report.txt 2>&1 || true
  sed -n 's/.* chip \([0-9a-f]\{128\}\).*/\1/p' $RUN/vm$i/report.txt | head -1 >$RUN/vm$i/chip
  head -1 $RUN/vm$i/report.txt
done
policy >$RUN/dealer-policy.json
for i in 0 1 2 3; do
  $BIN/mpc-admin check-statement $RUN/statements/$i.json --policy $RUN/dealer-policy.json
done
```

The four must pass. For anything but a trial, raise `min_tcb` to the versions the reports show.

**The configuration** of each node: its peers, who may call it, who approves, the network, the
anchor, and the policy a leanXMSS dealer must meet.

```sh
python3 - $RUN $PEER_HOST >$RUN/peers.json <<'PY'
import json, sys
run, host = sys.argv[1:]
print(json.dumps({"format": "eth-mpc-signer/peers", "version": 1, "nodes": [
    {"identity": json.load(open(f"{run}/statements/{i}.json"))["keys"]["identity"],
     "address": f"{host}:{13000 + i}"} for i in range(4)]}))
PY
export FORKS=phase0=0x10000038@0,altair=0x20000038@0,bellatrix=0x30000038@0,capella=0x40000038@0,deneb=0x50000038@0,electra=0x60000038@0,fulu=0x70000038@0,gloas=0x80000038@0,heze=0x90000038@0,izar=0xa0000038@1
chain="--eth-genesis-time=$GENESIS_TIME --eth-seconds-per-slot=6 --eth-genesis-validators-root=$GENESIS_ROOT --eth-fork-schedule=$FORKS"
for i in 0 1 2 3; do
  c=$RUN/vm$i/sealed; mkdir -p $c
  cp $RUN/peers.json $c/peers
  cp $RUN/operator/ca.pem $c/client-ca
  cp $RUN/approvers/approvers.json $c/approvers
  cp $RUN/dealer-policy.json $c/pq-dealer-policy
  install -m 600 $ANCHOR_KEY $c/anchor-key
  printf '%s\n' --id=$i --participants=4 --peers=$CONFIG/peers --vault=sev-snp \
    --p2p-listen=0.0.0.0:3000 --https-listen=0.0.0.0:8443 --client-ca=$CONFIG/client-ca --no-http \
    --approvers=$CONFIG/approvers --anchor=$ANCHOR --anchor-service-account=$CONFIG/anchor-key \
    --pq-dealer-policy=$CONFIG/pq-dealer-policy $chain >$c/args
  start $i sealed
done
```

**Check the running nodes.** The policy now also pins each node's configuration. `attest` asks
every node for fresh evidence and writes the certificates that the other commands trust:

```sh
policy "$(for i in 0 1 2 3; do $BIN/mpc-admin config-rtmr3 $RUN/vm$i/sealed | sed -n 's/^snp_configuration //p'; done)" >$RUN/policy.json
export NODES=https://127.0.0.1:19000,https://127.0.0.1:19001,https://127.0.0.1:19002,https://127.0.0.1:19003
admin() {
  $BIN/mpc-admin --nodes $NODES --tls-cert $RUN/operator/client.pem --tls-key $RUN/operator/client-key.pem "$@"
}
admin attest --policy $RUN/policy.json --committee $RUN/admin/committee.json --certificates $RUN/admin/node-cas.pem
admin --tls-node-ca $RUN/admin/node-cas.pem status
```

If `attest` finds no node, give the guests a minute, then read `$RUN/vm0/serial.log`.

## 6. The validator's key

Everything that changes trust is drafted, signed by two approvers and submitted:

```sh
approved() {  # approved OPERATION REQUEST
  local file=$RUN/admin/$1.json
  admin --tls-node-ca $RUN/admin/node-cas.pem draft $1 --request "$2" --output $file
  for k in 0 1; do
    # Without --yes it asks first: an approver reads what it prints, then agrees.
    $BIN/mpc-admin sign --command $file --key $RUN/approvers/$k.key --output $file.$k --yes
  done
  admin --tls-node-ca $RUN/admin/node-cas.pem submit --command $file.0 --command $file.1
}
node() {      # node PATH: ask node 0 (curl takes only the first of the four CAs, node 0's)
  curl -s --cacert $RUN/admin/node-cas.pem --cert $RUN/operator/client.pem \
    --key $RUN/operator/client-key.pem https://127.0.0.1:19000$1
}
field() { python3 -c 'import json, sys; v = json.load(sys.stdin)[sys.argv[1]]; print(v if isinstance(v, str) else json.dumps(v))' $1; }
```

**The ceremony.** Node 0 deals: it makes the key and seals a share to each of the four. The others
check that it is this image on these chips first.

```sh
approved pq-start "$(python3 - $RUN $CREDENTIALS <<'PY'
import json, sys
run, credentials = sys.argv[1:]
nodes = [json.load(open(f"{run}/statements/{i}.json"))["keys"]["identity"] for i in range(4)]
print(json.dumps({"ceremony_id": "approved.first", "participants": nodes, "dealer": nodes[0],
                  "log_leaves": 10, "vrf_depth": 10, "withdrawal_credentials": credentials}))
PY
)"
until [ "$(node /pq/status/approved.first | field installed 2>/dev/null)" = true ]; do sleep 2; done
node /pq/status/approved.first
```

`log_leaves` 10 and `vrf_depth` 10 give a small test key in under a minute: 1,023 signatures, and slots
0 to 1,023 for its blocks. A real key has `log_leaves` 18 (about 3 years) and no `vrf_depth`: its
VRF tree has 2^32 slots, takes two and a half hours on these guests of 4 vCPUs (set
`GENESIS_TIME` in step 2 past it), and each key needs about 1.3 GB on every node's data disk.

**Into the genesis**, with the same root as before:

```sh
XMSS=$(node /pq/status/approved.first | field public_key)
VRF=$(node /pq/status/approved.first | field vrf_root)
[ "$(integration/lodestar/run.sh genesis $RUN/lodestar $GENESIS_TIME "$(validator $XMSS $VRF)")" = $GENESIS_ROOT ] && echo same root
```

A network that already runs takes the key by the EIP-8483 registration instead: `pq-register`
([administration.md](administration.md#leanxmss-keys-research-pq)).

**Activation** binds the key to the chain, and the policy says whom its blocks may pay. A
validator client names the key by 48 bytes: eight zero bytes, then the key.

```sh
export KEY=0x0000000000000000${XMSS#0x}
approved activate "{\"public_key\": \"$KEY\", \"genesis_validators_root\": \"$GENESIS_ROOT\"}"
approved set-registration-policy '{"fee_recipients": ["0x1111111111111111111111111111111111111111"], "gas_limit_min": 30000000, "gas_limit_max": 60000000, "max_future_seconds": 30, "max_age_seconds": 3600}'
```

## 7. The gateway and Lodestar

The gateway checks the nodes' evidence all the time and gives the validator client one plain URL
on loopback ([gateway.md](gateway.md)). Not on its default port 9000, which Lodestar's beacon node
takes:

```sh
$BIN/mpc-gateway --nodes $NODES --tls-cert $RUN/operator/client.pem --tls-key $RUN/operator/client-key.pem \
  --policy $RUN/policy.json $chain --listen 127.0.0.1:9100 --request-log $RUN/gateway.jsonl \
  >$RUN/gateway.log 2>&1 &
until curl -sf http://127.0.0.1:9100/upcheck; do sleep 1; done
curl -s http://127.0.0.1:9100/api/v1/eth2/publicKeys    # the key
```

Lodestar needs the patch that `run.sh tools` put into its image: no validator client asks a remote
signer for leanXMSS signatures yet ([integration/lodestar](../integration/lodestar/README.md)).

```sh
integration/lodestar/run.sh up $RUN/lodestar http://127.0.0.1:9100 $KEY
docker logs -f pql-signer
```

Until the fork its validator is `pending`: nobody signs with the BLS key. From epoch 1 on, 192
seconds after the genesis, it proposes, and from epoch 2 on, when it has found the validator under
its new key (`Validator seen on beacon chain`), it attests: `Published attestations`, once an
epoch. The chain pays only for votes a block included with their signature:

```sh
curl -s -X POST -H 'Content-Type: application/json' -d '["63"]' \
  http://127.0.0.1:9596/eth/v1/beacon/rewards/attestations/2    # after epoch 3
node /pq/status/approved.first | field leaves_remaining
```

At its turn it proposes, about once in two epochs with these 64 validators: `Published beacon
block`, then `Published execution payload envelope`. Nobody aggregates: with PQ Orbit a block
carries the attesters' signatures.

## 8. Stop, restart, clean up

```sh
integration/lodestar/run.sh down
kill %?mpc-gateway
for i in 0 1 2 3; do stop $i; done
```

`start $i sealed` brings a guest back with its key and its state; the certificates of step 5
stay valid (`attest` writes `committee.json` once: give it other file names to attest the guests
again). Stop guests with `stop`: one that is killed gives up to 64 leaves of each key away. The keys exist only in the vaults on
`$RUN/vm*/data.raw`, which open on this chip and this image alone: deleting them, or building
another image, loses the key.

## On more than one server

Four guests on one chip fall together. For two servers or more, as
`integration/tee/snp/cluster.sh` does it with `SNP_REMOTE`:

- `--tls-san` and `NODES` name each guest's server; the peers file has each server's address;
- `SNP_API_LISTEN` and `SNP_P2P_LISTEN` listen on that address, and a firewall admits only the
  peers and the operator;
- everything else is the same: the policy already pins each node to its own chip.

## When something is wrong

| What you see | Why |
| --- | --- |
| A guest prints nothing | `$RUN/vm0/serial.log` has QEMU's own error first: SNP off in the BIOS, or an old QEMU |
| `does not open with this guest` | another image, chip or launch policy than the one that made the vault |
| `refusing to start` and the network | the genesis changed after the node's first sealed start: new data disks, from step 4 |
| `a leanXMSS key needs the anchor` | `--anchor` is missing |
| The ceremony stays without `installed` | the guests do not reach the anchor or AMD's key service; or a node refused the dealer's evidence (its console says so) |
| `404` from the signer | the key is not activated, or it is asked for without the eight zero bytes |
| `412` `registration` | the fee recipient or gas limit is not in the policy |
| `412` `no_leaf_left` | the key is used up: make another |
| `503` | fewer than three keyholders answered |
