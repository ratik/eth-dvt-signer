#!/usr/bin/env bash
# The Lodestar devnet of tests/e2e/lodestar.rs (README.md). DIR keeps the network's files.
#
#   run.sh tools DIR                 the genesis generator and the patched Lodestar image
#   run.sh genesis DIR TIME VALIDATOR [orbit]  a genesis at TIME: 63 local validators, then
#                                    VALIDATOR (a line of the generator's
#                                    --additional-validators); prints its validators root.
#                                    With `orbit`: a core of 16 rich local validators and an
#                                    orbit of 24, so that VALIDATOR can be outside the core.
#                                    With `orbit-swept`: the same, and the core's earnings are
#                                    withdrawn in every payload (not with the mock engine)
#                                    With `contract`: Izar at epoch 4, and an execution genesis
#                                    of Bogota with the EIP-8483 contracts, where the address of
#                                    VALIDATOR's withdrawal credentials has ether; a validator
#                                    may exit after an epoch and is paid out an epoch later
#   run.sh up DIR SIGNER_URL KEY [geth|bogota|reth [BLS_KEY]]  a beacon node, the local
#                                    validators' client, and the client of KEY, which signs at
#                                    SIGNER_URL. With `geth`: a real execution client in place
#                                    of Lodestar's mock. With `bogota` or `reth`: the go-ethereum
#                                    or the Reth of the post-quantum devnets. With BLS_KEY: the
#                                    key the validator has until the fork, at the same signer
#   run.sh generator DIR             the genesis generator alone
#   run.sh el DIR geth|bogota|reth   the execution client alone, for another client's devnet
#                                    (integration/prysm)
#   run.sh send KEY TO VALUE [DATA | CALL ARGS...]  a transaction of the account of the
#                                    private KEY, through the execution client: its calldata,
#                                    or a call as `cast send` takes it; prints its receipt
#   run.sh down
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

BASE=ethpandaops/lodestar:orb-devnet-1@sha256:e70653bc6f01c37d2fca2abf75ab766df1ffcccde3b6acbee622ba0d25fb13db
IMAGE=eth-dvt-signer-lodestar
GENESIS_COMMIT=8c254b3e6b8280961a7abcc047ebf195ee13c2e2
GO_IMAGE=golang:1.26.10
# go-ethereum 1.17.12: it has the Amsterdam fork, whose engine API this Lodestar speaks from Gloas on.
GETH=ethereum/client-go@sha256:c15b6c167df6219101770e571c464e24d69c13f4922164ef189c1415be1bc709
# ethpandaops/geth:hegota-devnet-1 (137e737c), the execution client of hegota-devnet-1 and
# orb-devnet-1: it has Bogota, which takes the requests of the EIP-8483 contracts to the beacon chain.
GETH_BOGOTA=ethpandaops/geth@sha256:db74f364ceace68e70ebc2107429dfaa18bbd8efb3696dcbc21c8d87cb649be1
# ethpandaops/reth:hegota-devnet-1 (84dbb92c), a second execution client with Bogota.
RETH=ethpandaops/reth@sha256:19a01d558c9d2ec26f690d48eefdb92faf22e16d7ea342ea34c1289417edd782
# cast 1.5.1, which signs and sends a transaction.
FOUNDRY=ghcr.io/foundry-rs/foundry@sha256:043752653d5be351c71709091b3db97c4421c907eb40ea294195e7f532aadf46
LOCAL=63
# A public test mnemonic, and small ranges, so that the keys take seconds.
MNEMONIC="giant issue aisle success illegal bike spike question tent bar rely arctic volcano long crawl hungry vocal artwork sniff fantasy very lucky have athlete"
RANGE=0:4095
FEE_RECIPIENT=0x1111111111111111111111111111111111111111

generator() {
	mkdir -p "$1/go"
	if [ ! -x "$1/genesis-gen" ]; then
		[ -d "$1/src" ] || git clone -q https://github.com/ethpandaops/eth-beacon-genesis "$1/src"
		git -C "$1/src" checkout -q "$GENESIS_COMMIT"
		docker run --rm -u "$(id -u):$(id -g)" -v "$1:/w" -w /w/src -e HOME=/w/go -e GOFLAGS=-buildvcs=false \
			-e GOCACHE=/w/go/cache -e GOMODCACHE=/w/go/mod "$GO_IMAGE" \
			go build -o /w/genesis-gen ./cmd/eth-genesis-state-generator
	fi
}

tools() {
	generator "$1"
	mkdir -p "$1/image"
	# The image has the compiled packages only and no compiler: the patch's changes are
	# made to the compiled files.
	local file
	for file in packages/validator/lib/services/{validatorStore,block}.js packages/cli/lib/util/format.js; do
		mkdir -p "$1/image/$(dirname "$file")"
		docker run --rm --entrypoint cat "$BASE" "$file" >"$1/image/$file"
	done
	python3 "$here/patch.py" "$1/image"
	cp "$here/Dockerfile" "$1/image/"
	docker build -q -t "$IMAGE" --build-arg BASE="$BASE" "$1/image"
}

genesis() {
	local time="$2"
	mkdir -p "$1/cfg"
	echo "$MNEMONIC" >"$1/cfg/mnemonic.txt"
	echo "$3" >"$1/cfg/validator.txt"
	sed "s/@GENESIS@/$time/" "$here/config.yaml.in" >"$1/cfg/config.yaml"
	sed "s/@GENESIS@/$(printf 0x%x "$time")/" "$here/genesis.json.in" >"$1/cfg/genesis.json"
	local_validators() { # local_validators START COUNT GWEI
		printf -- '- mnemonic: "%s"\n  start: %s\n  count: %s\n  balance: %s\n  wd_prefix: "0x02"\n  wd_address: "%s"\n' \
			"$MNEMONIC" "$1" "$2" "$3" "$FEE_RECIPIENT"
	}
	if [ "${4:-}" = orbit ] || [ "${4:-}" = orbit-swept ]; then
		# At the fork the core is the CORE_SIZE validators with the most stake: the first 16.
		# Every epoch the orbit is drawn from the others, VALIDATOR among them. A balance over
		# 2,048 ETH is swept. With 2,048 ETH each the core earns over it, and every payload has
		# withdrawals: a real execution client builds them; Lodestar's mock engine does not,
		# and the node then refuses every envelope (WITHDRAWALS_MISMATCH), whoever proposes.
		local core=1024000000000
		[ "$4" = orbit ] || core=2048000000000
		printf 'CORE_SIZE: 16\nORBIT_SIZE: 24\n' >>"$1/cfg/config.yaml"
		{
			local_validators 0 16 "$core"
			local_validators 16 $((LOCAL - 16)) 32000000000
		} >"$1/cfg/mnemonics.yaml"
	else
		local_validators 0 "$LOCAL" 32000000000 >"$1/cfg/mnemonics.yaml"
	fi
	if [ "${4:-}" = contract ]; then
		# VALIDATOR has no leanXMSS key in this genesis: it registers one through the contract.
		# The upgrade to Izar takes the registrations of finalized slots, and epoch 2 is the
		# first one finalized, at the end of epoch 3. bogota.json: the contracts of
		# orb-devnet-1's genesis (sys-asm@38c6ece0, the verifier of lean-xmss@627950c), its
		# contracts of the withdrawal and consolidation requests (EIP-7002, EIP-7251), and its
		# deposit contract: the one of genesis.json.in takes a deposit only from a holder of
		# its tokens.
		local credentials="${3#*:}"
		credentials="${credentials%%:*}"
		sed -i 's/^IZAR_FORK_EPOCH: .*/IZAR_FORK_EPOCH: 4/' "$1/cfg/config.yaml"
		# A validator may exit after an epoch, and is paid out an epoch after its exit: both
		# 256 epochs on mainnet, 27 hours.
		printf 'SHARD_COMMITTEE_PERIOD: 1\nMIN_VALIDATOR_WITHDRAWABILITY_DELAY: 1\n' >>"$1/cfg/config.yaml"
		python3 - "$here/bogota.json" "$1/cfg/genesis.json" "0x${credentials: -40}" <<-'EOF'
			import json, sys
			contracts, path, sender = sys.argv[1:]
			genesis = json.load(open(path))
			genesis["config"]["bogotaTime"] = 0
			genesis["alloc"].update(json.load(open(contracts)))
			genesis["alloc"][sender] = {"balance": hex(1000 * 10**18)}
			json.dump(genesis, open(path, "w"))
		EOF
	fi
	"$1/genesis-gen" beaconchain --config "$1/cfg/config.yaml" \
		--eth1-config "$1/cfg/genesis.json" --mnemonics "$1/cfg/mnemonics.yaml" \
		--additional-validators "$1/cfg/validator.txt" --seed-pq-registrations \
		--xmss-leaves "$RANGE" --vrf-slots "$RANGE" \
		--state-output "$1/cfg/genesis.ssz" --json-output "$1/cfg/state.json" >"$1/genesis.log" 2>&1
	python3 -c 'import json, sys; state = json.load(open(sys.argv[1]))
print(state.get("data", state)["genesis_validators_root"])' "$1/cfg/state.json"
}

lodestar() { # lodestar NAME ARGS...
	local name="$1"
	shift
	docker run -d --name "$name" --network host -v "$dir/cfg:/cfg:ro" "$IMAGE" "$@" >/dev/null
}

el() { # el DIR geth|bogota|reth
	# Its chain starts from the genesis that the beacon state has the hash of, and the beacon
	# node drives it over the engine API. No peers. JSON-RPC for the test.
	local dir="$1"
	docker rm -f pql-el >/dev/null 2>&1 || true
	rm -rf "$dir/el"
	mkdir -p "$dir/el"
	python3 -c 'import secrets; print(secrets.token_hex(32))' >"$dir/cfg/jwt.hex"
	local el=(docker run -d --name pql-el --network host -u "$(id -u):$(id -g)" -v "$dir:/w")
	local ports=(--port 30399 --authrpc.addr 127.0.0.1 --authrpc.port 8551 --authrpc.jwtsecret /w/cfg/jwt.hex
		--http --http.addr 127.0.0.1 --http.port 8545 --http.api eth)
	if [ "$2" = reth ]; then
		"${el[@]}" "$RETH" node --chain /w/cfg/genesis.json --datadir /w/el --log.file.directory /w/el/logs \
			--disable-discovery "${ports[@]}" >/dev/null
	else
		local geth="$GETH"
		[ "$2" = geth ] || geth="$GETH_BOGOTA"
		docker run --rm -u "$(id -u):$(id -g)" -v "$dir:/w" "$geth" init --datadir /w/el /w/cfg/genesis.json \
			>"$dir/geth-init.log" 2>&1
		# A full sync: with the default, a snap sync, it waits for a head to sync to and takes
		# no payload.
		"${el[@]}" "$geth" --datadir /w/el --networkid 3151908 --syncmode full --nodiscover --maxpeers 0 \
			"${ports[@]}" >/dev/null
	fi
}

up() {
	local dir="$1" engine=(--execution.engineMock)
	down
	if [ -n "${4:-}" ]; then
		el "$dir" "$4"
		engine=(--execution.urls http://127.0.0.1:8551 --jwtSecret /cfg/jwt.hex)
	fi
	lodestar pql-bn beacon --dataDir /tmp/bn --paramsFile /cfg/config.yaml --genesisStateFile /cfg/genesis.ssz \
		"${engine[@]}" --sync.isSingleNode --network.allowPublishToZeroPeers --targetPeers 0 --supernode \
		--rest --rest.address 127.0.0.1 --rest.namespace '*' --metrics false --listenAddress 127.0.0.1
	local client=(validator --paramsFile /cfg/config.yaml --beaconNodes http://127.0.0.1:9596 --suggestedFeeRecipient "$FEE_RECIPIENT")
	lodestar pql-local "${client[@]}" --dataDir /tmp/vc --fromMnemonic "$MNEMONIC" --mnemonicIndexes "0..$((LOCAL - 1))" \
		--pq.mnemonicFile /cfg/mnemonic.txt --pq.accounts "0..$((LOCAL - 1))" --pq.xmssLeaves "$RANGE" --pq.vrfSlots "$RANGE" --pq.initLeafRecords
	lodestar pql-signer "${client[@]}" --dataDir /tmp/vc --externalSigner.urls "$2" --externalSigner.pubkeys "$3${5:+,$5}" \
		--defaultGasLimit 60000000
}

send() {
	# The tip is named: go-ethereum builds no transaction under its minimum (0.001 gwei) into a
	# payload, and on a chain without transactions it suggests a tip of 1 wei.
	docker run --rm --network host --entrypoint cast "$FOUNDRY" send --json --rpc-url http://127.0.0.1:8545 \
		--private-key "$1" --value "$3" --priority-gas-price 1gwei --gas-price 20gwei "$2" "${@:4}"
}

down() { docker rm -f pql-bn pql-local pql-signer pql-el >/dev/null 2>&1 || true; }

command="${1:?tools|generator|genesis|el|up|send|down}"
shift
# DIR as an absolute path: Docker takes a relative one for the name of a volume.
case "$command" in send | down) ;; *) mkdir -p "$1" && set -- "$(cd "$1" && pwd)" "${@:2}" ;; esac
"$command" "$@"
