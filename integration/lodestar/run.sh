#!/usr/bin/env bash
# The Lodestar devnet of tests/e2e/lodestar.rs (README.md). DIR keeps the network's files.
#
#   run.sh tools DIR                 the genesis generator and the patched Lodestar image
#   run.sh genesis DIR TIME VALIDATOR  a genesis at TIME: 63 local validators, then VALIDATOR
#                                    (a line of the generator's --additional-validators);
#                                    prints its validators root
#   run.sh up DIR SIGNER_URL KEY     a beacon node, the local validators' client, and the client
#                                    of KEY, which signs at SIGNER_URL
#   run.sh down
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

BASE=ethpandaops/lodestar:pq-devnet-5@sha256:c276a6a102ebb73ca5a260d41074e893539a256942d00bddbf7f28064a07ba7d
IMAGE=eth-dvt-signer-lodestar
GENESIS_COMMIT=8c254b3e6b8280961a7abcc047ebf195ee13c2e2
GO_IMAGE=golang:1.26.10
LOCAL=63
# A public test mnemonic, and small ranges, so that the keys take seconds.
MNEMONIC="giant issue aisle success illegal bike spike question tent bar rely arctic volcano long crawl hungry vocal artwork sniff fantasy very lucky have athlete"
RANGE=0:4095
FEE_RECIPIENT=0x1111111111111111111111111111111111111111

tools() {
	mkdir -p "$1/go" "$1/image"
	if [ ! -x "$1/genesis-gen" ]; then
		[ -d "$1/src" ] || git clone -q https://github.com/ethpandaops/eth-beacon-genesis "$1/src"
		git -C "$1/src" checkout -q "$GENESIS_COMMIT"
		docker run --rm -u "$(id -u):$(id -g)" -v "$1:/w" -w /w/src -e HOME=/w/go -e GOFLAGS=-buildvcs=false \
			-e GOCACHE=/w/go/cache -e GOMODCACHE=/w/go/mod "$GO_IMAGE" \
			go build -o /w/genesis-gen ./cmd/eth-genesis-state-generator
	fi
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
	printf -- '- mnemonic: "%s"\n  count: %s\n  wd_prefix: "0x02"\n  wd_address: "%s"\n' \
		"$MNEMONIC" "$LOCAL" "$FEE_RECIPIENT" >"$1/cfg/mnemonics.yaml"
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

up() {
	local dir="$1"
	down
	lodestar pql-bn beacon --dataDir /tmp/bn --paramsFile /cfg/config.yaml --genesisStateFile /cfg/genesis.ssz \
		--execution.engineMock --sync.isSingleNode --network.allowPublishToZeroPeers --targetPeers 0 --supernode \
		--rest --rest.address 127.0.0.1 --rest.namespace '*' --metrics false --listenAddress 127.0.0.1
	local client=(validator --paramsFile /cfg/config.yaml --beaconNodes http://127.0.0.1:9596 --suggestedFeeRecipient "$FEE_RECIPIENT")
	lodestar pql-local "${client[@]}" --dataDir /tmp/vc --fromMnemonic "$MNEMONIC" --mnemonicIndexes "0..$((LOCAL - 1))" \
		--pq.mnemonicFile /cfg/mnemonic.txt --pq.accounts "0..$((LOCAL - 1))" --pq.xmssLeaves "$RANGE" --pq.vrfSlots "$RANGE" --pq.initLeafRecords
	lodestar pql-signer "${client[@]}" --dataDir /tmp/vc --externalSigner.urls "$2" --externalSigner.pubkeys "$3" \
		--defaultGasLimit 60000000
}

down() { docker rm -f pql-bn pql-local pql-signer >/dev/null 2>&1 || true; }

command="${1:?tools|genesis|up|down}"
shift
"$command" "$@"
