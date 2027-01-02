#!/usr/bin/env bash
# The Prysm devnet of tests/e2e/lodestar.rs (README.md). DIR keeps the network's files; its
# genesis is made by ../lodestar/run.sh.
#
#   run.sh tools DIR               the genesis generator, and Prysm's validator client with
#                                  prysm.patch, built from source into an image
#   run.sh up DIR SIGNER_URL KEY [geth|bogota|reth]  an execution client (go-ethereum unless
#                                  named), Prysm's beacon node, its client for the 63 local
#                                  validators, and the patched client of KEY, which signs at
#                                  SIGNER_URL, as does the BLS key that the validator has until
#                                  the fork
#   run.sh down
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
lodestar="$here/../lodestar/run.sh"

# The images of orb-devnet-1, both built from PRYSM.
PRYSM=dd5846afe03e523fd2ecf6577a38daf10e41f2b4
NODE=ethpandaops/prysm-beacon-chain@sha256:fcdd12055f19ff944116e3009f011384f469167c510b22e012efc1bc46593c09
CLIENT=ethpandaops/prysm-validator@sha256:91f0c50192c73ce54a48a26e6913e45f5ec53373fb8469fa665e184d2ffe601c
IMAGE=eth-dvt-signer-prysm
GO_IMAGE=golang:1.26.10
# As ../lodestar/run.sh has them: the genesis is made with these.
LOCAL=63
RANGE=0:4095
FEE_RECIPIENT=0x1111111111111111111111111111111111111111

tools() {
	"$lodestar" generator "$1"
	mkdir -p "$1/prysm-go" "$1/prysm-image"
	# Fetched unless it is there: after a fetch that failed, the next call fetches again.
	git init -q "$1/prysm"
	git -C "$1/prysm" cat-file -e "$PRYSM^{commit}" 2>/dev/null ||
		git -C "$1/prysm" fetch -q --depth 1 https://github.com/OffchainLabs/prysm "$PRYSM"
	git -C "$1/prysm" checkout -q -f "$PRYSM"
	git -C "$1/prysm" clean -q -f -d
	git -C "$1/prysm" apply "$here/prysm.patch"
	# A plain build, as Prysm's Dockerfile has it: its leanVM module ships the library.
	docker run --rm -u "$(id -u):$(id -g)" -v "$1:/w" -w /w/prysm -e HOME=/w/prysm-go -e GOFLAGS=-buildvcs=false \
		-e GOCACHE=/w/prysm-go/cache -e GOMODCACHE=/w/prysm-go/mod -e CGO_ENABLED=1 -e CGO_CFLAGS=-D__BLST_PORTABLE__ \
		"$GO_IMAGE" go build -o /w/prysm-image/validator ./cmd/validator
	cp "$here/Dockerfile" "$1/prysm-image/"
	docker build -q -t "$IMAGE" --build-arg BASE="$CLIENT" "$1/prysm-image"
}

up() {
	local dir="$1"
	down
	"$lodestar" el "$dir" "${4:-geth}"
	echo password >"$dir/cfg/password.txt"
	local run=(docker run -d --network host -v "$dir/cfg:/cfg:ro")
	# No peers: the node counts itself synced, and publishes without waiting for a peer.
	"${run[@]}" --name pqp-bn "$NODE" --accept-terms-of-use --datadir /tmp/bn --disable-monitoring \
		--chain-config-file /cfg/config.yaml --genesis-state /cfg/genesis.ssz --contract-deployment-block 0 \
		--execution-endpoint http://127.0.0.1:8551 --jwt-secret /cfg/jwt.hex --suggested-fee-recipient "$FEE_RECIPIENT" \
		--min-sync-peers 0 --no-discovery --minimum-peers-per-subnet 0 --http-port 9596 >/dev/null
	# From Izar on a client speaks to the node over the REST API only.
	local client=(--accept-terms-of-use --datadir /tmp/vc --disable-monitoring --chain-config-file /cfg/config.yaml
		--beacon-rest-api-provider http://127.0.0.1:9596 --suggested-fee-recipient "$FEE_RECIPIENT")
	# `wallet recover` takes the last newline of the file as a part of the mnemonic.
	"${run[@]}" --name pqp-local --entrypoint sh "$CLIENT" -c '
		printf %s "$(cat /cfg/mnemonic.txt)" >/tmp/mnemonic.txt &&
		"$ENTRY" wallet recover --accept-terms-of-use --mnemonic-file /tmp/mnemonic.txt --num-accounts "$0" \
			--skip-mnemonic-25th-word-check true --wallet-dir /tmp/wallet --wallet-password-file /cfg/password.txt &&
		exec "$ENTRY" "$@"' "$LOCAL" "${client[@]}" --wallet-dir /tmp/wallet --wallet-password-file /cfg/password.txt \
		--pq-mnemonic-file /cfg/mnemonic.txt --pq-accounts "0:$((LOCAL - 1))" --xmss-leaves "$RANGE" --vrf-slots "$RANGE" >/dev/null
	# KEY's client has no key of its own. A client finds its validators by their BLS keys and
	# changes to the XMSS keys at the fork, so it gets the validator's BLS key too, as a key of
	# the same signer. A signer that does not have it answers 404, and the validator then does
	# nothing until the fork.
	"${run[@]}" --name pqp-signer "$IMAGE" "${client[@]}" --validators-external-signer-url "$2" \
		--validators-external-signer-public-keys "$(cut -d: -f1 "$dir/cfg/validator.txt")" \
		--pq-external-signer-url "$2" --pq-external-signer-public-keys "$3" >/dev/null
}

down() { docker rm -f pqp-bn pqp-local pqp-signer pql-el >/dev/null 2>&1 || true; }

command="${1:?tools|up|down}"
shift
# DIR as an absolute path: Docker takes a relative one for the name of a volume.
[ $# -eq 0 ] || { mkdir -p "$1" && set -- "$(cd "$1" && pwd)" "${@:2}"; }
"$command" "$@"
