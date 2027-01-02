#!/usr/bin/env bash
# The Teku devnet of tests/e2e/lodestar.rs (README.md). DIR keeps the network's files; its
# genesis is made by ../lodestar/run.sh.
#
#   run.sh tools DIR               the genesis generator, and Teku's image with the validator
#                                  client of teku.patch, built from source
#   run.sh up DIR SIGNER_URL KEY [geth|bogota|reth [BLS_KEY]]  an execution client
#                                  (go-ethereum unless named) and one Teku: the beacon node, the
#                                  63 local validators, and KEY, which signs at SIGNER_URL, as
#                                  does BLS_KEY, the key the validator has until the fork
#   run.sh down
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
lodestar="$here/../lodestar/run.sh"

# The image of orb-devnet-1, built from TEKU.
TEKU=b559d316b1bbbd3e3a8554dffa138aabce13e52b
BASE=ethpandaops/teku@sha256:c6165025af5ec1da190c0252e86c47814a50d336a88cb9abbbf7d59b35f19af5
IMAGE=eth-dvt-signer-teku
# Temurin 25.0.5: Teku builds with JDK 25.
JDK=eclipse-temurin@sha256:a3004be8af9de358fb952d3535a3c3475d16d32430b9dff29f91a6fb8f9c8677
# eth2-val-tools a75bec2: Teku derives no key from a mnemonic, and takes keystores. Not a later
# build: from ad2996f on the checksum of an ERC-8519 keystore covers the public key, and this
# Teku does not read it.
KEYS=ethpandaops/eth2-val-tools@sha256:1abe868bd9cc8a7f8444a09b0c8d8cd4f171f03d1fca69b7b6773c211814bf11
# As ../lodestar/run.sh has them: the genesis is made with these.
LOCAL=63
RANGE=0:4095
FEE_RECIPIENT=0x1111111111111111111111111111111111111111

tools() {
	"$lodestar" generator "$1"
	mkdir -p "$1/teku-gradle" "$1/teku-image"
	# Fetched unless it is there: after a fetch that failed, the next call fetches again.
	git init -q "$1/teku"
	git -C "$1/teku" cat-file -e "$TEKU^{commit}" 2>/dev/null ||
		git -C "$1/teku" fetch -q --depth 1 https://github.com/Consensys-Incorporated/teku "$TEKU"
	git -C "$1/teku" checkout -q -f "$TEKU"
	git -C "$1/teku" clean -q -f -d
	git -C "$1/teku" apply "$here/teku.patch"
	# The patch is in the validator client alone: its jar takes the place of the image's.
	docker run --rm -u "$(id -u):$(id -g)" -v "$1:/w" -w /w/teku -e HOME=/w/teku-gradle \
		-e GRADLE_USER_HOME=/w/teku-gradle "$JDK" ./gradlew --no-daemon -q :validator:client:jar
	cp "$1"/teku/validator/client/build/libs/teku-validator-client-*.jar "$1/teku-image/teku-validator-client-develop.jar"
	cp "$here/Dockerfile" "$1/teku-image/"
	docker build -q -t "$IMAGE" --build-arg BASE="$BASE" "$1/teku-image"
}

up() {
	local dir="$1"
	down
	"$lodestar" el "$dir" "${4:-geth}"
	# Teku takes a whole config and no part of one: its own mainnet values, which the other
	# clients have by default, with the devnet's in their place.
	python3 - "$dir/teku/ethereum/spec/src/main/resources/tech/pegasys/teku/spec/config/configs/mainnet.yaml" \
		"$dir/cfg/config.yaml" >"$dir/cfg/teku.yaml" <<-'EOF'
		import sys
		base, devnet = sys.argv[1:]
		own = dict(line.split(":", 1) for line in open(devnet) if ":" in line)
		for line in open(base):
		    key = line.split(":", 1)[0]
		    print(f"{key}:{own.pop(key)}" if key in own else line, end="")
		print("".join(f"{key}:{value}" for key, value in own.items()), end="")
	EOF
	# The local validators' keystores: the BLS keys they sign with until the fork, and the
	# leanXMSS keys (ERC-8519) from the fork on. Teku takes each as NAME.json with NAME.txt.
	rm -rf "$dir/teku-keys"
	mkdir -p "$dir/teku-keys/pq/teku-keys" "$dir/teku-keys/pq/teku-secrets"
	local mnemonic tool key
	mnemonic="$(cat "$dir/cfg/mnemonic.txt")"
	tool=(docker run --rm -u "$(id -u):$(id -g)" -v "$dir/teku-keys:/k" "$KEYS")
	"${tool[@]}" keystores --insecure --source-mnemonic "$mnemonic" --source-min 0 --source-max "$LOCAL" \
		--out-loc /k/bls >"$dir/teku-keys.log" 2>&1
	"${tool[@]}" pq-keys --gpu off --mnemonic "$mnemonic" --chain-id 3151908 --source-min 0 --source-max "$LOCAL" \
		--xmss-leaves "$RANGE" --vrf-slots "$RANGE" --out-loc /k/pq >>"$dir/teku-keys.log" 2>&1
	for key in "$dir"/teku-keys/pq/keys/*; do
		cp "$key/voting-keystore.json" "$dir/teku-keys/pq/teku-keys/$(basename "$key").json"
		cp "$dir/teku-keys/pq/secrets/$(basename "$key")" "$dir/teku-keys/pq/teku-secrets/$(basename "$key").txt"
	done
	# On a network with PQ a validator client runs in the node's process. No peers: the node
	# counts itself in sync. KEY is a key of the remote signer, in its 48-byte form.
	docker run -d --name pqt-bn --network host -v "$dir/cfg:/cfg:ro" -v "$dir/teku-keys:/keys:ro" "$IMAGE" \
		--network /cfg/teku.yaml --genesis-state /cfg/genesis.ssz --data-path /tmp/teku \
		--ee-endpoint http://127.0.0.1:8551 --ee-jwt-secret-file /cfg/jwt.hex \
		--p2p-discovery-enabled=false --Xstartup-target-peer-count=0 \
		--rest-api-enabled --rest-api-interface 127.0.0.1 --rest-api-port 9596 \
		--validators-proposer-default-fee-recipient "$FEE_RECIPIENT" \
		--validator-keys /keys/bls/teku-keys:/keys/bls/teku-secrets,/keys/pq/teku-keys:/keys/pq/teku-secrets \
		--validators-keystore-locking-enabled=false \
		--xmss-leaves "$RANGE" --vrf-slots "$RANGE" \
		--validators-external-signer-url "$2" --validators-external-signer-public-keys "$3${5:+,$5}" >/dev/null
}

down() { docker rm -f pqt-bn pql-el >/dev/null 2>&1 || true; }

command="${1:?tools|up|down}"
shift
# DIR as an absolute path: Docker takes a relative one for the name of a volume.
[ $# -eq 0 ] || { mkdir -p "$1" && set -- "$(cd "$1" && pwd)" "${@:2}"; }
"$command" "$@"
