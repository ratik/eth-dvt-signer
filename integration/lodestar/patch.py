"""lodestar.patch for the compiled packages of the image, in its working directory."""

import sys

CHANGES = [
    (
        "packages/validator/lib/services/validatorStore.js",
        """        if (signer.type === SignerType.LocalXmss || isForkPostIzar(this.config.getForkName(signingSlot))) {
""",
        """        const isPostIzar = isForkPostIzar(this.config.getForkName(signingSlot));
        if (isPostIzar && signer.type === SignerType.Remote &&
            (!XMSS_SIGNABLE_MESSAGE_TYPES.has(signableMessage.type) || signableMessage.type === SignableMessageType.AGGREGATE_AND_PROOF_V2)) {
            throw Error(`${signableMessage.type} is not signed by a remote signer from Izar on`);
        }
        if (signer.type === SignerType.LocalXmss || (isPostIzar && signer.type !== SignerType.Remote)) {
""",
    ),
    (
        "packages/validator/lib/services/validatorStore.js",
        """    getVrfProof(pubkey, slot) {
        const pubkeyHex = typeof pubkey === "string" ? pubkey : toPubkeyHex(pubkey);
        const signer = this.validators.get(pubkeyHex)?.signer;
""",
        """    async getVrfProof(pubkey, slot) {
        const pubkeyHex = typeof pubkey === "string" ? pubkey : toPubkeyHex(pubkey);
        const signer = this.validators.get(pubkeyHex)?.signer;
        if (signer?.type === SignerType.Remote) {
            const res = await fetch(`${signer.url}/pq/vrf/${pubkeyHex}/${slot}`, { signal: AbortSignal.timeout(2000) });
            if (!res.ok) throw Error(`No VRF proof from the remote signer: ${res.status} ${await res.text()}`);
            const { proof } = await res.json();
            return proof.map((node) => fromHex(node));
        }
""",
    ),
    (
        "packages/validator/lib/services/block.js",
        "VRFProof.serialize(this.validatorStore.getVrfProof(pubkey, slot))",
        "VRFProof.serialize(await this.validatorStore.getVrfProof(pubkey, slot))",
    ),
    (
        "packages/cli/lib/util/format.js",
        """        PublicKey.fromBytes(pubkeyBytes, true);
""",
        """        if (isValidatePubkeyHex(pubkeyHex) && pubkeyBytes.subarray(0, 8).every((byte) => byte === 0)) continue;
        PublicKey.fromBytes(pubkeyBytes, true);
""",
    ),
]

for path, old, new in CHANGES:
    source = open(f"{sys.argv[1]}/{path}").read()
    assert source.count(old) == 1, f"{path}: another Lodestar than the patch is for"
    open(f"{sys.argv[1]}/{path}", "w").write(source.replace(old, new))
