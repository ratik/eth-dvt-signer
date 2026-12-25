"""lodestar.patch for the compiled packages of the image, in its working directory."""

import sys

CHANGES = {
    "packages/validator/lib/services/validatorStore.js": (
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
    "packages/cli/lib/util/format.js": (
        """        PublicKey.fromBytes(pubkeyBytes, true);
""",
        """        if (isValidatePubkeyHex(pubkeyHex) && pubkeyBytes.subarray(0, 8).every((byte) => byte === 0)) continue;
        PublicKey.fromBytes(pubkeyBytes, true);
""",
    ),
}

for path, (old, new) in CHANGES.items():
    source = open(f"{sys.argv[1]}/{path}").read()
    assert source.count(old) == 1, f"{path}: another Lodestar than the patch is for"
    open(f"{sys.argv[1]}/{path}", "w").write(source.replace(old, new))
