# Keys sealed in a TEE

A node can keep its keys in a sealed vault. Cloud KMS releases the vault's data key only to an
attested image on a Confidential VM (Intel TDX). Sealing is optional per node: sealed and plain
nodes run in one network.

This document covers:
- real node identities, the vault and sealing;
- the mTLS API;
- attestation and the checks clients run;
- image upgrades;
- the tests, against a fake of Google's services and on GCP.

`integration/tee` builds the VM image and tests it under QEMU (`integration/tee/README.md`).
`integration/tee/gcp` runs sealed nodes on GCP.

## What it protects, and what not

A node's secrets:

| Secret | Plain vault (`--vault plain`) | Sealed vault (`--vault gcp-tdx`) |
| --- | --- | --- |
| Identity (Ed25519: p2p, votes, DKG transcripts, share acknowledgments, anchor records) | `vault/identity`, owner-only | made in the vault, sealed |
| Shares (`registry-secrets`), dealer seeds and acknowledged dealings (`registry-secrets-pending`) | in the clear | every value sealed |
| Share-encryption key (imported keys) | `vault/share-key` or `--share-encryption-key` | made in the vault, sealed; the flag is refused |
| mTLS server key | `vault/tls-key` | made in the vault, sealed |

The TLS certificate (`vault/tls-certificate.pem`) is public and is never sealed.

**Sealed means:**
- XChaCha20-Poly1305 under a random data key;
- associated data that names the item (for a secret: its partition and key), so ciphertexts
  cannot be swapped;
- the data key on disk only wrapped by a Cloud KMS key (`vault/dek.wrapped`).

**Key release.** KMS releases the data key only to a VM whose attestation token meets the
Workload Identity provider's condition:
- an Intel TDX Confidential VM;
- debug disabled;
- the project, by number;
- an admitted image: its `rtmr1` and `rtmr2` together. RTMR1 holds the boot disk's GPT, GRUB,
  the UKI and its kernel. RTMR2 holds GRUB's commands, the UKI file and the UKI's sections, its
  kernel command line among them, hence the verity root.

The key's IAM binding then names the one VM that may use the key, by instance ID. A TDX token
names a VM by project number and instance ID only, never by name.

### What the node itself refuses

The vault's flags come from the instance metadata, and a host can rewrite it before the first
boot. So the node checks the flags before it sends the data key anywhere:
- **Google's endpoints only** (`Config::check`). When `identity` creates the vault, the node sends
  the new data key to KMS in the clear (`encrypt`). A host that named its own KMS endpoint would
  read it there. Only a build with the `fake-gcp` feature takes another token source, STS, KMS or
  metadata server (`--gcp-token-url`, `--gcp-sts-endpoint`, `--gcp-kms-endpoint`,
  `--gcp-metadata-endpoint`). The QEMU harness's cluster runs such a build. Its release image
  refuses the fake's endpoints (`integration/tee`).
- **Whole names.** The key and the provider must be plain resource names:
  `projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>` and
  `projects/<number>/locations/global/workloadIdentityPools/<pool>/providers/<provider>`, each
  segment only letters, digits, `-` and `_`. The names go into request paths as they are, and a
  name with `..` could reach another project's key.
- **The VM's own project** (`same_project`). Otherwise a host could name a KMS key of its own
  project and grant this VM's principal set its use. Before each STS exchange, the node checks:
  - the metadata server's project number is the token's (`submods.gce.project_number`);
  - the provider's project number is the token's;
  - the key's project is the metadata server's project ID, or the token's project number.

  A token names no project ID, so the node reads the ID from the metadata server. As a result, a
  node's KMS key cannot be in a separate KMS project. Separate the KMS and IAM admins from the
  compute admins with roles within the project, or give each node its own project.

### What a sealed node achieves

- **Disk and backups hold no key in the clear.** Root on the host and the cloud's operators get no
  key from them. On a TDX VM, the TDX module protects the VM's memory from the host.
- **The keys exist only inside the measured image.** The image never exports them, and KMS
  releases the data key to admitted images only.
- **Shares are encrypted only to attested keys** (`mpc-keytool split --attestation-policy`). The
  validator client and the operator's tools talk to the attested TLS key (`mpc-admin attest`,
  `mpc-gateway`).

### What it does not achieve (audit L-31)

- **Cloud admins.** The KMS and IAM admins of a node's project can rebind its key release. Give
  each node its own project or account, with different admins.
- **Physical attacks.** Physical attacks on DRAM (Battering RAM, WireTap, TEE.fail, 2025) are
  outside TDX's model.
- **The rest of the state is in the clear.** The host can still rewrite one node's records
  (L-30, tolerated by `f = 1`) or roll its disk back (countered by the restart floor and the
  anchor).
- **Configuration.** The configuration (flags, peers file, approvers) comes from the VM's
  metadata. It changes between boots, so it is not part of the key release. The image measures it
  into RTMR3. So a host can rewrite a node's configuration, and KMS still releases that node's
  key. Clients refuse such a node when their policy pins each node's configuration (`rtmr3`,
  below): `mpc-admin attest`, `mpc-keytool split`, `mpc-gateway`. Every safety-relevant operation
  stays approver-gated.
- **Recovery.** A sealed node refuses `--allow-missing-consensus-journal` and `--close-epoch-at`.
  A recovery that needs them needs a debug image, and KMS never releases a key to one.
- **Hard resets.** The vTPM counts an unorderly shutdown (a hard reset, a host failure) as a
  failed authorization. After three, it locks out the attestation key that gotpm quotes with
  (dictionary-attack lockout). The node can then neither attest nor unseal. On GCE (2026-11-10),
  the lockout lifted about 15.5 minutes after the third reset, and the node then unsealed on its
  own. Only that node's availability suffers, which `f = 1` tolerates. Restart sealed nodes
  gracefully (`gcloud compute instances stop`, then `start`), not with `reset`.
- **Old shares.** An old sealed share restored from a disk snapshot stays inside the vault. It
  cannot leave it, so erasure after a reshare holds against copying.
- **Client roles.** The mTLS API has no client roles: any certificate of the operator's CA gets
  the whole API. The approvers still gate protected operations (P0). A certificate can be revoked
  (`--revoked-client-certs`, below). On a sealed node, a revocation takes a configuration change
  and a restart.

## Running sealed nodes

1. **Initialize each node's vault on its VM.** `eth-dvt-signer identity` makes the identity, the
   share-encryption key and the TLS key and certificate inside the vault. It prints the node's
   statement: the public keys, the TLS chain and the platform's evidence.

   ```sh
   eth-dvt-signer identity --id 2 --data-dir /data \
     --vault gcp-tdx \
     --gcp-kms-key projects/P/locations/L/keyRings/R/cryptoKeys/node-2 \
     --gcp-wif-provider projects/NUMBER/locations/global/workloadIdentityPools/POOL/providers/PROVIDER \
     --tls-san 10.0.0.4 --tls-san 203.0.113.4
   ```

   - A later run prints the same keys. The first run's `--tls-san` names stay (default:
     `localhost`, `127.0.0.1`).
   - On the image, these flags go into the `args` file after a first line `identity`. Leave out
     `--data-dir` (the image sets it) and add `--gcp-token-socket /run/eth-mpc-signer/token.sock`
     (the token helper, below). The statement goes to the serial console
     (`integration/tee/README.md`).
2. **Write the peers file.** It holds every node's identity and p2p address, in index order, one
   entry per node (`--participants` plus `--followers`). It is the same on every node:

   ```json
   {"format": "eth-mpc-signer/peers", "version": 1,
    "nodes": [{"identity": "0x…", "address": "10.0.0.2:3000"}, …]}
   ```

3. **Start each node** with its vault flags and:
   - `--peers peers.json`;
   - `--https-listen 0.0.0.0:8443 --client-ca operator-ca.pem`: TLS 1.3 only, and a client
     certificate of the operator's CA required;
   - `--revoked-client-certs FILE`, to revoke client certificates (below);
   - `--no-http`, to serve the mTLS listener only.

   Without `--peers`, a node runs with development keys derived from `--id`.

   A sealed node refuses to start:
   - without `--peers`;
   - with a plain vault's files;
   - with `--share-encryption-key`, `--allow-missing-consensus-journal` or `--close-epoch-at`;
   - when an item or a secret does not open;
   - when KMS does not release its data key.
4. **Check the nodes:**

   ```sh
   mpc-admin --nodes https://10.0.0.2:8443,… \
     --tls-cert client.pem --tls-key client-key.pem \
     attest --policy policy.json \
     --committee committee.json --certificates node-cas.pem
   ```

   For each node, `mpc-admin attest`:
   - asks for its evidence with a fresh 32-byte nonce;
   - verifies the token: Google's key set (or `--jwks`), the policy, freshness, and the binding
     of the keys and the nonce;
   - checks that the TLS key that answered is the attested one.

   It refuses a node without evidence, unless `--allow-unattested`. When every node passes, it
   writes two files:
   - the committee, with the evidence, for `mpc-keytool split`;
   - the CAs of the attested nodes. Other `mpc-admin` commands pin them
     (`--tls-node-ca node-cas.pem`). The validator client pins them too (Lighthouse:
     `root_certificate_path`, and `client_identity_path` for its own certificate).
5. **Import keys only to attested nodes:**

   ```sh
   mpc-keytool split … --committee committee.json \
     --attestation-policy policy.json --jwks jwks.json
   ```

   It refuses before it reads the keystore if a member has no evidence, if the evidence fails the
   policy, or if it attests other keys than the committee names.

### Revoking a client certificate

Revoke a stolen operator certificate or a retired gateway with `--revoked-client-certs`:
- **The list.** `--revoked-client-certs FILE` holds one SHA-256 fingerprint of a certificate's
  DER per line, in hex, with or without colons. `#` starts a comment.
  `openssl x509 -in client.pem -noout -fingerprint -sha256 >> FILE` appends one.
- **What is refused.** A listed leaf or intermediate is refused in the handshake. A listed CA of
  `--client-ca` no longer issues clients.
- **In every form.** ECDSA accepts `(r, s)` and `(r, n - s)` alike, so the holder of a revoked
  certificate can re-encode its signature: the certificate still verifies under the operator's
  CA, and its DER, which the list names it by, is another one. The node therefore matches the
  list against both forms (`tls::fingerprints`), whichever one the list was made from. There is
  nothing to do about it in the list: a line `openssl` printed from the certificate the operator
  holds refuses the other form too.
- **When it applies.** The node reads the list again every 5 s (`tls::REVOCATIONS_RELOAD`). A
  change applies to new handshakes at once. A revoked client's open connection closes at its next
  read. If the file no longer reads or parses, the list in force stays, with a warning.
- **On a sealed node** the list is a file of the configuration:
  `/run/eth-mpc-signer/config/revoked-client-certs`, from the instance metadata attribute
  `mpc-revoked-client-certs`. The image writes the configuration once per boot and measures it
  into RTMR3. So a host cannot change the list without a restart and a new RTMR3. To revoke:
  1. write the new list into the node's metadata;
  2. add the new configuration's RTMR3 (`mpc-admin config-rtmr3`) to the clients' policies (the
     gateway's, `mpc-admin`'s), next to the old one;
  3. restart the VM gracefully;
  4. remove the old RTMR3 from the policies.

### The policy

Clients check evidence against a policy file (`policy.json`):

```json
{"issuer": "https://confidentialcomputing.googleapis.com", "audience": "eth-mpc-signer",
 "hwmodel": "GCP_INTEL_TDX", "dbgstat": "disabled-since-boot",
 "rtmr1": ["<GRUB's and the release UKI's>"], "rtmr2": ["<GRUB's commands, the UKI, its command line>"],
 "project_number": "NUMBER",
 "rtmr3": {"0": ["<node 0's configuration>"], "1": ["…"], "2": ["…"], "3": ["…"]},
 "max_age_seconds": 600}
```

| Field | What the token must carry |
| --- | --- |
| `issuer` | `iss`, exactly |
| `audience` | `aud`: the nodes' `--attestation-audience` (default `eth-mpc-signer`) |
| `hwmodel`, `dbgstat` | the same values |
| `rtmr1`, `rtmr2` | `tdx.rtmr1` and `tdx.rtmr2`, each one of the listed values; neither list may be empty |
| `project_number` (optional) | `submods.gce.project_number` |
| `rtmr3` (optional) | `tdx.rtmr3`: one of the values listed for the node's index |
| `max_age_seconds` | `iat` at most this old (60 s of clock skew on `iat`, `nbf` and `exp`) |

- **`rtmr1`, `rtmr2`.** The values are the ones tokens carry. The image build (`integration/tee`)
  predicts them for GCE, and `gcp.sh measure` confirms them against a real token. During an
  upgrade, the lists name the old and the new image.
- **`rtmr3`.** Each node's configuration, by node index: the files written to its instance
  metadata, as its image measures them. With `rtmr3` set, a node it does not name is refused, and
  so is a node whose RTMR3 differs (a host that rewrote its metadata). Without `rtmr3`, the
  configuration is reported, not checked. The committee that `mpc-admin attest` writes carries
  each node's index, for `split`.
- **`mpc-admin config-rtmr3 DIR`** computes the digest and the RTMR3 from the files in `DIR`
  (`args`, `peers`, `client-ca`, `approvers`, ...). It refuses a configuration that no client
  should pin:
  - the sealed vault's test endpoints, `--gotpm` or `--data-dir`;
  - a file flag that names anything but a file of the configuration
    (`/run/eth-mpc-signer/config/<name>`; for `--gcp-token-socket`, the helper's socket). RTMR3
    covers those files only: the data disk is the host's to rewrite.
- **Offline `split`.** For evidence older than `max_age_seconds`, attest again or raise it.

## Upgrading the image

A node keeps its vault across images. Its KMS key wraps the vault's data key, and KMS releases it
to any admitted image on that node's VM. An upgrade therefore admits two images for a while:

1. **Measure the new image** (`gcp.sh measure NEW`) and **admit both** (`gcp.sh admit OLD NEW`).
   The provider's condition names each image's RTMR1 and RTMR2 together. The clients' policy
   names both images' measurements.
2. **Move each node, one at a time,** on its own VM: stop it, replace its boot disk with one of
   the new image, and start it.
   - The instance ID stays, so the key's binding holds.
   - The data disk stays, so the node's state stays.
   - The node unseals the same vault, so its keys, its TLS certificate and the node CA that
     clients pin do not change.

   Check that the node signs before you move the next one.
3. **Retire the old image** (`gcp.sh admit NEW`). From then on, a node that boots the old image
   is refused its key.

A node's configuration does not change in an upgrade, so neither does its RTMR3.

## The `gcp-tdx` platform

- **Token.** `gotpm token --tee-technology tdx --audience A --custom-nonce N` (go-tpm-tools
  v0.4.11) gets a Google Cloud Attestation token for the VM. gotpm sends the TD quote with the
  CCEL table and event log. Google replays the log against the quote's RTMR0 to RTMR2 and parses
  it for a GRUB boot. It does not replay RTMR3, which the image extends from Linux. The token
  carries:
  - `tdx.{mrtd,rtmr0..3}`, `hwmodel`, `dbgstat`, `secboot`;
  - `submods.gce.{zone,project_number,instance_id}` (no project ID, no instance name);
  - `google_service_accounts`;
  - `eat_nonce` (the custom nonce).
- **Boot.** Google's parser refuses an event log without GRUB's measurements in RTMR2 ("no GRUB
  measurements found"). So the image boots GRUB, which chainloads the UKI with no arguments. The
  firmware measures GRUB and the UKI into RTMR1. GRUB measures its commands and the UKI file into
  RTMR2, and systemd-stub adds the UKI's sections.
- **Key release** (`vault/gcp.rs`):
  1. The node asks for a token whose audience is the provider
     (`https://iam.googleapis.com/<provider>`), with no nonce.
  2. It checks the project (`same_project`, above) against the token and the metadata server.
  3. STS exchanges the token for a federated access token (`//iam.googleapis.com/<provider>`)
     if the token meets the provider's condition.
  4. KMS uses that access token: `encrypt` when `identity` creates the vault, `decrypt` on every
     later open (each start, each later `identity` run). The associated data is
     `eth-mpc-signer/dek/v1`. KMS checks the key's binding to the VM's instance ID.

  A `dek.wrapped` made under another `--gcp-kms-key` is refused.
- **Attestation.** For `GET /attestation?nonce=<hex>` (at most 64 bytes, `0x` optional), the node
  asks for a token with `--attestation-audience`. The token's nonce is the binding: SHA-256 over
  `ETH_MPC_SIGNER_ATTESTATION_V1`, then the identity, the share-encryption key, the TLS key's SPKI
  hash (each as `0x`-hex text, empty if absent) and the client's nonce. The hash takes each of
  these after its length (8 bytes, big-endian).
- **Token helper.** On the VM image the node runs as user `mpc`, but TDX reports need root.
  `--gcp-token-socket /run/eth-mpc-signer/token.sock` asks the image's helper, `tee-token`, for
  tokens. systemd runs it as root, one process per connection, on a socket open to group `mpc`
  only. The helper:
  - reads one request line, `{"audience", "nonces"}`, at most 4 KiB;
  - checks the audience (1 to 512 printable ASCII characters, no space) and the nonces (at most
    6, each 10 to 74 lowercase hex characters);
  - runs `gotpm token --tee-technology tdx`;
  - answers the token, or `error: …`.

  Nothing else is reachable through it.
- **Tests.** In a `fake-gcp` build, the token source (`--gcp-token-url`) and the endpoints
  (`--gcp-sts-endpoint`, `--gcp-kms-endpoint`, `--gcp-metadata-endpoint`) can point at a fake. A
  fake issuer's tokens are worthless to the real STS and KMS.

## The `sev-snp` platform

An AMD SEV-SNP guest on a server the operator owns or rents as bare metal: EPYC Milan (7003),
Genoa (9004), Siena (8004; AMD's KDS serves its VCEK as Genoa's) or Turin (9005), with SNP enabled
in the BIOS (SME, SNP, SNP memory coverage, ES ASIDs below the minimum SEV non-ES ASID). No cloud service holds or releases
anything: the chip derives the sealing key, and the operator launches the guest with
`integration/tee/snp/launch.sh`.

What exists: the vault, the evidence and its checks (`mpc-admin attest`, `mpc-keytool split`,
`mpc-gateway`), the image's SNP boot (below), its launch measurement, the launch script. Tested:
the E2E tests with a fake chip (TEE-7); the image's direct boot under QEMU without SNP
(`integration/tee/README.md`); the vault and evidence on real AMD hardware, in a GCP SEV-SNP VM
(`integration/tee/gcp/snp-guest.sh`, below); our image as a four-node cluster on an SNP server
(`integration/tee/snp/cluster.sh`, below).

- **On our own SNP server** (`integration/tee/snp/cluster.sh BUILD HOSTBIN RUN`, run of
  2026-12-07, 60 checks pass). A rented bare-metal server (Scaleway EM-I220E: EPYC 8124P, Siena;
  SEV firmware 1.55.39; Ubuntu 26.04, Linux 7.0, QEMU 10.2) launches four guests of the release
  image with `launch.sh`, as root:
  - every guest's launch measurement, as the chip signed it, is the build's predicted
    `snp.measurement`; each reports the configuration the image computed, and
    `mpc-admin check-statement` accepts it (VCEK from AMD's KDS) and refuses another chip;
  - every vault, made under the `identity` configuration, opens under the sealed one (zero
    `HOST_DATA`, Configuration below); `mpc-admin attest` verifies every node over mTLS and
    refuses another configuration or chip;
  - a validator DKG, its activation by two approvers and signed duties; a guest powered down and
    launched again unseals, keeps its share and signs; the same disks launched with another
    image (one more word on the kernel command line) or debuggable (policy `0xB0000`) do not
    open the vault while the other three sign; the shares on the data disks are sealed.

  The BIOS had memory encryption off: SME, SNP, SNP memory coverage and the minimum SEV non-ES
  ASID (100) were set in iDRAC first.
- **On two SNP servers** (the same script with `SNP_REMOTE`, run of 2026-12-07, 65 checks pass).
  Guests 0 and 1 on the server above (Warsaw), guests 2 and 3 on a second one (Scaleway
  EM-L520E, EPYC 8124P, Paris), over the public Internet: p2p and the mTLS API on each host's
  address. Every check above passes, with the guests on two chips: the same launch measurement on
  both; each node's chip pinned; `mpc-admin attest` refuses node 3 when the policy names the
  other host's chip. The DKG, activation, duties, the reboot and the refused launches (on the
  second host) run across both.

- **The leanXMSS load on SNP guests** (research, `pq`): `cluster.sh` with `SNP_PQ_LOAD=N` runs
  `snp/pq-load.sh` after `mpc-admin attest`, instead of the DKG and the refused launches: N
  validators' keys through approved ceremonies, then bursts of attestations
  ([load-test.md](load-test.md#11-leanxmss-research-pq-measured)). `SNP_ANCHOR` and
  `SNP_ANCHOR_KEY` (required), `SNP_PQ_LEVELS`, `SNP_PQ_REPEATS`, `SNP_PQ_LOG_LEAVES` (default 5),
  `SNP_PQ_KEY_WAIT` (seconds per key, default 600), `SNP_PQ_GLOAS=EPOCH`, and `SNP_DATA_SIZE`
  (each guest's data disk, default 2G; about 1.3 GB of `cpk` per key of 2^18 leaves). `NODES` of 7
  runs seven guests (5 of 7). Two hosts: `SNP_REMOTE`, `SNP_REMOTE_NODES`,
  `SNP_LOCAL_IP`, `SNP_REMOTE_IP`.
- **A lost leanXMSS keyholder replaced on SNP guests** (research, `pq`): `cluster.sh` with
  `SNP_PQ_REPLACE=1` and `NODES` of 5 runs `snp/pq-replace.sh` after `mpc-admin attest`, instead
  of the DKG and the refused launches: the scenario of `integration/tee/lib/pq_replace.sh`, four
  voters and a follower, as under QEMU and on GCP ([Results](#results)). `SNP_ANCHOR` and `SNP_ANCHOR_KEY`
  (required), `PQ_LOG_LEAVES` (default 5), `PQ_VRF_DEPTH` (default 10; 32 is the validator's
  whole tree), `PQ_DEADLINE` (seconds the ceremony, and the new keyholder's tree, may take;
  default 600), `SNP_DATA_SIZE`. A node's approval file is a file of its configuration: the
  script gives a helper the new configuration and launches it again. `PQ_VOTERS=7` with
  `NODES` of 9: a 5-of-7 key, and two keyholders replaced one after the other. With
  `SNP_REMOTE` the guests would be on two hosts and two chips: not run.
- **With two TDX VMs in one cluster** (`gcp.sh mixed`, research build with `pq`, run
  `mixed-20261217T170145Z`, 65 checks pass). Nodes 0 and 1 on GCP Confidential VMs (Intel TDX),
  nodes 2 and 3 as SEV-SNP guests of the same build on two Scaleway servers (EPYC 8124P and
  8024P, Siena; reported TCB `0x1517000000000009`):
  - each platform's policy verifies its own two nodes and refuses the other two;
  - a BLS DKG, its activation and duties through a node of each platform;
  - a leanXMSS dealer ceremony with the dealer on SEV-SNP, whose attestation the TDX nodes
    check; 5 duties through each platform (p50 459 ms on TDX, 526 ms on SEV-SNP), a signing
    root and the EIP-8483 registration's proof of possession, the same 2,264-byte signature from
    both;
  - a node of each platform restarts and unseals; 3 more duties through each;
  - a leaf bound in the anchor for every leanXMSS duty signed, and no node degraded.

- **On GCP** (`integration/tee/gcp/snp-guest.sh BIN RUN`, run of 2026-11-17, 12 checks pass).
  An N2D SEV-SNP VM (AMD Milan, Ubuntu 26.04, Linux 7.0) runs the release `eth-dvt-signer` as
  root. Google launches this guest, so its measurement is Google's firmware's and its HOST_DATA is
  zero; what it shows is the guest side on real hardware:
  - the guest runs at VMPL 0 with `/dev/sev-guest`;
  - `identity --vault sev-snp` makes a sealed vault and opens it again, also after a reboot (the
    same keys);
  - a `dek.wrapped` edited to another TCB version does not open;
  - `mpc-admin check-statement` accepts the statements (VCEK from AMD's KDS, chained to the
    pinned Milan ARK and ASK; the report binds the keys) and refuses another measurement.

  AMD's KDS rate-limits: it answered 429 in the first run. `fetch_vcek` now waits and asks again
  (`Retry-After`, at most 5 times).
- **Boot.** The guest boots the image's kernel, initrd and command line directly, not through
  GRUB and the UKI: the build takes them out of the UKI (`measure.py snp-boot`) and appends
  `root=/dev/mapper/root` (no boot loader tells the initrd its disk). QEMU puts their SHA-256 in
  the launch (`kernel-hashes=on`), and the firmware, OVMF's AmdSev build, refuses a kernel,
  initrd or command line with other hashes. The command line carries the dm-verity root hash, so
  the launch measurement covers the firmware, the kernel, the initrd and the whole root. The
  image's disk is attached read-only.
- **Measurement.** Each build computes it with virtee's `sev-snp-measure` for
  `TEE_SNP_VCPUS` vCPUs of QEMU's `TEE_SNP_VCPU_TYPE` (`integration/tee/versions.env`):
  `snp.measurement` in the build's `measurements`, the policy's `measurements`. Another vCPU count
  or model is another measurement. The firmware is Ubuntu's `ovmf-amdsev` package (Debian builds
  no AmdSev OVMF), pinned by the SHA-256 of the package and of the file.
- **Configuration.** The configuration disk is as for the QEMU harness (`args`, `peers`, ...).
  The image's `config` computes its digest, as on TDX, and writes it to
  `/run/eth-mpc-signer/config.digest` (the guest's tmpfs: the host cannot write it). The node
  puts the digest's first 32 bytes in every report's `REPORT_DATA`, after the binding
  (`attestation::config::snp_configuration`; `mpc-admin config-rtmr3` prints it as
  `snp_configuration`). The image is measured, so the value is what it read from the disk. A
  client that pins a node's `configuration` thus pins its configuration, as `rtmr3` does on TDX.
  The device is the node's (udev: `60-eth-mpc-sev-guest.rules`).
  - **Not `HOST_DATA`.** The host sets `HOST_DATA` at launch, and the secure processor mixes it
    into every derived key, whatever `GUEST_FIELD_SELECT` names (seen on an EPYC 8124P, Siena,
    firmware 1.55.39, 2026-12-07: a vault made under one `HOST_DATA` does not open under
    another). The configuration's digest there would seal the vault to one configuration: a new
    peers file, client CA or flag would lose the node's keys. `launch.sh` launches with zero
    `HOST_DATA`, and clients ignore it. A host that launches with other `HOST_DATA` gets a guest
    whose vault does not open.
- **Launch** (`integration/tee/snp/launch.sh BUILD CONFIG DATA`). QEMU 9.1 or later on a host
  kernel with SNP host support (Linux 6.11 or later, `kvm_amd` `sev_snp=1`), with `/dev/kvm` and
  `/dev/sev`. The guest policy is `0x30000` by default: no debugging, no migration agent. The
  mTLS API and the p2p port are forwarded from the host (`SNP_API_LISTEN`, `SNP_P2P_LISTEN`); the
  peers file names the host's p2p address. QEMU's user network sends the guest's DNS queries to the host's first
  `nameserver` in `/etc/resolv.conf` alone: it must answer (Scaleway's Ubuntu lists `127.0.0.1`
  first, where nothing listens, and a guest there reaches no anchor; `gcp.sh mixed` checks it). The script prints the configuration the node will
  report and the expected measurement. `SNP_MONITOR` gives QEMU's monitor on a Unix socket (a
  clean `system_powerdown`).
- **Image upgrade.** A new image is a new measurement, so a new sealing key: the old vault does
  not open under it. The way to a new image is to replace the node: a new node of the new image
  makes its vault, and resharing gives it a share (R2, [resharing.md](resharing.md)); then the
  old node is retired. Moving a vault to a new image in place (as `gcp-tdx` does, `upgrade.sh`)
  is not done for `sev-snp`.
- **Sealing** (`vault/snp.rs`). The guest device (`/dev/sev-guest`, `--snp-device`) derives a key
  from the chip's VCEK secret with `GUEST_FIELD_SELECT` = policy, measurement and TCB version;
  the secure processor mixes in the launch's `HOST_DATA` too (zero, Configuration above). That key wraps the vault's data key in `dek.wrapped` (`eth-mpc-signer/dek-sev-snp`), with the
  associated data `eth-mpc-signer/dek/sev-snp/v1`.
  - Another image (measurement), a debuggable launch (policy) or another chip gets another key:
    the vault does not open. A copy of the disk on another server does not open either.
  - The TCB version mixed in is the one committed when the vault was made, recorded in
    `dek.wrapped`. After a firmware or microcode update the device still derives the key for it,
    so the vault opens. An edited version gives another key; edited fields are refused.
  - An image update changes the measurement, hence the key (Image upgrade, above).
- **Evidence.** For `GET /attestation?nonce=<hex>`, the node asks the device for a report whose
  `REPORT_DATA` is the binding (above), then its configuration (above; zero outside the image). The evidence is the report (base64,
  `token`) and, with `--snp-vcek FILE`, the chip's VCEK (DER, base64, `vcek`).
- **Verification** (`attestation/snp`). A client accepts the evidence if:
  - the VCEK chains to AMD's root key for the product (ARK and ASK pinned in
    `attestation/snp/amd/`, from AMD's KDS, the ARKs checked against virtee/sev's copies);
  - the VCEK signed the report (ECDSA P-384), the report is from the VCEK's chip and TCB version,
    and it does not mask its chip ID;
  - `REPORT_DATA` is the binding of the evidence's keys and the client's nonce;
  - the guest runs at VMPL 0, cannot be debugged and has no migration agent;
  - the policy allows the measurement and the TCB version (`min_tcb`), and, if it pins them, the
    node's configuration (the last 32 bytes of `REPORT_DATA`) and chip (`chip_ids`).

  A report holds no time: only the client's nonce makes it fresh.
- **Clients.** The same `--policy` flags take an SEV-SNP policy (`attestation/check.rs`): a
  policy with `"platform": "sev-snp"` is one, any other a `gcp-tdx` policy; evidence of the other
  platform is refused. `--jwks` is for `gcp-tdx` only.

  ```json
  {"platform": "sev-snp", "products": ["Genoa"],
   "measurements": ["<launch measurement, hex>"],
   "min_tcb": {"boot_loader": 9, "tee": 0, "snp": 23, "microcode": 72},
   "configuration": {"0": ["<node 0's snp_configuration, from mpc-admin config-rtmr3>"]},
   "chip_ids": {"0": ["<node 0's chip ID>"]}}
  ```

  - `mpc-admin attest` and `mpc-gateway` fetch a node's VCEK from AMD's KDS when the node does
    not attach it, check it like an attached one, and keep it (the gateway for its lifetime).
  - `mpc-admin attest --committee` writes each SEV-SNP member's evidence with its VCEK, so
    `mpc-keytool split --attestation-policy` checks it offline.
- **Tests.** `--snp-fake-chip ID` (`test-hooks` builds) uses a fake chip whose VCEK is its own:
  real clients refuse its evidence. A configuration that a client pins refuses the flag.

## On GCP (`integration/tee/gcp`)

`run.sh COMMAND` runs `gcp.sh COMMAND` on the test server, in the pinned gcloud CLI image.
- No GCP credential is kept on the test server. gcloud reads a one-hour access token of the test
  account (impersonated, narrow roles). The operator's machine writes and refreshes it while a
  command runs.
- The project's own values (its ID and number, the test host's address) are in
  `$IT_HOME/gcp/project.env` on the test host, not in the repository (`project.env.example`
  shows the format).
- `run`, `upgrade` and `up` need `mpc-admin` at `$IT_HOME/gcp/bin/mpc-admin`.

The commands:
- **`setup`** creates the lasting resources, idempotently, and no VM:
  - a bucket for images;
  - a KMS key ring with one key per node;
  - the Workload Identity pool `mpc-tee` and its provider `attestation`: issuer
    `confidentialcomputing.googleapis.com`, `instance_id` mapped from the token, and the
    condition TDX, debug disabled, the project number and the admitted images (none until
    `admit`);
  - each key released to nobody. A run grants `cryptoKeyEncrypterDecrypter` on its key to the
    principal set of its node VM's instance ID, once GCE created the VM. It releases the key to
    nobody again at the end;
  - a firewall rule that admits the mTLS API (port 8443) from the test server only.
- **`image NAME TARBALL [MEASUREMENTS]`** uploads a GCE image (`disk.tar.gz`) built by
  `integration/tee`, and keeps the build's measurements for `measure`.
- **`measure IMAGE`** boots one VM in measure mode and deletes it. From the VM's token and TDX
  event log, it replays the RTMRs and checks them against the token and the build's measurements:
  GRUB and our UKI in RTMR1; GRUB's commands, the UKI and our command line in RTMR2; Google's GRUB
  rule. It keeps the image's RTMR1 and RTMR2 and admits nothing.
- **`admit IMAGE...`** makes the provider admit exactly these measured images. It writes the
  clients' policy naming them (`admitted.policy.json`). Each run writes its own copy with each
  node's `rtmr3` (`mpc-admin config-rtmr3`). `admit` is refused while `run`, `upgrade` or `up`
  holds the cluster.
- **`run IMAGE [DEBUG]`** runs four sealed nodes of an admitted image:
  - vaults made on the VMs, with Google's evidence;
  - the cluster unsealed through Google's STS and KMS;
  - `mpc-admin attest` against Google's key set, each node's configuration pinned;
  - a host's rewrite of node 2's configuration: the node unseals, and `attest` refuses it, and
    only it;
  - DKG, activation, a duty over mTLS;
  - a graceful restart that unseals again;
  - with `DEBUG`, two refusals: node 3's disk under the debug image, its key bound to that VM
    (STS refuses the measurements); and node 3's disk on another VM with the release image (KMS
    refuses: another instance ID).
- **`upgrade OLD NEW`** runs the upgrade above on four sealed nodes. Both images must be measured.
  - the cluster and a validator on OLD, OLD admitted alone;
  - each node moved to NEW on its VM, signing after each move;
  - `attest` under both images, then under NEW alone;
  - OLD retired: a graceful restart still unseals, and a node put back on OLD is refused its key
    (STS) while the others sign. Back on NEW, it signs.
- **`run-validator.sh IMAGE [EPOCHS]`** (on the test host) runs Lighthouse's validator client on
  the integration devnet (`docs/ethereum-devnet.md`). Four sealed nodes on GCP sign. The image
  must be admitted.
  - `gcp.sh up` boots the nodes with the devnet's flags, and `gcp.sh down` deletes them on any
    exit. `gcp.sh logs` copies their serial consoles.
  - Lighthouse signs through `mpc-gateway` (`docs/gateway.md`). The gateway reaches the nodes'
    mTLS API directly, attests each node against the run's policy (Google's key set) and checks
    every signature.
  - One loopback bridge per node serves the driver's own calls (DKG, activation, deposit).
  - The DKG key goes through its whole lifecycle, then EPOCHS epochs of duties (default 10).
  - `gcp.json` splits the latency between the network and the nodes.
- **`anchor-up` / `anchor-down`** create and delete a test anchor bucket. Its retention lasts
  `ANCHOR_RETENTION` (default 1 h) and is not locked. The VMs' account may only create and read
  its objects. While the bucket exists, `run` gives each sealed node `--anchor` under it, one
  prefix per run. The nodes reach GCS with their VM's account, from the metadata server: no key
  leaves the project. The run checks that:
  - at least three nodes wrote records;
  - no node's console shows the anchor unreachable or a record not written;
  - every node confirmed its chain against the records (`GET /status`: `confirmed`).

  A leanXMSS key needs the anchor (`docs/anchor.md`), so `pq` and `mixed` always use the bucket
  and make it if it is missing. `mixed`'s SEV-SNP guests are outside GCP and have no metadata
  server. They write with a key of a service account of their own, `ANCHOR_SA` (default
  `mpc-anchor@<project>`), passed with `--anchor-service-account` in their configuration. That
  account may only create and read the bucket's objects (`anchor-up` binds it). The test account
  cannot make service accounts, so the project's owner makes it and its key once:

  ```sh
  gcloud iam service-accounts create mpc-anchor --project=<project>
  gcloud iam service-accounts keys create ~/eth-mpc-it/gcp/anchor-key.json \
    --iam-account=mpc-anchor@<project>.iam.gserviceaccount.com
  ```

  The key is in the guests' configuration, so the servers' operator can read it: it grants
  nothing more than the guests' own writes. Delete it when the tests end.
- **Research commands (`pq`).** The image and `mpc-admin` built with `pq`
  (`TEE_FEATURES=pq`, [integration/tee/README.md](../integration/tee/README.md)); results in
  [load-test.md](load-test.md#11-leanxmss-research-pq-measured) and above.
  - **`pq IMAGE [MPC-ADMIN]`**: a leanXMSS dealer ceremony on four sealed nodes, every node
    checking the dealer's attestation, with a BLS attestation signed and timed each epoch
    meanwhile. `PQ_LOG_LEAVES` (default 18), `PQ_DEALER` (default node 2), `PQ_VRF_DEPTH` (a
    shallower VRF tree, for a trial), `PQ_DEADLINE` (seconds, default 18000).
  - **`pq-replace IMAGE [MPC-ADMIN]`**: a lost keyholder of a leanXMSS key is replaced by a
    follower, on five sealed nodes: the scenario of `integration/tee/lib/pq_replace.sh`, the
    same as under QEMU (below). `PQ_LOG_LEAVES` (default 5), `PQ_VRF_DEPTH` (default 10: a
    trial; 32 is the validator's tree, hours on four cores), `PQ_DEADLINE` (seconds, default
    600). With `PQ_VOTERS=7`: two keyholders of a 5-of-7 key, on nine nodes. Nine VMs are 36
    CPUs and nine addresses: a region's quota of addresses was 8 in the test project, so
    `NODE_ZONES` puts some nodes in another region, and the project's quota of CPUs in all
    regions must hold 36. Needs every node's key (`gcp.sh setup` makes nine).
  - **`pq-load IMAGE [MPC-ADMIN]`**: bursts of leanXMSS attestations by many validators.
    `PQ_LOAD_KEYS` (default 150), `PQ_LOAD_LEVELS` (default 25,50,100,150), `PQ_LOAD_REPEATS`
    (default 3), `PQ_LOAD_GLOAS=EPOCH` (each burst with a slot's other duties).
  - **`mixed IMAGE MEASUREMENTS [MPC-ADMIN]`**: one cluster of two TDX VMs and two SEV-SNP guests
    on the servers of `SNP_HOSTS` (with `SNP_KEY`, `SNP_DIR`; the guests write the anchor with
    `ANCHOR_KEY`, below). Its run is in [the `sev-snp` platform](#the-sev-snp-platform).
  - Any command: `MACHINE` (default `c3-standard-4`), `NODE_ZONES` (one zone per node, e.g. nodes
    in several regions).
- **VM lifetime.** VMs, their disks and addresses exist only while a command runs. A `trap`
  deletes them on any exit. `run`, `upgrade` and `down` also release every key to nobody. `up`
  leaves its VMs running until `down DIR`. `teardown` removes whatever any command left.

### Results

**Image of run `20261110T182701Z`, europe-west4-a, `c3-standard-4` (2026-11-10):**
- **Measurements.** The token's RTMR1 and RTMR2 were the ones the build predicted, and the event
  log replayed to all four RTMRs.
- **`run`:** 29 of 29 checks (run `run-20261110T221338Z`):
  - real vaults and Google tokens, unsealing through STS and KMS;
  - `mpc-admin attest` against Google's key set, with each node's configuration (RTMR3) pinned;
  - node 2 with a rewritten configuration unsealed, and `attest` refused it alone; back on its
    configuration, it verified again;
  - DKG, activation and duties over mTLS; a restart that unseals again;
  - STS refused the debug image on node 3's disk; KMS refused the release image on another VM.
- **`upgrade`:** 39 of 39 checks (run `upgrade-20261110T222858Z`, image `20261110T182701Z` to
  its version 2, `20261110T212601Z`):
  - each node moved on its own VM: it unsealed the same vault, kept its share, and signed;
  - `attest` passed under both images, then under version 2 alone;
  - with version 2 alone admitted, node 3 back on the old image was refused its key (STS) while
    the other three signed; back on version 2, it signed;
  - version 2's RTMR1 and RTMR2 were the ones its build predicted.
- **The vTPM lockout** (see the limits above) stopped a first `run`, whose node 2 had three hard
  resets. The runs now restart nodes gracefully.
- **`run-validator.sh` (10 epochs, 4 s slots),** through the failover proxy that came before
  `mpc-gateway`:
  - Duties: 10 of 10 epochs attested with the correct target and head; 12 blocks signed, all
    canonical; no error or retry.
  - Latency, Lighthouse's 54 requests end to end: p50 47.5 ms, p95 59.4 ms, max 67 ms. About
    13 ms of that is the network: one round trip from the test host to europe-west4 on a kept
    connection.
  - The coordinator's time: p50 31.8 ms (authorization in consensus p50 23.9 ms, partial
    signatures p50 5.3 ms).
  - The deadline is an attestation a third into the slot: 1.33 s on this devnet, 4 s on
    mainnet.

**`run-validator.sh` through `mpc-gateway`** (2026-11-11, run `20261111T190732Z`, image version
2, 10 epochs):
- **Attestation.** The gateway attested all four nodes (Google's key set; RTMR1, RTMR2 and each
  node's RTMR3; the served TLS key) and used them all. It checked them again every 5 minutes, and
  every check passed. Each check showed on the nodes' consoles as a new token service, about
  301 s apart.
- **Duties.** 59 signing requests, all signed and checked: no hedge, no retry, no invalid
  signature.
- **Latency end to end** (Lighthouse's 54 requests): p50 50.3 ms, p95 95.2 ms, max 98.8 ms
  (through the proxy: p50 47.5 ms). Of that:
  - the coordinator: p50 31.3 ms;
  - the network: p50 13.6 ms, p95 62.6 ms;
  - the gateway itself (signing root and signature check): p50 4.3 ms, max 6.7 ms.
- **Teardown.** The run's own teardown failed: `gcp.sh down` read its third argument for the
  directory. The VMs ran 8 minutes longer, until `run.sh down` deleted them by hand. Fixed: a
  failed teardown now fails the run.

**The node's own checks** ("What the node itself refuses"; 2026-11-12, image
`20261112T065819Z`):
- **QEMU (`tee-qemu`).** 77 of 77 checks, the two builds equal. The cluster ran the
  `release-fake` image. A VM of the release image given the fake's endpoints refused them (`only
  in a test build`) and made no vault.
- **GCP `run`.** 29 of 29 checks (run `run-20261112T071909Z`). Every node passed the project check
  against Google's metadata server: on its first boot, in the cluster, and after a restart.
- **`config-rtmr3`.** It took the harness's sealed configurations, and their RTMR3 values were
  the tokens'.
- **Measurements.** `gcp.sh measure` confirmed the RTMR1 and RTMR2 the build predicted.

**The anchor on GCS** (2026-11-12, image `20261112T112542Z`, run `run-20261112T114459Z`): 32 of
32 checks, the cluster's 29 and the anchor's 3.
- Every sealed node wrote its records to a real bucket (3 to 4 records each), with its VM's
  account from the metadata server.
- After node 1's restart, no node degraded, and every node confirmed its chain against the
  records (`GET /status`: `confirmed`).
- `integration/anchor/check.sh` on the same bucket:
  - the bucket accepted one write, then refused a second create-only write, an overwrite and a
    delete;
  - with no lifecycle rule: PASS;
  - with a Delete rule added for the check: FAIL, as expected (the rule was then cleared).
- The bucket (retention 1 h, not locked) was deleted after the run.
- The image's QEMU run passed too (`tee-qemu`, run `20261112T112542Z`).

**The image with `pq`, under QEMU** (research; 2026-12-28, run `20261228T233137Z`, the tree of
`56ffec7`, which has the replacement of a leanXMSS keyholder;
`TEE_FEATURES=pq integration/ethereum/scripts/env.sh tee-qemu`, 18 minutes):
- 81 of 81 checks. The four sealed VMs made their vaults, ran a DKG over mTLS, signed duties,
  and one of them rebooted, unsealed and signed again; the tampered, debug, measuring and
  direct-boot VMs behaved as the harness expects.
- The two release builds were equal in every value compared: the signer, `tee-token`, gotpm,
  the UKI, GRUB, the verity root hash, the GPT event, the predicted RTMR1 and RTMR2, the
  SEV-SNP launch measurement, and the disk.
- The harness runs no leanXMSS command under QEMU: it shows that the `pq` build makes the
  image, reproducibly, and that its nodes run sealed. The leanXMSS commands on sealed nodes are
  `gcp.sh pq` and `snp/pq-load.sh`, on hardware.

**A lost keyholder of a leanXMSS key replaced, under QEMU** (research; 2026-12-29, run
`20261229T140018Z`, the tree of `9a7bd66`; `TEE_FEATURES=pq integration/ethereum/scripts/env.sh
tee-qemu`, 17 minutes; the scenario is `integration/tee/qemu-pq.sh`, about 90 seconds of them):
- 126 of 126 checks: the 81 of the run above, with the two release builds equal again, and 45
  of the replacement.
- Five more VMs of the image, sealed against the fake of Google's services, with no test hook
  in the node: four voters, which make a 3-of-4 leanXMSS key by a dealer ceremony, and a
  follower. Every node has the image's policy for a dealer and for a new keyholder, an anchor
  (a directory of its data disk) and its operator's approval file.
- Node 3 is powered down for good. The operators of nodes 0 to 2 approve the key's new
  holders: the approval file is a file of the configuration, so each node boots with a new
  configuration and unseals. Two voters are down meanwhile, and consensus goes on when the
  node is back.
- The approvers replace node 3 by the follower with `mpc-admin draft pq-replace`, `sign` and
  `submit`. The follower attests the attempt; each helper's console says that the attestation
  verifies, and that it sealed its part once; every node has the follower as the holder, from
  the key's next leaf.
- The follower gives a VRF proof of the validator, before and after a reboot. With node 2
  powered down the key signs: nodes 0, 1 and the follower are the only quorum left.
- Not here: Google's real attestation and a real TDX guest (the fake stands for both), and the
  anchor in a bucket. Those are the run below.
- 5 of 7, the same day on the same build (`PQ_VOTERS=7`, nine VMs, 3 minutes): 104 of 104
  checks. Seven voters make a 5-of-7 key; nodes 5 and 6 are powered down for good and
  replaced one after the other, each replacement approved by its helpers' operators with a
  boot. Node 7 takes node 5's share from nodes 0 to 4, which the request names, since node 6
  is a holder still; the state then has one pair without mask keys, node 7's with node 6. The
  key signs. Node 8 takes node 6's share from nodes 0 to 4 and node 7, and no pair is without
  mask keys. With nodes 3 and 4 powered down the key signs: nodes 0, 1, 2, 7 and 8, the only
  quorum left. The scenario of 3 of 4 passed again after this change, 45 of 45.

**A lost keyholder of a leanXMSS key replaced, on GCP** (research; 2026-12-29, run
`pq-replace-20261229T143426Z`, the image of the run above, `ems-pq-20261229t140018z`, measured
and admitted that day; `gcp.sh pq-replace`, five `c3-standard-4` VMs with TDX in europe-west4-a,
17 minutes with their creation and deletion):
- 43 of 43 checks, the same scenario as under QEMU, with no test hook in the node. A key of
  2^5 leaves and a VRF tree of 2^10 slots: a trial's, not the validator's whole tree.
- Every node checks a dealer and a new keyholder against the admitted image's policy, with
  Google's key set, which the node fetches. Nodes 0, 1 and 3 verified the dealer's attestation
  of the manifest; nodes 0, 1 and 2 the follower's attestation of the attempt, each naming its
  image, configuration and machine.
- Each helper's approval was new instance metadata and a stop and start of its VM: it
  unsealed again through Google's attestation, STS and KMS, and consensus went on at the third
  voter's return.
- The anchor is the test bucket: every helper bound the follower to the share there before it
  sealed its part, and no node's console says that the anchor did not answer.
- With node 2's VM stopped the key signed at leaf 2: nodes 0, 1 and the follower. The
  follower's VM was stopped and started, unsealed, proved and signed again.
- Every VM, disk and address of the run was deleted, and each key released to nobody.
- Run again on 2026-12-30, after the scenario took its two shapes (run
  `pq-replace-20261230T085839Z`, the same image uploaded again and admitted still): 43 of 43
  checks, 16 minutes.
- 5 of 7 with two lost keyholders (2026-12-30, run `pq-replace-20261230T093339Z`,
  `PQ_VOTERS=7`, the same image; nine VMs, seven in europe-west4-a and nodes 5 and 6 in
  us-central1-a; the project's quota of CPUs in all regions was raised from 32 to 40 for it):
  98 of 98 checks, 38 minutes, with a trial's tree.
  - The scenario of the SNP run of 5 of 7 below. Nodes 5 and 6 stopped for good; node 7
    replaced node 5 with helpers 0 to 4, and one pair was left without mask keys, node 7's
    with node 6; the key signed. Node 8 replaced node 6 with node 7 a helper too: no pair
    left.
  - A helper's second approval is a second line of the same file in its metadata, and
    another stop and start of its VM: 11 such boots in the run. Each helper verified each new
    keyholder's attestation with Google's key set and sealed its part once.
  - With the VMs of nodes 3 and 4 stopped the key signed: nodes 0, 1, 2, 7 and 8. Nodes 7
    and 8 were stopped and started, unsealed and proved; the key signed again.
  - Every VM, disk and address was deleted, each key released to nobody, the image deleted.
- 3 of 4 with a key of 2^18 leaves and the validator's whole VRF tree (2026-12-30, run
  `pq-replace-20261230T102239Z`, `PQ_LOG_LEAVES=18 PQ_VRF_DEPTH=32 PQ_DEADLINE=18000`, the
  same image; five `c3-standard-4` VMs, 4 vCPUs on 2 cores, in europe-west4-a): 43 of 43
  checks, 3 hours 28 minutes.
  - The ceremony 2 hours 8 minutes: the dealer's key and tree 66 minutes, the three
    keyholders' trees at once about 62.
  - Node 3's VM stopped for good. Each helper's approval boot unsealed with the whole key on
    its disk. The replacement was applied 5 minutes after the stop; 14 s later the helpers
    had verified the follower's attestation and sealed their parts. The follower was the
    holder 63 minutes after the command: the time of its tree.
  - With node 2's VM stopped the key signed: nodes 0, 1 and the follower. The follower's VM
    was stopped and started, unsealed, proved from the tree it kept, and the key signed
    again.
  - The token of the test account was refreshed four times during the run. Every VM, disk
    and address was deleted, each key released to nobody, the image deleted.
- Not here: 5 of 7 with the whole tree on GCP (on SEV-SNP below), and SEV-SNP.

**A lost keyholder of a leanXMSS key replaced, on SEV-SNP, with the validator's whole VRF tree**
(research; 2026-12-29, runs `pq-replace-trial-20261229T162456Z` and
`pq-replace-full-20261229T163140Z`, the image of the QEMU run above; `snp/cluster.sh` with
`SNP_PQ_REPLACE=1`; five guests of 4 vCPUs and 4 GB on one rented server: Scaleway
EM-I320E-NVME, EPYC 8224P (Siena, 24 cores), SEV firmware 1.58.4, reported TCB
`0x1f1e00000000000c`; Ubuntu 26.04, Linux 7.0, QEMU 10.2; SNP was already on in the BIOS):
- The trial, a key of 2^5 leaves and a VRF tree of 2^10 slots: 76 of 76 checks, 6 minutes.
- The full run, a key of 2^18 leaves and a VRF tree of depth 32: 76 of 76 checks, 3 hours 50
  minutes. 42 checks are the cluster's (each guest's launch measurement as the chip signed
  it, the statements, `mpc-admin attest` and what it refuses), 34 are of the scenario of the
  QEMU and GCP runs, with no test hook in the node.
- Every node checks a dealer and a new keyholder against a policy with the image's launch
  measurement and the chip, with the VCEK each node fetches from AMD's KDS. Nodes 0, 1 and 3
  verified the dealer's attestation of the manifest; nodes 0, 1 and 2 the follower's
  attestation of the attempt, each naming its image, configuration and machine. KDS throttled
  two of the fetches; the node tried again and verified 10 seconds later.
- The ceremony took 2 hours 30 minutes: the dealer made the key and its tree in 76 minutes;
  the three keyholders had `cpk` (1.26 GB) within a minute and built their trees, all three at
  once, in 73 minutes.
- Node 3 was powered down for good. The three helpers were launched one after another with
  their operators' approval in the configuration, and unsealed; the follower had `cpk` and
  its share, sealed by every helper once, 2 minutes after node 3 went down. It then built its
  tree in 73 minutes, and only then was the holder on every node, from the key's next leaf:
  75 minutes for the replacement, 73 of them the tree.
- With node 2 powered down the key signed at leaf 2: nodes 0, 1 and the follower. The
  follower was powered down and launched again: it unsealed, gave a VRF proof within seconds
  from the tree it kept, and the key signed at leaf 3.
- The anchor was the test bucket. A guest's data disk held about 1.5 GB at the end. The server
  was deleted after the run.
- After the review's changes to the harness (2026-12-30; the same server rented again, the same
  chip and image): the trial again, run `pq-replace-fix-20261230T180717Z`, 76 of 76 checks, 7
  minutes. And the ordinary cluster of four guests with `PQ_VOTERS=7` left in the environment,
  run `plain-voters7-20261230T180105Z`: 63 of 63 checks, 6 minutes, each guest with
  `--participants=4`.
- Not here: guests on two chips (one host). 5 of 7 is the run below.

**Two lost keyholders of a 5-of-7 leanXMSS key replaced, on SEV-SNP, with the whole VRF tree**
(research; 2026-12-29 and 30, runs `pq7-trial-20261229T225446Z` and
`pq7-full-20261229T231117Z`; `snp/cluster.sh` with `SNP_PQ_REPLACE=1 PQ_VOTERS=7`; nine guests
of 4 vCPUs and 4 GB on the server of the run above, rented again: the same chip, image and
software):
- The trial, a key of 2^5 leaves and a VRF tree of 2^10 slots: 155 of 155 checks at the first
  run, 15 minutes.
- The full run, a key of 2^18 leaves and a VRF tree of depth 32: 155 of 155 checks, 5 hours 34
  minutes. 70 checks are the cluster's, 85 the scenario's, the same 85 as under QEMU.
- The ceremony took 2 hours 52 minutes: the dealer made the key and its tree in 91 minutes;
  the six keyholders had `cpk` in a minute or two and built their trees, all six at once, in
  77 to 79 minutes.
- Nodes 5 and 6 were powered down for good. Node 7 took node 5's share from nodes 0 to 4: it
  had `cpk` and the share 3 minutes after the power-down, built its tree in 73 minutes, and
  was the holder on every node 76 minutes after the power-down. The state then had one pair
  without mask keys, node 7's with node 6, and the key signed.
- Node 8 took node 6's share from nodes 0 to 4 and node 7, which booted with its operator's
  approval, verified node 8's attestation and sealed its part like the others. 77 minutes
  from the first replacement's end, 73 of them the tree; no pair was without mask keys after.
- With nodes 3 and 4 powered down the key signed: nodes 0, 1, 2, 7 and 8. Both came back;
  nodes 7 and 8 were powered down and launched again, each proved from the tree it kept, and
  the key signed again.
- AMD's KDS throttled the VCEK fetches of nine guests behind one address: 31 times in the
  run, up to 4 in a row for one node (40 seconds). Each node tried again and verified.
- A guest's data disk held about 1.8 GB at the end. The server was deleted after the run.
- Not here: guests on two chips. Two servers were asked for and one was in stock; the second
  did not come in the hours of the run. `cluster.sh` takes the scenario with `SNP_REMOTE`,
  and that was not run.

**A validator client on four SEV-SNP guests, by the quick start** (research; 2026-12-31;
[pq-quickstart.md](pq-quickstart.md) run by a script made of its own `sh` blocks; Scaleway
EM-I320E-NVME, EPYC 8224P, Linux 7.0, QEMU 10.2.1; guests of 4 vCPUs; the image built from
`7a98e39` with `pq`, launch measurement `0bba9e9f901b…`; Lodestar's `orb-devnet-1`, `b3eb359`):
- With the page's test key (2^10 leaves, a VRF tree of 2^10 slots): from the first boot to an
  active key in under 4 minutes. The chain paid the validator's vote of epoch 2 and had 2 of its
  blocks by slot 133. The gateway's log has two answers with a signature for each kind of
  request: an attestation in 0.49 to 0.73 s, a PTC vote in 0.32 to 0.78 s, a block in 0.45 s,
  the envelope of its payload in 0.32 to 0.33 s, proposer preferences in 0.42 to 0.78 s.
- With a real key (2^18 leaves, the whole VRF tree): the ceremony took 2 hours 32 minutes, the
  dealer 77 minutes and the three other keyholders 75 at once, as on 2026-12-29. The chain paid
  the vote of epoch 2 and had a block of the validator; the gateway signed 3 attestations, 3 PTC
  votes, a block, its envelope and proposer preferences in 0.27 to 0.89 s; 262,134 leaves were
  left of 2^18, one for the ceremony and 9 signed.
- After a stop and a start of the four guests, both times: the same count of leaves, each guest
  attested again, and a guest gave a VRF proof from the tree it kept (33 nodes with the whole
  tree).
- The server was deleted after the runs.

## Tests

- **Unit tests:**
  - `vault::tests`: sealing, swaps, other keys, permissions, plain and sealed vaults not mixed;
  - `vault::gcp::tests`: tokens from the helper's socket; only a test build takes other
    endpoints; key and provider names are whole and plain; the key and the provider are the VM's
    own project's; the project number comes from the token;
  - `dkg::secrets::tests`: a sealed store holds no scalar or seed in the clear, opens only with
    its cipher and partition, and refuses clear values;
  - `attestation::verify::tests`: each check of a token refuses on its own; a policy must allow
    measurements; a pinned configuration admits each node with its own RTMR3 only;
  - `attestation::config::tests`: the configuration's digest and RTMR3 are the image's (a vector
    computed with the image's shell code); a pinned configuration has no test endpoint and reads
    only its own files;
  - `tls::tests`: only the operator CA's clients reach the attested key; a revoked leaf,
    intermediate or CA is refused; a changed list closes a revoked client's open connection and
    refuses its new ones; a broken file keeps the list in force;
  - `peers::tests`.
- **`tests/tee_token.rs`:** `tee-token` against a fake `gotpm` passes only checked requests on,
  and answers a token or an `error:` line.
- **E2E (`tests/e2e/tee.rs`),** against the fake of Google's attestation, STS and KMS
  (`tests/e2e/harness/gcp.rs`):
  - **TEE-1:** four sealed nodes attest their keys; a fresh attestation over mTLS answers the
    client's nonce from the attested TLS key; DKG, activation and a duty over mTLS. No data key,
    identity, share-encryption key or TLS key is anywhere on disk in the clear (the test unwraps
    the data key as only KMS can, and searches every file).
  - **TEE-2:** a restart unseals and signs. Another image or a debug VM: STS refuses. The right
    image on another VM: KMS refuses. In each case the node does not start. Back on its VM, it
    signs.
  - **TEE-3:** `mpc-admin attest` over mTLS; `split` refuses another image's policy, swapped keys
    and missing evidence, then encrypts to the attested keys; the sealed nodes install and
    acknowledge their shares.
  - **TEE-4:** two sealed and two plain nodes run one network.
  - **TEE-5:** the mTLS API refuses no certificate, another CA's, and a client that pins another
    node's CA. Once listed in `--revoked-client-certs`, the operator's certificate is refused
    within a reload, and served again once the list drops it.
  - **TEE-6:** an image upgrade:
    - two nodes move to the new image while both are admitted, unseal the same vault and sign;
    - a policy naming both images attests them; one naming the old image alone refuses them;
    - once the old image is retired, a node back on it is refused its key.
- **Fuzzing:** the `peers` and `attestation` targets.
