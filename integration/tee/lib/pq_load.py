"""leanXMSS load: bursts of attestations at the start of an epoch, each by another validator,
through the nodes in turn (gcp/pq-load.sh, snp/pq-load.sh).

  pq_load.py bursts RUN CHAIN LEVELS REPEATS NODE...   NODE: ADDRESS:PORT=CA (its TLS chain)
      RUN/load-keys: the validators' keys; RUN/operator/client{,-key}.pem: the operator's mTLS
      key. For each level of LEVELS (comma-separated), REPEATS epochs in a row: at the start of
      the epoch, that many attestations of it at once, request I by validator I through node
      I mod len(NODE). One TLS connection per request, opened in the 5 s before the burst. Lines
      of RUN/load.tsv: level, burst, request, node, milliseconds, HTTP status, duty.
      PQ_LOAD_GLOAS=EPOCH (the network's Gloas epoch, already started): the duties are Gloas's,
      and with each burst's attestations, at once, the other duties of a slot by the last
      validators, in a slot's order: a block proposal sent first, then the attestations, then
      two PTC votes and proposer preferences (paying FEE_RECIPIENT, which the registration
      policy must allow).
  pq_load.py report LOAD.TSV
"""
import http.client, json, os, ssl, sys, threading, time

FEE_RECIPIENT = "0x" + "ab" * 20
# The other duties of a slot (PQ_LOAD_GLOAS), sent with each burst.
MIX = ("block", "ptc", "ptc", "preferences")


def bursts(run, chain, levels, repeats, nodes):
    repeats = int(repeats)
    addresses, contexts = [], []
    for node in nodes:
        address, ca = node.split("=", 1)
        host, port = address.rsplit(":", 1)
        addresses.append((host, int(port)))
        context = ssl.create_default_context(cafile=ca)
        context.load_cert_chain(f"{run}/operator/client.pem", f"{run}/operator/client-key.pem")
        # The node's certificate has no Authority Key Identifier: strict X.509 (Python 3.13) refuses it, curl does not.
        context.verify_flags &= ~ssl.VERIFY_X509_STRICT
        contexts.append(context)
    keys = open(f"{run}/load-keys").read().split()

    gloas = os.environ.get("PQ_LOAD_GLOAS")
    if gloas:
        fork = {"previous_version": "0x06000000", "current_version": "0x07000000", "epoch": gloas}
    else:
        fork = {"previous_version": "0x05000000", "current_version": "0x06000000", "epoch": "411392"}
    mix = MIX if gloas else ()

    def body(kind, target, n):
        root = "0x%02x%s" % (target % 256, "0" * 62)
        slot = str(target * 32)
        request = {"fork_info": {"fork": fork, "genesis_validators_root": chain}}
        if kind == "attestation":
            request.update(type="ATTESTATION", attestation={
                "slot": slot, "index": "0", "beacon_block_root": root,
                "source": {"epoch": str(target - 1), "root": "0x" + "0" * 64},
                "target": {"epoch": str(target), "root": root}})
        elif kind == "block":
            request.update(type="BLOCK_V2", beacon_block={"version": "GLOAS", "block_header": {
                "slot": slot, "proposer_index": "1005", "parent_root": root,
                "state_root": "0x" + "15" * 32, "body_root": root}})
        elif kind == "ptc":
            request.update(type="PAYLOAD_ATTESTATION_MESSAGE", payload_attestation_message={
                "version": "GLOAS", "data": {"beacon_block_root": root, "slot": slot,
                                             "payload_present": n % 2 == 0, "blob_data_available": True}})
        else:
            request.update(type="PROPOSER_PREFERENCES", proposer_preferences={"version": "GLOAS", "data": {
                "dependent_root": root, "proposal_slot": str(target * 32 + 1), "validator_index": "12",
                "fee_recipient": FEE_RECIPIENT, "target_gas_limit": "36000000"}})
        return json.dumps(request)

    out = open(f"{run}/load.tsv", "a")
    last = int(time.time()) // 32
    for level in map(int, levels.split(",")):
        for burst in range(repeats):
            # The next epoch's start, at least 5 s away; the connections in those 5 s, at once.
            start = (max(last, int(time.time() + 5) // 32) + 1) * 32
            time.sleep(max(0, start - 5 - time.time()))
            # The block first (a slot starts with it, the attestations come at a third of it):
            # a node runs the sessions in the order the requests reach it.
            duties = list(mix[:1]) + ["attestation"] * level + list(mix[1:])
            total = len(duties)
            connections = [None] * total

            def connect(i):
                node = i % len(addresses)
                host, port = addresses[node]
                connection = http.client.HTTPSConnection(host, port, context=contexts[node], timeout=30)
                try:
                    connection.connect()
                except Exception as error:
                    print(f"connection {i} to node {node}: {error}", file=sys.stderr)
                connections[i] = (node, connection)

            openers = [threading.Thread(target=connect, args=(i,)) for i in range(total)]
            for opener in openers:
                opener.start()
            for opener in openers:
                opener.join()
            while time.time() < start:
                time.sleep(0.01)
            target = last = int(time.time()) // 32
            requests = [body(kind, target, i) for i, kind in enumerate(duties)]
            # Attestations by the first validators, the other duties by the last.
            attesters, others = iter(keys), iter(reversed(keys))
            signers = [next(attesters if kind == "attestation" else others) for kind in duties]
            results = [None] * total

            def sign(i):
                node, connection = connections[i]
                sent = time.monotonic()
                try:
                    connection.request("POST", f"/api/v1/eth2/sign/{signers[i]}", requests[i],
                                       {"Content-Type": "application/json", "Accept": "application/json"})
                    status = connection.getresponse()
                    status.read()
                    code = status.status
                except Exception as error:
                    print(f"request {i} through node {node}: {error}", file=sys.stderr)
                    code = 0
                results[i] = (node, (time.monotonic() - sent) * 1000, code)

            threads = [threading.Thread(target=sign, args=(i,)) for i in range(total)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            for i, (node, ms, code) in enumerate(results):
                out.write(f"{level}\t{burst}\t{i}\t{node}\t{ms:.0f}\t{code}\t{duties[i]}\n")
            out.flush()
            signed = sum(code == 200 for _, _, code in results)
            rest = "".join(f", {kind} {results[i][1]:.0f} ms ({results[i][2]})"
                           for i, kind in enumerate(duties) if kind != "attestation")
            print(f"{time.strftime('%H:%M:%S')} {level} at once (epoch {target}): {signed} of {total} signed, slowest {max(ms for _, ms, _ in results):.0f} ms{rest}", file=sys.stderr)
            for _, connection in connections:
                connection.close()


def report(tsv):
    # A line without a duty (before PQ_LOAD_GLOAS) is an attestation.
    every = [(line.split("\t") + ["attestation"])[:7] for line in open(tsv).read().splitlines()]
    rows = [row for row in every if row[6] == "attestation"]
    print("burst  epoch    n  signed  within 4 s      p50      p95      max  (milliseconds)")
    for level in sorted({int(row[0]) for row in rows}):
        for burst in sorted({int(row[1]) for row in rows if int(row[0]) == level}):
            mine = [row for row in rows if int(row[0]) == level and int(row[1]) == burst]
            times = sorted(float(row[4]) for row in mine)
            at = lambda q: times[min(len(times) - 1, len(times) * q // 100)]
            signed = sum(row[5] == "200" for row in mine)
            in_time = sum(float(row[4]) <= 4000 and row[5] == "200" for row in mine)
            print(f"{level:>5}  {burst + 1:>5}  {len(mine):>3}  {signed:>6}  {in_time:>10}  {at(50):>7.0f}  {at(95):>7.0f}  {times[-1]:>7.0f}")
    others = [row for row in every if row[6] != "attestation"]
    if others:
        print("the slot's other duties, sent with each burst  (milliseconds)")
        print("burst  epoch  " + "  ".join(f"{kind:>11}" for kind in MIX))
        for level in sorted({int(row[0]) for row in others}):
            for burst in sorted({int(row[1]) for row in others if int(row[0]) == level}):
                mine = sorted((row for row in others if int(row[0]) == level and int(row[1]) == burst),
                              key=lambda row: int(row[2]))
                cells = [f"{float(row[4]):.0f}" + ("" if row[5] == "200" else f" ({row[5]})") for row in mine]
                print(f"{level:>5}  {burst + 1:>5}  " + "  ".join(f"{cell:>11}" for cell in cells))


if __name__ == "__main__":
    if sys.argv[1] == "bursts":
        bursts(*sys.argv[2:6], sys.argv[6:])
    else:
        report(sys.argv[2])
