// Izar ExecutionPayloadEnvelope test vectors, from Lodestar's SSZ types: see README.md.
import {createHash} from "node:crypto";
const {ssz} = await import("/usr/app/packages/types/lib/index.js");
const type = ssz.izar.ExecutionPayloadEnvelope;
let count = 0;
const bytes = (n) => {
  const out = Buffer.alloc(n);
  for (let at = 0; at < n; at += 32) createHash("sha256").update(`izar ${count++}`).digest().copy(out, at);
  return out;
};
const hex = (n) => `0x${bytes(n).toString("hex")}`;
const num = () => String(bytes(6).readUIntBE(0, 6));
const list = (n, make) => Array.from({length: n}, make);
const cases = [0, 1, 4].map((n) => {
  const json = {
    payload: {
      parent_hash: hex(32), fee_recipient: hex(20), state_root: hex(32), receipts_root: hex(32), logs_bloom: hex(256),
      prev_randao: hex(32), block_number: num(), gas_limit: num(), gas_used: num(), timestamp: num(), extra_data: hex(n * 5),
      base_fee_per_gas: num(), block_hash: hex(32), transactions: list(n, () => hex(100 * n)),
      withdrawals: list(n, () => ({index: num(), validator_index: num(), address: hex(20), amount: num()})),
      blob_gas_used: num(), excess_blob_gas: num(), block_access_list: hex(50 * n), slot_number: num(),
    },
    execution_requests: {
      deposits: list(n, () => ({pubkey: hex(48), withdrawal_credentials: hex(32), amount: num(), signature: hex(96), index: num()})),
      withdrawals: list(n, () => ({source_address: hex(20), validator_pubkey: hex(48), amount: num()})),
      consolidations: list(Math.min(n, 2), () => ({source_address: hex(20), source_pubkey: hex(48), target_pubkey: hex(48)})),
      builder_deposits: list(n, () => ({pubkey: hex(48), withdrawal_credentials: hex(32), amount: num(), signature: hex(96)})),
      builder_exits: list(n, () => ({source_address: hex(20), pubkey: hex(48)})),
      validator_pq_registrations: list(n, () => ({source_address: hex(20), validator_pubkey: hex(48), pq_data: hex(80), sweep_threshold: String(n * 300)})),
      builder_pq_registrations: list(n, () => ({source_address: hex(20), builder_pubkey: hex(48), pq_data: hex(40)})),
      validator_preregistrations: list(n, () => ({pubkey: hex(40), withdrawal_credentials: hex(32), vrf_root: hex(40)})),
      builder_preregistrations: list(n, () => ({pubkey: hex(40), withdrawal_credentials: hex(32)})),
      voluntary_exits: list(n, () => ({pubkey: hex(40)})),
      sweep_thresholds: list(n, () => ({source_address: hex(20), validator_pubkey: hex(40), threshold: num()})),
    },
    builder_index: "18446744073709551615", beacon_block_root: hex(32), parent_beacon_block_root: hex(32),
  };
  const value = type.fromJson(json);
  // Lodestar's own JSON of the value, as its validator client sends it.
  return {case: `${n} of each`, value: type.toJson(value), root: `0x${Buffer.from(type.hashTreeRoot(value)).toString("hex")}`};
});
console.log(JSON.stringify({source: "Lodestar df260d7 (pq-devnet-5), ssz.izar", type: "ExecutionPayloadEnvelope", cases}, null, 1));
