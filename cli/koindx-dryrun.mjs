// DRY RUN: asks a mainnet node whether KoinDX would accept a swap from the post-quantum account,
// without sending anything. Every transaction here goes to chain.submit_transaction with
// broadcast=false: the node applies it to a throwaway state and answers, and it never reaches the
// mempool or a block. The swaps are also built so they could not succeed if they were sent
// (1 satoshi of KOIN in, an impossible amount out, 5 KOIN of mana at most).
//
// Usage: node cli/koindx-dryrun.mjs        (mainnet only; uses .keys.mainnet.json)
//
// Why it exists (2026-11-28): KoinDX's periphery contract authorises `from` by reading the
// transaction's signatures into the SDK's 1,024-byte buffer and recovering secp256k1 keys from
// them. It never calls check_authority on this path, so an account controlled by a contract is not
// asked, and a 2,420-byte ML-DSA-44 signature does not even fit: the swap fails with "return buffer
// is not large enough for the return value". Run this again when KoinDX ships a fix.
//
// Four dry runs, in order:
//   1. control      a 1-satoshi KOIN transfer; must be accepted, or nothing below means anything
//   2. no from      the swap with `from` left out; KoinDX's first check must answer FROM_IS_NULL
//   3. swap in      swap_tokens_in from the account
//   4. swap out     swap_tokens_out from the account
// Exit code: 0 when the answer is clear either way, 2 when it is not (control failed, node down).
import { network, loadKeys, pqKeysFromSeed, buildTransaction, pqSignTxId, pqVerifyTxId, b64url, Contract, koinContract, fmtKoin, mana, landed, SIG_BYTES } from "./lib.mjs";

const PERIPHERY = "17e1q6Fh5RgnuA8K7v4KvXXH4k9qHgsT5s"; // KoinDX periphery, mainnet
// A token with a KOIN pool, taken from a real swap on 2026-11-28. Which token does not matter:
// the authorisation check runs before the path is looked at.
const PATH = ["koin", "1Q8kbe6r59WMbVwKBvUteQvQiYF9i3vDgv"];
const CONTROL_TO = "1LQYsdpGuA3nwU5G1jANCnMWs3yYWfHwkQ"; // the first mainnet pqwallet account (HANDOVER.md)
const RC_LIMIT = "500000000"; // 5 KOIN of mana
const IMPOSSIBLE = "100000000000000";

if (process.env.KOINOS_NETWORK && process.env.KOINOS_NETWORK !== "mainnet") {
  console.error("koindx-dryrun is mainnet only (the periphery address above is the mainnet one)");
  process.exit(2);
}
const net = network("mainnet");
const k = await loadKeys("mainnet");
const from = k.account.address;
const pq = pqKeysFromSeed(k.pq.seedHex);

/** The periphery's ABI as the chain publishes it, with the key names koilib wants. */
async function peripheryContract() {
  const { meta } = await net.provider.call("contract_meta_store.get_contract_meta", { contract_id: PERIPHERY });
  const abi = JSON.parse(meta.abi);
  for (const m of Object.values(abi.methods)) {
    if (m["entry-point"] !== undefined && m.entry_point === undefined) m.entry_point = Number(m["entry-point"]);
    if (m["read-only"] !== undefined && m.read_only === undefined) m.read_only = m["read-only"];
  }
  return new Contract({ id: PERIPHERY, abi, provider: net.provider });
}

/**
 * Applies a signed transaction on one node with broadcast=false. A refusal from the node is an
 * answer and is returned; only a transport failure moves on to the next node, so the signed bytes
 * go to as few nodes as possible.
 */
async function dryRun(tx) {
  let last;
  for (const url of net.rpc) {
    try {
      const r = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "chain.submit_transaction", params: { transaction: tx, broadcast: false } }),
      });
      const j = await r.json();
      if (j.error) return { refused: String(j.error.message || JSON.stringify(j.error)), detail: j.error.data, node: url };
      return { receipt: j.result.receipt || {}, node: url };
    } catch (e) { last = e; }
  }
  throw new Error(`no node answered: ${String((last && last.message) || last)}`);
}

async function run(label, operation) {
  const tx = await buildTransaction(net, from, [operation], RC_LIMIT);
  const sig = pqSignTxId(tx.id, pq.secretKey);
  if (!pqVerifyTxId(tx.id, sig, pq.publicKey)) throw new Error("local verify failed");
  tx.signatures = [b64url(sig)];
  const res = await dryRun(tx);
  const said = res.refused !== undefined
    ? `refused: ${res.refused}`
    : `applied (reverted=${!!res.receipt.reverted}, mana ${fmtKoin(res.receipt.rc_used || 0)})`;
  console.log(`${label.padEnd(10)} ${said}`);
  return { ...res, id: tx.id };
}

const before = { nonce: await net.provider.getNonce(from), mana: await mana(net, from) };
console.log(`account ${from}; nonce ${before.nonce}; mana ${fmtKoin(before.mana)}; signature ${SIG_BYTES} bytes (ML-DSA-44); broadcast=false\n`);

const periphery = await peripheryContract();
const op = async (c, name, args) => (await c.functions[name](args, { onlyOperation: true })).operation;
const results = {
  control: await run("control", await op(koinContract(net), "transfer", { from, to: CONTROL_TO, value: "1" })),
  noFrom: await run("no from", await op(periphery, "swap_tokens_in", { receiver: from, amount_in: "1", amount_out_min: IMPOSSIBLE, path: PATH })),
  swapIn: await run("swap in", await op(periphery, "swap_tokens_in", { from, receiver: from, amount_in: "1", amount_out_min: IMPOSSIBLE, path: PATH })),
  swapOut: await run("swap out", await op(periphery, "swap_tokens_out", { from, receiver: from, amount_out: IMPOSSIBLE, amount_in_max: "1", path: PATH })),
};

// Nothing may have been sent: the nonce is where it was and no id is on chain.
const after = { nonce: await net.provider.getNonce(from) };
const onChain = [];
for (const r of Object.values(results)) if (await landed(net, r.id)) onChain.push(r.id);
console.log(`\nnonce ${before.nonce} -> ${after.nonce}; dry-run transactions found on chain: ${onChain.length}`);
if (onChain.length || String(after.nonce) !== String(before.nonce)) {
  console.error(`PROBLEM: a dry run was not dry. On chain: ${onChain.join(", ") || "none"}; nonce moved: ${String(after.nonce) !== String(before.nonce)}`);
  process.exit(2);
}

const BUFFER = /return buffer is not large enough/i;
const controlOk = results.control.refused === undefined && !results.control.receipt.reverted;
if (!controlOk) {
  console.log("VERDICT: unclear. The control transfer was not accepted, so the dry run itself is not working.");
  process.exit(2);
}
if (!/FROM_IS_NULL/.test(results.noFrom.refused || "")) {
  console.log("VERDICT: unclear. The swap with no `from` did not answer KOINDX: FROM_IS_NULL; the contract may have changed. Read the lines above.");
  process.exit(2);
}
const swaps = [results.swapIn, results.swapOut];
if (swaps.every((s) => BUFFER.test(s.refused || ""))) {
  console.log("VERDICT: not fixed. KoinDX still reads the signatures into a buffer a post-quantum signature does not fit.");
} else if (swaps.every((s) => /KOINDX: UNAUTHORIZED/.test(s.refused || ""))) {
  console.log("VERDICT: not fixed. The signatures are read now, but KoinDX still looks for a secp256k1 key and does not ask the account's contract.");
} else if (swaps.every((s) => /^KOINDX: (?!UNAUTHORIZED|CALLER_IS_UNAUTHORIZED|FROM_IS_NULL)|^LIB:|^lib:/.test(s.refused || ""))) {
  console.log("VERDICT: authorisation passed. KoinDX accepted the account and stopped later, at a check these impossible swaps are meant to fail. A real swap also needs the periphery allow-listed: npm run allow -- " + PERIPHERY + " on");
} else {
  console.log("VERDICT: unclear. The swaps were answered in a way this script does not know; read the lines above.");
  process.exit(2);
}
