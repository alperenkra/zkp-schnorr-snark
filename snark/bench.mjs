// Benchmarks for the zk-SNARK age check (run `node snark/build.mjs` first).
//   node snark/bench.mjs [iterations]      -> results/snark_bench.json
import { readFileSync, writeFileSync, mkdirSync, statSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { BUILD, commit, prove, verify, loadVkey, randomSalt, rawProofBytes, sizeOf, zkeyPath, vkeyPath, SCHEMES } from "./lib.mjs";

const N = Number(process.argv[2] ?? 30);
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const stats = (xs) => {
  const s = [...xs].sort((a, b) => a - b);
  const mean = xs.reduce((a, b) => a + b, 0) / xs.length;
  const sd = Math.sqrt(xs.reduce((a, b) => a + (b - mean) ** 2, 0) / (xs.length - 1));
  const median = s.length % 2 ? s[(s.length - 1) / 2] : (s[s.length / 2 - 1] + s[s.length / 2]) / 2;
  const r = (v) => +v.toFixed(3);
  return { n: xs.length, median_ms: r(median), mean_ms: r(mean), stdev_ms: r(sd), min_ms: r(s[0]) };
};

const salt = randomSalt();
const input = { birthDate: 19990101, salt, currentDate: 20261121, minAge: 18, commitment: await commit(19990101, salt) };
const build = JSON.parse(readFileSync(path.join(BUILD, "build_info.json"), "utf8"));
const out = { machine: { node: process.version, cpu: os.cpus()[0]?.model, cores: os.cpus().length }, circuit: build, schemes: [] };

for (const scheme of SCHEMES) {
  const vkey = loadVkey(scheme);
  await prove(scheme, input); // warm-up (WASM compile, curve init)
  const proveTimes = [];
  const verifyTimes = [];
  let last;
  for (let i = 0; i < N; i++) {
    let t = performance.now();
    last = await prove(scheme, input);
    proveTimes.push(performance.now() - t);
    t = performance.now();
    const ok = await verify(scheme, last.publicSignals, last.proof, vkey);
    verifyTimes.push(performance.now() - t);
    if (!ok) throw new Error(`${scheme} proof failed to verify`);
  }
  const row = {
    scheme,
    prove: stats(proveTimes),
    verify: stats(verifyTimes),
    proof_json_bytes: sizeOf(last.proof),
    proof_raw_bytes: rawProofBytes(scheme, last.proof),
    public_signals: last.publicSignals.length,
    proving_key_bytes: statSync(zkeyPath(scheme)).size,
    verification_key_bytes: statSync(vkeyPath(scheme)).size,
  };
  out.schemes.push(row);
  console.log(`${scheme.padEnd(8)} prove ${row.prove.median_ms.toFixed(1).padStart(7)} ms  verify ${row.verify.median_ms
    .toFixed(1)
    .padStart(6)} ms  proof ${row.proof_raw_bytes} B raw / ${row.proof_json_bytes} B JSON`);
}

mkdirSync(path.join(root, "results"), { recursive: true });
writeFileSync(path.join(root, "results", "snark_bench.json"), JSON.stringify(out, null, 2));
console.log("wrote results/snark_bench.json");
process.exit(0);
