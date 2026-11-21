// One-time setup: compile the circuit, run a LOCAL powers-of-tau ceremony and
// create Groth16 and PLONK proving/verification keys.
//
//   node snark/build.mjs
//
// NOTE: the ceremony below has a single contributor (this machine), so whoever
// ran it could forge Groth16 proofs.  That is fine for a course demo; real
// deployments use a public multi-party ceremony (e.g. Hermez/Polygon ptau).
import * as snarkjs from "snarkjs";
import { execFileSync } from "node:child_process";
import { mkdirSync, writeFileSync, rmSync } from "node:fs";
import { randomBytes } from "node:crypto";
import path from "node:path";
import { BUILD, R1CS, zkeyPath, vkeyPath } from "./lib.mjs";

const POWER = 12; // 2^12 = 4096 constraints max; the circuit needs far fewer
const logger = undefined;
const t = async (label, fn, timings) => {
  const start = performance.now();
  const out = await fn();
  timings[label] = +(performance.now() - start).toFixed(1);
  console.log(`  ${label.padEnd(28)} ${timings[label].toString().padStart(8)} ms`);
  return out;
};

rmSync(BUILD, { recursive: true, force: true });
mkdirSync(BUILD, { recursive: true });
const timings = {};
const entropy = () => randomBytes(32).toString("hex");
const p = (f) => path.join(BUILD, f);

console.log("1) compile circuit");
await t("compile", async () =>
  execFileSync("npx", ["circom2", "snark/circuits/age_check.circom", "--r1cs", "--wasm", "--sym", "-o", BUILD], {
    stdio: "inherit",
  }), timings);
const info = await snarkjs.r1cs.info(R1CS, logger);

console.log("2) powers of tau (phase 1, local)");
const curve = await snarkjs.curves.getCurveFromName("bn128");
await t("ptau_new", () => snarkjs.powersOfTau.newAccumulator(curve, POWER, p("pot_0.ptau"), logger), timings);
await t("ptau_contribute", () =>
  snarkjs.powersOfTau.contribute(p("pot_0.ptau"), p("pot_1.ptau"), "local contributor", entropy(), logger), timings);
await t("ptau_prepare_phase2", () => snarkjs.powersOfTau.preparePhase2(p("pot_1.ptau"), p("pot_final.ptau"), logger), timings);

console.log("3) Groth16 circuit-specific setup (phase 2)");
await t("groth16_setup", () => snarkjs.zKey.newZKey(R1CS, p("pot_final.ptau"), p("groth16_0.zkey"), logger), timings);
await t("groth16_contribute", () =>
  snarkjs.zKey.contribute(p("groth16_0.zkey"), zkeyPath("groth16"), "local contributor", entropy(), logger), timings);
writeFileSync(vkeyPath("groth16"), JSON.stringify(await snarkjs.zKey.exportVerificationKey(zkeyPath("groth16")), null, 1));

console.log("4) PLONK setup (universal SRS, no circuit-specific ceremony)");
await t("plonk_setup", () => snarkjs.plonk.setup(R1CS, p("pot_final.ptau"), zkeyPath("plonk"), logger), timings);
writeFileSync(vkeyPath("plonk"), JSON.stringify(await snarkjs.zKey.exportVerificationKey(zkeyPath("plonk")), null, 1));

const summary = {
  curve: "bn128 (BN254)",
  ptau_power: POWER,
  constraints: info.nConstraints,
  private_inputs: info.nPrvInputs,
  public_inputs: info.nPubInputs,
  wires: info.nVars,
  setup_ms: timings,
};
writeFileSync(p("build_info.json"), JSON.stringify(summary, null, 2));
console.log(`\nconstraints: ${info.nConstraints}, wires: ${info.nVars}`);
process.exit(0); // snarkjs keeps worker threads alive
