// Shared helpers for the zk-SNARK age-check demo (Groth16 and PLONK on BN254).
import * as snarkjs from "snarkjs";
import { buildPoseidon } from "circomlibjs";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
export const BUILD = path.join(here, "build");
export const WASM = path.join(BUILD, "age_check_js", "age_check.wasm");
export const R1CS = path.join(BUILD, "age_check.r1cs");
export const SCHEMES = ["groth16", "plonk"];

export const zkeyPath = (scheme) => path.join(BUILD, `age_check_${scheme}.zkey`);
export const vkeyPath = (scheme) => path.join(BUILD, `vkey_${scheme}.json`);
export const loadVkey = (scheme) => JSON.parse(readFileSync(vkeyPath(scheme), "utf8"));

let poseidonPromise;
/** Poseidon(birthDate, salt) as a decimal string - the public commitment. */
export async function commit(birthDate, salt) {
  poseidonPromise ??= buildPoseidon();
  const poseidon = await poseidonPromise;
  return poseidon.F.toString(poseidon([BigInt(birthDate), BigInt(salt)]));
}

/** Random 248-bit salt (fits in the BN254 scalar field). */
export function randomSalt() {
  const bytes = crypto.getRandomValues(new Uint8Array(31));
  return BigInt("0x" + Buffer.from(bytes).toString("hex")).toString();
}

/** Prove "I am at least minAge on currentDate" for a committed birth date. */
export async function prove(scheme, { birthDate, salt, currentDate, minAge, commitment }) {
  const input = { birthDate, salt, currentDate, minAge, commitment };
  return snarkjs[scheme].fullProve(input, WASM, zkeyPath(scheme));
}

export async function verify(scheme, publicSignals, proof, vkey = loadVkey(scheme)) {
  return snarkjs[scheme].verify(vkey, publicSignals, proof);
}

/** Public signals are ordered as declared in `main`: currentDate, minAge, commitment. */
export const publicOrder = ["currentDate", "minAge", "commitment"];

export const sizeOf = (obj) => Buffer.byteLength(JSON.stringify(obj));

/** Size of the proof as raw curve points (uncompressed, 32 bytes per field element). */
export function rawProofBytes(scheme, proof) {
  if (scheme === "groth16") return 2 * 64 + 128; // A, C in G1 + B in G2
  // PLONK: 9 G1 commitments + 6 field-element evaluations (snarkjs layout)
  const g1 = Object.values(proof).filter((v) => Array.isArray(v) && v.length === 3 && !Array.isArray(v[0])).length;
  const fr = Object.values(proof).filter((v) => typeof v === "string" && /^\d+$/.test(v)).length;
  return g1 * 64 + fr * 32;
}
