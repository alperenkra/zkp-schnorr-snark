// Walkthrough: Alice proves she is 18+ without revealing her birth date.
//   node snark/demo.mjs            (run `node snark/build.mjs` once first)
import { commit, prove, verify, randomSalt, sizeOf, SCHEMES } from "./lib.mjs";

const birthDate = 20040315; // private: never leaves Alice's device
const salt = randomSalt(); // private
const commitment = await commit(birthDate, salt); // issued once, public
const currentDate = 20261121;
const minAge = 18;

console.log("Issuer publishes commitment:", commitment.slice(0, 24) + "...");
console.log(`Statement: holder is >= ${minAge} on ${currentDate}  (birth date stays secret)\n`);

for (const scheme of SCHEMES) {
  const start = performance.now();
  const { proof, publicSignals } = await prove(scheme, { birthDate, salt, currentDate, minAge, commitment });
  const proveMs = performance.now() - start;
  const ok = await verify(scheme, publicSignals, proof);
  console.log(`[${scheme}] proof ${sizeOf(proof)} B JSON, generated in ${proveMs.toFixed(0)} ms, valid: ${ok}`);
  console.log(`[${scheme}] public signals seen by verifier: ${JSON.stringify(publicSignals.map((s) => s.slice(0, 12)))}`);

  const forged = [...publicSignals];
  forged[0] = "20200101"; // verifier's date swapped -> proof must not transfer
  console.log(`[${scheme}] same proof with a different date: ${await verify(scheme, forged, proof)}\n`);
}

try {
  await prove("groth16", { birthDate: 20100101, salt, currentDate, minAge, commitment: await commit(20100101, salt) });
  console.log("Under-18 proof generated (should not happen!)");
} catch {
  console.log("A 16-year-old cannot produce a proof: witness generation fails the constraint check.");
}
process.exit(0);
