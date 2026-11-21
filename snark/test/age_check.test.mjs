// node --test snark/test/      (requires `node snark/build.mjs` first)
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { commit, prove, verify, randomSalt, SCHEMES } from "../lib.mjs";

after(() => setImmediate(() => process.exit(0))); // release snarkjs worker threads

const salt = randomSalt();
const base = async (birthDate, overrides = {}) => ({
  birthDate,
  salt,
  currentDate: 20261121,
  minAge: 18,
  commitment: await commit(birthDate, salt),
  ...overrides,
});

// A forged proof must not verify; snarkjs may answer false or throw on a malformed point.
const isRejected = async (scheme, publicSignals, proof) => {
  try {
    return (await verify(scheme, publicSignals, proof)) === false;
  } catch {
    return true;
  }
};

const cannotProve = async (scheme, input) =>
  assert.rejects(prove(scheme, input), "prover must not be able to build a witness");

for (const scheme of SCHEMES) {
  test(`${scheme}: adult can prove and the proof verifies`, async () => {
    const { proof, publicSignals } = await prove(scheme, await base(19990101));
    assert.equal(await verify(scheme, publicSignals, proof), true);
    assert.deepEqual(publicSignals.slice(0, 2), ["20261121", "18"]);
    assert.ok(!publicSignals.includes("19990101"), "birth date must not be public");
  });

  test(`${scheme}: 18th birthday today is accepted (boundary)`, async () => {
    const { proof, publicSignals } = await prove(scheme, await base(20081121));
    assert.equal(await verify(scheme, publicSignals, proof), true);
  });

  test(`${scheme}: one day short of 18 cannot prove (boundary)`, async () => {
    await cannotProve(scheme, await base(20081122));
  });

  test(`${scheme}: wrong salt does not match the commitment`, async () => {
    const input = await base(19990101);
    await cannotProve(scheme, { ...input, salt: (BigInt(salt) + 1n).toString() });
  });

  test(`${scheme}: lying about the birth date does not match the commitment`, async () => {
    const minor = await base(20100101);
    await cannotProve(scheme, { ...minor, birthDate: 19900101 });
  });

  test(`${scheme}: out-of-range date rejected by range check`, async () => {
    await cannotProve(scheme, await base(2 ** 26));
  });

  test(`${scheme}: tampered public signals are rejected`, async () => {
    const { proof, publicSignals } = await prove(scheme, await base(19990101));
    for (let i = 0; i < publicSignals.length; i++) {
      const forged = [...publicSignals];
      forged[i] = (BigInt(forged[i]) + 1n).toString();
      assert.equal(await verify(scheme, forged, proof), false, `public signal ${i} changed`);
    }
  });

  test(`${scheme}: tampered proof is rejected`, async () => {
    const { proof, publicSignals } = await prove(scheme, await base(19990101));
    const forged = structuredClone(proof);
    const key = scheme === "groth16" ? "pi_a" : "A";
    forged[key][0] = (BigInt(forged[key][0]) + 1n).toString();
    assert.equal(await isRejected(scheme, publicSignals, forged), true);
  });
}

test("groth16 proof does not verify under the PLONK key (and vice versa)", async () => {
  const g = await prove("groth16", await base(19990101));
  const p = await prove("plonk", await base(19990101));
  assert.equal(await isRejected("plonk", g.publicSignals, g.proof), true);
  assert.equal(await isRejected("groth16", p.publicSignals, p.proof), true);
});
