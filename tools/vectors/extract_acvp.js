// Extracts a small subset of NIST ACVP vectors into the line-oriented fixture format.
// Usage: node extract_acvp.js <acvp json dir> <outdir>
const fs = require('fs'), path = require('path');
const [dir, outdir] = process.argv.slice(2);
const load = f => JSON.parse(fs.readFileSync(path.join(dir, f)));
const SRC = 'https://github.com/usnistgov/ACVP-Server (commit c719d09ba78c58c8a2083f0967c23fafb2e088bc), gen-val/json-files';
const lc = s => (s || '').toLowerCase();
const rec = o => Object.entries(o).map(([k, v]) => `${k} = ${v}`).join('\n') + '\n';

for (const [ps, file] of [['SLH-DSA-SHAKE-192s', 'acvp_slh_dsa_shake_192s.txt'], ['SLH-DSA-SHAKE-256s', 'acvp_slh_dsa_shake_256s.txt']]) {
  let out = `# NIST ACVP vectors for ${ps} (FIPS 205), a subset copied unmodified (hex lower-cased) from\n# ${SRC}/SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205/internalProjection.json\n# kind = keygen: slh_keygen_internal(sk_seed, sk_prf, pk_seed) must give secret and public.\n# kind = siggen: external interface, pure (no pre-hash); rnd is absent for the deterministic variant.\n# kind = sigver: external interface, pure; expect says whether the signature must verify.\n`;
  for (const g of load('slh-keyGen.json').testGroups) if (g.parameterSet === ps)
    for (const t of g.tests) out += '\n' + rec({ kind: 'keygen', tcid: t.tcId, sk_seed: lc(t.skSeed), sk_prf: lc(t.skPrf), pk_seed: lc(t.pkSeed), secret: lc(t.sk), public: lc(t.pk) });
  for (const g of load('slh-sigGen.json').testGroups) if (g.parameterSet === ps && g.signatureInterface === 'external' && g.preHash === 'pure') {
    // The empty-context case (what the chain uses) plus the shortest message.
    const empty = g.tests.find(t => t.context.length === 0);
    const short = g.tests.filter(t => t !== empty).sort((a, b) => a.message.length - b.message.length)[0];
    for (const t of [empty, short]) {
      const o = { kind: 'siggen', tcid: t.tcId, secret: lc(t.sk), public: lc(t.pk) };
      if (!g.deterministic) o.rnd = lc(t.additionalRandomness);
      Object.assign(o, { message: lc(t.message), context: lc(t.context), signature: lc(t.signature) });
      out += '\n' + rec(o);
    }
  }
  for (const g of load('slh-sigVer.json').testGroups) if (g.parameterSet === ps && g.signatureInterface === 'external' && g.preHash === 'pure') {
    const seen = new Set();
    for (const t of g.tests) {
      const reason = t.reason.replace(/ - signature should verify successfully/, '');
      if (seen.has(reason)) continue; seen.add(reason);
      out += '\n' + rec({ kind: 'sigver', tcid: t.tcId, expect: t.testPassed ? 'valid' : 'invalid', reason, public: lc(t.pk), message: lc(t.message), context: lc(t.context), signature: lc(t.signature) });
    }
  }
  fs.writeFileSync(path.join(outdir, file), out);
}
{
  let out = `# NIST ACVP key-generation vectors for ML-DSA-65 and ML-DSA-87 (FIPS 204), a subset copied unmodified (hex lower-cased) from\n# ${SRC}/ML-DSA-keyGen-FIPS204/internalProjection.json\n# The 32-byte seed must expand to the given public key.\n`;
  for (const g of load('ml-keyGen.json').testGroups) {
    const scheme = { 'ML-DSA-65': 2, 'ML-DSA-87': 3 }[g.parameterSet];
    if (!scheme) continue;
    for (const t of g.tests.slice(0, 3)) out += '\n' + rec({ kind: 'keygen', scheme, tcid: t.tcId, seed: lc(t.seed), public: lc(t.pk) });
  }
  fs.writeFileSync(path.join(outdir, 'acvp_ml_dsa_keygen.txt'), out);
}
