// Generates fixed test vectors with OpenSSL (via node:crypto, plus the openssl CLI for
// deterministic SLH-DSA signatures). Usage: node gen_openssl.js <outdir> <workdir>
const c = require('crypto'), fs = require('fs'), cp = require('child_process'), path = require('path');
const [outdir, work] = process.argv.slice(2);
const PREFIX = Buffer.from('eonproof-sig-v1');
const hex = b => Buffer.from(b).toString('hex');
const message = (scheme, domain, digest) => Buffer.concat([PREFIX, Buffer.from([scheme, domain]), digest]);
const rawPub = (k, n) => { const d = k.export({ type: 'spki', format: 'der' }); return d.subarray(d.length - n); };
const sizes = { 'ml-dsa-65': [1952, 3309], 'ml-dsa-87': [2592, 4627], 'slh-dsa-shake-192s': [48, 16224], 'slh-dsa-shake-256s': [64, 29792], 'ed25519': [32, 64] };
function secretOf(alg, key) {
  const p8 = key.export({ type: 'pkcs8', format: 'der' });
  if (alg.startsWith('ml-dsa')) {
    // PrivateKeyInfo { 0, AlgId, OCTET STRING { SEQUENCE { OCTET STRING seed(32), OCTET STRING expanded } } }
    const i = p8.indexOf(Buffer.from([0x04, 0x20]));
    const seed = p8.subarray(i + 2, i + 34);
    // Check: re-import the seed-only form and confirm the same public key.
    const oid = p8.subarray(7, 20);
    const inner = Buffer.concat([Buffer.from([0x80, 0x20]), seed]);
    const der = Buffer.concat([Buffer.from([0x30, 3 + oid.length + 2 + inner.length, 0x02, 0x01, 0x00]), oid, Buffer.from([0x04, inner.length]), inner]);
    const again = c.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
    if (!rawPub(c.createPublicKey(again), sizes[alg][0]).equals(rawPub(c.createPublicKey(key), sizes[alg][0]))) throw new Error('seed extraction failed');
    return seed;
  }
  if (alg.startsWith('slh-dsa')) return p8.subarray(p8.length - 2 * sizes[alg][0]);
  return p8.subarray(p8.length - 32);
}
const version = `node ${process.version}, OpenSSL ${process.versions.openssl}`;
const cli = cp.execFileSync('openssl', ['version']).toString().trim();
function header(name, extra) {
  return `# Test vectors for ${name}, produced by OpenSSL as an independent implementation.\n# Generated with ${version} (node:crypto)${extra || ''}.\n# message = "eonproof-sig-v1" || scheme id || domain || digest (49 bytes); the signature is over exactly those bytes,\n# pure mode, empty context. secret is the 32-byte seed (ML-DSA, Ed25519) or the 4n-byte private key (SLH-DSA).\n`;
}
function record(o) { return Object.entries(o).map(([k, v]) => `${k} = ${v}`).join('\n') + '\n'; }
const digestFor = (label) => c.createHash('sha3-256').update(label).digest();

const plain = [['ml-dsa-65', 2], ['ml-dsa-87', 3], ['slh-dsa-shake-192s', 4], ['slh-dsa-shake-256s', 5]];
for (const [alg, id] of plain) {
  const k = c.generateKeyPairSync(alg);
  const [pkLen, sigLen] = sizes[alg];
  const pk = rawPub(k.publicKey, pkLen), sk = secretOf(alg, k.privateKey);
  let out = header(alg, alg.startsWith('slh') ? `;\n# records marked signer = openssl-cli-deterministic were signed with "${cli}" using -pkeyopt deterministic:1` : '');
  for (const domain of [1, 2]) {
    const digest = digestFor(`${alg}/${domain}`);
    const msg = message(id, domain, digest);
    let sig, signer = 'node-crypto-hedged';
    if (alg.startsWith('slh') && domain === 2) {
      const pem = path.join(work, 'k.pem'), m = path.join(work, 'm.bin'), s = path.join(work, 's.bin');
      fs.writeFileSync(pem, k.privateKey.export({ type: 'pkcs8', format: 'pem' }));
      fs.writeFileSync(m, msg);
      cp.execFileSync('openssl', ['pkeyutl', '-sign', '-inkey', pem, '-rawin', '-in', m, '-out', s, '-pkeyopt', 'deterministic:1']);
      sig = fs.readFileSync(s); signer = 'openssl-cli-deterministic';
      fs.unlinkSync(pem);
    } else sig = c.sign(null, msg, k.privateKey);
    if (sig.length !== sigLen || !c.verify(null, msg, k.publicKey, sig)) throw new Error('self-check failed');
    out += '\n' + record({ scheme: id, domain, signer, digest: hex(digest), message: hex(msg), secret: hex(sk), public: hex(pk), signature: hex(sig) });
  }
  fs.writeFileSync(path.join(outdir, `openssl_${alg.replace(/-/g, '_')}.txt`), out);
}
// Hybrid (scheme 1): Ed25519 and ML-DSA-65 each sign the same 49-byte message; keys and signatures are concatenated.
{
  const ed = c.generateKeyPairSync('ed25519'), ml = c.generateKeyPairSync('ml-dsa-65');
  const pk = Buffer.concat([rawPub(ed.publicKey, 32), rawPub(ml.publicKey, 1952)]);
  const sk = Buffer.concat([secretOf('ed25519', ed.privateKey), secretOf('ml-dsa-65', ml.privateKey)]);
  let out = header('the hybrid scheme (Ed25519 || ML-DSA-65)');
  for (const domain of [1, 2, 3]) {
    const digest = digestFor(`hybrid/${domain}`);
    const msg = message(1, domain, digest);
    const sig = Buffer.concat([c.sign(null, msg, ed.privateKey), c.sign(null, msg, ml.privateKey)]);
    out += '\n' + record({ scheme: 1, domain, signer: 'node-crypto-hedged', digest: hex(digest), message: hex(msg), secret: hex(sk), public: hex(pk), signature: hex(sig) });
  }
  fs.writeFileSync(path.join(outdir, 'openssl_hybrid_ed25519_ml_dsa_65.txt'), out);
}
