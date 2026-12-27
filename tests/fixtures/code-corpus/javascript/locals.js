const crypto = require('crypto');

function digest(buf, strong) {
  const alg = strong ? 'sha256' : 'md5';
  return crypto.createHash(alg).update(buf).digest(); // expect: SHA-256, MD5
}

function relay(buf, alg) {
  let chosen = alg;
  return crypto.createHash(chosen).update(buf).digest(); // unresolved
}

module.exports = { digest, relay };
