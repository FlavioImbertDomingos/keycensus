const crypto = require("crypto");
const config = require("config");

const HASH = process.env.TOKEN_HASH || "sha256";

function fromEnv(buf) {
  return crypto.createHash(HASH).update(buf); // unresolved origin: configuration
}

function fromConfig(buf) {
  return crypto.createHash(config.get("crypto.hash")).update(buf); // unresolved origin: configuration
}

function fromAFunction(buf) {
  return crypto.createHash(pick()).update(buf); // unresolved
}
