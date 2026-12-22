import crypto from 'crypto';
import { LEGACY_HASH } from './constants';

const CIPHER = 'aes-128-ecb';
const RSA_BITS = 1024;
const ALGS = { legacy: 'sha1' };

export function checksum(buf: Buffer): string {
  return crypto.createHash('sha256').update(buf).digest('hex'); // expect: SHA-256
}

export function legacyChecksum(buf: Buffer): string {
  return crypto.createHash(LEGACY_HASH).update(buf).digest('hex'); // expect: MD5
}

export function encrypt(key: Buffer, data: Buffer): Buffer {
  const c = crypto.createCipheriv(CIPHER, key, null); // expect: AES-128/ECB
  return Buffer.concat([c.update(data), c.final()]);
}

export function keys() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: RSA_BITS }); // expect: RSA-1024
}

const hashWith = (alg: string, buf: Buffer) => crypto.createHash(alg).update(buf).digest();

export function report(buf: Buffer) {
  return hashWith('sha1', buf); // expect: SHA-1
}

export function fromEnv(buf: Buffer) {
  return crypto.createHash(process.env.HASH_ALG).update(buf); // unresolved origin: configuration
}

export function fromMap(buf: Buffer) {
  return crypto.createHash(ALGS.legacy).update(buf); // expect: SHA-1 unresolved
}

const usage = `Run crypto.createHash('md5') only in tests`;
const msg = "createCipheriv('des-ede3-cbc', key, iv) is not allowed";
let retries = 3; // was crypto.createHash('md5') before the review

export const etag = (b: Buffer) => `"${crypto.createHash('md5').update(b).digest('hex')}"`; // expect: MD5

const hashDefault = (buf: Buffer, alg = 'sha1') => crypto.createHash(alg).update(buf).digest();
export const legacyEtag = (b: Buffer) => hashDefault(b); // expect: SHA-1
