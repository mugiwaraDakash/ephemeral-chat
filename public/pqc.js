// Post-Quantum End-to-End Encryption (E2EE) module for Ephemeral Chat.
// Works identically in modern browsers (via importmap) and Node.js 22+.
// Key Exchange: X-Wing (ML-KEM-768 [FIPS 203] + X25519)
// KDF: HKDF-SHA256
// Symmetric Cipher: AES-256-GCM with per-message random 96-bit IV and AAD sequence binding.

import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';

const enc = new TextEncoder();
const dec = new TextDecoder();

export const PK_BYTES = 1216;
export const CT_BYTES = 1120;

export function toBase64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

export function fromBase64(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function concatBytes(...arrays) {
  const total = arrays.reduce((n, a) => n + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

async function deriveSession(sharedSecret, roomId, pk, ct) {
  const salt = enc.encode(roomId);
  const info = enc.encode('ephemeral-chat-pqc-v1');
  const keyBytes = hkdf(sha256, sharedSecret, salt, info, 32);

  const aesKey = await globalThis.crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );

  // Zeroize raw key material in JS memory as soon as CryptoKey is imported.
  keyBytes.fill(0);
  sharedSecret.fill(0);

  // Compute human-verifiable safety fingerprint over transcript.
  const fpDigest = sha256(concatBytes(enc.encode('ephemeral-chat-fp-v1'), salt, pk, ct));
  const hex = Array.from(fpDigest.slice(0, 8), (b) => b.toString(16).padStart(2, '0').toUpperCase()).join('');
  const fingerprint = hex.match(/.{4}/g).join('-');

  return { aesKey, fingerprint };
}

function makeAad(roomId, senderLower, seq) {
  return enc.encode(`ephemeral-chat-v1|${roomId}|${senderLower}|${seq}`);
}

export class PqcSession {
  constructor(roomId, myUsername) {
    this.roomId = roomId;
    this.myLower = myUsername.toLowerCase();
    this.aesKey = null;
    this.fingerprint = '';
    this.txSeq = 0;
    this.rxSeq = -1;
    this._sk = null;
    this._pk = null;
  }

  get ready() {
    return this.aesKey !== null;
  }

  // Responder (chat_started): generates ephemeral ML-KEM-768 + X25519 keypair.
  generateKeypair() {
    const { publicKey, secretKey } = ml_kem768_x25519.keygen();
    this._pk = publicKey;
    this._sk = secretKey;
    return toBase64(publicKey);
  }

  // Initiator (request_accepted): encapsulates to responder's public key.
  async encapsulate(pkB64) {
    const pk = fromBase64(pkB64);
    if (pk.length !== PK_BYTES) throw new Error('Invalid PQC public key length.');
    const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(pk);
    const { aesKey, fingerprint } = await deriveSession(sharedSecret, this.roomId, pk, cipherText);
    this.aesKey = aesKey;
    this.fingerprint = fingerprint;
    return toBase64(cipherText);
  }

  // Responder: decapsulates initiator's ciphertext and zeroizes secret key.
  async decapsulate(ctB64) {
    if (!this._sk || !this._pk) throw new Error('Missing ephemeral secret key.');
    const ct = fromBase64(ctB64);
    if (ct.length !== CT_BYTES) throw new Error('Invalid PQC ciphertext length.');
    const sharedSecret = ml_kem768_x25519.decapsulate(ct, this._sk);
    this._sk.fill(0);
    this._sk = null;
    const pk = this._pk;
    this._pk = null;
    const { aesKey, fingerprint } = await deriveSession(sharedSecret, this.roomId, pk, ct);
    this.aesKey = aesKey;
    this.fingerprint = fingerprint;
  }

  async encrypt(plaintext) {
    if (!this.aesKey) throw new Error('PQC session not established.');
    const seq = this.txSeq++;
    const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
    const aad = makeAad(this.roomId, this.myLower, seq);
    const ctBuf = await globalThis.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aad },
      this.aesKey,
      enc.encode(plaintext)
    );
    return {
      iv: toBase64(iv),
      ct: toBase64(new Uint8Array(ctBuf)),
      seq
    };
  }

  async decrypt(senderUsername, payload) {
    if (!this.aesKey) throw new Error('PQC session not established.');
    if (!payload || typeof payload.iv !== 'string' || typeof payload.ct !== 'string' || !Number.isInteger(payload.seq)) {
      throw new Error('Malformed encrypted message.');
    }
    if (payload.seq <= this.rxSeq) {
      throw new Error('Replayed or out-of-order message rejected.');
    }
    const iv = fromBase64(payload.iv);
    if (iv.length !== 12) throw new Error('Invalid IV length.');
    const ct = fromBase64(payload.ct);
    const aad = makeAad(this.roomId, senderUsername.toLowerCase(), payload.seq);
    const ptBuf = await globalThis.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: aad },
      this.aesKey,
      ct
    );
    this.rxSeq = payload.seq;
    return dec.decode(ptBuf);
  }

  destroy() {
    if (this._sk) {
      this._sk.fill(0);
      this._sk = null;
    }
    this._pk = null;
    this.aesKey = null;
    this.fingerprint = '';
    this.txSeq = 0;
    this.rxSeq = -1;
  }
}
