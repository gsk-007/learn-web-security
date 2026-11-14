import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";

export type EncryptedPayload = {
  nonce: Buffer;
  authTag: Buffer;
  ciphertext: Buffer;
}

function validateKey(key: Buffer): void {
  if (!Buffer.isBuffer(key) || key.length !== 32) {
    throw new Error("Invalid key")
  }
}

function validatePayload(payload: EncryptedPayload): void {

  if (!Buffer.isBuffer(payload.nonce) || payload.nonce.length !== 12) {
    throw new Error("Invalid payload")
  }

  if (!Buffer.isBuffer(payload.authTag) || payload.authTag.length !== 16) {
    throw new Error("Invalid payload")
  }

  if (!Buffer.isBuffer(payload.ciphertext)) {
    throw new Error("Invalid payload")
  }
}

export function encrypt(plaintext: Buffer, key: Buffer): EncryptedPayload {
  validateKey(key)
  const nonce = randomBytes(12)
  const cipher = createCipheriv("aes-256-gcm", key, nonce, { authTagLength: 16 })

  let encrypted = Buffer.concat([
      cipher.update(plaintext),
      cipher.final()
    ]);

  return {
    nonce: nonce,
    authTag: cipher.getAuthTag(),
    ciphertext: encrypted
  }
}

export function decrypt(payload: EncryptedPayload, key: Buffer): Buffer {
  validateKey(key)
  validatePayload(payload)

  const decipher = createDecipheriv("aes-256-gcm", key, payload.nonce)
  decipher.setAuthTag(payload.authTag)

  return Buffer.concat([
      decipher.update(payload.ciphertext),
      decipher.final()
    ]);
}
