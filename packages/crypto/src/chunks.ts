import { AEAD_CONSTANTS, DOCUMENT_LIMITS } from '@prisma-vault/shared';
import { decryptAead, encryptAead } from './aead.js';
import { concatBytes, encodeLengthPrefixed, zeroize } from './zeroize.js';

const textEncoder = new TextEncoder();

export interface ChunkAadInput {
  fileId: string;
  chunkIndex: number;
  isFinalChunk: boolean;
}

export function encodeChunkAad(input: ChunkAadInput): Uint8Array {
  const meta = new Uint8Array(5);
  const view = new DataView(meta.buffer);
  view.setUint32(0, input.chunkIndex, false);
  meta[4] = input.isFinalChunk ? 1 : 0;

  return encodeLengthPrefixed([textEncoder.encode(input.fileId), meta]);
}

/**
 * Encrypted chunk wire format: [24-byte nonce || XChaCha20-Poly1305 ciphertext+tag]
 */
export function encryptChunk(
  fileKey: Uint8Array,
  plaintextChunk: Uint8Array,
  aadInput: ChunkAadInput
): Uint8Array {
  const aad = encodeChunkAad(aadInput);
  try {
    const { nonce, ciphertext } = encryptAead(fileKey, plaintextChunk, aad);
    return concatBytes(nonce, ciphertext);
  } finally {
    zeroize(aad);
  }
}

export function decryptChunk(
  fileKey: Uint8Array,
  encryptedChunk: Uint8Array,
  aadInput: ChunkAadInput
): Uint8Array {
  if (encryptedChunk.byteLength < AEAD_CONSTANTS.NONCE_BYTES + AEAD_CONSTANTS.TAG_BYTES) {
    throw new Error('Encrypted chunk is shorter than minimum AEAD overhead');
  }
  const nonce = encryptedChunk.subarray(0, AEAD_CONSTANTS.NONCE_BYTES);
  const ciphertext = encryptedChunk.subarray(AEAD_CONSTANTS.NONCE_BYTES);
  const aad = encodeChunkAad(aadInput);
  try {
    return decryptAead(fileKey, nonce, ciphertext, aad);
  } finally {
    zeroize(aad);
  }
}

export function encryptFileInChunks(
  fileKey: Uint8Array,
  fileId: string,
  plaintextFile: Uint8Array,
  chunkSizeBytes: number = DOCUMENT_LIMITS.CHUNK_SIZE_BYTES
): Uint8Array[] {
  if (plaintextFile.byteLength > DOCUMENT_LIMITS.MAX_PLAINTEXT_BYTES) {
    throw new Error('File exceeds maximum allowed 50 MiB limit');
  }
  if (plaintextFile.byteLength === 0) {
    return [encryptChunk(fileKey, new Uint8Array(0), { fileId, chunkIndex: 0, isFinalChunk: true })];
  }

  const chunks: Uint8Array[] = [];
  const totalChunks = Math.ceil(plaintextFile.byteLength / chunkSizeBytes);

  for (let chunkIndex = 0; chunkIndex < totalChunks; chunkIndex += 1) {
    const start = chunkIndex * chunkSizeBytes;
    const end = Math.min(start + chunkSizeBytes, plaintextFile.byteLength);
    const slice = plaintextFile.subarray(start, end);
    const isFinalChunk = chunkIndex === totalChunks - 1;
    chunks.push(encryptChunk(fileKey, slice, { fileId, chunkIndex, isFinalChunk }));
  }

  return chunks;
}

export function decryptFileChunks(
  fileKey: Uint8Array,
  fileId: string,
  encryptedChunks: Uint8Array[]
): Uint8Array {
  if (encryptedChunks.length === 0) {
    throw new Error('Cannot decrypt empty chunk list');
  }
  const plaintextParts: Uint8Array[] = [];
  for (let chunkIndex = 0; chunkIndex < encryptedChunks.length; chunkIndex += 1) {
    const chunk = encryptedChunks[chunkIndex];
    if (!chunk) {
      throw new Error(`Missing encrypted chunk at index ${chunkIndex}`);
    }
    const isFinalChunk = chunkIndex === encryptedChunks.length - 1;
    plaintextParts.push(decryptChunk(fileKey, chunk, { fileId, chunkIndex, isFinalChunk }));
  }
  const merged = concatBytes(...plaintextParts);
  for (const part of plaintextParts) {
    zeroize(part);
  }
  return merged;
}
