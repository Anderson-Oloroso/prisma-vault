/* global console */
import crypto from 'node:crypto';

const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
const privPem = privateKey
  .export({ type: 'pkcs8', format: 'pem' })
  .toString()
  .trim()
  .replace(/\r?\n/g, '\\n');
const pubPem = publicKey
  .export({ type: 'spki', format: 'pem' })
  .toString()
  .trim()
  .replace(/\r?\n/g, '\\n');
const totpKeyHex = crypto.randomBytes(32).toString('hex');

console.log('=== PRISMA VAULT — SECRETOS DE PRODUCCION (COPIAR SIN COMILLAS EN RENDER / GESTOR SEGURO) ===');
console.log(`JWT_EDDSA_PRIVATE_KEY_PEM=${privPem}`);
console.log(`JWT_EDDSA_PUBLIC_KEY_PEM=${pubPem}`);
console.log(`SERVER_TOTP_ENCRYPTION_KEY=${totpKeyHex}`);
console.log('=============================================================================================');
