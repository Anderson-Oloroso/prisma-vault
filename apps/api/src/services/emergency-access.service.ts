import crypto from 'node:crypto';
import {
  ERROR_CODES,
  type ClaimTrustedGrantResponse,
  type CreateTrustedGrantRequest,
  type EncryptedVaultItemDto,
  type LookupTrustedContactResponse,
  type PublishX25519KeysRequest,
  type TrustedGrantDto
} from '@prisma-vault/shared';
import { AppError } from '../middleware/error-handler.js';
import { appendAuditLog } from '../repositories/audit.repository.js';
import {
  claimGrantIfUnlocked,
  createTrustedGrantRecord,
  findTrustedGrantById,
  listGrantsForUser,
  markGrantWaiting,
  rejectOrRevokeGrant
} from '../repositories/emergency-access.repository.js';
import { findUserByEmail, updateUserX25519Keys } from '../repositories/user.repository.js';
import { sendOperationalAlertEmail } from './smtp-alert.service.js';

function computeSasFingerprintFromPublicKey(publicKey: Uint8Array): string {
  const digest = crypto.createHash('sha256').update(publicKey).digest();
  const blocks: string[] = [];
  for (let i = 0; i < 16; i += 2) {
    const hi = (digest[i] ?? 0).toString(16).padStart(2, '0');
    const lo = (digest[i + 1] ?? 0).toString(16).padStart(2, '0');
    blocks.push((hi + lo).toUpperCase());
  }
  return blocks.join('-');
}

function mapGrantDto(row: {
  id: string;
  ownerUserId: string;
  contactUserId: string;
  contactEmailSnapshot: string;
  pubkeyFingerprintSha256: string;
  waitPeriodHours: number;
  status: string;
  requestedAt: Date | null;
  unlockAt: Date | null;
  resolvedAt: Date | null;
  createdAt: Date;
  owner: { email: string };
}): TrustedGrantDto {
  return {
    id: row.id,
    ownerUserId: row.ownerUserId,
    ownerEmail: row.owner.email,
    contactUserId: row.contactUserId,
    contactEmailSnapshot: row.contactEmailSnapshot,
    pubkeyFingerprintSha256: row.pubkeyFingerprintSha256,
    waitPeriodHours: row.waitPeriodHours,
    status: row.status as TrustedGrantDto['status'],
    requestedAt: row.requestedAt ? row.requestedAt.toISOString() : null,
    unlockAt: row.unlockAt ? row.unlockAt.toISOString() : null,
    resolvedAt: row.resolvedAt ? row.resolvedAt.toISOString() : null,
    createdAt: row.createdAt.toISOString()
  };
}

export async function publishUserX25519Keys(userId: string, payload: PublishX25519KeysRequest) {
  const pub = Buffer.from(payload.publicKeyX25519, 'base64');
  const encPriv = Buffer.from(payload.encryptedPrivateKeyX25519, 'base64');
  const nonce = Buffer.from(payload.privateKeyNonce, 'base64');
  if (pub.byteLength !== 32 || nonce.byteLength !== 24 || encPriv.byteLength < 32) {
    throw new AppError(422, ERROR_CODES.VALIDATION_ERROR, 'Malformed X25519 key material');
  }
  await updateUserX25519Keys({
    userId,
    publicKeyX25519: pub,
    encryptedPrivateKeyX25519: encPriv,
    privateKeyNonce: nonce
  });
  return { pubkeyFingerprintSha256: computeSasFingerprintFromPublicKey(pub) };
}

export async function lookupTrustedContact(
  requesterUserId: string,
  email: string
): Promise<LookupTrustedContactResponse> {
  const contact = await findUserByEmail(email);
  if (!contact || contact.id === requesterUserId || !contact.publicKeyX25519) {
    throw new AppError(
      404,
      ERROR_CODES.NOT_FOUND,
      'Trusted contact not found or X25519 public key not initialized'
    );
  }
  return {
    userId: contact.id,
    email: contact.email,
    publicKeyX25519: Buffer.from(contact.publicKeyX25519).toString('base64'),
    pubkeyFingerprintSha256: computeSasFingerprintFromPublicKey(contact.publicKeyX25519)
  };
}

export async function listEmergencyGrants(userId: string) {
  const { asOwner, asContact } = await listGrantsForUser(userId);
  return {
    asOwner: asOwner.map(mapGrantDto),
    asContact: asContact.map(mapGrantDto)
  };
}

export async function createEmergencyGrant(
  ownerUserId: string,
  payload: CreateTrustedGrantRequest,
  ctx: { ipAddress: string | null; userAgent: string }
): Promise<TrustedGrantDto> {
  const contact = await findUserByEmail(payload.contactEmail);
  if (!contact || contact.id === ownerUserId || !contact.publicKeyX25519) {
    throw new AppError(
      404,
      ERROR_CODES.NOT_FOUND,
      'Valid trusted contact with X25519 public key is required'
    );
  }
  const serverSas = computeSasFingerprintFromPublicKey(contact.publicKeyX25519);
  if (serverSas !== payload.pubkeyFingerprintSha256) {
    throw new AppError(
      409,
      ERROR_CODES.VERSION_CONFLICT,
      'Contact public key SAS fingerprint mismatch'
    );
  }

  const created = await createTrustedGrantRecord({
    ownerUserId,
    contactUserId: contact.id,
    contactEmailSnapshot: contact.email,
    pubkeyFingerprintSha256: serverSas,
    encryptedGrantDek: Buffer.from(payload.encryptedGrantDek, 'base64'),
    ephemeralPublicKey: Buffer.from(payload.ephemeralPublicKey, 'base64'),
    grantNonce: Buffer.from(payload.grantNonce, 'base64'),
    waitPeriodHours: payload.waitPeriodHours
  });

  await appendAuditLog({
    userId: ownerUserId,
    eventType: 'TRUSTED_EMERGENCY_GRANT_CREATED',
    severity: 'INFO',
    outcome: 'SUCCESS',
    ipAddress: ctx.ipAddress,
    userAgentSummary: ctx.userAgent,
    metadataSafe: { grantId: created.id, waitPeriodHours: payload.waitPeriodHours }
  });

  return mapGrantDto(created);
}

export async function requestEmergencyAccess(
  contactUserId: string,
  grantId: string,
  ctx: { ipAddress: string | null; userAgent: string }
): Promise<TrustedGrantDto> {
  const existing = await findTrustedGrantById(contactUserId, grantId);
  if (!existing || existing.contactUserId !== contactUserId) {
    throw new AppError(404, ERROR_CODES.NOT_FOUND, 'Emergency access grant not found');
  }
  if (existing.status !== 'ACTIVE') {
    throw new AppError(409, ERROR_CODES.GRANT_ALREADY_RESOLVED, 'Grant is not in ACTIVE state');
  }

  const updated = await markGrantWaiting(contactUserId, grantId, existing.waitPeriodHours);
  if (!updated) {
    throw new AppError(409, ERROR_CODES.GRANT_ALREADY_RESOLVED, 'Unable to transition grant to WAITING');
  }

  await appendAuditLog({
    userId: existing.ownerUserId,
    eventType: 'TRUSTED_EMERGENCY_ACCESS_REQUESTED',
    severity: 'CRITICAL',
    outcome: 'SUCCESS',
    ipAddress: ctx.ipAddress,
    userAgentSummary: ctx.userAgent,
    metadataSafe: {
      grantId: updated.id,
      waitPeriodHours: updated.waitPeriodHours,
      unlockAt: updated.unlockAt?.toISOString() ?? null
    }
  });

  void sendOperationalAlertEmail({
    toEmail: existing.owner.email,
    subject: '[Prisma Vault] ALERTA CRITICA: Solicitud de Acceso de Emergencia',
    bodyText: [
      `Tu contacto de confianza (${existing.contact.email}) ha solicitado acceso de emergencia a tu bóveda.`,
      `Ventana de espera configurada: ${existing.waitPeriodHours} horas.`,
      `Fecha límite de liberación automática: ${updated.unlockAt?.toISOString() ?? 'N/A'}.`,
      '',
      'Si NO autorizas este acceso, abre Prisma Vault -> Emergencia y pulsa "Rechazar acceso ahora" para cancelar y purgar el sobre criptográfico al instante.'
    ].join('\n')
  });

  return mapGrantDto(updated);
}

export async function rejectEmergencyAccess(
  ownerUserId: string,
  grantId: string,
  ctx: { ipAddress: string | null; userAgent: string }
): Promise<TrustedGrantDto> {
  const existing = await findTrustedGrantById(ownerUserId, grantId);
  if (!existing || existing.ownerUserId !== ownerUserId) {
    throw new AppError(404, ERROR_CODES.NOT_FOUND, 'Emergency access grant not found');
  }

  const nextStatus = existing.status === 'WAITING' ? 'REJECTED' : 'REVOKED';
  const updated = await rejectOrRevokeGrant(ownerUserId, grantId, nextStatus);
  if (!updated) {
    throw new AppError(409, ERROR_CODES.GRANT_ALREADY_RESOLVED, 'Grant already resolved');
  }

  await appendAuditLog({
    userId: ownerUserId,
    eventType: nextStatus === 'REJECTED' ? 'TRUSTED_EMERGENCY_REQUEST_REJECTED' : 'TRUSTED_EMERGENCY_GRANT_REVOKED',
    severity: 'CRITICAL',
    outcome: 'SUCCESS',
    ipAddress: ctx.ipAddress,
    userAgentSummary: ctx.userAgent,
    metadataSafe: { grantId: updated.id }
  });

  return mapGrantDto(updated);
}

export async function claimEmergencyAccess(
  contactUserId: string,
  grantId: string,
  ctx: { ipAddress: string | null; userAgent: string }
): Promise<ClaimTrustedGrantResponse> {
  const existing = await findTrustedGrantById(contactUserId, grantId);
  if (!existing || existing.contactUserId !== contactUserId) {
    throw new AppError(404, ERROR_CODES.NOT_FOUND, 'Emergency access grant not found');
  }
  if (existing.status === 'REJECTED' || existing.status === 'REVOKED' || existing.status === 'ACTIVE') {
    throw new AppError(403, ERROR_CODES.FORBIDDEN, `Grant cannot be claimed in status ${existing.status}`);
  }
  if (existing.unlockAt && existing.unlockAt.getTime() > Date.now()) {
    throw new AppError(
      403,
      ERROR_CODES.GRANT_WAIT_PERIOD_ACTIVE,
      `Wait period active until ${existing.unlockAt.toISOString()}`
    );
  }

  const claimed = await claimGrantIfUnlocked(contactUserId, grantId);
  if (
    !claimed ||
    !claimed.grant.encryptedGrantDek ||
    !claimed.grant.ephemeralPublicKey ||
    !claimed.grant.grantNonce
  ) {
    throw new AppError(
      403,
      ERROR_CODES.GRANT_WAIT_PERIOD_ACTIVE,
      'Grant waiting period has not elapsed yet'
    );
  }

  await appendAuditLog({
    userId: claimed.grant.ownerUserId,
    eventType: 'TRUSTED_EMERGENCY_GRANT_CLAIMED',
    severity: 'CRITICAL',
    outcome: 'SUCCESS',
    ipAddress: ctx.ipAddress,
    userAgentSummary: ctx.userAgent,
    metadataSafe: { grantId: claimed.grant.id }
  });

  const ownerVaultItems: EncryptedVaultItemDto[] = claimed.ownerVaultItems.map((row) => ({
    id: row.id,
    userId: row.userId,
    vaultId: row.vaultId,
    itemType: row.itemType as EncryptedVaultItemDto['itemType'],
    encryptedPayload: Buffer.from(row.encryptedPayload).toString('base64'),
    nonce: Buffer.from(row.nonce).toString('base64'),
    itemVersion: row.itemVersion,
    schemaVersion: row.schemaVersion,
    deletedAt: row.deletedAt ? row.deletedAt.toISOString() : null,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString()
  }));

  return {
    grant: mapGrantDto(claimed.grant),
    encryptedGrantDek: Buffer.from(claimed.grant.encryptedGrantDek).toString('base64'),
    ephemeralPublicKey: Buffer.from(claimed.grant.ephemeralPublicKey).toString('base64'),
    grantNonce: Buffer.from(claimed.grant.grantNonce).toString('base64'),
    ownerVaultItems
  };
}
