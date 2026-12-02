import { getPrismaClient } from '../config/prisma.js';
import { toPrismaBytes } from './bytes.js';

export async function listGrantsForUser(userId: string) {
  const prisma = getPrismaClient();
  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_user_id', ${userId}, true)`;
    const asOwner = await tx.trustedEmergencyGrant.findMany({
      where: { ownerUserId: userId },
      include: {
        owner: { select: { email: true } },
        contact: { select: { email: true } }
      },
      orderBy: { createdAt: 'desc' }
    });
    const asContact = await tx.trustedEmergencyGrant.findMany({
      where: { contactUserId: userId },
      include: {
        owner: { select: { email: true } },
        contact: { select: { email: true } }
      },
      orderBy: { createdAt: 'desc' }
    });
    return { asOwner, asContact };
  });
}

export async function createTrustedGrantRecord(input: {
  ownerUserId: string;
  contactUserId: string;
  contactEmailSnapshot: string;
  pubkeyFingerprintSha256: string;
  encryptedGrantDek: Buffer;
  ephemeralPublicKey: Buffer;
  grantNonce: Buffer;
  waitPeriodHours: number;
}) {
  const prisma = getPrismaClient();
  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_user_id', ${input.ownerUserId}, true)`;
    return tx.trustedEmergencyGrant.create({
      data: {
        ownerUserId: input.ownerUserId,
        contactUserId: input.contactUserId,
        contactEmailSnapshot: input.contactEmailSnapshot,
        pubkeyFingerprintSha256: input.pubkeyFingerprintSha256,
        encryptedGrantDek: toPrismaBytes(input.encryptedGrantDek),
        ephemeralPublicKey: toPrismaBytes(input.ephemeralPublicKey),
        grantNonce: toPrismaBytes(input.grantNonce),
        waitPeriodHours: input.waitPeriodHours,
        status: 'ACTIVE'
      },
      include: {
        owner: { select: { email: true } },
        contact: { select: { email: true } }
      }
    });
  });
}

export async function findTrustedGrantById(userId: string, grantId: string) {
  const prisma = getPrismaClient();
  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_user_id', ${userId}, true)`;
    return tx.trustedEmergencyGrant.findFirst({
      where: {
        id: grantId,
        OR: [{ ownerUserId: userId }, { contactUserId: userId }]
      },
      include: {
        owner: { select: { email: true } },
        contact: { select: { email: true } }
      }
    });
  });
}

export async function markGrantWaiting(contactUserId: string, grantId: string, waitHours: number) {
  const prisma = getPrismaClient();
  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_user_id', ${contactUserId}, true)`;
    const rows = await tx.$queryRaw<
      Array<{ id: string; requested_at: Date; unlock_at: Date; status: string }>
    >`
      UPDATE trusted_emergency_grants
      SET
        status = 'WAITING',
        requested_at = NOW(),
        unlock_at = NOW() + (${waitHours} || ' hours')::interval
      WHERE id = ${grantId}::uuid
        AND contact_user_id = ${contactUserId}::uuid
        AND status = 'ACTIVE'
      RETURNING id, requested_at, unlock_at, status
    `;
    if (rows.length !== 1) {
      return null;
    }
    return tx.trustedEmergencyGrant.findUnique({
      where: { id: grantId },
      include: {
        owner: { select: { email: true } },
        contact: { select: { email: true } }
      }
    });
  });
}

export async function rejectOrRevokeGrant(ownerUserId: string, grantId: string, nextStatus: 'REJECTED' | 'REVOKED') {
  const prisma = getPrismaClient();
  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_user_id', ${ownerUserId}, true)`;
    const res = await tx.trustedEmergencyGrant.updateMany({
      where: {
        id: grantId,
        ownerUserId,
        status: { in: ['ACTIVE', 'WAITING'] }
      },
      data: {
        status: nextStatus,
        resolvedAt: new Date(),
        encryptedGrantDek: null,
        ephemeralPublicKey: null,
        grantNonce: null
      }
    });
    if (res.count !== 1) {
      return null;
    }
    return tx.trustedEmergencyGrant.findUnique({
      where: { id: grantId },
      include: {
        owner: { select: { email: true } },
        contact: { select: { email: true } }
      }
    });
  });
}

export async function claimGrantIfUnlocked(contactUserId: string, grantId: string) {
  const prisma = getPrismaClient();
  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_user_id', ${contactUserId}, true)`;
    const updated = await tx.$queryRaw<Array<{ id: string; owner_user_id: string }>>`
      UPDATE trusted_emergency_grants
      SET
        status = 'APPROVED_TIMEOUT',
        resolved_at = COALESCE(resolved_at, NOW())
      WHERE id = ${grantId}::uuid
        AND contact_user_id = ${contactUserId}::uuid
        AND status IN ('WAITING', 'APPROVED_TIMEOUT')
        AND unlock_at IS NOT NULL
        AND NOW() >= unlock_at
      RETURNING id, owner_user_id
    `;
    if (updated.length !== 1) {
      return null;
    }

    const grant = await tx.trustedEmergencyGrant.findUnique({
      where: { id: grantId },
      include: {
        owner: { select: { email: true } },
        contact: { select: { email: true } }
      }
    });
    if (!grant) {
      return null;
    }

    // Read encrypted owner vault_items under owner RLS context ONLY after timeout approval
    await tx.$executeRaw`SELECT set_config('app.current_user_id', ${grant.ownerUserId}, true)`;
    const ownerVaultItems = await tx.vaultItem.findMany({
      where: { userId: grant.ownerUserId, deletedAt: null },
      orderBy: { updatedAt: 'desc' }
    });

    return { grant, ownerVaultItems };
  });
}
