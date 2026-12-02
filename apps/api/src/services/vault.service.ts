import {
  ERROR_CODES,
  type CreateVaultItemRequest,
  type EncryptedVaultItemDto,
  type UpdateVaultItemRequest
} from '@prisma-vault/shared';
import { AppError } from '../middleware/error-handler.js';
import {
  createVaultItemRecord,
  findVaultItemById,
  listActiveVaultItems,
  softDeleteVaultItem,
  updateVaultItemOptimistic
} from '../repositories/vault.repository.js';

function mapVaultItemDto(row: {
  id: string;
  userId: string;
  vaultId: string;
  itemType: string;
  encryptedPayload: Uint8Array;
  nonce: Uint8Array;
  itemVersion: number;
  schemaVersion: number;
  deletedAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
}): EncryptedVaultItemDto {
  return {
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
  };
}

export async function getVaultItems(userId: string): Promise<EncryptedVaultItemDto[]> {
  const rows = await listActiveVaultItems(userId);
  return rows.map(mapVaultItemDto);
}

export async function createVaultItem(
  userId: string,
  payload: CreateVaultItemRequest
): Promise<EncryptedVaultItemDto> {
  const row = await createVaultItemRecord({
    ...(payload.id ? { id: payload.id } : {}),
    userId,
    vaultId: payload.vaultId,
    itemType: payload.itemType,
    encryptedPayload: Buffer.from(payload.encryptedPayload, 'base64'),
    nonce: Buffer.from(payload.nonce, 'base64'),
    schemaVersion: payload.schemaVersion
  });
  return mapVaultItemDto(row);
}

export async function updateVaultItem(
  userId: string,
  itemId: string,
  payload: UpdateVaultItemRequest
): Promise<EncryptedVaultItemDto> {
  const existing = await findVaultItemById(userId, itemId);
  if (!existing) {
    throw new AppError(404, ERROR_CODES.NOT_FOUND, 'Vault item not found');
  }

  const updated = await updateVaultItemOptimistic({
    userId,
    itemId,
    ...(payload.itemType ? { itemType: payload.itemType } : {}),
    encryptedPayload: Buffer.from(payload.encryptedPayload, 'base64'),
    nonce: Buffer.from(payload.nonce, 'base64'),
    expectedItemVersion: payload.expectedItemVersion,
    schemaVersion: payload.schemaVersion
  });

  if (!updated) {
    throw new AppError(
      409,
      ERROR_CODES.VERSION_CONFLICT,
      'Vault item version conflict — reload latest ciphertext before saving'
    );
  }

  return mapVaultItemDto(updated);
}

export async function deleteVaultItem(userId: string, itemId: string): Promise<void> {
  const deleted = await softDeleteVaultItem(userId, itemId);
  if (!deleted) {
    throw new AppError(404, ERROR_CODES.NOT_FOUND, 'Vault item not found');
  }
}
