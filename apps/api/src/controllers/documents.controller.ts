import type { Request, Response } from 'express';
import {
  ERROR_CODES,
  type CompleteDocumentUploadRequest,
  type InitDocumentUploadRequest
} from '@prisma-vault/shared';
import { AppError } from '../middleware/error-handler.js';
import {
  completeDocumentUpload,
  deleteDocument,
  getDocumentDownloadUrl,
  initDocumentUpload,
  listDocuments
} from '../services/blob.service.js';

export async function handleListDocuments(req: Request, res: Response): Promise<void> {
  if (!req.auth) {
    throw new AppError(401, ERROR_CODES.UNAUTHORIZED, 'Unauthorized');
  }
  const documents = await listDocuments(req.auth.userId);
  res.status(200).json({ documents });
}

export async function handleInitDocumentUpload(req: Request, res: Response): Promise<void> {
  if (!req.auth) {
    throw new AppError(401, ERROR_CODES.UNAUTHORIZED, 'Unauthorized');
  }
  const body = req.body as InitDocumentUploadRequest;
  const ticket = await initDocumentUpload(req.auth.userId, body);
  res.status(201).json(ticket);
}

export async function handleCompleteDocumentUpload(req: Request, res: Response): Promise<void> {
  if (!req.auth) {
    throw new AppError(401, ERROR_CODES.UNAUTHORIZED, 'Unauthorized');
  }
  const documentId = String(req.params.id ?? '');
  const rawUploadId = req.query.uploadId;
  const uploadId = typeof rawUploadId === 'string' ? rawUploadId : '';
  if (!uploadId) {
    throw new AppError(422, ERROR_CODES.VALIDATION_ERROR, 'Missing uploadId query parameter');
  }
  const body = req.body as CompleteDocumentUploadRequest;
  const document = await completeDocumentUpload(req.auth.userId, documentId, uploadId, body);
  res.status(200).json({ document });
}

export async function handleGetDocumentDownload(req: Request, res: Response): Promise<void> {
  if (!req.auth) {
    throw new AppError(401, ERROR_CODES.UNAUTHORIZED, 'Unauthorized');
  }
  const documentId = String(req.params.id ?? '');
  const result = await getDocumentDownloadUrl(req.auth.userId, documentId);
  res.status(200).json(result);
}

export async function handleDeleteDocument(req: Request, res: Response): Promise<void> {
  if (!req.auth) {
    throw new AppError(401, ERROR_CODES.UNAUTHORIZED, 'Unauthorized');
  }
  const documentId = String(req.params.id ?? '');
  await deleteDocument(req.auth.userId, documentId);
  res.status(204).send();
}
