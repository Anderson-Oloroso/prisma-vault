import { Router } from 'express';
import {
  completeDocumentUploadRequestSchema,
  initDocumentUploadRequestSchema
} from '@prisma-vault/shared';
import {
  handleCompleteDocumentUpload,
  handleDeleteDocument,
  handleGetDocumentDownload,
  handleInitDocumentUpload,
  handleListDocuments
} from '../controllers/documents.controller.js';
import { requireAuthJwt } from '../middleware/auth-jwt.js';
import { validateBody } from '../middleware/validate.js';

export function createDocumentsRouter(): Router {
  const router = Router();

  router.use(requireAuthJwt);
  router.get('/', handleListDocuments);
  router.post(
    '/init-upload',
    validateBody(initDocumentUploadRequestSchema),
    handleInitDocumentUpload
  );
  router.post(
    '/:id/complete',
    validateBody(completeDocumentUploadRequestSchema),
    handleCompleteDocumentUpload
  );
  router.get('/:id/download', handleGetDocumentDownload);
  router.delete('/:id', handleDeleteDocument);

  return router;
}
