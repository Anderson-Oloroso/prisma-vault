import { Router } from 'express';
import {
  createTrustedGrantRequestSchema,
  lookupTrustedContactRequestSchema,
  publishX25519KeysRequestSchema
} from '@prisma-vault/shared';
import {
  handleClaimEmergencyAccess,
  handleCreateEmergencyGrant,
  handleListEmergencyGrants,
  handleLookupTrustedContact,
  handlePublishX25519Keys,
  handleRejectEmergencyAccess,
  handleRequestEmergencyAccess
} from '../controllers/emergency-access.controller.js';
import { requireAuthJwt } from '../middleware/auth-jwt.js';
import { validateBody } from '../middleware/validate.js';

export function createEmergencyAccessRouter(): Router {
  const router = Router();

  router.use(requireAuthJwt);
  router.post('/keys', validateBody(publishX25519KeysRequestSchema), handlePublishX25519Keys);
  router.post(
    '/lookup-contact',
    validateBody(lookupTrustedContactRequestSchema),
    handleLookupTrustedContact
  );
  router.get('/grants', handleListEmergencyGrants);
  router.post('/grants', validateBody(createTrustedGrantRequestSchema), handleCreateEmergencyGrant);
  router.post('/grants/:id/request', handleRequestEmergencyAccess);
  router.post('/grants/:id/reject', handleRejectEmergencyAccess);
  router.get('/grants/:id/claim', handleClaimEmergencyAccess);

  return router;
}
