import { Router } from 'express';
import { livenessCheck, readinessCheck } from '../controllers/health.controller.js';

export const healthRouter: Router = Router();

healthRouter.get('/live', livenessCheck);
healthRouter.get('/ready', readinessCheck);
