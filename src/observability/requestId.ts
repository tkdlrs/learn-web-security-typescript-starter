import { randomUUID } from 'node:crypto';
import type { RequestHandler } from 'express';

export const assignRequestId: RequestHandler = (_req, res, next) => {
    const requestUUID = randomUUID();
    res.locals.requestId = requestUUID;
    res.setHeader('X-Request-ID', requestUUID);
    next();
};
