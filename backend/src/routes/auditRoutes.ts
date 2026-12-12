import { Router, type NextFunction, type Request, type Response } from "express";
import { requireAuth } from "../middleware/authMiddleware.js";
import { listAuditLogs } from "../services/auditService.js";
import { auditQuerySchema } from "../validation/auditSchemas.js";

export function createAuditRouter() {
  const router = Router();

  // Read-only owner-scoped audit history for documents owned by the authenticated user.
  router.get(
    "/my-documents",
    requireAuth,
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const parsed = auditQuerySchema.safeParse(req.query);
        if (!parsed.success) {
          res.status(400).json({
            error: parsed.error.issues[0]?.message ?? "Invalid audit query",
          });
          return;
        }

        const result = await listAuditLogs({
          ownerIdScope: req.auth!.user.id,
          ...parsed.data,
        });

        res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, private");
        res.status(200).json(result);
      } catch (err) {
        next(err);
      }
    }
  );

  return router;
}
