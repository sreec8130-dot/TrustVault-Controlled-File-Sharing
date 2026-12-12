import { Role } from "@prisma/client";
import { Router, type NextFunction, type Request, type Response } from "express";
import { requireAuth, requireRole } from "../middleware/authMiddleware.js";
import { requireCsrf } from "../middleware/csrfMiddleware.js";
import {
  listAuditLogs,
  verifyFullAuditChain,
} from "../services/auditService.js";
import { listUsersForAdmin, updateUserRoleByAdmin } from "../services/authService.js";
import { auditQuerySchema } from "../validation/auditSchemas.js";
import { updateUserRoleSchema, uuidParamSchema } from "../validation/authSchemas.js";

export function createAdminRouter() {
  const router = Router();

  router.use(requireAuth, requireRole(Role.ADMIN));

  router.get("/users", async (_req: Request, res: Response, next: NextFunction) => {
    try {
      const users = await listUsersForAdmin();
      res.status(200).json({ users });
    } catch (err) {
      next(err);
    }
  });

  router.patch(
    "/users/:id/role",
    requireCsrf,
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const idParsed = uuidParamSchema.safeParse(req.params.id);
        if (!idParsed.success) {
          res.status(400).json({ error: "Invalid user ID" });
          return;
        }

        const bodyParsed = updateUserRoleSchema.safeParse(req.body);
        if (!bodyParsed.success) {
          res.status(400).json({
            error: bodyParsed.error.issues[0]?.message ?? "Invalid role payload",
          });
          return;
        }

        const updated = await updateUserRoleByAdmin({
          actingAdminId: req.auth!.user.id,
          targetUserId: idParsed.data,
          newRole: bodyParsed.data.role,
        });

        res.status(200).json({ user: updated });
      } catch (err) {
        next(err);
      }
    }
  );

  router.get(
    "/audit",
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const parsed = auditQuerySchema.safeParse(req.query);
        if (!parsed.success) {
          res.status(400).json({
            error: parsed.error.issues[0]?.message ?? "Invalid audit query",
          });
          return;
        }

        const result = await listAuditLogs(parsed.data);
        res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, private");
        res.status(200).json(result);
      } catch (err) {
        next(err);
      }
    }
  );

  router.get(
    "/audit/verify",
    async (_req: Request, res: Response, next: NextFunction) => {
      try {
        const verification = await verifyFullAuditChain();
        res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, private");
        res.status(200).json(verification);
      } catch (err) {
        next(err);
      }
    }
  );

  return router;
}
