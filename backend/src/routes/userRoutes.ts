import { Router, type NextFunction, type Request, type Response } from "express";
import { requireAuth } from "../middleware/authMiddleware.js";
import { requireCsrf } from "../middleware/csrfMiddleware.js";
import { serializeUser, updateUserProfile } from "../services/authService.js";
import {
  extractClientIp,
  extractUserAgent,
  getSessionCookieOptions,
  SESSION_COOKIE_NAME,
} from "../services/sessionService.js";
import { updateProfileSchema } from "../validation/authSchemas.js";

export function createUserRouter() {
  const router = Router();

  router.get("/me", requireAuth, (req: Request, res: Response) => {
    res.status(200).json({
      user: serializeUser(req.auth!.user),
    });
  });

  router.patch(
    "/me",
    requireAuth,
    requireCsrf,
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const parsed = updateProfileSchema.safeParse(req.body);
        if (!parsed.success) {
          res.status(400).json({
            error: parsed.error.issues[0]?.message ?? "Invalid profile update payload",
          });
          return;
        }

        const result = await updateUserProfile({
          userId: req.auth!.user.id,
          name: parsed.data.name,
          currentPassword: parsed.data.currentPassword,
          newPassword: parsed.data.newPassword,
          ipAddress: extractClientIp(req),
          userAgent: extractUserAgent(req),
        });

        if (result.rotatedSession) {
          res.cookie(
            SESSION_COOKIE_NAME,
            result.rotatedSession.rawToken,
            getSessionCookieOptions()
          );
        }

        res.status(200).json({
          user: serializeUser(result.user),
          csrfToken:
            result.rotatedSession?.session.csrfSecret ??
            req.auth!.session.csrfSecret,
        });
      } catch (err) {
        next(err);
      }
    }
  );

  return router;
}
