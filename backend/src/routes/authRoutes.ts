import { Router, type NextFunction, type Request, type Response } from "express";
import { requireAuth } from "../middleware/authMiddleware.js";
import { requireAllowedOrigin, requireCsrf } from "../middleware/csrfMiddleware.js";
import {
  createLoginRateLimiter,
  createRegisterRateLimiter,
} from "../middleware/rateLimitMiddleware.js";
import { loginUser, registerUser, serializeUser } from "../services/authService.js";
import {
  destroySessionByRawToken,
  extractClientIp,
  extractUserAgent,
  getClearSessionCookieOptions,
  getSessionCookieOptions,
  SESSION_COOKIE_NAME,
} from "../services/sessionService.js";
import { loginSchema, registerSchema } from "../validation/authSchemas.js";

export function createAuthRouter(options?: { loginRateLimitMax?: number }) {
  const router = Router();
  const loginLimiter = createLoginRateLimiter(options?.loginRateLimitMax);
  const registerLimiter = createRegisterRateLimiter();

  router.post(
    "/register",
    requireAllowedOrigin,
    registerLimiter,
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const parsed = registerSchema.safeParse(req.body);
        if (!parsed.success) {
          res.status(400).json({
            error: parsed.error.issues[0]?.message ?? "Invalid registration payload",
          });
          return;
        }

        const previousRawToken =
          typeof req.cookies?.[SESSION_COOKIE_NAME] === "string"
            ? req.cookies[SESSION_COOKIE_NAME]
            : undefined;

        const { user, sessionResult } = await registerUser({
          name: parsed.data.name,
          email: parsed.data.email,
          password: parsed.data.password,
          ipAddress: extractClientIp(req),
          userAgent: extractUserAgent(req),
          previousRawToken,
        });

        res.cookie(
          SESSION_COOKIE_NAME,
          sessionResult.rawToken,
          getSessionCookieOptions()
        );

        res.status(201).json({
          user: serializeUser(user),
          csrfToken: sessionResult.session.csrfSecret,
        });
      } catch (err) {
        next(err);
      }
    }
  );

  router.post(
    "/login",
    requireAllowedOrigin,
    loginLimiter,
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const parsed = loginSchema.safeParse(req.body);
        if (!parsed.success) {
          res.status(400).json({
            error: parsed.error.issues[0]?.message ?? "Invalid login payload",
          });
          return;
        }

        const previousRawToken =
          typeof req.cookies?.[SESSION_COOKIE_NAME] === "string"
            ? req.cookies[SESSION_COOKIE_NAME]
            : undefined;

        const { user, sessionResult } = await loginUser({
          email: parsed.data.email,
          password: parsed.data.password,
          ipAddress: extractClientIp(req),
          userAgent: extractUserAgent(req),
          previousRawToken,
        });

        res.cookie(
          SESSION_COOKIE_NAME,
          sessionResult.rawToken,
          getSessionCookieOptions()
        );

        res.status(200).json({
          user: serializeUser(user),
          csrfToken: sessionResult.session.csrfSecret,
        });
      } catch (err) {
        next(err);
      }
    }
  );

  router.post(
    "/logout",
    requireAuth,
    requireCsrf,
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const rawToken = req.cookies?.[SESSION_COOKIE_NAME];
        if (typeof rawToken === "string") {
          await destroySessionByRawToken(rawToken);
        }
        res.clearCookie(SESSION_COOKIE_NAME, getClearSessionCookieOptions());
        res.status(200).json({ ok: true });
      } catch (err) {
        next(err);
      }
    }
  );

  router.get("/me", requireAuth, (req: Request, res: Response) => {
    res.status(200).json({
      user: serializeUser(req.auth!.user),
      csrfToken: req.auth!.session.csrfSecret,
    });
  });

  return router;
}
