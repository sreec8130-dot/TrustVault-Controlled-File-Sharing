import type { Role } from "@prisma/client";
import type { NextFunction, Request, Response } from "express";
import {
  SESSION_COOKIE_NAME,
  validateSessionToken,
  type AuthenticatedSession,
  type AuthenticatedUser,
} from "../services/sessionService.js";

export interface AuthContext {
  user: AuthenticatedUser;
  session: AuthenticatedSession;
}

declare global {
  namespace Express {
    interface Request {
      auth?: AuthContext;
    }
  }
}

export async function requireAuth(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const rawToken = req.cookies?.[SESSION_COOKIE_NAME];
    if (typeof rawToken !== "string" || !rawToken) {
      res.status(401).json({ error: "Authentication required" });
      return;
    }

    const validated = await validateSessionToken(rawToken);
    if (!validated) {
      res.status(401).json({ error: "Invalid or expired session" });
      return;
    }

    req.auth = validated;
    next();
  } catch (err) {
    next(err);
  }
}

export function requireRole(...allowedRoles: Role[]) {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (!req.auth) {
      res.status(401).json({ error: "Authentication required" });
      return;
    }

    if (!allowedRoles.includes(req.auth.user.role)) {
      res.status(403).json({ error: "Forbidden: insufficient permissions" });
      return;
    }

    next();
  };
}
