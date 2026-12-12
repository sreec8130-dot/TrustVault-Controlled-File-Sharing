import fs from "node:fs";
import path from "node:path";
import cookieParser from "cookie-parser";
import cors from "cors";
import express, { type NextFunction, type Request, type Response } from "express";
import helmet from "helmet";
import { getEnv } from "./config/env.js";
import { getPrisma } from "./db/prisma.js";
import {
  getCspFrameAncestors,
  isAllowedOrigin,
} from "./middleware/csrfMiddleware.js";
import { createAdminRouter } from "./routes/adminRoutes.js";
import { createAuditRouter } from "./routes/auditRoutes.js";
import { createAuthRouter } from "./routes/authRoutes.js";
import { createDocumentRouter } from "./routes/documentRoutes.js";
import { createUserRouter } from "./routes/userRoutes.js";
import { AppError } from "./services/authService.js";

export interface AppOptions {
  loginRateLimitMax?: number;
}

export function createApp(options?: AppOptions) {
  const env = getEnv();
  const app = express();

  if (env.TRUST_PROXY || env.NODE_ENV === "production") {
    app.set("trust proxy", 1);
  }

  app.disable("x-powered-by");

  const frameAncestors = getCspFrameAncestors();

  app.use(
    helmet({
      crossOriginResourcePolicy: { policy: "cross-origin" },
      xFrameOptions: false,
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'", "'unsafe-inline'"],
          imgSrc: ["'self'", "data:", "blob:"],
          frameSrc: ["'self'"],
          objectSrc: ["'none'"],
          frameAncestors,
        },
      },
      referrerPolicy: { policy: "no-referrer" },
    })
  );

  const corsMiddleware = cors({
    origin: (origin, callback) => {
      if (!origin || isAllowedOrigin(origin)) {
        callback(null, true);
      } else {
        callback(null, false);
      }
    },
    credentials: true,
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "X-CSRF-Token", "Authorization"],
    exposedHeaders: ["Content-Disposition"],
  });

  app.use(corsMiddleware);
  app.options("*", corsMiddleware);

  app.use(express.json({ limit: "1mb" }));
  app.use(cookieParser());

  app.get("/api/health", async (_req: Request, res: Response) => {
    let dbStatus: "up" | "down" = "down";
    try {
      await getPrisma().$queryRaw`SELECT 1`;
      dbStatus = "up";
    } catch {
      dbStatus = "down";
    }

    const statusCode = dbStatus === "up" ? 200 : 503;
    res.status(statusCode).json({
      service: "trustvault-api",
      status: dbStatus === "up" ? "ok" : "degraded",
      database: dbStatus,
      timestamp: new Date().toISOString(),
    });
  });

  app.use(
    "/api/auth",
    createAuthRouter({ loginRateLimitMax: options?.loginRateLimitMax })
  );
  app.use("/api/users", createUserRouter());
  app.use("/api/documents", createDocumentRouter());
  app.use("/api/audit", createAuditRouter());
  app.use("/api/admin", createAdminRouter());

  if (env.SERVE_FRONTEND) {
    const frontendDist = path.resolve(process.cwd(), "../frontend/dist");
    const indexHtml = path.join(frontendDist, "index.html");
    if (fs.existsSync(indexHtml)) {
      app.use(express.static(frontendDist));
      app.get("*", (req: Request, res: Response, next: NextFunction) => {
        if (req.path.startsWith("/api/")) {
          next();
          return;
        }
        res.sendFile(indexHtml);
      });
    }
  }

  app.use((_req: Request, res: Response) => {
    res.status(404).json({ error: "Not found" });
  });

  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (err instanceof AppError) {
      res.status(err.statusCode).json({ error: err.message, code: err.code });
      return;
    }

    if (
      err instanceof SyntaxError &&
      "status" in err &&
      (err as { status?: number }).status === 400
    ) {
      res.status(400).json({ error: "Malformed JSON request body" });
      return;
    }

    if (env.NODE_ENV !== "production") {
      console.error("[UnhandledError]", err);
    }
    res.status(500).json({ error: "Internal server error" });
  });

  return app;
}
