import { Router, type NextFunction, type Request, type Response } from "express";
import multer from "multer";
import { z } from "zod";
import { getEnv } from "../config/env.js";
import { requireAuth } from "../middleware/authMiddleware.js";
import {
  getCspFrameAncestors,
  requireCsrf,
} from "../middleware/csrfMiddleware.js";
import { AppError } from "../services/authService.js";
import { listAuditLogs } from "../services/auditService.js";
import { authorizeDocumentAccess } from "../services/authorizationService.js";
import {
  assertValidDocumentFilePresent,
  getAuthorizedDocumentMetadata,
  listOwnedDocuments,
  openAuthorizedDocumentStream,
  softDeleteDocument,
  uploadDocument,
} from "../services/documentService.js";
import { extractClientIp } from "../services/sessionService.js";
import {
  createDocumentShare,
  listDocumentShares,
  listSharedWithMeDocuments,
  revokeDocumentShare,
  updateSharePermission,
} from "../services/shareService.js";
import { auditQuerySchema } from "../validation/auditSchemas.js";
import { uuidParamSchema } from "../validation/authSchemas.js";
import {
  createShareSchema,
  sharedQuerySchema,
  updateSharePermissionSchema,
} from "../validation/shareSchemas.js";

const ownedQuerySchema = z.object({
  search: z.string().trim().max(120).optional(),
  mimeType: z.string().trim().max(120).optional(),
  sortBy: z.enum(["createdAt", "originalFilename", "sizeBytes"]).default("createdAt"),
  sortOrder: z.enum(["asc", "desc"]).default("desc"),
  page: z.coerce.number().int().min(1).default(1),
  pageSize: z.coerce.number().int().min(1).max(50).default(10),
});

function formatContentDisposition(
  dispositionType: "inline" | "attachment",
  filename: string
): string {
  const asciiFallback = filename.replace(/["\\\r\n;]/g, "_");
  const encoded = encodeURIComponent(filename);
  return `${dispositionType}; filename="${asciiFallback}"; filename*=UTF-8''${encoded}`;
}

function formatContentType(mimeType: string): string {
  if (mimeType.startsWith("text/") || mimeType === "application/json") {
    return `${mimeType}; charset=utf-8`;
  }
  return mimeType;
}

export function createDocumentRouter() {
  const router = Router();
  const env = getEnv();

  const upload = multer({
    storage: multer.memoryStorage(),
    limits: {
      fileSize: env.MAX_UPLOAD_SIZE_BYTES,
      files: 1,
      fields: 5,
      fieldNameSize: 100,
    },
  });

  function handleSingleUpload(req: Request, res: Response, next: NextFunction) {
    upload.single("file")(req, res, (err: unknown) => {
      if (err instanceof multer.MulterError) {
        if (err.code === "LIMIT_FILE_SIZE") {
          next(
            new AppError(
              413,
              `File exceeds maximum allowed size of ${env.MAX_UPLOAD_SIZE_BYTES} bytes`,
              "FILE_TOO_LARGE"
            )
          );
          return;
        }
        next(new AppError(400, `Upload rejected: ${err.message}`, "UPLOAD_REJECTED"));
        return;
      }
      if (err) {
        next(err);
        return;
      }
      next();
    });
  }

  router.post(
    "/upload",
    requireAuth,
    requireCsrf,
    handleSingleUpload,
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        assertValidDocumentFilePresent(req.file);

        const document = await uploadDocument({
          ownerId: req.auth!.user.id,
          originalname: req.file.originalname,
          mimetype: req.file.mimetype,
          buffer: req.file.buffer,
          ipAddress: extractClientIp(req),
        });

        res.status(201).json({ document });
      } catch (err) {
        next(err);
      }
    }
  );

  router.get(
    "/owned",
    requireAuth,
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const parsed = ownedQuerySchema.safeParse(req.query);
        if (!parsed.success) {
          res.status(400).json({
            error: parsed.error.issues[0]?.message ?? "Invalid query parameters",
          });
          return;
        }

        const result = await listOwnedDocuments({
          ownerId: req.auth!.user.id,
          ...parsed.data,
        });

        res.status(200).json(result);
      } catch (err) {
        next(err);
      }
    }
  );

  router.get(
    "/shared",
    requireAuth,
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const parsed = sharedQuerySchema.safeParse(req.query);
        if (!parsed.success) {
          res.status(400).json({
            error: parsed.error.issues[0]?.message ?? "Invalid query parameters",
          });
          return;
        }

        const result = await listSharedWithMeDocuments({
          recipientId: req.auth!.user.id,
          ...parsed.data,
        });

        res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, private");
        res.status(200).json(result);
      } catch (err) {
        next(err);
      }
    }
  );

  router.get(
    "/:id",
    requireAuth,
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const idParsed = uuidParamSchema.safeParse(req.params.id);
        if (!idParsed.success) {
          res.status(400).json({ error: "Invalid document ID" });
          return;
        }

        const document = await getAuthorizedDocumentMetadata({
          user: req.auth!.user,
          documentId: idParsed.data,
          ipAddress: extractClientIp(req),
        });

        res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, private");
        res.status(200).json({ document });
      } catch (err) {
        next(err);
      }
    }
  );

  router.get(
    "/:id/view",
    requireAuth,
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const idParsed = uuidParamSchema.safeParse(req.params.id);
        if (!idParsed.success) {
          res.status(400).json({ error: "Invalid document ID" });
          return;
        }

        const docStream = await openAuthorizedDocumentStream({
          user: req.auth!.user,
          documentId: idParsed.data,
          mode: "view",
          ipAddress: extractClientIp(req),
        });

        res.setHeader("Content-Type", formatContentType(docStream.mimeType));
        res.setHeader(
          "Content-Disposition",
          formatContentDisposition("inline", docStream.originalFilename)
        );
        res.setHeader("Content-Length", String(docStream.sizeBytes));
        res.setHeader("X-Content-Type-Options", "nosniff");
        res.setHeader(
          "Cache-Control",
          "no-store, no-cache, must-revalidate, private"
        );
        res.setHeader("Pragma", "no-cache");
        res.setHeader(
          "Content-Security-Policy",
          `default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; object-src 'self'; frame-ancestors ${getCspFrameAncestors().join(" ")}`
        );

        docStream.stream.on("error", (streamErr) => {
          if (!res.headersSent) {
            next(streamErr);
          } else {
            res.destroy(streamErr);
          }
        });

        docStream.stream.pipe(res);
      } catch (err) {
        next(err);
      }
    }
  );

  router.get(
    "/:id/download",
    requireAuth,
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const idParsed = uuidParamSchema.safeParse(req.params.id);
        if (!idParsed.success) {
          res.status(400).json({ error: "Invalid document ID" });
          return;
        }

        const docStream = await openAuthorizedDocumentStream({
          user: req.auth!.user,
          documentId: idParsed.data,
          mode: "download",
          ipAddress: extractClientIp(req),
        });

        res.setHeader("Content-Type", formatContentType(docStream.mimeType));
        res.setHeader(
          "Content-Disposition",
          formatContentDisposition("attachment", docStream.originalFilename)
        );
        res.setHeader("Content-Length", String(docStream.sizeBytes));
        res.setHeader("X-Content-Type-Options", "nosniff");
        res.setHeader(
          "Cache-Control",
          "no-store, no-cache, must-revalidate, private"
        );
        res.setHeader("Pragma", "no-cache");

        docStream.stream.on("error", (streamErr) => {
          if (!res.headersSent) {
            next(streamErr);
          } else {
            res.destroy(streamErr);
          }
        });

        docStream.stream.pipe(res);
      } catch (err) {
        next(err);
      }
    }
  );

  router.delete(
    "/:id",
    requireAuth,
    requireCsrf,
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const idParsed = uuidParamSchema.safeParse(req.params.id);
        if (!idParsed.success) {
          res.status(400).json({ error: "Invalid document ID" });
          return;
        }

        const result = await softDeleteDocument({
          user: req.auth!.user,
          documentId: idParsed.data,
          ipAddress: extractClientIp(req),
        });

        res.status(200).json({ deleted: true, ...result });
      } catch (err) {
        next(err);
      }
    }
  );

  router.post(
    "/:id/share",
    requireAuth,
    requireCsrf,
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const idParsed = uuidParamSchema.safeParse(req.params.id);
        if (!idParsed.success) {
          res.status(400).json({ error: "Invalid document ID" });
          return;
        }

        const bodyParsed = createShareSchema.safeParse(req.body);
        if (!bodyParsed.success) {
          res.status(400).json({
            error: bodyParsed.error.issues[0]?.message ?? "Invalid share payload",
          });
          return;
        }

        const share = await createDocumentShare({
          actingUser: req.auth!.user,
          documentId: idParsed.data,
          recipientEmail: bodyParsed.data.recipientEmail,
          recipientId: bodyParsed.data.recipientId,
          permission: bodyParsed.data.permission,
          expiresAt: bodyParsed.data.expiresAt,
          ipAddress: extractClientIp(req),
        });

        res.status(201).json({ share });
      } catch (err) {
        next(err);
      }
    }
  );

  router.get(
    "/:id/shares",
    requireAuth,
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const idParsed = uuidParamSchema.safeParse(req.params.id);
        if (!idParsed.success) {
          res.status(400).json({ error: "Invalid document ID" });
          return;
        }

        const shares = await listDocumentShares({
          actingUser: req.auth!.user,
          documentId: idParsed.data,
        });

        res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, private");
        res.status(200).json({ shares });
      } catch (err) {
        next(err);
      }
    }
  );

  router.patch(
    "/:id/shares/:shareId",
    requireAuth,
    requireCsrf,
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const idParsed = uuidParamSchema.safeParse(req.params.id);
        const shareIdParsed = uuidParamSchema.safeParse(req.params.shareId);
        if (!idParsed.success || !shareIdParsed.success) {
          res.status(400).json({ error: "Invalid identifier" });
          return;
        }

        const bodyParsed = updateSharePermissionSchema.safeParse(req.body);
        if (!bodyParsed.success) {
          res.status(400).json({
            error:
              bodyParsed.error.issues[0]?.message ?? "Invalid permission payload",
          });
          return;
        }

        const share = await updateSharePermission({
          actingUser: req.auth!.user,
          documentId: idParsed.data,
          shareId: shareIdParsed.data,
          permission: bodyParsed.data.permission,
          expiresAt: bodyParsed.data.expiresAt,
          ipAddress: extractClientIp(req),
        });

        res.status(200).json({ share });
      } catch (err) {
        next(err);
      }
    }
  );

  router.delete(
    "/:id/shares/:shareId",
    requireAuth,
    requireCsrf,
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const idParsed = uuidParamSchema.safeParse(req.params.id);
        const shareIdParsed = uuidParamSchema.safeParse(req.params.shareId);
        if (!idParsed.success || !shareIdParsed.success) {
          res.status(400).json({ error: "Invalid identifier" });
          return;
        }

        const result = await revokeDocumentShare({
          actingUser: req.auth!.user,
          documentId: idParsed.data,
          shareId: shareIdParsed.data,
          ipAddress: extractClientIp(req),
        });

        res.status(200).json({ revoked: true, ...result });
      } catch (err) {
        next(err);
      }
    }
  );

  router.get(
    "/:id/audit",
    requireAuth,
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const idParsed = uuidParamSchema.safeParse(req.params.id);
        if (!idParsed.success) {
          res.status(400).json({ error: "Invalid document ID" });
          return;
        }

        const queryParsed = auditQuerySchema.safeParse(req.query);
        if (!queryParsed.success) {
          res.status(400).json({
            error: queryParsed.error.issues[0]?.message ?? "Invalid audit query",
          });
          return;
        }

        await authorizeDocumentAccess({
          user: req.auth!.user,
          documentId: idParsed.data,
          operation: "READ_AUDIT",
        });

        const result = await listAuditLogs({
          documentId: idParsed.data,
          action: queryParsed.data.action,
          fromDate: queryParsed.data.fromDate,
          toDate: queryParsed.data.toDate,
          page: queryParsed.data.page,
          pageSize: queryParsed.data.pageSize,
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
