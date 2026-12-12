import path from "node:path";
import { fileTypeFromBuffer } from "file-type";
import { AppError } from "../services/authService.js";
import { sha256Hex } from "../utils/crypto.js";

export interface ValidatedUploadFile {
  originalFilename: string;
  extension: string;
  mimeType: string;
  sizeBytes: number;
  sha256Checksum: string;
  buffer: Buffer;
}

const ALLOWED_BINARY_EXTENSIONS: Record<string, readonly string[]> = {
  ".pdf": ["application/pdf"],
  ".png": ["image/png"],
  ".jpg": ["image/jpeg"],
  ".jpeg": ["image/jpeg"],
  ".webp": ["image/webp"],
  ".docx": [
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/zip",
  ],
  ".xlsx": [
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/zip",
  ],
};

const ALLOWED_TEXT_EXTENSIONS: Record<string, string> = {
  ".txt": "text/plain",
  ".md": "text/markdown",
  ".csv": "text/csv",
  ".json": "application/json",
};

const BLOCKED_EXTENSIONS = new Set([
  ".html",
  ".htm",
  ".xhtml",
  ".svg",
  ".xml",
  ".js",
  ".mjs",
  ".cjs",
  ".ts",
  ".exe",
  ".dll",
  ".bat",
  ".cmd",
  ".ps1",
  ".sh",
  ".php",
  ".py",
  ".rb",
  ".jar",
]);

export function sanitizeOriginalFilename(rawFilename: string): string {
  if (!rawFilename || typeof rawFilename !== "string") {
    throw new AppError(400, "Filename is required", "INVALID_FILENAME");
  }

  if (rawFilename.includes("\0")) {
    throw new AppError(400, "Filename contains invalid null byte", "INVALID_FILENAME");
  }

  // Reject explicit traversal patterns before stripping separators
  if (
    rawFilename.includes("..") ||
    rawFilename.includes("/") ||
    rawFilename.includes("\\")
  ) {
    throw new AppError(
      400,
      "Filename must not contain path separators or traversal sequences",
      "PATH_TRAVERSAL_REJECTED"
    );
  }

  const base = path.basename(rawFilename).trim();
  // Strip ASCII control chars
  const cleaned = base.replace(/[\x00-\x1f\x7f]/g, "");

  if (!cleaned || cleaned === "." || cleaned === "..") {
    throw new AppError(400, "Invalid filename", "INVALID_FILENAME");
  }

  if (cleaned.length > 200) {
    throw new AppError(400, "Filename must not exceed 200 characters", "INVALID_FILENAME");
  }

  return cleaned;
}

function assertValidUtf8Text(buffer: Buffer): string {
  if (buffer.includes(0x00)) {
    throw new AppError(
      400,
      "Text document contains binary null bytes",
      "INVALID_FILE_CONTENT"
    );
  }

  try {
    const decoder = new TextDecoder("utf-8", { fatal: true });
    return decoder.decode(buffer);
  } catch {
    throw new AppError(
      400,
      "File content is not valid UTF-8 text",
      "INVALID_FILE_CONTENT"
    );
  }
}

export async function validateUploadedFile(params: {
  originalname: string;
  mimetype: string;
  buffer: Buffer;
  maxSizeBytes: number;
}): Promise<ValidatedUploadFile> {
  const safeName = sanitizeOriginalFilename(params.originalname);
  const ext = path.extname(safeName).toLowerCase();

  if (!ext || BLOCKED_EXTENSIONS.has(ext)) {
    throw new AppError(
      400,
      "Unsupported or potentially unsafe file extension",
      "UNSUPPORTED_FILE_TYPE"
    );
  }

  const sizeBytes = params.buffer.byteLength;
  if (sizeBytes <= 0) {
    throw new AppError(400, "Uploaded file cannot be empty", "EMPTY_FILE");
  }
  if (sizeBytes > params.maxSizeBytes) {
    throw new AppError(
      413,
      `File exceeds maximum allowed size of ${params.maxSizeBytes} bytes`,
      "FILE_TOO_LARGE"
    );
  }

  const detected = await fileTypeFromBuffer(params.buffer);
  let verifiedMime: string;

  if (ext in ALLOWED_BINARY_EXTENSIONS) {
    const expectedMimes = ALLOWED_BINARY_EXTENSIONS[ext]!;
    if (!detected || !expectedMimes.includes(detected.mime)) {
      throw new AppError(
        400,
        "File content signature does not match the declared file extension",
        "MIME_MISMATCH"
      );
    }
    // Canonicalize DOCX/XLSX MIME if magic-byte sniffer saw zip container
    verifiedMime =
      detected.mime === "application/zip" ? expectedMimes[0]! : detected.mime;
  } else if (ext in ALLOWED_TEXT_EXTENSIONS) {
    if (detected) {
      throw new AppError(
        400,
        "Binary file content is not allowed for text document extensions",
        "MIME_MISMATCH"
      );
    }
    const text = assertValidUtf8Text(params.buffer);
    if (ext === ".json") {
      try {
        JSON.parse(text);
      } catch {
        throw new AppError(400, "Invalid JSON file content", "INVALID_FILE_CONTENT");
      }
    }
    verifiedMime = ALLOWED_TEXT_EXTENSIONS[ext]!;
  } else {
    throw new AppError(
      400,
      "Unsupported file extension. Allowed: pdf, png, jpg, webp, docx, xlsx, txt, md, csv, json",
      "UNSUPPORTED_FILE_TYPE"
    );
  }

  const sha256Checksum = sha256Hex(params.buffer);

  return {
    originalFilename: safeName,
    extension: ext,
    mimeType: verifiedMime,
    sizeBytes,
    sha256Checksum,
    buffer: params.buffer,
  };
}
