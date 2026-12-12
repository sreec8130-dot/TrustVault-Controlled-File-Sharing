import { useState, type FormEvent } from "react";
import {
  AlertCircle,
  CheckCircle2,
  FileUp,
  Lock,
  ShieldCheck,
} from "lucide-react";
import { AppShell } from "../components/AppShell";
import { ApiError, apiRequest } from "../lib/api";

interface UploadedDocument {
  id: string;
  originalFilename: string;
  mimeType: string;
  sizeBytes: number;
  sha256Checksum: string;
  createdAt: string;
}

export function UploadDocumentPage() {
  const [file, setFile] = useState<File | null>(null);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [uploaded, setUploaded] = useState<UploadedDocument | null>(null);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!file) {
      setError("Please select a document to upload.");
      return;
    }

    setError(null);
    setUploaded(null);
    setUploading(true);

    try {
      const formData = new FormData();
      formData.append("file", file);

      const res = await apiRequest<{ document: UploadedDocument }>(
        "/documents/upload",
        {
          method: "POST",
          body: formData,
        }
      );

      setUploaded(res.document);
      setFile(null);
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Document upload failed"
      );
    } finally {
      setUploading(false);
    }
  }

  return (
    <AppShell
      title="Upload Confidential Document"
      subtitle="Validated by magic bytes and stored in private object storage"
    >
      <div className="mx-auto max-w-2xl">

        <div className="rounded-2xl border border-slate-800 bg-[#0e1715] p-6 md:p-8 shadow-xl">
          <div className="flex items-start gap-3 rounded-xl border border-emerald-500/20 bg-emerald-500/5 p-4 text-xs text-slate-300 mb-6">
            <Lock className="h-4 w-4 text-emerald-400 shrink-0 mt-0.5" />
            <div>
              <p className="font-semibold text-emerald-300">Private by Default</p>
              <p className="mt-0.5 text-slate-400">
                Files are inspected by magic-byte content signature, assigned an unpredictable private object key, and inaccessible to anyone else until explicitly shared.
              </p>
            </div>
          </div>

          {error && (
            <div className="mb-5 flex items-start gap-2.5 rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-200">
              <AlertCircle className="h-4 w-4 text-red-400 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          {uploaded && (
            <div className="mb-5 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-4 text-sm text-emerald-200 space-y-1">
              <div className="flex items-center gap-2 font-semibold text-emerald-300">
                <CheckCircle2 className="h-4 w-4" />
                <span>Document stored privately in TrustVault</span>
              </div>
              <p className="text-xs text-slate-300">
                File: {uploaded.originalFilename} ({uploaded.mimeType}, {uploaded.sizeBytes} bytes)
              </p>
              <p className="text-xs font-mono text-slate-400 break-all">
                SHA-256: {uploaded.sha256Checksum}
              </p>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-5">
            <label className="flex flex-col items-center justify-center rounded-xl border-2 border-dashed border-slate-700 bg-[#080d0c] p-8 text-center hover:border-emerald-400/60 transition cursor-pointer">
              <FileUp className="h-9 w-9 text-emerald-400 mb-3" />
              <span className="text-sm font-medium text-white">
                {file ? file.name : "Select a document to upload"}
              </span>
              <span className="mt-1 text-xs text-slate-400">
                Allowed: PDF, PNG, JPG, WEBP, DOCX, XLSX, TXT, MD, CSV, JSON (max 10 MB)
              </span>
              <input
                type="file"
                className="sr-only"
                accept=".pdf,.png,.jpg,.jpeg,.webp,.docx,.xlsx,.txt,.md,.csv,.json"
                onChange={(e) => setFile(e.target.files?.[0] ?? null)}
              />
            </label>

            <button
              type="submit"
              disabled={uploading || !file}
              className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-gradient-to-r from-emerald-500 to-teal-600 px-5 py-2.5 text-sm font-semibold text-white hover:from-emerald-400 hover:to-teal-500 disabled:opacity-50 cursor-pointer"
            >
              <ShieldCheck className="h-4 w-4" />
              {uploading ? "Validating & storing privately..." : "Upload to Private Vault"}
            </button>
          </form>
        </div>
      </div>
    </AppShell>
  );
}
