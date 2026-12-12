import { useEffect, useState } from "react";
import {
  AlertCircle,
  ArrowLeft,
  CheckCircle2,
  Download,
  Eye,
  FileText,
  Lock,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { ApiError, apiRequest, apiUrl } from "../lib/api";

interface DocumentMetadata {
  id: string;
  ownerId: string;
  ownerName: string;
  originalFilename: string;
  mimeType: string;
  sizeBytes: number;
  sha256Checksum: string;
  integrityStatus: "VERIFIED" | "INTEGRITY_CHECK_FAILED";
  createdAt: string;
  effectiveAccess: "OWNER" | "ADMIN" | "DOWNLOAD" | "VIEW";
  canDownload: boolean;
  canManage: boolean;
}

export function DocumentViewerPage() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();

  const [doc, setDoc] = useState<DocumentMetadata | null>(null);
  const [textContent, setTextContent] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;

    async function loadDocument() {
      if (!id) return;
      setLoading(true);
      setError(null);
      setTextContent(null);

      try {
        const res = await apiRequest<{ document: DocumentMetadata }>(
          `/documents/${encodeURIComponent(id)}`
        );
        if (!active) return;
        setDoc(res.document);

        if (
          res.document.integrityStatus === "VERIFIED" &&
          (res.document.mimeType.startsWith("text/") ||
            res.document.mimeType === "application/json")
        ) {
          const viewRes = await fetch(
            apiUrl(`/documents/${encodeURIComponent(id)}/view`),
            {
              credentials: "include",
              cache: "no-store",
            }
          );
          if (!viewRes.ok) {
            if (viewRes.status === 403) {
              navigate("/403", { replace: true });
              return;
            }
            if (viewRes.status === 404) {
              navigate("/404", { replace: true });
              return;
            }
            throw new Error("Unable to stream document preview");
          }
          const body = await viewRes.text();
          if (active) setTextContent(body);
        }
      } catch (err) {
        if (!active) return;
        if (err instanceof ApiError) {
          if (err.status === 403) {
            navigate("/403", {
              replace: true,
              state: {
                reason:
                  err.code === "SHARE_EXPIRED"
                    ? "Your shared access to this document has expired."
                    : undefined,
              },
            });
            return;
          }
          if (err.status === 404) {
            navigate("/404", { replace: true });
            return;
          }
          setError(err.message);
        } else {
          setError("Failed to load document");
        }
      } finally {
        if (active) setLoading(false);
      }
    }

    void loadDocument();
    return () => {
      active = false;
    };
  }, [id, navigate]);

  if (loading) {
    return (
      <div className="min-h-screen bg-[#080d0c] flex items-center justify-center">
        <div className="h-8 w-8 animate-spin rounded-full border-2 border-emerald-400 border-t-transparent" />
      </div>
    );
  }

  if (error || !doc) {
    return (
      <div className="min-h-screen bg-[#080d0c] text-slate-100 flex items-center justify-center p-6">
        <div className="max-w-md w-full rounded-2xl border border-red-500/30 bg-[#0e1715] p-6 space-y-4">
          <div className="flex items-center gap-2 text-red-400">
            <AlertCircle className="h-5 w-5" />
            <h1 className="font-semibold">Unable to Open Document</h1>
          </div>
          <p className="text-sm text-slate-300">{error ?? "Document unavailable."}</p>
          <Link
            to="/dashboard"
            className="inline-block rounded-lg border border-slate-700 px-4 py-2 text-sm text-slate-200 hover:border-emerald-400"
          >
            Back to Vault
          </Link>
        </div>
      </div>
    );
  }

  const viewUrl = apiUrl(`/documents/${encodeURIComponent(doc.id)}/view`);
  const downloadUrl = apiUrl(`/documents/${encodeURIComponent(doc.id)}/download`);
  const isImage = doc.mimeType.startsWith("image/");
  const isPdf = doc.mimeType === "application/pdf";
  const isText =
    doc.mimeType.startsWith("text/") || doc.mimeType === "application/json";

  return (
    <div className="min-h-screen bg-[#080d0c] text-slate-100 p-6 md:p-8">
      <div className="mx-auto max-w-5xl space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-slate-800 bg-[#0e1715] p-5">
          <div className="flex items-center gap-3 min-w-0">
            <Link
              to="/dashboard"
              className="rounded-lg border border-slate-700 bg-[#080d0c] p-2 text-slate-300 hover:border-emerald-400"
              title="Back to dashboard"
            >
              <ArrowLeft className="h-4 w-4" />
            </Link>
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <FileText className="h-4 w-4 text-emerald-400 shrink-0" />
                <h1 className="truncate text-lg font-semibold text-white">
                  {doc.originalFilename}
                </h1>
              </div>
              <p className="text-xs text-slate-400">
                Owner: {doc.ownerName} • {doc.mimeType} •{" "}
                {(doc.sizeBytes / 1024).toFixed(1)} KB
              </p>
              <p className="mt-1 font-mono text-[11px] text-slate-500 break-all">
                SHA-256: {doc.sha256Checksum}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            {doc.integrityStatus === "VERIFIED" ? (
              <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-xs font-semibold text-emerald-300">
                <CheckCircle2 className="h-3.5 w-3.5" />
                Verified
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 rounded-full border border-red-500/40 bg-red-500/15 px-3 py-1 text-xs font-semibold text-red-300">
                <ShieldAlert className="h-3.5 w-3.5" />
                Integrity Check Failed
              </span>
            )}

            <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-xs font-semibold text-emerald-300">
              {doc.effectiveAccess === "VIEW" ? (
                <Eye className="h-3.5 w-3.5" />
              ) : (
                <ShieldCheck className="h-3.5 w-3.5" />
              )}
              {doc.effectiveAccess} ACCESS
            </span>

            {doc.canDownload ? (
              <a
                href={downloadUrl}
                className="inline-flex items-center gap-2 rounded-lg bg-gradient-to-r from-emerald-500 to-teal-600 px-4 py-2 text-sm font-semibold text-white hover:from-emerald-400 hover:to-teal-500"
              >
                <Download className="h-4 w-4" />
                Download
              </a>
            ) : (
              <span className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900/60 px-3 py-2 text-xs text-slate-400">
                <Lock className="h-3.5 w-3.5" />
                View-Only (Download Disabled)
              </span>
            )}
          </div>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-[#0e1715] overflow-hidden shadow-xl">
          {doc.integrityStatus === "INTEGRITY_CHECK_FAILED" ? (
            <div className="p-10 text-center space-y-3">
              <ShieldAlert className="h-11 w-11 text-red-400 mx-auto" />
              <h2 className="text-lg font-semibold text-red-300">
                Integrity Check Failed
              </h2>
              <p className="text-sm text-slate-300 max-w-lg mx-auto">
                The stored SHA-256 digest does not match the file contents in private storage. Document viewing and downloading have been blocked and the event has been logged.
              </p>
            </div>
          ) : (
            <>
              {isText && textContent !== null && (
                <pre className="p-6 text-sm font-mono text-slate-200 overflow-x-auto whitespace-pre-wrap break-words max-h-[72vh]">
                  {textContent}
                </pre>
              )}

              {isImage && (
                <div className="flex items-center justify-center bg-[#080d0c] p-6">
                  <img
                    src={viewUrl}
                    alt={doc.originalFilename}
                    className="max-h-[72vh] rounded-lg border border-slate-800 object-contain"
                  />
                </div>
              )}

              {isPdf && (
                <iframe
                  src={viewUrl}
                  title={doc.originalFilename}
                  className="w-full h-[75vh] bg-slate-950"
                />
              )}

              {!isText && !isImage && !isPdf && (
                <div className="p-10 text-center space-y-3">
                  <FileText className="h-10 w-10 text-emerald-400 mx-auto" />
                  <p className="text-sm text-slate-300">
                    Inline browser preview is not available for {doc.mimeType}.
                  </p>
                  {doc.canDownload && (
                    <a
                      href={downloadUrl}
                      className="inline-flex items-center gap-2 rounded-lg bg-emerald-500/15 border border-emerald-500/40 px-4 py-2 text-sm font-medium text-emerald-300 hover:bg-emerald-500/25"
                    >
                      <Download className="h-4 w-4" />
                      Download Document
                    </a>
                  )}
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
