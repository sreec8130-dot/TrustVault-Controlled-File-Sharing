import { useCallback, useEffect, useState } from "react";
import {
  AlertCircle,
  CheckCircle2,
  Download,
  Eye,
  FileText,
  History,
  Lock,
  Search,
  Share2,
  SlidersHorizontal,
  Trash2,
  Upload,
} from "lucide-react";
import { Link } from "react-router-dom";
import { AppShell } from "../components/AppShell";
import { ShareDocumentModal } from "../components/ShareDocumentModal";
import { ApiError, apiRequest, apiUrl } from "../lib/api";

interface OwnedDocumentItem {
  id: string;
  originalFilename: string;
  mimeType: string;
  sizeBytes: number;
  createdAt: string;
  activeShareCount: number;
}

interface OwnedResponse {
  items: OwnedDocumentItem[];
  pagination: {
    page: number;
    pageSize: number;
    total: number;
    totalPages: number;
  };
}

export function MyDocumentsPage() {
  const [items, setItems] = useState<OwnedDocumentItem[]>([]);
  const [search, setSearch] = useState("");
  const [mimeFilter, setMimeFilter] = useState("");
  const [sortBy, setSortBy] = useState<"createdAt" | "originalFilename" | "sizeBytes">(
    "createdAt"
  );
  const [sortOrder, setSortOrder] = useState<"asc" | "desc">("desc");
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [shareTarget, setShareTarget] = useState<OwnedDocumentItem | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<OwnedDocumentItem | null>(null);
  const [deleting, setDeleting] = useState(false);

  const loadDocs = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams({
        page: String(page),
        pageSize: "10",
        sortBy,
        sortOrder,
      });
      if (search.trim()) params.set("search", search.trim());
      if (mimeFilter) params.set("mimeType", mimeFilter);

      const res = await apiRequest<OwnedResponse>(
        `/documents/owned?${params.toString()}`
      );
      setItems(res.items);
      setTotalPages(res.pagination.totalPages);
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Failed to load your documents"
      );
    } finally {
      setLoading(false);
    }
  }, [page, search, mimeFilter, sortBy, sortOrder]);

  useEffect(() => {
    void loadDocs();
  }, [loadDocs]);

  async function confirmDelete() {
    if (!deleteTarget) return;
    setDeleting(true);
    setError(null);
    setNotice(null);
    try {
      await apiRequest(`/documents/${encodeURIComponent(deleteTarget.id)}`, {
        method: "DELETE",
      });
      setNotice(
        `Deleted "${deleteTarget.originalFilename}" and revoked all active shares.`
      );
      setDeleteTarget(null);
      await loadDocs();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Delete failed");
    } finally {
      setDeleting(false);
    }
  }

  return (
    <AppShell
      title="My Documents"
      subtitle="Documents uploaded by your account — private by default until shared"
      actions={
        <Link
          to="/upload"
          className="inline-flex items-center gap-2 rounded-lg bg-gradient-to-r from-emerald-500 to-teal-600 px-4 py-2 text-sm font-semibold text-white hover:from-emerald-400 hover:to-teal-500"
        >
          <Upload className="h-4 w-4" />
          Upload
        </Link>
      }
    >
      <div className="space-y-5">
        <div className="flex flex-wrap gap-3">
          <div className="relative flex-1 min-w-[220px]">
            <Search className="h-4 w-4 text-slate-500 absolute left-3.5 top-3" />
            <input
              type="text"
              value={search}
              onChange={(e) => {
                setPage(1);
                setSearch(e.target.value);
              }}
              placeholder="Search filenames..."
              className="w-full rounded-lg border border-slate-700 bg-[#0e1715] pl-10 pr-3.5 py-2 text-sm text-white placeholder-slate-500 focus:border-emerald-400 focus:outline-none"
            />
          </div>

          <select
            value={mimeFilter}
            onChange={(e) => {
              setPage(1);
              setMimeFilter(e.target.value);
            }}
            className="rounded-lg border border-slate-700 bg-[#0e1715] px-3 py-2 text-sm text-white focus:border-emerald-400 focus:outline-none"
          >
            <option value="">All File Types</option>
            <option value="application/pdf">PDF</option>
            <option value="text/plain">Plain Text</option>
            <option value="application/json">JSON</option>
            <option value="image/png">PNG Image</option>
            <option value="image/jpeg">JPEG Image</option>
          </select>

          <select
            value={`${sortBy}:${sortOrder}`}
            onChange={(e) => {
              const [sb, so] = e.target.value.split(":") as [
                "createdAt" | "originalFilename" | "sizeBytes",
                "asc" | "desc",
              ];
              setSortBy(sb);
              setSortOrder(so);
              setPage(1);
            }}
            className="rounded-lg border border-slate-700 bg-[#0e1715] px-3 py-2 text-sm text-white focus:border-emerald-400 focus:outline-none"
          >
            <option value="createdAt:desc">Newest first</option>
            <option value="createdAt:asc">Oldest first</option>
            <option value="originalFilename:asc">Name (A–Z)</option>
            <option value="originalFilename:desc">Name (Z–A)</option>
            <option value="sizeBytes:desc">Largest first</option>
          </select>
        </div>

        {error && (
          <div className="flex items-center gap-2 rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-200">
            <AlertCircle className="h-4 w-4 text-red-400 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {notice && (
          <div className="flex items-center gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-sm text-emerald-200">
            <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" />
            <span>{notice}</span>
          </div>
        )}

        <div className="rounded-2xl border border-slate-800 bg-[#0e1715] overflow-hidden">
          {loading ? (
            <div className="p-10 text-center text-sm text-slate-400">
              Loading your documents...
            </div>
          ) : items.length === 0 ? (
            <div className="p-10 text-center text-sm text-slate-400">
              <FileText className="h-9 w-9 text-slate-600 mx-auto mb-2" />
              No documents match your current filter.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-800 bg-[#080d0c]/70 text-xs uppercase text-slate-400">
                  <tr>
                    <th className="px-5 py-3.5">File Name</th>
                    <th className="px-5 py-3.5">Type &amp; Size</th>
                    <th className="px-5 py-3.5">Uploaded</th>
                    <th className="px-5 py-3.5">Sharing Status</th>
                    <th className="px-5 py-3.5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {items.map((doc) => (
                    <tr key={doc.id} className="hover:bg-slate-900/40">
                      <td className="px-5 py-4 font-medium text-white max-w-xs truncate">
                        {doc.originalFilename}
                      </td>
                      <td className="px-5 py-4 text-xs text-slate-400">
                        <div>{doc.mimeType}</div>
                        <div>{(doc.sizeBytes / 1024).toFixed(1)} KB</div>
                      </td>
                      <td className="px-5 py-4 text-xs text-slate-400">
                        {new Date(doc.createdAt).toLocaleString()}
                      </td>
                      <td className="px-5 py-4">
                        {doc.activeShareCount > 0 ? (
                          <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium text-emerald-300">
                            <Share2 className="h-3 w-3" />
                            Shared ({doc.activeShareCount})
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 rounded-full border border-slate-700 bg-slate-900 px-2.5 py-0.5 text-xs font-medium text-slate-300">
                            <Lock className="h-3 w-3" />
                            Private
                          </span>
                        )}
                      </td>
                      <td className="px-5 py-4">
                        <div className="flex flex-wrap justify-end gap-1.5">
                          <Link
                            to={`/documents/${encodeURIComponent(doc.id)}`}
                            className="inline-flex items-center gap-1 rounded-lg border border-slate-700 px-2.5 py-1.5 text-xs text-slate-200 hover:border-emerald-400"
                            title="View"
                          >
                            <Eye className="h-3.5 w-3.5" />
                            View
                          </Link>
                          <a
                            href={apiUrl(`/documents/${encodeURIComponent(doc.id)}/download`)}
                            className="inline-flex items-center gap-1 rounded-lg border border-slate-700 px-2.5 py-1.5 text-xs text-slate-200 hover:border-emerald-400"
                            title="Download"
                          >
                            <Download className="h-3.5 w-3.5" />
                          </a>
                          <button
                            type="button"
                            onClick={() => setShareTarget(doc)}
                            className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1.5 text-xs text-emerald-300 hover:bg-emerald-500/20 cursor-pointer"
                            title="Quick Share"
                          >
                            <Share2 className="h-3.5 w-3.5" />
                            Share
                          </button>
                          <Link
                            to={`/documents/${encodeURIComponent(doc.id)}/shares`}
                            className="inline-flex items-center gap-1 rounded-lg border border-slate-700 px-2.5 py-1.5 text-xs text-slate-200 hover:border-emerald-400"
                            title="Manage Permissions"
                          >
                            <SlidersHorizontal className="h-3.5 w-3.5" />
                          </Link>
                          <Link
                            to={`/documents/${encodeURIComponent(doc.id)}/audit`}
                            className="inline-flex items-center gap-1 rounded-lg border border-slate-700 px-2.5 py-1.5 text-xs text-slate-200 hover:border-emerald-400"
                            title="Document Audit History"
                          >
                            <History className="h-3.5 w-3.5" />
                          </Link>
                          <button
                            type="button"
                            onClick={() => setDeleteTarget(doc)}
                            className="inline-flex items-center gap-1 rounded-lg border border-red-500/30 bg-red-500/10 px-2.5 py-1.5 text-xs text-red-300 hover:bg-red-500/20 cursor-pointer"
                            title="Delete Document"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {totalPages > 1 && (
          <div className="flex items-center justify-end gap-2">
            <button
              type="button"
              disabled={page <= 1}
              onClick={() => setPage((p) => p - 1)}
              className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300 disabled:opacity-40 cursor-pointer"
            >
              Previous
            </button>
            <span className="text-xs text-slate-400">
              Page {page} of {totalPages}
            </span>
            <button
              type="button"
              disabled={page >= totalPages}
              onClick={() => setPage((p) => p + 1)}
              className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300 disabled:opacity-40 cursor-pointer"
            >
              Next
            </button>
          </div>
        )}
      </div>

      {shareTarget && (
        <ShareDocumentModal
          documentId={shareTarget.id}
          documentName={shareTarget.originalFilename}
          onClose={() => setShareTarget(null)}
          onShared={() => {
            setNotice(`Shared "${shareTarget.originalFilename}" successfully.`);
            void loadDocs();
          }}
        />
      )}

      {deleteTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-md rounded-2xl border border-red-500/30 bg-[#0e1715] p-6 space-y-4">
            <h2 className="text-lg font-semibold text-white">Delete Document?</h2>
            <p className="text-sm text-slate-300">
              This will immediately revoke all active shares, block future access to{" "}
              <span className="font-semibold text-white">
                {deleteTarget.originalFilename}
              </span>
              , and preserve its tamper-evident audit trail.
            </p>
            <div className="flex justify-end gap-3 pt-2">
              <button
                type="button"
                onClick={() => setDeleteTarget(null)}
                className="rounded-lg border border-slate-700 px-4 py-2 text-sm text-slate-300 hover:bg-slate-800 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={deleting}
                onClick={() => void confirmDelete()}
                className="rounded-lg bg-red-600 px-4 py-2 text-sm font-semibold text-white hover:bg-red-500 disabled:opacity-60 cursor-pointer"
              >
                {deleting ? "Deleting..." : "Confirm Delete"}
              </button>
            </div>
          </div>
        </div>
      )}
    </AppShell>
  );
}
