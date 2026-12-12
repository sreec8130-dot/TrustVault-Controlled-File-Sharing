import { useCallback, useEffect, useState } from "react";
import { Clock, Download, Eye, Search, Share2 } from "lucide-react";
import { Link } from "react-router-dom";
import { AppShell } from "../components/AppShell";
import { ApiError, apiRequest, apiUrl } from "../lib/api";

interface SharedItem {
  shareId: string;
  documentId: string;
  originalFilename: string;
  mimeType: string;
  sizeBytes: number;
  ownerName: string;
  permission: "VIEW" | "DOWNLOAD";
  status: "ACTIVE" | "EXPIRED" | "REVOKED";
  expiresAt: string | null;
  revokedAt: string | null;
  canView: boolean;
  canDownload: boolean;
  sharedAt: string;
}

interface SharedResponse {
  items: SharedItem[];
  pagination: {
    page: number;
    pageSize: number;
    total: number;
    totalPages: number;
  };
}

export function SharedWithMePage() {
  const [items, setItems] = useState<SharedItem[]>([]);
  const [search, setSearch] = useState("");
  const [permissionFilter, setPermissionFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadShared = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams({
        page: String(page),
        pageSize: "10",
      });
      if (search.trim()) params.set("search", search.trim());
      if (permissionFilter) params.set("permission", permissionFilter);
      if (statusFilter) params.set("status", statusFilter);

      const res = await apiRequest<SharedResponse>(
        `/documents/shared?${params.toString()}`
      );
      setItems(res.items);
      setTotalPages(res.pagination.totalPages);
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Failed to load shared documents"
      );
    } finally {
      setLoading(false);
    }
  }, [page, search, permissionFilter, statusFilter]);

  useEffect(() => {
    void loadShared();
  }, [loadShared]);

  return (
    <AppShell
      title="Shared With Me"
      subtitle="Documents shared with your account — expiration and revocation enforced server-side"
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
              placeholder="Search shared filenames..."
              className="w-full rounded-lg border border-slate-700 bg-[#0e1715] pl-10 pr-3.5 py-2 text-sm text-white placeholder-slate-500 focus:border-emerald-400 focus:outline-none"
            />
          </div>
          <select
            value={permissionFilter}
            onChange={(e) => {
              setPage(1);
              setPermissionFilter(e.target.value);
            }}
            className="rounded-lg border border-slate-700 bg-[#0e1715] px-3.5 py-2 text-sm text-white focus:border-emerald-400 focus:outline-none"
          >
            <option value="">All Permissions</option>
            <option value="VIEW">VIEW Only</option>
            <option value="DOWNLOAD">DOWNLOAD</option>
          </select>
          <select
            value={statusFilter}
            onChange={(e) => {
              setPage(1);
              setStatusFilter(e.target.value);
            }}
            className="rounded-lg border border-slate-700 bg-[#0e1715] px-3.5 py-2 text-sm text-white focus:border-emerald-400 focus:outline-none"
          >
            <option value="">All Statuses</option>
            <option value="ACTIVE">Active</option>
            <option value="EXPIRED">Expired</option>
            <option value="REVOKED">Revoked</option>
          </select>
        </div>

        {error && (
          <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-200">
            {error}
          </div>
        )}

        <div className="rounded-2xl border border-slate-800 bg-[#0e1715] overflow-hidden">
          {loading ? (
            <div className="p-10 text-center text-sm text-slate-400">
              Loading shared documents...
            </div>
          ) : items.length === 0 ? (
            <div className="p-10 text-center text-sm text-slate-400">
              <Share2 className="h-9 w-9 text-slate-600 mx-auto mb-2" />
              No documents match your shared filter.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-800 bg-[#080d0c]/70 text-xs uppercase text-slate-400">
                  <tr>
                    <th className="px-5 py-3.5">Document</th>
                    <th className="px-5 py-3.5">Owner</th>
                    <th className="px-5 py-3.5">Permission</th>
                    <th className="px-5 py-3.5">Status</th>
                    <th className="px-5 py-3.5">Expiration</th>
                    <th className="px-5 py-3.5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {items.map((item) => (
                    <tr key={item.shareId} className="hover:bg-slate-900/40">
                      <td className="px-5 py-4">
                        <p className="font-medium text-white">{item.originalFilename}</p>
                        <p className="text-xs text-slate-400">{item.mimeType}</p>
                      </td>
                      <td className="px-5 py-4 text-slate-300">{item.ownerName}</td>
                      <td className="px-5 py-4">
                        <span
                          className={`inline-flex rounded-full px-2.5 py-0.5 text-xs font-medium border ${
                            item.permission === "DOWNLOAD"
                              ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                              : "border-slate-600 bg-slate-800/60 text-slate-300"
                          }`}
                        >
                          {item.permission}
                        </span>
                      </td>
                      <td className="px-5 py-4">
                        {item.status === "ACTIVE" && (
                          <span className="inline-flex rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium text-emerald-300">
                            Active
                          </span>
                        )}
                        {item.status === "EXPIRED" && (
                          <span className="inline-flex rounded-full border border-amber-500/30 bg-amber-500/10 px-2.5 py-0.5 text-xs font-medium text-amber-300">
                            Expired
                          </span>
                        )}
                        {item.status === "REVOKED" && (
                          <span className="inline-flex rounded-full border border-red-500/30 bg-red-500/10 px-2.5 py-0.5 text-xs font-medium text-red-300">
                            Revoked
                          </span>
                        )}
                      </td>
                      <td className="px-5 py-4 text-xs text-slate-400">
                        {item.expiresAt ? (
                          <span className="inline-flex items-center gap-1">
                            <Clock className="h-3.5 w-3.5 text-slate-500" />
                            {new Date(item.expiresAt).toLocaleString()}
                          </span>
                        ) : (
                          "Never expires"
                        )}
                      </td>
                      <td className="px-5 py-4">
                        <div className="flex justify-end gap-2">
                          {item.canView ? (
                            <>
                              <Link
                                to={`/documents/${encodeURIComponent(item.documentId)}`}
                                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-emerald-400"
                              >
                                <Eye className="h-3.5 w-3.5" />
                                View
                              </Link>
                              {item.canDownload && (
                                <a
                                  href={apiUrl(`/documents/${encodeURIComponent(item.documentId)}/download`)}
                                  className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500/15 border border-emerald-500/40 px-3 py-1.5 text-xs font-medium text-emerald-300 hover:bg-emerald-500/25"
                                >
                                  <Download className="h-3.5 w-3.5" />
                                  Download
                                </a>
                              )}
                            </>
                          ) : item.status === "EXPIRED" ? (
                            <span className="text-xs text-amber-300">
                              Access expired — ask owner to renew
                            </span>
                          ) : (
                            <span className="text-xs text-red-300">
                              Access revoked by owner
                            </span>
                          )}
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
    </AppShell>
  );
}
