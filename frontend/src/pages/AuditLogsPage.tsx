import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  History,
  Link2,
  ShieldCheck,
} from "lucide-react";
import { useNavigate, useParams } from "react-router-dom";
import { AppShell } from "../components/AppShell";
import { useAuth } from "../contexts/AuthContext";
import { ApiError, apiRequest } from "../lib/api";

interface AuditEntry {
  id: string;
  sequence: string;
  actorId: string;
  actorName: string;
  actorEmail: string;
  action: string;
  documentId: string | null;
  documentName: string | null;
  documentDeleted: boolean;
  previousHash: string;
  currentHash: string;
  createdAt: string;
}

interface AuditResponse {
  items: AuditEntry[];
  pagination: {
    page: number;
    pageSize: number;
    total: number;
    totalPages: number;
  };
}

interface VerificationSummary {
  valid: boolean;
  totalRecords: number;
  latestSequence: string | null;
  latestHash: string | null;
  issues: Array<{
    sequence: string;
    auditId: string;
    type: string;
    details: string;
  }>;
}

export function AuditLogsPage() {
  const { id: routeDocId } = useParams<{ id?: string }>();
  const { user } = useAuth();
  const navigate = useNavigate();

  const [items, setItems] = useState<AuditEntry[]>([]);
  const [verification, setVerification] = useState<VerificationSummary | null>(
    null
  );
  const [actionFilter, setActionFilter] = useState("");
  const [docIdFilter, setDocIdFilter] = useState(routeDocId ?? "");
  const [fromDate, setFromDate] = useState("");
  const [toDate, setToDate] = useState("");
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadAudit = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams({
        page: String(page),
        pageSize: "20",
      });
      if (actionFilter) params.set("action", actionFilter);
      if (!routeDocId && docIdFilter.trim()) {
        params.set("documentId", docIdFilter.trim());
      }
      if (fromDate) params.set("fromDate", new Date(fromDate).toISOString());
      if (toDate) {
        const end = new Date(toDate);
        end.setHours(23, 59, 59, 999);
        params.set("toDate", end.toISOString());
      }

      const endpoint = routeDocId
        ? `/documents/${encodeURIComponent(routeDocId)}/audit?${params.toString()}`
        : user?.role === "ADMIN"
          ? `/admin/audit?${params.toString()}`
          : `/audit/my-documents?${params.toString()}`;

      const res = await apiRequest<AuditResponse>(endpoint);
      setItems(res.items);
      setTotalPages(res.pagination.totalPages);

      if (user?.role === "ADMIN") {
        const verifyRes = await apiRequest<VerificationSummary>(
          "/admin/audit/verify"
        );
        setVerification(verifyRes);
      }
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 403) {
          navigate("/403", { replace: true });
          return;
        }
        if (err.status === 404) {
          navigate("/404", { replace: true });
          return;
        }
        setError(err.message);
      } else {
        setError("Failed to load audit records");
      }
    } finally {
      setLoading(false);
    }
  }, [
    page,
    actionFilter,
    docIdFilter,
    fromDate,
    toDate,
    routeDocId,
    user?.role,
    navigate,
  ]);

  useEffect(() => {
    void loadAudit();
  }, [loadAudit]);

  return (
    <AppShell
      title={routeDocId ? "Document Audit History" : "Tamper-Evident Audit Trail"}
      subtitle="Read-only, append-only SHA-256 hash-chained security events"
    >
      <div className="space-y-5">
        {verification && (
          <div
            className={`flex flex-wrap items-center justify-between gap-3 rounded-2xl border p-4 ${
              verification.valid
                ? "border-emerald-500/30 bg-emerald-500/10"
                : "border-red-500/40 bg-red-500/15"
            }`}
          >
            <div className="flex items-center gap-3">
              {verification.valid ? (
                <CheckCircle2 className="h-5 w-5 text-emerald-400 shrink-0" />
              ) : (
                <AlertTriangle className="h-5 w-5 text-red-400 shrink-0" />
              )}
              <div>
                <p className="text-sm font-semibold text-white">
                  {verification.valid
                    ? "Audit Hash Chain Verified Intact"
                    : `Integrity Alert: ${verification.issues.length} issue(s) detected`}
                </p>
                <p className="text-xs text-slate-300">
                  Total chained entries: {verification.totalRecords} • Latest sequence:{" "}
                  {verification.latestSequence ?? "0"}
                </p>
              </div>
            </div>
            {verification.latestHash && (
              <span className="font-mono text-[11px] text-slate-300 bg-[#080d0c]/80 px-3 py-1.5 rounded-lg border border-slate-700">
                HEAD: {verification.latestHash.slice(0, 16)}…
              </span>
            )}
          </div>
        )}

        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <select
            value={actionFilter}
            onChange={(e) => {
              setPage(1);
              setActionFilter(e.target.value);
            }}
            className="rounded-lg border border-slate-700 bg-[#0e1715] px-3 py-2 text-sm text-white focus:border-emerald-400 focus:outline-none"
          >
            <option value="">All Actions</option>
            <option value="LOGIN">LOGIN</option>
            <option value="UPLOAD">UPLOAD</option>
            <option value="SHARE">SHARE</option>
            <option value="SHARE_EXPIRATION_SET">SHARE_EXPIRATION_SET</option>
            <option value="SHARE_EXPIRATION_UPDATED">SHARE_EXPIRATION_UPDATED</option>
            <option value="ACCESS_DENIED_EXPIRED">ACCESS_DENIED_EXPIRED</option>
            <option value="INTEGRITY_CHECK_FAILED">INTEGRITY_CHECK_FAILED</option>
            <option value="REVOKE">REVOKE</option>
            <option value="VIEW">VIEW</option>
            <option value="DOWNLOAD">DOWNLOAD</option>
            <option value="DELETE">DELETE</option>
          </select>

          {!routeDocId && (
            <input
              type="text"
              value={docIdFilter}
              onChange={(e) => {
                setPage(1);
                setDocIdFilter(e.target.value);
              }}
              placeholder="Filter by Document UUID..."
              className="rounded-lg border border-slate-700 bg-[#0e1715] px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-emerald-400 focus:outline-none"
            />
          )}

          <input
            type="date"
            value={fromDate}
            onChange={(e) => {
              setPage(1);
              setFromDate(e.target.value);
            }}
            aria-label="From date"
            className="rounded-lg border border-slate-700 bg-[#0e1715] px-3 py-2 text-sm text-white focus:border-emerald-400 focus:outline-none"
          />

          <input
            type="date"
            value={toDate}
            onChange={(e) => {
              setPage(1);
              setToDate(e.target.value);
            }}
            aria-label="To date"
            className="rounded-lg border border-slate-700 bg-[#0e1715] px-3 py-2 text-sm text-white focus:border-emerald-400 focus:outline-none"
          />
        </div>

        {error && (
          <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-200">
            {error}
          </div>
        )}

        <div className="rounded-2xl border border-slate-800 bg-[#0e1715] overflow-hidden">
          {loading ? (
            <div className="p-10 text-center text-sm text-slate-400">
              Loading audit events...
            </div>
          ) : items.length === 0 ? (
            <div className="p-10 text-center text-sm text-slate-400">
              <History className="h-9 w-9 text-slate-600 mx-auto mb-2" />
              No audit records match the selected filters.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-800 bg-[#080d0c]/70 text-xs uppercase text-slate-400">
                  <tr>
                    <th className="px-4 py-3.5">Seq</th>
                    <th className="px-4 py-3.5">Actor</th>
                    <th className="px-4 py-3.5">Action</th>
                    <th className="px-4 py-3.5">Document</th>
                    <th className="px-4 py-3.5">Date &amp; Time</th>
                    <th className="px-4 py-3.5">Chain Integrity</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {items.map((item) => (
                    <tr key={item.id} className="hover:bg-slate-900/40">
                      <td className="px-4 py-3.5 font-mono text-xs text-slate-400">
                        #{item.sequence}
                      </td>
                      <td className="px-4 py-3.5">
                        <p className="font-medium text-white">{item.actorName}</p>
                        <p className="text-xs text-slate-400">{item.actorEmail}</p>
                      </td>
                      <td className="px-4 py-3.5">
                        <span className="inline-flex rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-semibold text-emerald-300">
                          {item.action}
                        </span>
                      </td>
                      <td className="px-4 py-3.5 text-xs">
                        {item.documentName ? (
                          <div>
                            <p className="text-slate-200 font-medium">
                              {item.documentName}
                              {item.documentDeleted ? " (Deleted)" : ""}
                            </p>
                            <p className="font-mono text-[11px] text-slate-500">
                              {item.documentId}
                            </p>
                          </div>
                        ) : (
                          <span className="text-slate-500">—</span>
                        )}
                      </td>
                      <td className="px-4 py-3.5 text-xs text-slate-400">
                        {new Date(item.createdAt).toLocaleString()}
                      </td>
                      <td className="px-4 py-3.5">
                        <div className="inline-flex items-center gap-1.5 text-xs text-emerald-300">
                          <ShieldCheck className="h-3.5 w-3.5" />
                          <span className="font-mono">
                            {item.currentHash.slice(0, 12)}…
                          </span>
                          <Link2 className="h-3 w-3 text-slate-500" />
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
