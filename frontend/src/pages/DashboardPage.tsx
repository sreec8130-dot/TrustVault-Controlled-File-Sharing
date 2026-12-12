import { useEffect, useState } from "react";
import {
  ArrowRight,
  Download,
  Eye,
  FileText,
  History,
  Lock,
  Share2,
  Upload,
} from "lucide-react";
import { Link } from "react-router-dom";
import { AppShell } from "../components/AppShell";
import { ApiError, apiRequest, apiUrl } from "../lib/api";

interface OwnedDoc {
  id: string;
  originalFilename: string;
  mimeType: string;
  sizeBytes: number;
  createdAt: string;
  activeShareCount: number;
}

interface SharedDoc {
  shareId: string;
  documentId: string;
  originalFilename: string;
  mimeType: string;
  ownerName: string;
  permission: "VIEW" | "DOWNLOAD";
  canDownload: boolean;
  sharedAt: string;
}

export function DashboardPage() {
  const [owned, setOwned] = useState<OwnedDoc[]>([]);
  const [ownedTotal, setOwnedTotal] = useState(0);
  const [shared, setShared] = useState<SharedDoc[]>([]);
  const [sharedTotal, setSharedTotal] = useState(0);
  const [auditTotal, setAuditTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    async function load() {
      setLoading(true);
      setError(null);
      try {
        const [ownedRes, sharedRes, auditRes] = await Promise.all([
          apiRequest<{ items: OwnedDoc[]; pagination: { total: number } }>(
            "/documents/owned?page=1&pageSize=5"
          ),
          apiRequest<{ items: SharedDoc[]; pagination: { total: number } }>(
            "/documents/shared?page=1&pageSize=5&status=ACTIVE"
          ),
          apiRequest<{ pagination: { total: number } }>(
            "/audit/my-documents?page=1&pageSize=1"
          ),
        ]);
        if (!active) return;
        setOwned(ownedRes.items);
        setOwnedTotal(ownedRes.pagination.total);
        setShared(sharedRes.items);
        setSharedTotal(sharedRes.pagination.total);
        setAuditTotal(auditRes.pagination.total);
      } catch (err) {
        if (active) {
          setError(
            err instanceof ApiError ? err.message : "Unable to load vault summary"
          );
        }
      } finally {
        if (active) setLoading(false);
      }
    }
    void load();
    return () => {
      active = false;
    };
  }, []);

  return (
    <AppShell
      title="Security Vault Overview"
      subtitle="Monitor your private documents, active external shares, and audit activity"
      actions={
        <Link
          to="/upload"
          className="inline-flex items-center gap-2 rounded-lg bg-gradient-to-r from-emerald-500 to-teal-600 px-4 py-2 text-sm font-semibold text-white hover:from-emerald-400 hover:to-teal-500"
        >
          <Upload className="h-4 w-4" />
          Upload Document
        </Link>
      }
    >
      {error && (
        <div className="mb-6 rounded-xl border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-200">
          {error}
        </div>
      )}

      <div className="grid gap-4 sm:grid-cols-3 mb-8">
        <div className="rounded-2xl border border-slate-800 bg-[#0e1715] p-5">
          <div className="flex items-center justify-between text-slate-400 text-xs uppercase tracking-wider">
            <span>My Private Documents</span>
            <FileText className="h-4 w-4 text-emerald-400" />
          </div>
          <p className="mt-3 text-3xl font-bold text-white">
            {loading ? "—" : ownedTotal}
          </p>
          <Link
            to="/my-documents"
            className="mt-3 inline-flex items-center gap-1 text-xs font-medium text-emerald-400 hover:text-emerald-300"
          >
            Manage all documents <ArrowRight className="h-3.5 w-3.5" />
          </Link>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-[#0e1715] p-5">
          <div className="flex items-center justify-between text-slate-400 text-xs uppercase tracking-wider">
            <span>Shared With Me</span>
            <Share2 className="h-4 w-4 text-teal-400" />
          </div>
          <p className="mt-3 text-3xl font-bold text-white">
            {loading ? "—" : sharedTotal}
          </p>
          <Link
            to="/shared"
            className="mt-3 inline-flex items-center gap-1 text-xs font-medium text-emerald-400 hover:text-emerald-300"
          >
            Open shared workspace <ArrowRight className="h-3.5 w-3.5" />
          </Link>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-[#0e1715] p-5">
          <div className="flex items-center justify-between text-slate-400 text-xs uppercase tracking-wider">
            <span>Document Audit Events</span>
            <History className="h-4 w-4 text-emerald-400" />
          </div>
          <p className="mt-3 text-3xl font-bold text-white">
            {loading ? "—" : auditTotal}
          </p>
          <Link
            to="/audit"
            className="mt-3 inline-flex items-center gap-1 text-xs font-medium text-emerald-400 hover:text-emerald-300"
          >
            Inspect audit trail <ArrowRight className="h-3.5 w-3.5" />
          </Link>
        </div>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        {/* MY DOCUMENTS */}
        <section className="rounded-2xl border border-slate-800 bg-[#0e1715] overflow-hidden">
          <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
            <h2 className="font-semibold text-white">My Documents</h2>
            <Link
              to="/my-documents"
              className="text-xs font-medium text-emerald-400 hover:text-emerald-300"
            >
              View all
            </Link>
          </div>
          {loading ? (
            <p className="p-6 text-sm text-slate-400">Loading documents...</p>
          ) : owned.length === 0 ? (
            <div className="p-8 text-center text-sm text-slate-400">
              <Lock className="h-8 w-8 text-slate-600 mx-auto mb-2" />
              No documents uploaded yet.
            </div>
          ) : (
            <ul className="divide-y divide-slate-800/70">
              {owned.map((doc) => (
                <li
                  key={doc.id}
                  className="px-5 py-3.5 flex items-center justify-between gap-3 hover:bg-slate-900/40"
                >
                  <div className="min-w-0">
                    <p className="truncate text-sm font-medium text-white">
                      {doc.originalFilename}
                    </p>
                    <p className="text-xs text-slate-400">
                      {doc.activeShareCount > 0
                        ? `Shared (${doc.activeShareCount})`
                        : "Private"}{" "}
                      • {new Date(doc.createdAt).toLocaleDateString()}
                    </p>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <Link
                      to={`/documents/${encodeURIComponent(doc.id)}`}
                      className="rounded-lg border border-slate-700 px-2.5 py-1 text-xs text-slate-200 hover:border-emerald-400"
                    >
                      View
                    </Link>
                    <Link
                      to={`/documents/${encodeURIComponent(doc.id)}/shares`}
                      className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-xs text-emerald-300 hover:bg-emerald-500/20"
                    >
                      Sharing
                    </Link>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>

        {/* SHARED WITH ME */}
        <section className="rounded-2xl border border-slate-800 bg-[#0e1715] overflow-hidden">
          <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
            <h2 className="font-semibold text-white">Shared With Me</h2>
            <Link
              to="/shared"
              className="text-xs font-medium text-emerald-400 hover:text-emerald-300"
            >
              View all
            </Link>
          </div>
          {loading ? (
            <p className="p-6 text-sm text-slate-400">Loading shared documents...</p>
          ) : shared.length === 0 ? (
            <div className="p-8 text-center text-sm text-slate-400">
              <Share2 className="h-8 w-8 text-slate-600 mx-auto mb-2" />
              No documents currently shared with you.
            </div>
          ) : (
            <ul className="divide-y divide-slate-800/70">
              {shared.map((item) => (
                <li
                  key={item.shareId}
                  className="px-5 py-3.5 flex items-center justify-between gap-3 hover:bg-slate-900/40"
                >
                  <div className="min-w-0">
                    <p className="truncate text-sm font-medium text-white">
                      {item.originalFilename}
                    </p>
                    <p className="text-xs text-slate-400">
                      From {item.ownerName} • {item.permission}
                    </p>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <Link
                      to={`/documents/${encodeURIComponent(item.documentId)}`}
                      className="inline-flex items-center gap-1 rounded-lg border border-slate-700 px-2.5 py-1 text-xs text-slate-200 hover:border-emerald-400"
                    >
                      <Eye className="h-3.5 w-3.5" />
                      View
                    </Link>
                    {item.canDownload && (
                      <a
                        href={apiUrl(`/documents/${encodeURIComponent(item.documentId)}/download`)}
                        className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-xs text-emerald-300 hover:bg-emerald-500/20"
                      >
                        <Download className="h-3.5 w-3.5" />
                        Download
                      </a>
                    )}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </AppShell>
  );
}
