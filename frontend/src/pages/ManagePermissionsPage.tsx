import { useCallback, useEffect, useState } from "react";
import {
  AlertCircle,
  ArrowLeft,
  Ban,
  CheckCircle2,
  Clock,
  Shield,
  UserPlus,
} from "lucide-react";
import { Link, useNavigate, useParams } from "react-router-dom";
import {
  ShareDocumentModal,
  type ShareRecord,
} from "../components/ShareDocumentModal";
import { AppShell } from "../components/AppShell";
import { ApiError, apiRequest } from "../lib/api";
import {
  parseFutureLocalDateTimeToUtcIso,
  toLocalDateTimeInputValue,
} from "../lib/datetime";

interface DocHeader {
  id: string;
  originalFilename: string;
  mimeType: string;
}

export function ManagePermissionsPage() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();

  const [doc, setDoc] = useState<DocHeader | null>(null);
  const [shares, setShares] = useState<ShareRecord[]>([]);
  const [editingExpiryId, setEditingExpiryId] = useState<string | null>(null);
  const [expiryInput, setExpiryInput] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [modalOpen, setModalOpen] = useState(false);

  const loadAll = useCallback(async () => {
    if (!id) return;
    setLoading(true);
    setError(null);
    try {
      const [docRes, sharesRes] = await Promise.all([
        apiRequest<{ document: DocHeader }>(`/documents/${encodeURIComponent(id)}`),
        apiRequest<{ shares: ShareRecord[] }>(
          `/documents/${encodeURIComponent(id)}/shares`
        ),
      ]);
      setDoc(docRes.document);
      setShares(sharesRes.shares);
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
        setError("Failed to load sharing permissions");
      }
    } finally {
      setLoading(false);
    }
  }, [id, navigate]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  async function handlePermissionChange(
    shareId: string,
    permission: "VIEW" | "DOWNLOAD"
  ) {
    if (!id) return;
    setError(null);
    setNotice(null);
    try {
      const res = await apiRequest<{ share: ShareRecord }>(
        `/documents/${encodeURIComponent(id)}/shares/${encodeURIComponent(shareId)}`,
        {
          method: "PATCH",
          body: JSON.stringify({ permission }),
        }
      );
      setShares((prev) =>
        prev.map((s) => (s.id === shareId ? res.share : s))
      );
      setNotice(`Updated permission for ${res.share.recipientEmail} to ${permission}.`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to update permission");
    }
  }

  async function handleSaveExpiration(share: ShareRecord, neverExpires: boolean) {
    if (!id) return;
    setError(null);
    setNotice(null);

    let expiresAtIso: string | null = null;
    if (!neverExpires) {
      const validated = parseFutureLocalDateTimeToUtcIso(expiryInput);
      if (!validated.ok) {
        setError(validated.error);
        return;
      }
      expiresAtIso = validated.iso;
    }

    try {
      const res = await apiRequest<{ share: ShareRecord }>(
        `/documents/${encodeURIComponent(id)}/shares/${encodeURIComponent(share.id)}`,
        {
          method: "PATCH",
          body: JSON.stringify({ expiresAt: expiresAtIso }),
        }
      );
      setShares((prev) =>
        prev.map((s) => (s.id === share.id ? res.share : s))
      );
      setEditingExpiryId(null);
      setNotice(
        expiresAtIso
          ? `Updated expiration for ${share.recipientEmail}.`
          : `Set access for ${share.recipientEmail} to never expire.`
      );
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to update expiration");
    }
  }

  async function handleRevoke(share: ShareRecord) {
    if (!id) return;
    setError(null);
    setNotice(null);
    try {
      await apiRequest(
        `/documents/${encodeURIComponent(id)}/shares/${encodeURIComponent(share.id)}`,
        { method: "DELETE" }
      );
      setNotice(`Immediately revoked access for ${share.recipientEmail}.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to revoke access");
    }
  }

  if (loading) {
    return (
      <div className="min-h-screen bg-[#080d0c] flex items-center justify-center">
        <div className="h-8 w-8 animate-spin rounded-full border-2 border-emerald-400 border-t-transparent" />
      </div>
    );
  }

  return (
    <AppShell
      title={`${doc?.originalFilename ?? "Document"} — Permissions`}
      subtitle="Grant VIEW or DOWNLOAD access, set expirations, and enforce immediate revocation"
      actions={
        <div className="flex items-center gap-2">
          <Link
            to="/my-documents"
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#0e1715] px-3 py-2 text-xs text-slate-200 hover:border-emerald-400"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            My Documents
          </Link>
          {doc && (
            <button
              type="button"
              onClick={() => setModalOpen(true)}
              className="inline-flex items-center gap-2 rounded-lg bg-gradient-to-r from-emerald-500 to-teal-600 px-4 py-2 text-sm font-semibold text-white hover:from-emerald-400 hover:to-teal-500 cursor-pointer"
            >
              <UserPlus className="h-4 w-4" />
              Share with User
            </button>
          )}
        </div>
      }
    >
      <div className="space-y-5">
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
          {shares.length === 0 ? (
            <div className="p-10 text-center text-slate-400 text-sm">
              <Shield className="h-9 w-9 text-slate-600 mx-auto mb-2" />
              This document is currently private with no active or past shares.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-800 bg-[#080d0c]/70 text-xs uppercase text-slate-400">
                  <tr>
                    <th className="px-5 py-3.5">Recipient</th>
                    <th className="px-5 py-3.5">Permission</th>
                    <th className="px-5 py-3.5">Status</th>
                    <th className="px-5 py-3.5">Expiration</th>
                    <th className="px-5 py-3.5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {shares.map((s) => {
                    const isRevoked = s.status === "REVOKED";
                    const isEditing = editingExpiryId === s.id;
                    return (
                      <tr key={s.id} className="hover:bg-slate-900/40">
                        <td className="px-5 py-4">
                          <p className="font-medium text-white">{s.recipientName}</p>
                          <p className="text-xs text-slate-400">{s.recipientEmail}</p>
                        </td>
                        <td className="px-5 py-4">
                          {!isRevoked ? (
                            <select
                              value={s.permission}
                              onChange={(e) =>
                                void handlePermissionChange(
                                  s.id,
                                  e.target.value as "VIEW" | "DOWNLOAD"
                                )
                              }
                              className="rounded-md border border-slate-700 bg-[#080d0c] px-2.5 py-1.5 text-xs text-white focus:border-emerald-400 focus:outline-none"
                            >
                              <option value="VIEW">VIEW</option>
                              <option value="DOWNLOAD">DOWNLOAD</option>
                            </select>
                          ) : (
                            <span className="text-xs text-slate-500">{s.permission}</span>
                          )}
                        </td>
                        <td className="px-5 py-4">
                          {s.status === "ACTIVE" && (
                            <span className="inline-flex rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium text-emerald-300">
                              ACTIVE
                            </span>
                          )}
                          {s.status === "EXPIRED" && (
                            <span className="inline-flex rounded-full border border-amber-500/30 bg-amber-500/10 px-2.5 py-0.5 text-xs font-medium text-amber-300">
                              EXPIRED
                            </span>
                          )}
                          {s.status === "REVOKED" && (
                            <span className="inline-flex rounded-full border border-red-500/30 bg-red-500/10 px-2.5 py-0.5 text-xs font-medium text-red-300">
                              REVOKED
                            </span>
                          )}
                        </td>
                        <td className="px-5 py-4 text-xs text-slate-300">
                          {isEditing ? (
                            <div className="flex flex-col gap-2 min-w-[210px]">
                              <input
                                type="datetime-local"
                                min={toLocalDateTimeInputValue(
                                  new Date(Date.now() + 60_000)
                                )}
                                value={expiryInput}
                                onChange={(e) => setExpiryInput(e.target.value)}
                                className="rounded-md border border-slate-700 bg-[#080d0c] px-2.5 py-1.5 text-xs text-white focus:border-emerald-400 focus:outline-none"
                              />
                              <div className="flex flex-wrap gap-1.5">
                                <button
                                  type="button"
                                  onClick={() => void handleSaveExpiration(s, false)}
                                  className="rounded bg-emerald-600 px-2 py-1 text-[11px] font-medium text-white hover:bg-emerald-500 cursor-pointer"
                                >
                                  Save
                                </button>
                                <button
                                  type="button"
                                  onClick={() => void handleSaveExpiration(s, true)}
                                  className="rounded border border-slate-700 px-2 py-1 text-[11px] text-slate-300 hover:border-emerald-400 cursor-pointer"
                                >
                                  Never expires
                                </button>
                                <button
                                  type="button"
                                  onClick={() => setEditingExpiryId(null)}
                                  className="rounded px-2 py-1 text-[11px] text-slate-400 hover:text-white cursor-pointer"
                                >
                                  Cancel
                                </button>
                              </div>
                            </div>
                          ) : (
                            <div className="flex items-center gap-2">
                              <span>
                                {s.expiresAt
                                  ? new Date(s.expiresAt).toLocaleString()
                                  : "Never expires"}
                              </span>
                              {!isRevoked && (
                                <button
                                  type="button"
                                  onClick={() => {
                                    setEditingExpiryId(s.id);
                                    setExpiryInput(
                                      s.expiresAt
                                        ? toLocalDateTimeInputValue(
                                            new Date(s.expiresAt)
                                          )
                                        : toLocalDateTimeInputValue(
                                            new Date(Date.now() + 24 * 60 * 60 * 1000)
                                          )
                                    );
                                  }}
                                  className="inline-flex items-center gap-1 rounded border border-slate-700 px-2 py-0.5 text-[11px] text-slate-300 hover:border-emerald-400 cursor-pointer"
                                  title="Edit expiration"
                                >
                                  <Clock className="h-3 w-3" />
                                  Edit
                                </button>
                              )}
                            </div>
                          )}
                        </td>
                        <td className="px-5 py-4 text-right">
                          {!isRevoked ? (
                            <button
                              type="button"
                              onClick={() => void handleRevoke(s)}
                              className="inline-flex items-center gap-1.5 rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-1.5 text-xs font-medium text-red-300 hover:bg-red-500/20 cursor-pointer"
                            >
                              <Ban className="h-3.5 w-3.5" />
                              Revoke Now
                            </button>
                          ) : (
                            <span className="text-xs text-slate-500">
                              Revoked{" "}
                              {s.revokedAt
                                ? new Date(s.revokedAt).toLocaleDateString()
                                : ""}
                            </span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {modalOpen && doc && (
        <ShareDocumentModal
          documentId={doc.id}
          documentName={doc.originalFilename}
          onClose={() => setModalOpen(false)}
          onShared={() => {
            setNotice("Document shared successfully.");
            void loadAll();
          }}
        />
      )}
    </AppShell>
  );
}
