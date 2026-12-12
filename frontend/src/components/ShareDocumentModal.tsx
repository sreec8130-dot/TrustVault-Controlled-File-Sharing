import { useState, type FormEvent } from "react";
import { AlertCircle, Clock, Infinity as InfinityIcon, Share2, X } from "lucide-react";
import { ApiError, apiRequest } from "../lib/api";
import {
  parseFutureLocalDateTimeToUtcIso,
  toLocalDateTimeInputValue,
} from "../lib/datetime";

export type ShareStatus = "ACTIVE" | "EXPIRED" | "REVOKED";

export interface ShareRecord {
  id: string;
  documentId: string;
  ownerId: string;
  recipientId: string;
  recipientName: string;
  recipientEmail: string;
  permission: "VIEW" | "DOWNLOAD";
  isActive: boolean;
  status: ShareStatus;
  expiresAt: string | null;
  revokedAt: string | null;
  createdAt: string;
}

export function ShareDocumentModal({
  documentId,
  documentName,
  onClose,
  onShared,
}: {
  documentId: string;
  documentName: string;
  onClose: () => void;
  onShared: (share: ShareRecord) => void;
}) {
  const [recipientEmail, setRecipientEmail] = useState("");
  const [permission, setPermission] = useState<"VIEW" | "DOWNLOAD">("VIEW");
  const [neverExpires, setNeverExpires] = useState(true);
  const [expirationLocal, setExpirationLocal] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const minDateTimeLocal = toLocalDateTimeInputValue(new Date(Date.now() + 60_000));

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);

    let expiresAtIso: string | null = null;
    if (!neverExpires) {
      const validated = parseFutureLocalDateTimeToUtcIso(expirationLocal);
      if (!validated.ok) {
        setError(validated.error);
        return;
      }
      expiresAtIso = validated.iso;
    }

    setSubmitting(true);
    try {
      const res = await apiRequest<{ share: ShareRecord }>(
        `/documents/${encodeURIComponent(documentId)}/share`,
        {
          method: "POST",
          body: JSON.stringify({
            recipientEmail,
            permission,
            expiresAt: expiresAtIso,
          }),
        }
      );
      onShared(res.share);
      onClose();
    } catch (err) {
      if (err instanceof ApiError) {
        setError(
          err.code === "RECIPIENT_NOT_FOUND"
            ? "Recipient user not found. Ask them to register a TrustVault account first."
            : err.message
        );
      } else {
        setError("Failed to share document");
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
      <div className="w-full max-w-md rounded-2xl border border-slate-700 bg-[#0e1715] p-6 shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-800 pb-4">
          <div className="flex items-center gap-2">
            <Share2 className="h-5 w-5 text-emerald-400" />
            <h2 className="text-lg font-semibold text-white">Share Document</h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1 text-slate-400 hover:bg-slate-800 hover:text-white cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <p className="mt-3 text-xs text-slate-400 truncate">
          Document: <span className="text-slate-200 font-medium">{documentName}</span>
        </p>

        {error && (
          <div className="mt-4 flex items-start gap-2 rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-200">
            <AlertCircle className="h-4 w-4 text-red-400 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          <div>
            <label className="block text-sm font-medium text-slate-300 mb-1.5">
              Recipient Email
            </label>
            <input
              type="email"
              required
              value={recipientEmail}
              onChange={(e) => setRecipientEmail(e.target.value)}
              placeholder="colleague@company.com"
              className="w-full rounded-lg border border-slate-700 bg-[#080d0c] px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-emerald-400 focus:outline-none"
            />
            <p className="mt-1.5 text-[11px] text-slate-400">
              Recipient must already have a registered TrustVault account.
            </p>
          </div>

          <div>
            <label className="block text-sm font-medium text-slate-300 mb-1.5">
              Permission Level
            </label>
            <div className="grid grid-cols-2 gap-3">
              {(["VIEW", "DOWNLOAD"] as const).map((level) => (
                <button
                  key={level}
                  type="button"
                  onClick={() => setPermission(level)}
                  className={`rounded-lg border p-3 text-left transition cursor-pointer ${
                    permission === level
                      ? "border-emerald-400 bg-emerald-500/10 text-white"
                      : "border-slate-700 bg-[#080d0c] text-slate-400 hover:border-slate-600"
                  }`}
                >
                  <p className="text-sm font-semibold">{level}</p>
                  <p className="mt-0.5 text-xs text-slate-400">
                    {level === "VIEW"
                      ? "Inline view only; download blocked"
                      : "View and download file"}
                  </p>
                </button>
              ))}
            </div>
          </div>

          <div>
            <label className="block text-sm font-medium text-slate-300 mb-1.5">
              Access Expiration
            </label>
            <div className="grid grid-cols-2 gap-3 mb-2.5">
              <button
                type="button"
                onClick={() => {
                  setNeverExpires(true);
                  setError(null);
                }}
                className={`flex items-center gap-2 rounded-lg border px-3 py-2 text-xs font-medium transition cursor-pointer ${
                  neverExpires
                    ? "border-emerald-400 bg-emerald-500/10 text-white"
                    : "border-slate-700 bg-[#080d0c] text-slate-400 hover:border-slate-600"
                }`}
              >
                <InfinityIcon className="h-3.5 w-3.5 text-emerald-400 shrink-0" />
                <span>Never expires</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setNeverExpires(false);
                  if (!expirationLocal) {
                    setExpirationLocal(
                      toLocalDateTimeInputValue(new Date(Date.now() + 24 * 60 * 60 * 1000))
                    );
                  }
                  setError(null);
                }}
                className={`flex items-center gap-2 rounded-lg border px-3 py-2 text-xs font-medium transition cursor-pointer ${
                  !neverExpires
                    ? "border-emerald-400 bg-emerald-500/10 text-white"
                    : "border-slate-700 bg-[#080d0c] text-slate-400 hover:border-slate-600"
                }`}
              >
                <Clock className="h-3.5 w-3.5 text-emerald-400 shrink-0" />
                <span>Set expiration</span>
              </button>
            </div>

            {!neverExpires && (
              <div>
                <input
                  type="datetime-local"
                  required
                  min={minDateTimeLocal}
                  value={expirationLocal}
                  onChange={(e) => setExpirationLocal(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-[#080d0c] px-3.5 py-2 text-sm text-white focus:border-emerald-400 focus:outline-none"
                />
                <p className="mt-1 text-[11px] text-slate-400">
                  Enforced server-side in UTC; access denies automatically once passed.
                </p>
              </div>
            )}
          </div>

          <div className="flex justify-end gap-3 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-slate-700 px-4 py-2 text-sm text-slate-300 hover:bg-slate-800 cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="rounded-lg bg-gradient-to-r from-emerald-500 to-teal-600 px-4 py-2 text-sm font-semibold text-white hover:from-emerald-400 hover:to-teal-500 disabled:opacity-60 cursor-pointer"
            >
              {submitting ? "Granting access..." : "Grant Access"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
