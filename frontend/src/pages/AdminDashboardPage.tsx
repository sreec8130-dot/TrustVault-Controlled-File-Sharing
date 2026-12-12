import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  RefreshCw,
  Shield,
  Users,
} from "lucide-react";
import { AppShell } from "../components/AppShell";
import { useAuth } from "../contexts/AuthContext";
import { ApiError, apiRequest, type User, type UserRole } from "../lib/api";

interface VerifyResponse {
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
  checkpoint: {
    anchorMode: "hmac-signed" | "unsigned-local";
    signature: string | null;
    verifiedAt: string;
  };
}

export function AdminDashboardPage() {
  const { user: currentAdmin } = useAuth();
  const [users, setUsers] = useState<User[]>([]);
  const [verify, setVerify] = useState<VerifyResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadAdminData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [usersRes, verifyRes] = await Promise.all([
        apiRequest<{ users: User[] }>("/admin/users"),
        apiRequest<VerifyResponse>("/admin/audit/verify"),
      ]);
      setUsers(usersRes.users);
      setVerify(verifyRes);
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Failed to load admin console"
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAdminData();
  }, [loadAdminData]);

  async function handleRunVerify() {
    setVerifying(true);
    setError(null);
    try {
      const verifyRes = await apiRequest<VerifyResponse>("/admin/audit/verify");
      setVerify(verifyRes);
      setNotice("Cryptographic audit chain verification completed.");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Verification failed");
    } finally {
      setVerifying(false);
    }
  }

  async function handleRoleChange(targetUserId: string, role: UserRole) {
    setError(null);
    setNotice(null);
    try {
      const res = await apiRequest<{ user: User }>(
        `/admin/users/${encodeURIComponent(targetUserId)}/role`,
        {
          method: "PATCH",
          body: JSON.stringify({ role }),
        }
      );
      setUsers((prev) =>
        prev.map((u) => (u.id === targetUserId ? res.user : u))
      );
      setNotice(`Updated role for ${res.user.email} to ${res.user.role}.`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Role update failed");
    }
  }

  return (
    <AppShell
      title="Admin Security Console"
      subtitle="Platform role governance and full SHA-256 audit chain verification"
      actions={
        <button
          type="button"
          onClick={() => void handleRunVerify()}
          disabled={verifying}
          className="inline-flex items-center gap-2 rounded-lg bg-gradient-to-r from-emerald-500 to-teal-600 px-4 py-2 text-sm font-semibold text-white hover:from-emerald-400 hover:to-teal-500 disabled:opacity-60 cursor-pointer"
        >
          <RefreshCw className={`h-4 w-4 ${verifying ? "animate-spin" : ""}`} />
          Verify Audit Chain
        </button>
      }
    >
      <div className="space-y-6">
        {error && (
          <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-200">
            {error}
          </div>
        )}
        {notice && (
          <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-sm text-emerald-200">
            {notice}
          </div>
        )}

        {/* Integrity Verification Card */}
        <section className="rounded-2xl border border-slate-800 bg-[#0e1715] p-6 space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2.5">
              <Shield className="h-5 w-5 text-emerald-400" />
              <h2 className="text-lg font-semibold text-white">
                Audit Log Integrity Status
              </h2>
            </div>
            {verify && (
              <span
                className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-semibold border ${
                  verify.valid
                    ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                    : "border-red-500/40 bg-red-500/15 text-red-300"
                }`}
              >
                {verify.valid ? (
                  <CheckCircle2 className="h-3.5 w-3.5" />
                ) : (
                  <AlertTriangle className="h-3.5 w-3.5" />
                )}
                {verify.valid ? "CHAIN INTACT" : "TAMPER DETECTED"}
              </span>
            )}
          </div>

          {verify ? (
            <div className="grid gap-4 sm:grid-cols-3 text-xs">
              <div className="rounded-xl border border-slate-800 bg-[#080d0c] p-4">
                <p className="text-slate-400">Total Chained Records</p>
                <p className="mt-1 text-xl font-bold text-white">
                  {verify.totalRecords}
                </p>
              </div>
              <div className="rounded-xl border border-slate-800 bg-[#080d0c] p-4">
                <p className="text-slate-400">Latest Sequence</p>
                <p className="mt-1 text-xl font-bold text-white">
                  #{verify.latestSequence ?? "0"}
                </p>
              </div>
              <div className="rounded-xl border border-slate-800 bg-[#080d0c] p-4">
                <p className="text-slate-400">Checkpoint Mode</p>
                <p className="mt-1 text-sm font-semibold text-emerald-300">
                  {verify.checkpoint.anchorMode}
                </p>
              </div>
            </div>
          ) : (
            <p className="text-sm text-slate-400">Loading verification status...</p>
          )}

          {verify && verify.issues.length > 0 && (
            <div className="rounded-xl border border-red-500/40 bg-red-500/10 p-4 space-y-2">
              <p className="text-xs font-semibold uppercase text-red-300">
                Detected Chain Anomalies
              </p>
              {verify.issues.map((issue) => (
                <p key={`${issue.auditId}-${issue.type}`} className="text-xs text-red-200">
                  Seq #{issue.sequence} ({issue.type}): {issue.details}
                </p>
              ))}
            </div>
          )}
        </section>

        {/* User & Role Management */}
        <section className="rounded-2xl border border-slate-800 bg-[#0e1715] overflow-hidden">
          <div className="flex items-center gap-2.5 border-b border-slate-800 px-6 py-4">
            <Users className="h-5 w-5 text-emerald-400" />
            <h2 className="text-lg font-semibold text-white">
              Registered Users &amp; Roles
            </h2>
          </div>

          {loading ? (
            <div className="p-8 text-center text-sm text-slate-400">
              Loading users...
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-800 bg-[#080d0c]/70 text-xs uppercase text-slate-400">
                  <tr>
                    <th className="px-5 py-3.5">User</th>
                    <th className="px-5 py-3.5">Status</th>
                    <th className="px-5 py-3.5">Created</th>
                    <th className="px-5 py-3.5 text-right">Role</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {users.map((u) => (
                    <tr key={u.id} className="hover:bg-slate-900/40">
                      <td className="px-5 py-4">
                        <p className="font-medium text-white">{u.name}</p>
                        <p className="text-xs text-slate-400">{u.email}</p>
                      </td>
                      <td className="px-5 py-4">
                        <span
                          className={`inline-flex rounded-full px-2.5 py-0.5 text-xs font-medium ${
                            u.isActive
                              ? "bg-emerald-500/10 text-emerald-300 border border-emerald-500/30"
                              : "bg-red-500/10 text-red-300 border border-red-500/30"
                          }`}
                        >
                          {u.isActive ? "ACTIVE" : "DISABLED"}
                        </span>
                      </td>
                      <td className="px-5 py-4 text-xs text-slate-400">
                        {new Date(u.createdAt).toLocaleDateString()}
                      </td>
                      <td className="px-5 py-4 text-right">
                        <select
                          value={u.role}
                          disabled={u.id === currentAdmin?.id}
                          onChange={(e) =>
                            void handleRoleChange(u.id, e.target.value as UserRole)
                          }
                          className="rounded-lg border border-slate-700 bg-[#080d0c] px-3 py-1.5 text-xs text-white disabled:opacity-50 focus:border-emerald-400 focus:outline-none"
                        >
                          <option value="USER">USER</option>
                          <option value="ADMIN">ADMIN</option>
                        </select>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>
    </AppShell>
  );
}
