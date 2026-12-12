import { useState, type FormEvent } from "react";
import { AlertCircle, CheckCircle2, KeyRound, Shield, User as UserIcon } from "lucide-react";
import { AppShell } from "../components/AppShell";
import { useAuth } from "../contexts/AuthContext";
import { ApiError, apiRequest, type AuthResponse } from "../lib/api";

export function ProfilePage() {
  const { user, applyAuthResponse } = useAuth();
  const [name, setName] = useState(user?.name ?? "");
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [status, setStatus] = useState<{ type: "success" | "error"; text: string } | null>(null);
  const [saving, setSaving] = useState(false);

  if (!user) return null;

  async function handleSave(e: FormEvent) {
    e.preventDefault();
    setStatus(null);
    setSaving(true);
    try {
      const payload: {
        name?: string;
        currentPassword?: string;
        newPassword?: string;
      } = {};
      if (name.trim() !== user?.name) {
        payload.name = name.trim();
      }
      if (currentPassword || newPassword) {
        payload.currentPassword = currentPassword;
        payload.newPassword = newPassword;
      }

      const res = await apiRequest<AuthResponse>("/users/me", {
        method: "PATCH",
        body: JSON.stringify(payload),
      });
      applyAuthResponse(res);
      setCurrentPassword("");
      setNewPassword("");
      setStatus({ type: "success", text: "Account settings updated securely." });
    } catch (err) {
      setStatus({
        type: "error",
        text: err instanceof ApiError ? err.message : "Failed to update profile",
      });
    } finally {
      setSaving(false);
    }
  }

  return (
    <AppShell
      title="Account Security & Profile"
      subtitle="Manage your identity details and rotate your password"
    >
      <div className="mx-auto max-w-2xl">

        <div className="rounded-2xl border border-slate-800 bg-[#0e1715] p-6 space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-4">
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-500/10 text-emerald-400">
                <UserIcon className="h-5 w-5" />
              </div>
              <div>
                <p className="font-medium text-white">{user.email}</p>
                <p className="text-xs text-slate-400">User ID: {user.id}</p>
              </div>
            </div>
            <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-xs font-semibold text-emerald-300">
              <Shield className="h-3.5 w-3.5" />
              {user.role}
            </span>
          </div>

          {status && (
            <div
              className={`flex items-center gap-2 rounded-lg border p-3 text-sm ${
                status.type === "success"
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-200"
                  : "border-red-500/30 bg-red-500/10 text-red-200"
              }`}
            >
              {status.type === "success" ? (
                <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" />
              ) : (
                <AlertCircle className="h-4 w-4 text-red-400 shrink-0" />
              )}
              <span>{status.text}</span>
            </div>
          )}

          <form onSubmit={handleSave} className="space-y-4">
            <div>
              <label className="block text-sm font-medium text-slate-300 mb-1.5">
                Display Name
              </label>
              <input
                type="text"
                required
                minLength={2}
                maxLength={100}
                value={name}
                onChange={(e) => setName(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-[#080d0c] px-3.5 py-2.5 text-sm text-white focus:border-emerald-400 focus:outline-none"
              />
            </div>

            <div className="pt-2 border-t border-slate-800">
              <div className="flex items-center gap-2 text-sm font-medium text-slate-200 mb-3">
                <KeyRound className="h-4 w-4 text-emerald-400" />
                <span>Change Password (rotates all active sessions)</span>
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                <input
                  type="password"
                  placeholder="Current password"
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  className="rounded-lg border border-slate-700 bg-[#080d0c] px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-emerald-400 focus:outline-none"
                />
                <input
                  type="password"
                  placeholder="New strong password"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  className="rounded-lg border border-slate-700 bg-[#080d0c] px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-emerald-400 focus:outline-none"
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={saving}
              className="rounded-lg bg-gradient-to-r from-emerald-500 to-teal-600 px-5 py-2.5 text-sm font-semibold text-white hover:from-emerald-400 hover:to-teal-500 disabled:opacity-60 cursor-pointer"
            >
              {saving ? "Saving..." : "Save Changes"}
            </button>
          </form>
        </div>
      </div>
    </AppShell>
  );
}
