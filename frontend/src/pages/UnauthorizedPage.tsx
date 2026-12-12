import { ShieldAlert } from "lucide-react";
import { Link, useLocation } from "react-router-dom";

export function UnauthorizedPage() {
  const location = useLocation();
  const reason = (location.state as { reason?: string } | null)?.reason;

  return (
    <div className="min-h-screen bg-[#080d0c] text-slate-100 flex items-center justify-center p-6">
      <div className="max-w-md w-full rounded-2xl border border-red-500/30 bg-[#0e1715] p-8 text-center">
        <ShieldAlert className="h-12 w-12 text-red-400 mx-auto" />
        <p className="mt-4 text-xs font-semibold uppercase tracking-widest text-red-400">
          HTTP 403
        </p>
        <h1 className="mt-1 text-2xl font-bold text-white">Access Denied</h1>
        <p className="mt-2 text-sm text-slate-400">
          {reason ??
            "You do not have server-side authorization to access this resource."}
        </p>
        <Link
          to="/dashboard"
          className="mt-6 inline-block rounded-lg bg-emerald-500/15 border border-emerald-500/40 px-4 py-2 text-sm font-medium text-emerald-300 hover:bg-emerald-500/25"
        >
          Return to Dashboard
        </Link>
      </div>
    </div>
  );
}
