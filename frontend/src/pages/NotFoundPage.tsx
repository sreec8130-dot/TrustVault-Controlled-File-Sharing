import { FileQuestion } from "lucide-react";
import { Link } from "react-router-dom";

export function NotFoundPage() {
  return (
    <div className="min-h-screen bg-[#080d0c] text-slate-100 flex items-center justify-center p-6">
      <div className="max-w-md w-full rounded-2xl border border-slate-800 bg-[#0e1715] p-8 text-center">
        <FileQuestion className="h-12 w-12 text-emerald-400 mx-auto" />
        <p className="mt-4 text-xs font-semibold uppercase tracking-widest text-emerald-400">
          HTTP 404
        </p>
        <h1 className="mt-1 text-2xl font-bold text-white">Page Not Found</h1>
        <p className="mt-2 text-sm text-slate-400">
          The requested TrustVault route does not exist.
        </p>
        <Link
          to="/"
          className="mt-6 inline-block rounded-lg bg-emerald-500/15 border border-emerald-500/40 px-4 py-2 text-sm font-medium text-emerald-300 hover:bg-emerald-500/25"
        >
          Go Home
        </Link>
      </div>
    </div>
  );
}
