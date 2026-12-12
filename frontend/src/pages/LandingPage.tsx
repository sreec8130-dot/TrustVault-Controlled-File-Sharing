import {
  ArrowRight,
  Ban,
  FileLock2,
  Fingerprint,
  Lock,
  ShieldCheck,
} from "lucide-react";
import { Link } from "react-router-dom";
import heroIllustration from "../assets/ciphernest-hero.jpg";
import { CipherNestLogo } from "../components/CipherNestLogo";
import { useAuth } from "../contexts/AuthContext";

export function LandingPage() {
  const { user } = useAuth();

  const pillars = [
    {
      icon: ShieldCheck,
      title: "Deny-By-Default Authorization",
      body: "Every metadata, view, download, share, and audit endpoint re-evaluates live PostgreSQL ownership and share state on the server.",
    },
    {
      icon: Ban,
      title: "Immediate Access Revocation",
      body: "Revoking a share commits immediately with zero cached permissions and no permanent presigned URLs.",
    },
    {
      icon: Fingerprint,
      title: "Tamper-Evident Audit Chain",
      body: "Append-only PostgreSQL audit logs secured with triggers and serialized SHA-256 hash chaining detect any modification or deletion.",
    },
    {
      icon: FileLock2,
      title: "Private Object Vault",
      body: "Uploaded files pass magic-byte verification, receive unpredictable server object keys, and stream exclusively through authenticated endpoints.",
    },
  ];

  return (
    <div className="relative min-h-screen overflow-hidden bg-[#080d0c] text-slate-100 flex flex-col">
      {/* Ambient Obsidian & Emerald Glows */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute -top-40 -left-32 h-[28rem] w-[28rem] rounded-full bg-emerald-500/15 blur-3xl animate-cn-glow"
      />
      <div
        aria-hidden="true"
        className="pointer-events-none absolute top-1/3 -right-32 h-[26rem] w-[26rem] rounded-full bg-teal-500/12 blur-3xl animate-cn-glow"
        style={{ animationDelay: "3.5s" }}
      />

      <header className="relative z-10 border-b border-slate-800/80 bg-[#0e1715]/75 backdrop-blur-md">
        <div className="mx-auto max-w-6xl px-6 py-4 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="transition-transform duration-300 hover:scale-105">
              <CipherNestLogo size={38} />
            </div>
            <div>
              <span className="text-lg font-bold tracking-tight text-white">
                TrustVault: Controlled File Sharing
              </span>
              <p className="text-[11px] text-emerald-400">
                Your documents. Your control. Your trust.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            {user ? (
              <Link
                to="/dashboard"
                className="group inline-flex items-center gap-2 rounded-lg bg-gradient-to-r from-emerald-500 to-teal-600 px-4 py-2 text-sm font-semibold text-white transition-all duration-200 hover:from-emerald-400 hover:to-teal-500 hover:shadow-lg hover:shadow-emerald-500/25"
              >
                Open Vault
                <ArrowRight className="h-4 w-4 transition-transform duration-200 group-hover:translate-x-0.5" />
              </Link>
            ) : (
              <>
                <Link
                  to="/login"
                  className="rounded-lg border border-slate-700 px-4 py-2 text-sm font-medium text-slate-200 transition-colors duration-200 hover:border-emerald-400 hover:text-white"
                >
                  Sign in
                </Link>
                <Link
                  to="/register"
                  className="rounded-lg bg-gradient-to-r from-emerald-500 to-teal-600 px-4 py-2 text-sm font-semibold text-white transition-all duration-200 hover:from-emerald-400 hover:to-teal-500 hover:shadow-lg hover:shadow-emerald-500/25"
                >
                  Get Started
                </Link>
              </>
            )}
          </div>
        </div>
      </header>

      <main className="relative z-10 flex-1">
        <section className="mx-auto max-w-6xl px-6 py-16 md:py-24">
          <div className="grid items-center gap-12 lg:grid-cols-12">
            <div className="lg:col-span-7">
              <div
                className="animate-cn-fade-up inline-flex items-center gap-2 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-1 text-xs font-semibold text-emerald-300"
                style={{ animationDelay: "40ms" }}
              >
                <span className="relative flex h-2 w-2">
                  <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-75" />
                  <span className="relative inline-flex h-2 w-2 rounded-full bg-emerald-400" />
                </span>
                <Lock className="h-3.5 w-3.5" />
                <span>
                  Zero-Trust Document Sharing &amp; Cryptographic Auditability
                </span>
              </div>

              <h1
                className="animate-cn-fade-up mt-6 text-4xl md:text-5xl font-bold tracking-tight text-white leading-tight"
                style={{ animationDelay: "120ms" }}
              >
                Confidential documents with{" "}
                <span className="bg-gradient-to-r from-emerald-400 to-teal-400 bg-clip-text text-transparent">
                  real-time revocation
                </span>{" "}
                and tamper-evident logs.
              </h1>

              <p
                className="animate-cn-fade-up mt-5 text-base md:text-lg text-slate-300 leading-relaxed"
                style={{ animationDelay: "200ms" }}
              >
                TrustVault: Controlled File Sharing is a security-first document exchange platform built on
                Argon2id authentication, PostgreSQL-backed sessions, private
                object storage, strict VIEW vs DOWNLOAD enforcement, and a
                SHA-256 hash-chained audit trail.
              </p>

              <div
                className="animate-cn-fade-up mt-8 flex flex-wrap gap-4"
                style={{ animationDelay: "280ms" }}
              >
                <Link
                  to={user ? "/dashboard" : "/register"}
                  className="group relative overflow-hidden inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-emerald-500 to-teal-600 px-6 py-3 text-sm font-semibold text-white shadow-lg shadow-emerald-500/20 transition-all duration-200 hover:-translate-y-0.5 hover:from-emerald-400 hover:to-teal-500 hover:shadow-emerald-500/35"
                >
                  <span
                    aria-hidden="true"
                    className="pointer-events-none absolute inset-y-0 left-0 w-1/3 bg-gradient-to-r from-transparent via-white/20 to-transparent skew-x-[-20deg] animate-cn-scan"
                  />
                  <span className="relative">
                    {user ? "Go to Dashboard" : "Create Secure Account"}
                  </span>
                  <ArrowRight className="relative h-4 w-4 transition-transform duration-200 group-hover:translate-x-1" />
                </Link>
                <Link
                  to="/login"
                  className="inline-flex items-center gap-2 rounded-xl border border-slate-700 bg-[#0e1715] px-6 py-3 text-sm font-medium text-slate-200 transition-all duration-200 hover:-translate-y-0.5 hover:border-emerald-500/50 hover:text-white"
                >
                  Sign in to Vault
                </Link>
              </div>
            </div>

            <div
              className="animate-cn-fade-up lg:col-span-5"
              style={{ animationDelay: "240ms" }}
            >
              <div className="group relative overflow-hidden rounded-2xl border border-emerald-500/25 bg-[#0e1715] p-2 shadow-2xl shadow-emerald-950/60 transition-all duration-300 hover:border-emerald-400/45">
                <img
                  src={heroIllustration}
                  alt="TrustVault: Controlled File Sharing zero-trust document shield, encrypted padlock, and hash-chained access control architecture"
                  className="w-full h-auto rounded-xl object-cover transition-transform duration-500 group-hover:scale-[1.02]"
                />
              </div>
            </div>
          </div>

          <div className="mt-16 grid gap-5 sm:grid-cols-2">
            {pillars.map((p, index) => {
              const Icon = p.icon;
              return (
                <div
                  key={p.title}
                  className="animate-cn-fade-up group relative overflow-hidden rounded-2xl border border-slate-800 bg-[#0e1715]/90 p-6 shadow-xl transition-all duration-300 hover:-translate-y-1 hover:border-emerald-500/40 hover:shadow-emerald-950/50"
                  style={{ animationDelay: `${360 + index * 90}ms` }}
                >
                  <div
                    aria-hidden="true"
                    className="pointer-events-none absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-emerald-400/40 to-transparent opacity-0 transition-opacity duration-300 group-hover:opacity-100"
                  />
                  <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 transition-transform duration-300 group-hover:scale-110 group-hover:bg-emerald-500/15">
                    <Icon className="h-5 w-5" />
                  </div>
                  <h2 className="mt-4 text-lg font-semibold text-white">
                    {p.title}
                  </h2>
                  <p className="mt-2 text-sm text-slate-400 leading-relaxed">
                    {p.body}
                  </p>
                </div>
              );
            })}
          </div>
        </section>
      </main>

      <footer className="relative z-10 border-t border-slate-800/80 py-6 px-6 text-center text-xs text-slate-500">
        TrustVault: Controlled File Sharing — A Secure Document Sharing Platform with Real-Time Access Revocation and Tamper-Evident Audit Logging.
      </footer>
    </div>
  );
}
