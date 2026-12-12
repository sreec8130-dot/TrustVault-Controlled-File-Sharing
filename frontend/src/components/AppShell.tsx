import { useState, type ReactNode } from "react";
import {
  FileText,
  History,
  LayoutDashboard,
  LogOut,
  Menu,
  Share2,
  Shield,
  Upload,
  User as UserIcon,
  X,
} from "lucide-react";
import { Link, NavLink, useNavigate } from "react-router-dom";
import { useAuth } from "../contexts/AuthContext";
import { CipherNestLogo } from "./CipherNestLogo";

export function AppShell({
  title,
  subtitle,
  actions,
  children,
}: {
  title: string;
  subtitle?: string;
  actions?: ReactNode;
  children: ReactNode;
}) {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [mobileOpen, setMobileOpen] = useState(false);

  const navItems = [
    { to: "/dashboard", label: "Overview", icon: LayoutDashboard },
    { to: "/my-documents", label: "My Documents", icon: FileText },
    { to: "/shared", label: "Shared With Me", icon: Share2 },
    { to: "/upload", label: "Upload", icon: Upload },
    { to: "/audit", label: "Audit Logs", icon: History },
    { to: "/profile", label: "Profile", icon: UserIcon },
  ];

  if (user?.role === "ADMIN") {
    navItems.push({ to: "/admin", label: "Admin Console", icon: Shield });
  }

  async function handleLogout() {
    await logout();
    navigate("/login", { replace: true });
  }

  const sidebarContent = (
    <div className="flex h-full flex-col justify-between p-4">
      <div>
        <Link to="/" className="flex items-center gap-3 px-2 py-2 mb-6">
          <CipherNestLogo size={36} />
          <div>
            <p className="text-sm font-bold leading-tight tracking-tight text-white">
              TrustVault: Controlled File Sharing
            </p>
            <p className="text-[11px] font-medium text-emerald-400">
              Enterprise Vault
            </p>
          </div>
        </Link>

        <nav className="space-y-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                onClick={() => setMobileOpen(false)}
                className={({ isActive }) =>
                  `flex items-center gap-3 rounded-xl px-3.5 py-2.5 text-sm font-medium transition ${
                    isActive
                      ? "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 shadow-sm shadow-emerald-500/10"
                      : "text-slate-400 hover:bg-slate-800/60 hover:text-slate-100 border border-transparent"
                  }`
                }
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>
      </div>

      <div className="border-t border-slate-800/80 pt-4 space-y-3">
        <div className="rounded-xl border border-slate-800 bg-[#080d0c] px-3 py-2.5">
          <p className="truncate text-xs font-semibold text-white">
            {user?.name}
          </p>
          <p className="truncate text-[11px] text-slate-400">{user?.email}</p>
          <span className="mt-1.5 inline-block rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[10px] font-semibold text-emerald-300">
            {user?.role}
          </span>
        </div>

        <button
          type="button"
          onClick={() => void handleLogout()}
          className="w-full flex items-center justify-center gap-2 rounded-xl border border-slate-700/80 bg-[#080d0c] px-3 py-2 text-xs font-medium text-slate-300 hover:border-red-500/40 hover:text-red-300 transition cursor-pointer"
        >
          <LogOut className="h-3.5 w-3.5" />
          Sign out
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-[#080d0c] text-slate-100 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-64 shrink-0 border-r border-slate-800/80 bg-[#0e1715]/85">
        {sidebarContent}
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/70"
            onClick={() => setMobileOpen(false)}
          />
          <aside className="relative z-10 w-64 bg-[#0e1715] border-r border-slate-800">
            <button
              type="button"
              onClick={() => setMobileOpen(false)}
              className="absolute right-3 top-4 rounded-lg p-1.5 text-slate-400 hover:text-white"
            >
              <X className="h-4 w-4" />
            </button>
            {sidebarContent}
          </aside>
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="border-b border-slate-800/80 bg-[#0e1715]/50 backdrop-blur-sm px-5 py-4 lg:px-8">
          <div className="mx-auto max-w-6xl flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={() => setMobileOpen(true)}
                className="lg:hidden rounded-lg border border-slate-700 p-2 text-slate-300"
                aria-label="Open navigation"
              >
                <Menu className="h-4 w-4" />
              </button>
              <div>
                <h1 className="text-xl font-bold tracking-tight text-white">
                  {title}
                </h1>
                {subtitle && (
                  <p className="text-xs text-slate-400 mt-0.5">{subtitle}</p>
                )}
              </div>
            </div>
            {actions && <div className="flex items-center gap-2.5">{actions}</div>}
          </div>
        </header>

        <main className="flex-1 p-5 lg:p-8">
          <div className="mx-auto max-w-6xl">{children}</div>
        </main>
      </div>
    </div>
  );
}
