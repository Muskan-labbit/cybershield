import {
  Activity,
  BookOpen,
  History,
  Menu,
  ScanSearch,
  Server,
  Shield,
  ShieldCheck,
  X,
} from 'lucide-react';
import { useState, type ReactNode } from 'react';
import type { AppRoute, NodeHealthResponse } from '../types/cybershield';

interface LayoutProps {
  activeRoute: AppRoute;
  onNavigate: (route: AppRoute) => void;
  health: NodeHealthResponse | null;
  onOpenBackendConfig: () => void;
  scanCount: number;
  children: ReactNode;
}

const NAV_ITEMS: Array<{
  route: AppRoute;
  label: string;
  icon: typeof Activity;
}> = [
  { route: 'dashboard', label: 'Dashboard', icon: Activity },
  { route: 'scanner', label: 'Scam Scanner', icon: ScanSearch },
  { route: 'assessment', label: 'Threat Assessment', icon: Shield },
  { route: 'history', label: 'Scan History', icon: History },
  { route: 'recommendations', label: 'Recommendations', icon: BookOpen },
];

const ROUTE_TITLES: Record<AppRoute, { breadcrumb: string; title: string }> = {
  dashboard: { breadcrumb: 'Overview', title: 'Security Dashboard' },
  scanner: { breadcrumb: 'Detection', title: 'Scam Scanner' },
  assessment: { breadcrumb: 'Risk Modeling', title: 'Threat Assessment' },
  history: { breadcrumb: 'Records', title: 'Scan History' },
  recommendations: { breadcrumb: 'Guidance', title: 'Security Recommendations' },
};

export function Layout({
  activeRoute,
  onNavigate,
  health,
  onOpenBackendConfig,
  scanCount,
  children,
}: LayoutProps) {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const handleNav = (route: AppRoute) => {
    onNavigate(route);
    setMobileMenuOpen(false);
  };

  const routeMeta = ROUTE_TITLES[activeRoute];
  const backendLabel =
    health?.detectionService.status === 'connected'
      ? health.detectionService.modelTrained
        ? 'Detection backend online'
        : 'Connected (rule engine)'
      : health?.database.status === 'connected'
      ? 'Backend not connected yet'
      : health
      ? 'Database unavailable'
      : 'Checking backend status';

  const sidebarContent = (
    <div className="flex h-full flex-col bg-[#080E1A] border-r border-slate-800/80">
      <div className="flex h-16 items-center justify-between px-6 border-b border-slate-800/70">
        <button
          type="button"
          onClick={() => handleNav('dashboard')}
          className="flex items-center gap-2.5 text-left whitespace-nowrap shrink-0"
        >
          <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-cyan-500/15 border border-cyan-500/30 text-cyan-400">
            <ShieldCheck className="h-4 w-4" aria-hidden="true" />
          </span>
          <span className="font-display text-lg font-bold tracking-tight text-white">
            CyberShield
          </span>
        </button>
        <button
          type="button"
          onClick={() => setMobileMenuOpen(false)}
          className="rounded-md p-2 text-slate-400 hover:bg-slate-800 hover:text-white lg:hidden"
          aria-label="Close navigation menu"
        >
          <X className="h-5 w-5" />
        </button>
      </div>

      <nav className="flex-1 px-3 py-5 space-y-1" aria-label="Main navigation">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const isActive = activeRoute === item.route;
          return (
            <button
              key={item.route}
              type="button"
              onClick={() => handleNav(item.route)}
              className={`flex w-full items-center justify-between rounded-lg px-3.5 py-2.5 text-sm font-medium transition-colors whitespace-nowrap shrink-0 ${
                isActive
                  ? 'bg-cyan-500/12 text-cyan-300'
                  : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-100'
              }`}
              aria-current={isActive ? 'page' : undefined}
            >
              <span className="flex items-center gap-3">
                <Icon className={`h-4 w-4 shrink-0 ${isActive ? 'text-cyan-400' : 'text-slate-500'}`} aria-hidden="true" />
                <span>{item.label}</span>
              </span>
              {item.route === 'history' && scanCount > 0 && (
                <span className="font-mono text-xs text-slate-500 tabular-nums">
                  {scanCount}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      <div className="border-t border-slate-800/70 p-4">
        <button
          type="button"
          onClick={() => {
            setMobileMenuOpen(false);
            onOpenBackendConfig();
          }}
          className="flex w-full items-center gap-3 rounded-lg border border-slate-800 bg-[#0F172A] px-3.5 py-3 text-left transition-colors hover:border-slate-700"
        >
          <Server className="h-4 w-4 shrink-0 text-cyan-400" aria-hidden="true" />
          <div className="min-w-0 flex-1">
            <p className="text-xs font-medium text-slate-200 truncate">Backend API</p>
            <p className="text-xs text-slate-400 truncate">{backendLabel}</p>
          </div>
        </button>
        <p className="mt-3 px-1 text-[11px] leading-relaxed text-slate-500">
          URLs are never opened or executed. Sensitive secrets are redacted locally.
        </p>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-[#0B1220] text-slate-100 flex">
      {/* Desktop persistent sidebar */}
      <aside className="hidden lg:fixed lg:inset-y-0 lg:left-0 lg:z-30 lg:block lg:w-64">
        {sidebarContent}
      </aside>

      {/* Mobile slide-over drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden" role="dialog" aria-modal="true" aria-label="Navigation menu">
          <div
            className="fixed inset-0 bg-black/60"
            onClick={() => setMobileMenuOpen(false)}
          />
          <aside className="fixed inset-y-0 left-0 w-72 max-w-[85vw] z-10">
            {sidebarContent}
          </aside>
        </div>
      )}

      {/* Main workspace column */}
      <div className="flex min-w-0 flex-1 flex-col lg:pl-64">
        <header className="sticky top-0 z-20 flex h-16 items-center justify-between gap-4 border-b border-slate-800/80 bg-[#0B1220]/95 backdrop-blur-sm px-4 sm:px-6 lg:px-8">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="rounded-md p-2 text-slate-400 hover:bg-slate-800 hover:text-white lg:hidden shrink-0"
              aria-label="Open navigation menu"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="hidden sm:inline text-slate-500 whitespace-nowrap">
                {routeMeta.breadcrumb}
              </span>
              <span className="hidden sm:inline text-slate-700" aria-hidden="true">/</span>
              <span className="font-display font-semibold text-white truncate">
                {routeMeta.title}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            {activeRoute !== 'scanner' && (
              <button
                type="button"
                onClick={() => onNavigate('scanner')}
                className="rounded-lg bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950 transition-colors hover:bg-cyan-400 whitespace-nowrap shrink-0"
              >
                New Scan
              </button>
            )}
          </div>
        </header>

        <main className="flex-1 w-full max-w-[1360px] mx-auto px-4 sm:px-6 lg:px-8 py-6 lg:py-8">
          {children}
        </main>
      </div>
    </div>
  );
}
