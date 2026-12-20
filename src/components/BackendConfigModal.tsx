import {
  CheckCircle2,
  Database,
  Loader2,
  RefreshCw,
  Server,
  X,
  XCircle,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { fetchApiHealth } from '../services/nodeApi';
import type { NodeHealthResponse } from '../types/cybershield';

interface BackendConfigModalProps {
  isOpen: boolean;
  health: NodeHealthResponse | null;
  onClose: () => void;
  onHealthUpdated: (next: NodeHealthResponse) => void;
}

const NODE_API_ENDPOINTS = [
  {
    method: 'GET',
    path: '/api/health',
    purpose: 'Reports Node.js API status, SQLite database health, and Python Flask detection service reachability.',
  },
  {
    method: 'POST',
    path: '/api/analyze',
    purpose: 'Accepts { input_type, input_text }, validates & redacts secrets, runs message/email/URL preprocessing, and forwards to Flask. Returns 503 if Flask is unavailable.',
  },
  {
    method: 'GET',
    path: '/api/history',
    purpose: 'Returns persisted scan records from SQLite with optional limit, offset, and input_type filters.',
  },
  {
    method: 'DELETE',
    path: '/api/history/:id',
    purpose: 'Removes a specific persisted scan record from SQLite.',
  },
  {
    method: 'GET',
    path: '/api/assessments',
    purpose: 'Lists saved STRIDE/DREAD threat assessments stored in SQLite.',
  },
  {
    method: 'POST',
    path: '/api/assessments',
    purpose: 'Validates and stores a new STRIDE/DREAD risk assessment in SQLite.',
  },
];

export function BackendConfigModal({
  isOpen,
  health,
  onClose,
  onHealthUpdated,
}: BackendConfigModalProps) {
  const [checking, setChecking] = useState(false);
  const [checkError, setCheckError] = useState<string | null>(null);

  useEffect(() => {
    if (isOpen) {
      setCheckError(null);
    }
  }, [isOpen]);

  if (!isOpen) return null;

  const handleRefresh = async () => {
    setChecking(true);
    setCheckError(null);
    const res = await fetchApiHealth();
    setChecking(false);
    if (res.ok && res.data) {
      onHealthUpdated(res.data);
    } else {
      setCheckError(res.error ?? 'Could not reach /api/health.');
    }
  };

  const dbConnected = health?.database.status === 'connected';
  const flaskStatus = health?.detectionService.status ?? 'unconfigured';

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70"
      role="dialog"
      aria-modal="true"
      aria-labelledby="backend-config-title"
    >
      <div className="w-full max-w-2xl max-h-[90vh] overflow-y-auto rounded-xl border border-slate-800 bg-[#0F172A] shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-800 px-6 py-4">
          <div className="flex items-center gap-2.5">
            <Server className="h-5 w-5 text-cyan-400" aria-hidden="true" />
            <h2 id="backend-config-title" className="font-display text-lg font-semibold text-white">
              Backend API &amp; Service Status
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
            aria-label="Close backend status"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="p-6 space-y-6">
          <div className="flex items-center justify-between gap-4">
            <p className="text-xs leading-relaxed text-slate-400">
              Both <span className="font-mono text-slate-200">FLASK_API_URL</span> and{' '}
              <span className="font-mono text-slate-200">FLASK_API_KEY</span> are optional during development and stay strictly on the Node.js server.
            </p>
            <button
              type="button"
              onClick={handleRefresh}
              disabled={checking}
              className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-800 px-3.5 py-2 text-xs font-medium text-slate-100 hover:bg-slate-700 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              {checking ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <RefreshCw className="h-3.5 w-3.5" />
              )}
              Refresh Status
            </button>
          </div>

          {checkError && (
            <div className="flex items-start gap-2.5 rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-200">
              <XCircle className="h-4 w-4 shrink-0 text-rose-400" />
              <span>{checkError}</span>
            </div>
          )}

          {/* Layer status cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="rounded-lg border border-slate-800 bg-[#0B1220] p-4 space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="flex items-center gap-2 text-sm font-semibold text-white">
                  <Database className="h-4 w-4 text-cyan-400" aria-hidden="true" />
                  SQLite Database
                </span>
                {dbConnected ? (
                  <CheckCircle2 className="h-4 w-4 text-emerald-400" aria-hidden="true" />
                ) : (
                  <XCircle className="h-4 w-4 text-rose-400" aria-hidden="true" />
                )}
              </div>
              <p className="text-xs text-slate-300">
                {dbConnected ? 'Connected & persisting records' : 'Unavailable'}
              </p>
              {health && (
                <p className="font-mono text-[11px] text-slate-500 tabular-nums">
                  {health.database.scanCount} scans · {health.database.assessmentCount} assessments
                </p>
              )}
            </div>

            <div className="rounded-lg border border-slate-800 bg-[#0B1220] p-4 space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="flex items-center gap-2 text-sm font-semibold text-white">
                  <Server className="h-4 w-4 text-cyan-400" aria-hidden="true" />
                  Python Flask Service
                </span>
                {flaskStatus === 'connected' ? (
                  <CheckCircle2 className="h-4 w-4 text-emerald-400" aria-hidden="true" />
                ) : (
                  <XCircle className="h-4 w-4 text-amber-400" aria-hidden="true" />
                )}
              </div>
              <p className="text-xs text-slate-300">
                {flaskStatus === 'connected'
                  ? health?.detectionService.modelTrained
                    ? `Connected (${health.detectionService.modelName ?? 'trained model'})`
                    : 'Connected (model untrained)'
                  : flaskStatus === 'unconfigured'
                  ? 'Detection backend is not connected yet'
                  : 'Unreachable'}
              </p>
              <p className="text-[11px] leading-relaxed text-slate-500">
                {health?.detectionService.message ??
                  'No scam predictions are invented when this service is offline.'}
              </p>
            </div>
          </div>

          <div>
            <h3 className="text-sm font-semibold text-white mb-3">Node.js REST API Endpoints</h3>
            <div className="overflow-x-auto border border-slate-800 rounded-lg">
              <table className="w-full text-left text-xs">
                <thead className="bg-[#0B1220] text-slate-400">
                  <tr>
                    <th className="px-3.5 py-2.5 font-medium">Method</th>
                    <th className="px-3.5 py-2.5 font-medium">Endpoint</th>
                    <th className="px-3.5 py-2.5 font-medium">Behavior</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {NODE_API_ENDPOINTS.map((ep) => (
                    <tr key={`${ep.method}-${ep.path}`}>
                      <td className="px-3.5 py-2.5 font-mono text-cyan-300 whitespace-nowrap">
                        {ep.method}
                      </td>
                      <td className="px-3.5 py-2.5 font-mono text-slate-200 whitespace-nowrap">
                        {ep.path}
                      </td>
                      <td className="px-3.5 py-2.5 text-slate-400">{ep.purpose}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        <div className="flex items-center justify-end border-t border-slate-800 px-6 py-4">
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-cyan-400"
          >
            Done
          </button>
        </div>
      </div>
    </div>
  );
}
