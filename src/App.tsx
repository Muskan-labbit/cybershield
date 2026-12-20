import { useEffect, useState } from 'react';
import { BackendConfigModal } from './components/BackendConfigModal';
import { DashboardView } from './components/DashboardView';
import { HistoryView } from './components/HistoryView';
import { Layout } from './components/Layout';
import { RecommendationsView } from './components/RecommendationsView';
import { ScanDetailDrawer } from './components/ScanDetailDrawer';
import { ScannerView } from './components/ScannerView';
import { ThreatAssessmentView } from './components/ThreatAssessmentView';
import {
  loadCheckedRecommendations,
  saveCheckedRecommendations,
} from './services/flaskApi';
import {
  createAssessmentInApi,
  deleteAssessmentFromApi,
  deleteHistoryRecordFromApi,
  fetchApiHealth,
  fetchAssessmentsFromApi,
  fetchHistoryFromApi,
} from './services/nodeApi';
import type {
  AppRoute,
  NodeHealthResponse,
  ScanRecord,
  ThreatAssessmentRecord,
} from './types/cybershield';

export default function App() {
  const [activeRoute, setActiveRoute] = useState<AppRoute>('dashboard');
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [assessments, setAssessments] = useState<ThreatAssessmentRecord[]>([]);
  const [health, setHealth] = useState<NodeHealthResponse | null>(null);
  const [apiNotice, setApiNotice] = useState<string | null>(null);
  const [checkedRecIds, setCheckedRecIds] = useState<string[]>(() =>
    loadCheckedRecommendations()
  );

  const [inspectedScan, setInspectedScan] = useState<ScanRecord | null>(null);
  const [assessmentTarget, setAssessmentTarget] = useState<ScanRecord | null>(null);
  const [recommendationTarget, setRecommendationTarget] = useState<ScanRecord | null>(null);
  const [backendModalOpen, setBackendModalOpen] = useState(false);

  const refreshHealth = async () => {
    const res = await fetchApiHealth();
    if (res.ok && res.data) {
      setHealth(res.data);
    }
  };

  // Load live backend health and SQLite persisted records on startup
  useEffect(() => {
    let active = true;

    const loadInitial = async () => {
      const [healthRes, historyRes, assessRes] = await Promise.all([
        fetchApiHealth(),
        fetchHistoryFromApi({ limit: 200 }),
        fetchAssessmentsFromApi(),
      ]);

      if (!active) return;

      if (healthRes.ok && healthRes.data) {
        setHealth(healthRes.data);
      } else if (healthRes.error) {
        setApiNotice(healthRes.error);
      }

      if (historyRes.ok) {
        setScans(historyRes.items);
      } else if (historyRes.error) {
        setApiNotice(`Could not load scan history: ${historyRes.error}`);
      }

      if (assessRes.ok) {
        setAssessments(assessRes.items);
      }
    };

    void loadInitial();
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    saveCheckedRecommendations(checkedRecIds);
  }, [checkedRecIds]);

  const handleScanComplete = (record: ScanRecord) => {
    setApiNotice(null);
    setScans((prev) => [record, ...prev]);
    void refreshHealth();
  };

  const handleDeleteScan = (id: string) => {
    void deleteHistoryRecordFromApi(id).then((ok) => {
      if (!ok) {
        setApiNotice('Could not delete the scan record from the database.');
        return;
      }
      setApiNotice(null);
      setScans((prev) => prev.filter((item) => item.id !== id));
      if (inspectedScan?.id === id) setInspectedScan(null);
      if (assessmentTarget?.id === id) setAssessmentTarget(null);
      if (recommendationTarget?.id === id) setRecommendationTarget(null);
      void refreshHealth();
    });
  };

  const handleClearAllScans = () => {
    const ids = scans.map((s) => s.id);
    void Promise.all(ids.map(async (id) => ({ id, ok: await deleteHistoryRecordFromApi(id) }))).then(
      (results) => {
        const deletedIds = new Set(results.filter((r) => r.ok).map((r) => r.id));
        const failedCount = results.length - deletedIds.size;
        setScans((prev) => prev.filter((s) => !deletedIds.has(s.id)));
        if (inspectedScan && deletedIds.has(inspectedScan.id)) setInspectedScan(null);
        if (assessmentTarget && deletedIds.has(assessmentTarget.id)) setAssessmentTarget(null);
        if (recommendationTarget && deletedIds.has(recommendationTarget.id)) {
          setRecommendationTarget(null);
        }
        if (failedCount > 0) {
          setApiNotice(`Could not delete ${failedCount} record(s) from the database.`);
        } else {
          setApiNotice(null);
        }
        void refreshHealth();
      }
    );
  };

  const handleSaveAssessment = async (
    record: ThreatAssessmentRecord
  ): Promise<{ ok: boolean; error?: string }> => {
    const res = await createAssessmentInApi({
      scanId: record.scanId,
      subjectTitle: record.subjectTitle,
      inputCategory: record.inputCategory,
      strideCategories: record.strideCategories,
      dread: record.dread,
      analystNotes: record.analystNotes,
    });

    if (!res.ok || !res.record) {
      return { ok: false, error: res.error ?? 'Failed to save threat assessment.' };
    }

    const persisted = res.record;
    setApiNotice(null);
    setAssessments((prev) => [persisted, ...prev]);

    if (persisted.scanId) {
      setScans((prev) =>
        prev.map((scan) =>
          scan.id === persisted.scanId
            ? {
                ...scan,
                latestRiskLevel: persisted.riskLevel,
                latestDreadScore: persisted.averageScore,
              }
            : scan
        )
      );
    }

    void refreshHealth();
    return { ok: true };
  };

  const handleDeleteAssessment = (id: string) => {
    void deleteAssessmentFromApi(id).then((ok) => {
      if (!ok) {
        setApiNotice('Could not delete the threat assessment from the database.');
        return;
      }
      setApiNotice(null);
      const target = assessments.find((a) => a.id === id);
      const remaining = assessments.filter((a) => a.id !== id);
      setAssessments(remaining);

      if (target?.scanId) {
        const nextLinked = remaining.find((a) => a.scanId === target.scanId);
        setScans((scanPrev) =>
          scanPrev.map((s) =>
            s.id === target.scanId
              ? {
                  ...s,
                  latestRiskLevel: nextLinked?.riskLevel,
                  latestDreadScore: nextLinked?.averageScore,
                }
              : s
          )
        );
      }
      void refreshHealth();
    });
  };

  const handleStartThreatAssessment = (scan: ScanRecord) => {
    setAssessmentTarget(scan);
    setActiveRoute('assessment');
  };

  const handleViewRecommendations = (scan: ScanRecord) => {
    setRecommendationTarget(scan);
    setActiveRoute('recommendations');
  };

  const handleToggleRec = (id: string) => {
    setCheckedRecIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  return (
    <>
      <Layout
        activeRoute={activeRoute}
        onNavigate={setActiveRoute}
        health={health}
        onOpenBackendConfig={() => setBackendModalOpen(true)}
        scanCount={scans.length}
      >
        {apiNotice && (
          <div
            role="alert"
            className="mb-5 flex items-center justify-between gap-4 rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-200"
          >
            <span>{apiNotice}</span>
            <button
              type="button"
              onClick={() => setApiNotice(null)}
              className="text-amber-100 hover:text-white underline underline-offset-2 shrink-0"
            >
              Dismiss
            </button>
          </div>
        )}

        {activeRoute === 'dashboard' && (
          <DashboardView
            scans={scans}
            assessments={assessments}
            health={health}
            onNavigate={setActiveRoute}
            onInspectScan={setInspectedScan}
            onOpenBackendConfig={() => setBackendModalOpen(true)}
          />
        )}

        {activeRoute === 'scanner' && (
          <ScannerView
            health={health}
            onScanComplete={handleScanComplete}
            onAssessThreat={handleStartThreatAssessment}
            onViewRecommendations={handleViewRecommendations}
            onOpenBackendConfig={() => setBackendModalOpen(true)}
          />
        )}

        {activeRoute === 'assessment' && (
          <ThreatAssessmentView
            scans={scans}
            assessments={assessments}
            preselectedScan={assessmentTarget}
            onSaveAssessment={handleSaveAssessment}
            onDeleteAssessment={handleDeleteAssessment}
          />
        )}

        {activeRoute === 'history' && (
          <HistoryView
            scans={scans}
            onInspectScan={setInspectedScan}
            onAssessThreat={handleStartThreatAssessment}
            onDeleteScan={handleDeleteScan}
            onClearAll={handleClearAllScans}
            onNavigate={setActiveRoute}
          />
        )}

        {activeRoute === 'recommendations' && (
          <RecommendationsView
            scans={scans}
            activeScan={recommendationTarget}
            checkedIds={checkedRecIds}
            onToggleChecked={handleToggleRec}
            onResetChecklist={() => setCheckedRecIds([])}
            onClearActiveScan={() => setRecommendationTarget(null)}
          />
        )}
      </Layout>

      <ScanDetailDrawer
        scan={inspectedScan}
        onClose={() => setInspectedScan(null)}
        onAssessThreat={handleStartThreatAssessment}
        onViewRecommendations={handleViewRecommendations}
        onDelete={handleDeleteScan}
      />

      <BackendConfigModal
        isOpen={backendModalOpen}
        health={health}
        onClose={() => setBackendModalOpen(false)}
        onHealthUpdated={setHealth}
      />
    </>
  );
}
