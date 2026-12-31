import { useCallback, useEffect, useRef, useState } from 'react';
import { Toaster, toast } from 'sonner';
import {
  Shield,
  Activity,
  FileKey2,
  SlidersHorizontal,
  Boxes,
  Terminal,
  Wrench,
  Search,
  Sun,
  Moon,
} from 'lucide-react';
import type {
  MdmResponse,
  NavTab,
  OverviewResponse,
  PolicyResponse,
  ReceiptVerification,
  SelftestReport,
  SetupStatusResponse,
  TelemetrySnapshot,
} from './types';
import {
  apiFetch,
  apiPost,
  captureUrlToken,
  setSessionToken,
  startTelemetryStream,
  type SseStatus,
} from './lib/api';
import { AuthGate, StatusBadge } from './components/Primitives';
import { CommandPalette } from './components/CommandPalette';
import { ReceiptDrawer, type InspectorItem } from './components/ReceiptDrawer';
import { OverviewView } from './views/OverviewView';
import { AuditView } from './views/AuditView';
import { PolicyView } from './views/PolicyView';
import { MdmView } from './views/MdmView';
import { RedTeamView } from './views/RedTeamView';
import { SetupView } from './views/SetupView';

// Capture URL session token immediately before React renders API calls.
captureUrlToken();

const NAV_ITEMS: Array<{ id: NavTab; label: string; keycap: string; icon: typeof Activity }> = [
  { id: 'overview', label: 'Overview', keycap: '1', icon: Activity },
  { id: 'audit', label: 'Audit & Receipts', keycap: '2', icon: FileKey2 },
  { id: 'policy', label: 'Policy & Sandbox', keycap: '3', icon: SlidersHorizontal },
  { id: 'mdm', label: 'MDM Fleet (9)', keycap: '4', icon: Boxes },
  { id: 'redteam', label: 'Red-Team Lab', keycap: '5', icon: Terminal },
  { id: 'setup', label: 'Setup & Manage', keycap: '6', icon: Wrench },
];

export function App() {
  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    const attr = document.documentElement.getAttribute('data-theme');
    return attr === 'light' ? 'light' : 'dark';
  });

  const [tab, setTab] = useState<NavTab>('overview');
  const [authenticated, setAuthenticated] = useState<boolean>(true);
  const [authError, setAuthError] = useState<string | null>(null);
  const [sseStatus, setSseStatus] = useState<SseStatus>('connecting');

  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [telemetry, setTelemetry] = useState<TelemetrySnapshot | null>(null);
  const [policyYaml, setPolicyYaml] = useState<string>('');
  const [savedPolicyYaml, setSavedPolicyYaml] = useState<string>('');
  const [mdm, setMdm] = useState<MdmResponse | null>(null);
  const [mdmLoading, setMdmLoading] = useState(false);
  const [setupStatus, setSetupStatus] = useState<SetupStatusResponse | null>(null);
  const [setupLoading, setSetupLoading] = useState(false);

  const [selftestRunning, setSelftestRunning] = useState(false);
  const [selftestReport, setSelftestReport] = useState<SelftestReport | null>(null);
  const [pendingProbe, setPendingProbe] = useState<{
    mode: 'pre' | 'post';
    payload: string;
    nonce: number;
  } | null>(null);

  const [inspector, setInspector] = useState<InspectorItem | null>(null);
  const [cmdkOpen, setCmdkOpen] = useState(false);
  const auditSearchRef = useRef<HTMLInputElement | null>(null);

  const handleUnauthorized = useCallback((msg?: string) => {
    setAuthenticated(false);
    setSseStatus('paused');
    if (msg) setAuthError(msg);
  }, []);

  const toggleTheme = useCallback(() => {
    setTheme((prev) => {
      const next = prev === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', next);
      try {
        localStorage.setItem('faraday_ui_theme', next);
      } catch {
        // Ignore storage errors.
      }
      return next;
    });
  }, []);

  const loadOverview = useCallback(async () => {
    const { res, data, unauthorized } = await apiFetch<OverviewResponse>(
      '/api/overview',
      {},
      () => handleUnauthorized()
    );
    if (unauthorized || !res.ok || !data) return;
    setAuthenticated(true);
    setAuthError(null);
    setOverview(data);
    setTelemetry(data.telemetry);
    if (data.selftest?.report) setSelftestReport(data.selftest.report);
    setSelftestRunning(Boolean(data.selftest?.running));
  }, [handleUnauthorized]);

  const loadPolicy = useCallback(async () => {
    const { res, data, unauthorized } = await apiFetch<PolicyResponse>(
      '/api/policy',
      {},
      () => handleUnauthorized()
    );
    if (unauthorized || !res.ok || !data) return;
    setPolicyYaml(data.yaml || '');
    setSavedPolicyYaml(data.yaml || '');
  }, [handleUnauthorized]);

  const loadMdm = useCallback(async () => {
    setMdmLoading(true);
    try {
      const { res, data, unauthorized } = await apiFetch<MdmResponse>(
        '/api/mdm',
        {},
        () => handleUnauthorized()
      );
      if (unauthorized || !res.ok || !data) return;
      setMdm(data);
    } finally {
      setMdmLoading(false);
    }
  }, [handleUnauthorized]);

  const loadSetup = useCallback(async () => {
    setSetupLoading(true);
    try {
      const { res, data, unauthorized } = await apiFetch<SetupStatusResponse>(
        '/api/setup/status',
        {},
        () => handleUnauthorized()
      );
      if (unauthorized || !res.ok || !data) return;
      setSetupStatus(data);
    } finally {
      setSetupLoading(false);
    }
  }, [handleUnauthorized]);

  const handleRunSelftest = useCallback(async () => {
    setSelftestRunning(true);
    try {
      const { res, data, unauthorized } = await apiPost<SelftestReport & { error?: string }>(
        '/api/selftest',
        {},
        () => handleUnauthorized()
      );
      if (unauthorized) return;
      if (!res.ok || !data) {
        toast.error(data?.error || `Selftest failed (HTTP ${res.status})`);
        return;
      }
      setSelftestReport(data);
      if (data.failed === 0) {
        toast.success(`Live selftest passed: ${data.passed}/${data.total} checks`);
      } else {
        toast.error(`Selftest reported ${data.failed} failure(s)`);
      }
      void loadOverview();
    } finally {
      setSelftestRunning(false);
    }
  }, [handleUnauthorized, loadOverview]);

  const handleVerifyAllReceipts = useCallback(async () => {
    const { res, data, unauthorized } = await apiPost<ReceiptVerification & { error?: string }>(
      '/api/verify-receipts',
      {},
      () => handleUnauthorized()
    );
    if (unauthorized) return;
    if (!res.ok || !data) {
      toast.error(data?.error || `Verification failed (HTTP ${res.status})`);
      return;
    }
    if (data.invalid_receipts === 0 && data.total_receipts > 0) {
      toast.success(`Ed25519 verified: ${data.valid_receipts}/${data.total_receipts} valid`);
    } else if (data.total_receipts === 0) {
      toast.info('No signed receipts stored yet');
    } else {
      toast.error(`${data.invalid_receipts} tampered receipt(s) detected`);
    }
    void loadOverview();
  }, [handleUnauthorized, loadOverview]);

  // Initial load
  useEffect(() => {
    void loadOverview();
  }, [loadOverview]);

  // Live SSE telemetry stream while authenticated
  useEffect(() => {
    if (!authenticated) return;
    const handle = startTelemetryStream({
      onStatus: setSseStatus,
      onTelemetry: (snap, running) => {
        setTelemetry(snap);
        setSelftestRunning(running);
      },
      onUnauthorized: () => handleUnauthorized(),
    });
    return () => handle.stop();
  }, [authenticated, handleUnauthorized]);

  // Lazy-load secondary views on navigation
  useEffect(() => {
    if (!authenticated) return;
    if (tab === 'mdm' && !mdm) void loadMdm();
    if (tab === 'policy') void loadPolicy();
    if (tab === 'setup') void loadSetup();
  }, [tab, authenticated, mdm, loadMdm, loadPolicy, loadSetup]);

  // Global keyboard shortcuts (1-6, r, /)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      const target = e.target as HTMLElement | null;
      const tag = (target?.tagName || '').toLowerCase();
      if (tag === 'input' || tag === 'textarea' || target?.isContentEditable) return;

      if (e.key === '1') setTab('overview');
      else if (e.key === '2') setTab('audit');
      else if (e.key === '3') setTab('policy');
      else if (e.key === '4') setTab('mdm');
      else if (e.key === '5') setTab('redteam');
      else if (e.key === '6') setTab('setup');
      else if (e.key === 'r') {
        void loadOverview();
        toast.info('Telemetry refreshed');
      } else if (e.key === '/') {
        e.preventDefault();
        setTab('audit');
        window.setTimeout(() => auditSearchRef.current?.focus(), 20);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [loadOverview]);

  const handleAuthSubmit = async (tok: string) => {
    if (!tok.trim()) {
      setAuthError('Enter the 64-character hex session token printed by `faraday ui`.');
      return;
    }
    setSessionToken(tok);
    const { res, data, unauthorized } = await apiFetch<OverviewResponse>('/api/overview');
    if (unauthorized || !res.ok || !data) {
      setAuthError('Invalid session token. Copy the exact URL or token printed by `faraday ui`.');
      return;
    }
    setAuthenticated(true);
    setAuthError(null);
    setOverview(data);
    setTelemetry(data.telemetry);
    if (data.selftest?.report) setSelftestReport(data.selftest.report);
  };

  if (!authenticated) {
    return <AuthGate error={authError} onSubmit={handleAuthSubmit} />;
  }

  const tlsActive = Boolean(overview?.tls_status?.startsWith('ACTIVE'));
  const ed = telemetry?.receipt_verification;
  const edTone =
    ed && ed.total_receipts > 0 ? (ed.invalid_receipts === 0 ? 'ok' : 'err') : 'neutral';
  const edText =
    ed && ed.total_receipts > 0
      ? ed.invalid_receipts === 0
        ? `Ed25519 ${ed.valid_receipts}/${ed.total_receipts}`
        : `Ed25519 ${ed.invalid_receipts} INVALID`
      : 'Ed25519 IDLE';

  const sseTone = sseStatus === 'live' ? 'ok' : sseStatus === 'paused' ? 'warn' : 'neutral';
  const sseText = sseStatus === 'live' ? 'LIVE' : sseStatus === 'paused' ? 'PAUSED' : 'SYNC';

  return (
    <div
      className="grid min-h-screen w-full grid-cols-1 grid-rows-[auto_auto_1fr] md:grid-cols-[232px_minmax(0,1fr)] md:grid-rows-[52px_1fr]"
      style={{ backgroundColor: 'var(--bg)' }}
    >
      <Toaster
        position="bottom-right"
        theme={theme}
        toastOptions={{
          style: {
            background: 'var(--surface)',
            border: '1px solid var(--border-strong)',
            color: 'var(--ink)',
            fontFamily: 'var(--font-sans)',
            fontSize: '12.5px',
          },
        }}
      />

      {/* Top Instrument Bar */}
      <header
        className="col-span-full flex flex-wrap items-center justify-between gap-3 border-b px-4 py-2 md:px-5"
        style={{ backgroundColor: 'var(--rail)', borderColor: 'var(--border)' }}
      >
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2.5">
            <div
              className="flex h-7 w-7 items-center justify-center rounded-md border"
              style={{
                backgroundColor: 'var(--copper-soft)',
                borderColor: 'var(--copper-border)',
                color: 'var(--copper)',
              }}
            >
              <Shield className="h-4 w-4" strokeWidth={1.8} />
            </div>
            <span className="text-[14px] font-semibold tracking-[-0.02em] text-[var(--ink)]">
              Faraday
            </span>
          </div>
          <span
            className="rounded border px-1.5 py-0.5 font-mono-tabular text-[10.5px] text-[var(--ink-muted)]"
            style={{ borderColor: 'var(--border)', backgroundColor: 'var(--surface)' }}
          >
            {overview?.version ? `v${overview.version}` : '—'}
          </span>
        </div>

        {/* Center Command Palette Trigger */}
        <button
          type="button"
          onClick={() => setCmdkOpen(true)}
          className="hidden h-8 w-[280px] items-center justify-between rounded-md border px-2.5 text-[12px] text-[var(--ink-muted)] transition-colors hover:border-[var(--border-strong)] hover:text-[var(--ink-secondary)] lg:flex"
          style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)', cursor: 'pointer' }}
        >
          <span className="flex items-center gap-2">
            <Search className="h-3.5 w-3.5" />
            <span>Commands, probes, views…</span>
          </span>
          <span className="f-kbd">⌘K</span>
        </button>

        {/* Right Live Status Telemetry & Theme Toggle */}
        <div className="flex flex-wrap items-center gap-2">
          <StatusBadge tone={sseTone} dot pulse={sseStatus === 'live'}>
            {sseText}
          </StatusBadge>
          <StatusBadge tone={tlsActive ? 'ok' : 'warn'}>
            {tlsActive ? 'TLS CA ACTIVE' : 'TLS HOSTNAME'}
          </StatusBadge>
          <StatusBadge tone={edTone}>{edText}</StatusBadge>

          <button
            type="button"
            onClick={() => setCmdkOpen(true)}
            className="f-btn f-btn-ghost f-btn-sm !px-1.5 lg:hidden"
            aria-label="Open command palette"
            title="Command palette (⌘K)"
          >
            <Search className="h-3.5 w-3.5" />
          </button>

          <button
            type="button"
            onClick={toggleTheme}
            className="f-btn f-btn-ghost f-btn-sm !px-1.5"
            aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
            title={`Switch to ${theme === 'dark' ? 'Porcelain Light' : 'Precision Carbon Dark'}`}
          >
            {theme === 'dark' ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
          </button>
        </div>
      </header>

      {/* Left Navigation Rail (horizontal strip on small screens) */}
      <nav
        aria-label="Primary navigation"
        className="flex flex-row gap-1 overflow-x-auto border-b p-2 md:flex-col md:border-r md:border-b-0 md:p-3"
        style={{ backgroundColor: 'var(--rail)', borderColor: 'var(--border)' }}
      >
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const active = tab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => setTab(item.id)}
              aria-current={active ? 'page' : undefined}
              className="flex shrink-0 items-center gap-2.5 rounded-lg border px-2.5 py-2 text-left text-[12.5px] font-medium transition-colors md:w-full"
              style={
                active
                  ? {
                      backgroundColor: 'var(--copper-soft)',
                      borderColor: 'var(--copper-border)',
                      color: 'var(--ink)',
                      cursor: 'pointer',
                    }
                  : {
                      backgroundColor: 'transparent',
                      borderColor: 'transparent',
                      color: 'var(--ink-secondary)',
                      cursor: 'pointer',
                    }
              }
            >
              <Icon
                className="h-4 w-4 shrink-0"
                strokeWidth={1.65}
                style={{ color: active ? 'var(--copper)' : 'var(--ink-muted)' }}
              />
              <span className="whitespace-nowrap">{item.label}</span>
              <span className="f-kbd ml-auto hidden md:inline-flex">{item.keycap}</span>
            </button>
          );
        })}

        <div
          className="mt-auto hidden flex-col gap-1 border-t px-2.5 pt-3 text-[11px] text-[var(--ink-muted)] md:flex"
          style={{ borderColor: 'var(--border)' }}
        >
          <div className="font-medium">FARADAY_HOME</div>
          <div
            className="truncate font-mono-tabular text-[11px] text-[var(--ink-secondary)]"
            title={overview?.faraday_home || ''}
          >
            {overview?.faraday_home || '—'}
          </div>
          <div className="mt-1.5 font-mono-tabular text-[10.5px] text-[var(--ink-muted)]">
            127.0.0.1 · Fail-closed 103
          </div>
        </div>
      </nav>

      {/* Primary Workspace */}
      <main className="min-w-0 w-full max-w-[1440px] px-4 py-5 pb-12 md:px-7 md:py-6">
        {tab === 'overview' && (
          <OverviewView
            overview={overview}
            telemetry={telemetry}
            onNavigate={setTab}
            onRefresh={() => {
              void loadOverview();
              toast.info('Telemetry refreshed');
            }}
            onInspectEvent={(event) => setInspector({ kind: 'event', event })}
          />
        )}

        {tab === 'audit' && (
          <AuditView
            telemetry={telemetry}
            selectedSignature={
              inspector?.kind === 'receipt' ? inspector.receipt.signature_hex : null
            }
            onSelectReceipt={(receipt) => setInspector({ kind: 'receipt', receipt })}
            onUnauthorized={() => handleUnauthorized()}
            searchInputRef={auditSearchRef}
          />
        )}

        {tab === 'policy' && (
          <PolicyView
            dryRun={overview?.dry_run ?? null}
            policy={overview?.policy ?? null}
            yaml={policyYaml}
            onYamlChange={setPolicyYaml}
            savedYaml={savedPolicyYaml}
            onSaved={(nextYaml) => {
              setSavedPolicyYaml(nextYaml);
              setPolicyYaml(nextYaml);
              void loadOverview();
            }}
            onUnauthorized={() => handleUnauthorized()}
          />
        )}

        {tab === 'mdm' && <MdmView mdm={mdm} loading={mdmLoading} />}

        {tab === 'redteam' && (
          <RedTeamView
            selftestReport={selftestReport}
            selftestRunning={selftestRunning}
            onRunSelftest={() => void handleRunSelftest()}
            onUnauthorized={() => handleUnauthorized()}
            pendingProbe={pendingProbe}
          />
        )}

        {tab === 'setup' && (
          <SetupView
            status={setupStatus}
            loading={setupLoading}
            onRefresh={() => void loadSetup()}
            onPolicyWritten={(yaml) => {
              setPolicyYaml(yaml);
              setSavedPolicyYaml(yaml);
              void loadOverview();
            }}
            onUnauthorized={() => handleUnauthorized()}
          />
        )}
      </main>

      {/* Slide-Over Cryptographic Inspector Drawer */}
      <ReceiptDrawer
        item={inspector}
        onClose={() => setInspector(null)}
        onVerifyAll={() => void handleVerifyAllReceipts()}
      />

      {/* Instant ⌘K Command Palette */}
      <CommandPalette
        open={cmdkOpen}
        onOpenChange={setCmdkOpen}
        theme={theme}
        onNavigate={setTab}
        onRefresh={() => {
          void loadOverview();
          toast.info('Telemetry refreshed');
        }}
        onVerifyReceipts={() => void handleVerifyAllReceipts()}
        onRunSelftest={() => void handleRunSelftest()}
        onToggleTheme={toggleTheme}
        onRunProbe={(mode, payload) => {
          setTab('redteam');
          setPendingProbe({ mode, payload, nonce: Date.now() });
        }}
      />
    </div>
  );
}
