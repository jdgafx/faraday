import { useEffect, useState } from 'react';
import { Dialog } from '@base-ui/react/dialog';
import { Switch } from '@base-ui/react/switch';
import {
  RefreshCw,
  Lock,
  ShieldCheck,
  Terminal,
  Wrench,
  CheckCircle2,
  AlertTriangle,
  Cpu,
} from 'lucide-react';
import { toast } from 'sonner';
import type {
  SetupApplyResponse,
  SetupControlsResponse,
  SetupStatusResponse,
  SetupTlsInitResponse,
} from '../types';
import { apiPost } from '../lib/api';
import { CopyButton, SectionHeader, StatusBadge, decisionTone } from '../components/Primitives';

interface SetupViewProps {
  status: SetupStatusResponse | null;
  loading: boolean;
  onRefresh: () => void;
  onPolicyWritten: (yaml: string) => void;
  onUnauthorized: () => void;
}

const AUTH_LABELS: Record<string, string> = {
  'overlay-ready': 'OAuth overlay ready',
  'api-key-phantom-ready': 'API key -> PhantomVault',
  'needs-isolated-login': 'Run faraday login',
  unconfigured: 'Unconfigured',
  'not-installed': 'Not installed',
};

const HOOK_OPTIONS = [
  { id: 'claude', label: 'Claude & Cursor (.claude)' },
  { id: 'cursor', label: 'Cursor standalone (.cursor)' },
  { id: 'agy', label: 'Agent Plugins / Agy (.agents)' },
  { id: 'omp', label: 'Oh-My-Pi (.omp)' },
] as const;

export function SetupView({
  status,
  loading,
  onRefresh,
  onPolicyWritten,
  onUnauthorized,
}: SetupViewProps) {
  const [selectedPresets, setSelectedPresets] = useState<Set<string>>(new Set());
  const [lockTests, setLockTests] = useState(false);
  const [selectedHooks, setSelectedHooks] = useState<Set<string>>(
    new Set(['claude', 'agy', 'omp'])
  );
  const [confirmOverwriteOpen, setConfirmOverwriteOpen] = useState(false);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [banner, setBanner] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);

  useEffect(() => {
    if (!status) return;
    setLockTests(Boolean(status.tests_locked));
    const installed = new Set<string>();
    for (const a of status.agents || []) {
      if (a.installed) installed.add(a.preset);
    }
    setSelectedPresets(installed);
  }, [status]);

  const togglePreset = (preset: string) => {
    setSelectedPresets((prev) => {
      const next = new Set(prev);
      if (next.has(preset)) next.delete(preset);
      else next.add(preset);
      return next;
    });
  };

  const toggleHook = (hookId: string) => {
    setSelectedHooks((prev) => {
      const next = new Set(prev);
      if (next.has(hookId)) next.delete(hookId);
      else next.add(hookId);
      return next;
    });
  };

  const executeApply = async () => {
    setConfirmOverwriteOpen(false);
    setBusyAction('apply');
    try {
      const { data, unauthorized } = await apiPost<SetupApplyResponse>(
        '/api/setup/apply',
        { presets: Array.from(selectedPresets), lock_tests: lockTests },
        onUnauthorized
      );
      if (unauthorized || !data) return;
      if (data.saved) {
        const msg = `Wrote ${data.policy_path} with presets: ${(data.applied_presets || []).join(', ')}${data.lock_tests ? ' (tests/ locked RO)' : ''}.`;
        setBanner({ kind: 'ok', text: msg });
        if (data.yaml) onPolicyWritten(data.yaml);
        toast.success('Updated faraday.yaml');
        onRefresh();
      } else {
        const msg = `Failed: ${data.error || 'could not write policy'}`;
        setBanner({ kind: 'err', text: msg });
        toast.error(msg);
      }
    } finally {
      setBusyAction(null);
    }
  };

  const handleApplyClick = () => {
    if (status?.policy_exists) {
      setConfirmOverwriteOpen(true);
    } else {
      void executeApply();
    }
  };

  const handleTlsInit = async () => {
    setBusyAction('tls');
    try {
      const { data, unauthorized } = await apiPost<SetupTlsInitResponse>(
        '/api/setup/tls-init',
        {},
        onUnauthorized
      );
      if (unauthorized || !data) return;
      if (data.ok) {
        const msg = `Initialized local Root CA at ${data.ca_cert_pem}. HTTPS Body DLP is now active.`;
        setBanner({ kind: 'ok', text: msg });
        toast.success('Local TLS Root CA active');
        onRefresh();
      } else {
        const msg = `TLS init error: ${data.error || 'failed'}`;
        setBanner({ kind: 'err', text: msg });
        toast.error(msg);
      }
    } finally {
      setBusyAction(null);
    }
  };

  const handleInstallHooks = async () => {
    setBusyAction('hooks');
    try {
      const { data, unauthorized } = await apiPost<SetupControlsResponse>(
        '/api/setup/install-controls',
        { hooks: Array.from(selectedHooks), install_shims: false },
        onUnauthorized
      );
      if (unauthorized || !data) return;
      if (data.ok) {
        const msg = `Installed ${(data.installed_hooks || []).length} workspace hook config(s): ${(data.installed_hooks || []).join(', ')}`;
        setBanner({ kind: 'ok', text: msg });
        toast.success('Workspace hooks installed');
        onRefresh();
      } else {
        const msg = `Hook install error: ${data.error || 'failed'}`;
        setBanner({ kind: 'err', text: msg });
        toast.error(msg);
      }
    } finally {
      setBusyAction(null);
    }
  };

  const handleInstallShims = async () => {
    setBusyAction('shims');
    try {
      const { data, unauthorized } = await apiPost<SetupControlsResponse>(
        '/api/setup/install-controls',
        { hooks: [], install_shims: true },
        onUnauthorized
      );
      if (unauthorized || !data) return;
      if (data.ok) {
        const msg = `Installed ${data.shims_installed} PATH shim(s) in ${data.shims_dir}.`;
        setBanner({ kind: 'ok', text: msg });
        toast.success(`Installed ${data.shims_installed} PATH shims`);
        onRefresh();
      } else {
        const msg = `Shim install error: ${data.error || 'failed'}`;
        setBanner({ kind: 'err', text: msg });
        toast.error(msg);
      }
    } finally {
      setBusyAction(null);
    }
  };

  const tlsActive = Boolean(status?.tls_status?.startsWith('ACTIVE'));
  const installedCount = (status?.agents || []).filter((a) => a.installed).length;

  return (
    <div className="space-y-4">
      <SectionHeader
        title="Setup & Manage"
        subtitle={
          <>
            Auto-detect coding agents on this host, generate{' '}
            <code className="font-mono-tabular text-[var(--ink)]">faraday.yaml</code>, initialize
            TLS Body DLP, and install workspace hooks or PATH shims.
          </>
        }
        actions={
          <button type="button" onClick={onRefresh} disabled={loading} className="f-btn">
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Re-Scan Host</span>
          </button>
        }
      />

      {banner && (
        <div
          className="flex items-start gap-2.5 rounded-lg border px-3.5 py-2.5 text-[12.5px]"
          style={
            banner.kind === 'ok'
              ? {
                  backgroundColor: 'var(--ok-soft)',
                  borderColor: 'var(--ok-border)',
                  color: 'var(--ok)',
                }
              : {
                  backgroundColor: 'var(--err-soft)',
                  borderColor: 'var(--err-border)',
                  color: 'var(--err)',
                }
          }
        >
          {banner.kind === 'ok' ? (
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
          ) : (
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          )}
          <span className="break-words">{banner.text}</span>
        </div>
      )}

      {/* Workspace / Policy Context Strip */}
      <div className="f-panel grid grid-cols-1 gap-3 px-4 py-3 sm:grid-cols-2">
        <div className="min-w-0">
          <div className="text-[11px] text-[var(--ink-muted)]">workspace_root</div>
          <div className="mt-0.5 truncate font-mono-tabular text-[12px] text-[var(--ink)]">
            {status?.workspace_root || '—'}
          </div>
        </div>
        <div className="min-w-0">
          <div className="flex items-center gap-2 text-[11px] text-[var(--ink-muted)]">
            <span>policy_path</span>
            {status && (
              <StatusBadge tone={status.policy_exists ? 'ok' : 'neutral'}>
                {status.policy_exists ? 'EXISTS' : 'NOT CREATED'}
              </StatusBadge>
            )}
          </div>
          <div className="mt-0.5 truncate font-mono-tabular text-[12px] text-[var(--ink)]">
            {status?.policy_path || '—'}
          </div>
        </div>
      </div>

      {/* Detected Coding Agents Table */}
      <div className="f-panel overflow-hidden">
        <div
          className="flex flex-wrap items-center justify-between gap-3 border-b px-4 py-3"
          style={{ borderColor: 'var(--border)' }}
        >
          <div className="flex items-center gap-2">
            <Cpu className="h-4 w-4 text-[var(--copper)]" />
            <h2 className="m-0 text-[13px] font-semibold text-[var(--ink)]">
              Detected Coding Agents
            </h2>
            <StatusBadge tone={installedCount > 0 ? 'ok' : 'neutral'}>
              {installedCount}/{status?.agents.length ?? 11} found
            </StatusBadge>
          </div>

          <div className="flex flex-wrap items-center gap-3.5">
            <label className="flex cursor-pointer items-center gap-2 text-[12px] text-[var(--ink-secondary)]">
              <Switch.Root
                checked={lockTests}
                onCheckedChange={setLockTests}
                className="relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border transition-colors"
                style={{
                  backgroundColor: lockTests ? 'var(--copper)' : 'var(--bg)',
                  borderColor: lockTests ? 'var(--copper)' : 'var(--border-strong)',
                }}
                aria-label="Lock tests directory read-only"
              >
                <Switch.Thumb
                  className="pointer-events-none block h-3.5 w-3.5 rounded-full transition-transform"
                  style={{
                    backgroundColor: lockTests ? 'var(--copper-ink)' : 'var(--ink-secondary)',
                    transform: lockTests ? 'translateX(17px)' : 'translateX(2px)',
                  }}
                />
              </Switch.Root>
              <span>
                Lock <code className="font-mono-tabular text-[var(--ink)]">tests/</code> RO
              </span>
            </label>

            <button
              type="button"
              onClick={handleApplyClick}
              disabled={busyAction === 'apply'}
              className="f-btn f-btn-primary f-btn-sm"
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              <span>
                {busyAction === 'apply'
                  ? 'Writing…'
                  : 'Apply Selected Presets & Write faraday.yaml'}
              </span>
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-[12px]">
            <thead>
              <tr className="border-b text-left" style={{ borderColor: 'var(--border)' }}>
                <th className="w-10 px-4 py-2.5 text-[11px] font-medium text-[var(--ink-muted)]">
                  Use
                </th>
                <th className="px-3 py-2.5 text-[11px] font-medium text-[var(--ink-muted)]">
                  Agent
                </th>
                <th className="px-3 py-2.5 text-[11px] font-medium text-[var(--ink-muted)]">
                  Host Status
                </th>
                <th className="px-3 py-2.5 text-[11px] font-medium text-[var(--ink-muted)]">
                  Auth Mode
                </th>
                <th className="px-3 py-2.5 text-[11px] font-medium text-[var(--ink-muted)]">
                  Binary Path
                </th>
                <th className="px-4 py-2.5 text-[11px] font-medium text-[var(--ink-muted)]">
                  Run Command
                </th>
              </tr>
            </thead>
            <tbody>
              {(status?.agents || []).map((a) => {
                const checked = selectedPresets.has(a.preset);
                return (
                  <tr
                    key={a.id}
                    className="border-b last:border-b-0 transition-colors hover:bg-[var(--surface-hover)]"
                    style={{ borderColor: 'var(--border-subtle)' }}
                  >
                    <td className="px-4 py-2.5">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => togglePreset(a.preset)}
                        className="h-3.5 w-3.5 cursor-pointer accent-[var(--copper)]"
                        aria-label={`Include ${a.display_name} preset`}
                      />
                    </td>
                    <td className="px-3 py-2.5 font-medium text-[var(--ink)] whitespace-nowrap">
                      {a.display_name}
                    </td>
                    <td className="px-3 py-2.5 whitespace-nowrap">
                      <StatusBadge tone={a.installed ? 'ok' : 'neutral'}>
                        {a.installed ? 'INSTALLED' : 'NOT FOUND'}
                      </StatusBadge>
                    </td>
                    <td className="px-3 py-2.5 whitespace-nowrap">
                      <StatusBadge tone={decisionTone(a.auth_status)}>
                        {AUTH_LABELS[a.auth_status] || a.auth_status}
                      </StatusBadge>
                    </td>
                    <td className="max-w-[240px] truncate px-3 py-2.5 font-mono-tabular text-[11.5px] text-[var(--ink-secondary)]">
                      {a.binary_path || '—'}
                    </td>
                    <td className="px-4 py-2.5 whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        <code className="font-mono-tabular text-[11.5px] text-[var(--ink-secondary)]">
                          {a.run_example}
                        </code>
                        <CopyButton text={a.run_example} size="icon" label={`Copy ${a.run_example}`} />
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Bottom 2-Card Operational Controls */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* Local TLS Root CA */}
        <div className="f-panel overflow-hidden">
          <div
            className="flex items-center justify-between gap-2 border-b px-4 py-3"
            style={{ borderColor: 'var(--border)' }}
          >
            <h2 className="m-0 flex items-center gap-2 text-[13px] font-semibold text-[var(--ink)]">
              <Lock className="h-3.5 w-3.5 text-[var(--copper)]" />
              <span>HTTPS Body DLP (Local Root CA)</span>
            </h2>
            <StatusBadge tone={tlsActive ? 'ok' : 'warn'}>
              {tlsActive ? 'BODY DLP READY' : 'HOSTNAME-ONLY'}
            </StatusBadge>
          </div>
          <div className="space-y-3.5 p-4">
            <p className="m-0 text-[12.5px] text-[var(--ink-secondary)]">
              Generate a local Root CA inside{' '}
              <code className="font-mono-tabular text-[var(--ink)]">FARADAY_HOME/ca/</code> so
              Faraday can inspect encrypted HTTPS payloads for secrets before they leave the
              sandbox.
            </p>
            <div
              className="rounded-md border px-3 py-2 font-mono-tabular text-[11.5px] text-[var(--ink-secondary)] break-all"
              style={{ backgroundColor: 'var(--code-bg)', borderColor: 'var(--border)' }}
            >
              {status?.tls_status || `${status?.faraday_home || '~/.faraday'}/ca/faraday-root-ca.pem`}
            </div>
            <button
              type="button"
              onClick={handleTlsInit}
              disabled={busyAction === 'tls'}
              className="f-btn f-btn-primary f-btn-sm"
            >
              <Lock className="h-3.5 w-3.5" />
              <span>
                {busyAction === 'tls' ? 'Initializing…' : 'Initialize Local TLS Root CA'}
              </span>
            </button>
          </div>
        </div>

        {/* Workspace Hooks & PATH Shims */}
        <div className="f-panel overflow-hidden">
          <div
            className="flex items-center justify-between gap-2 border-b px-4 py-3"
            style={{ borderColor: 'var(--border)' }}
          >
            <h2 className="m-0 flex items-center gap-2 text-[13px] font-semibold text-[var(--ink)]">
              <Wrench className="h-3.5 w-3.5 text-[var(--copper)]" />
              <span>Workspace Hooks &amp; PATH Shims</span>
            </h2>
            <StatusBadge tone={(status?.shims_installed_count ?? 0) > 0 ? 'ok' : 'neutral'}>
              {status?.shims_installed_count ?? 0}/{status?.shims_total_supported ?? 10} shims
            </StatusBadge>
          </div>
          <div className="space-y-3.5 p-4">
            <p className="m-0 text-[12.5px] text-[var(--ink-secondary)]">
              Install deterministic pre/post-tool guard hooks in this workspace and transparent PATH
              wrappers under{' '}
              <code className="font-mono-tabular text-[var(--ink)]">FARADAY_HOME/shims</code>.
            </p>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {HOOK_OPTIONS.map((hk) => {
                const isInstalled = Boolean(status?.hooks?.[hk.id]);
                const checked = selectedHooks.has(hk.id);
                return (
                  <label
                    key={hk.id}
                    className="flex cursor-pointer items-center justify-between gap-2 rounded-lg border px-3 py-2 text-[12px]"
                    style={{
                      backgroundColor: 'var(--surface-elevated)',
                      borderColor: checked ? 'var(--copper-border)' : 'var(--border)',
                    }}
                  >
                    <span className="flex items-center gap-2 text-[var(--ink)]">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleHook(hk.id)}
                        className="h-3.5 w-3.5 accent-[var(--copper)]"
                      />
                      <span className="truncate">{hk.label}</span>
                    </span>
                    <StatusBadge tone={isInstalled ? 'ok' : 'neutral'}>
                      {isInstalled ? 'ON' : 'OFF'}
                    </StatusBadge>
                  </label>
                );
              })}
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={handleInstallHooks}
                disabled={busyAction === 'hooks'}
                className="f-btn f-btn-primary f-btn-sm"
              >
                <Terminal className="h-3.5 w-3.5" />
                <span>{busyAction === 'hooks' ? 'Installing…' : 'Install Selected Hooks'}</span>
              </button>
              <button
                type="button"
                onClick={handleInstallShims}
                disabled={busyAction === 'shims'}
                className="f-btn f-btn-sm"
              >
                <span>{busyAction === 'shims' ? 'Installing…' : 'Install PATH Shims'}</span>
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* Base UI Confirmation Dialog (replaces window.confirm) */}
      <Dialog.Root open={confirmOverwriteOpen} onOpenChange={setConfirmOverwriteOpen}>
        <Dialog.Portal>
          <Dialog.Backdrop
            className="fixed inset-0 z-50"
            style={{ backgroundColor: 'var(--overlay-scrim)' }}
          />
          <Dialog.Popup
            className="fixed left-1/2 top-1/2 z-50 w-[min(440px,calc(100vw-32px))] -translate-x-1/2 -translate-y-1/2 rounded-xl border p-5"
            style={{
              backgroundColor: 'var(--surface)',
              borderColor: 'var(--border-strong)',
              boxShadow: 'var(--shadow-float)',
            }}
          >
            <Dialog.Title className="m-0 text-[15px] font-semibold text-[var(--ink)]">
              Overwrite existing faraday.yaml?
            </Dialog.Title>
            <Dialog.Description className="mt-2 mb-4 text-[12.5px] leading-relaxed text-[var(--ink-secondary)]">
              This will atomically replace{' '}
              <code className="font-mono-tabular text-[var(--ink)]">
                {status?.policy_path || 'faraday.yaml'}
              </code>{' '}
              with the {selectedPresets.size || 1} selected agent preset(s)
              {lockTests ? ' and read-only tests/ protection' : ''}.
            </Dialog.Description>
            <div className="flex justify-end gap-2">
              <Dialog.Close className="f-btn f-btn-sm">Cancel</Dialog.Close>
              <button
                type="button"
                onClick={() => void executeApply()}
                className="f-btn f-btn-primary f-btn-sm"
              >
                Overwrite faraday.yaml
              </button>
            </div>
          </Dialog.Popup>
        </Dialog.Portal>
      </Dialog.Root>
    </div>
  );
}
