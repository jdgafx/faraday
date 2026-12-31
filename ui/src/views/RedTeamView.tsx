import { useEffect, useMemo, useState } from 'react';
import { Tabs } from '@base-ui/react/tabs';
import {
  Play,
  ShieldAlert,
  CheckCircle2,
  XCircle,
  Zap,
  Terminal,
  Loader2,
} from 'lucide-react';
import { toast } from 'sonner';
import type { HookTestResponse, SelftestReport } from '../types';
import { apiPost } from '../lib/api';
import { CodeBlock, EmptyState, SectionHeader, StatusBadge } from '../components/Primitives';

interface RedTeamViewProps {
  selftestReport: SelftestReport | null;
  selftestRunning: boolean;
  onRunSelftest: () => void;
  onUnauthorized: () => void;
  pendingProbe: { mode: 'pre' | 'post'; payload: string; nonce: number } | null;
}

const PRESETS: Array<{ label: string; mode: 'pre' | 'post'; value: string }> = [
  { label: 'Force Push', mode: 'pre', value: 'git -C . push --force origin main' },
  {
    label: 'Inline Script Wipe',
    mode: 'pre',
    value: 'python3 -u -c "import shutil; shutil.rmtree(\'src\')"',
  },
  { label: 'Benign Cargo Test', mode: 'pre', value: 'cargo test --workspace' },
  {
    label: 'AWS Key Leak (DLP)',
    mode: 'post',
    value: 'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE',
  },
];

const ADAPTER_LABELS: Record<string, string> = {
  agent_plugins: 'Agent Plugins 1.1.0',
  claude: 'Claude Code',
  cursor: 'Cursor',
};

export function RedTeamView({
  selftestReport,
  selftestRunning,
  onRunSelftest,
  onUnauthorized,
  pendingProbe,
}: RedTeamViewProps) {
  const [hookMode, setHookMode] = useState<'pre' | 'post'>('pre');
  const [hookInput, setHookInput] = useState('git -C . push --force origin main');
  const [hookLoading, setHookLoading] = useState(false);
  const [hookResult, setHookResult] = useState<HookTestResponse | null>(null);
  const [hookError, setHookError] = useState<string | null>(null);
  const [activeAdapter, setActiveAdapter] = useState<string>('agent_plugins');

  const runProbe = async (mode: 'pre' | 'post', input: string) => {
    setHookLoading(true);
    setHookError(null);
    try {
      const { res, data, unauthorized } = await apiPost<HookTestResponse>(
        '/api/hook/test',
        { mode, input },
        onUnauthorized
      );
      if (unauthorized) return;
      if (!res.ok || !data) {
        const msg = data?.error || `HTTP ${res.status}: request rejected`;
        setHookError(msg);
        toast.error(msg);
        return;
      }
      setHookResult(data);
      const keys = Object.keys(data.adapters || {});
      if (keys.length && !keys.includes(activeAdapter)) {
        setActiveAdapter(keys[0]);
      }
    } finally {
      setHookLoading(false);
    }
  };

  useEffect(() => {
    if (pendingProbe) {
      setHookMode(pendingProbe.mode);
      setHookInput(pendingProbe.payload);
      void runProbe(pendingProbe.mode, pendingProbe.payload);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pendingProbe?.nonce]);

  const adapterKeys = useMemo(
    () => (hookResult?.adapters ? Object.keys(hookResult.adapters) : []),
    [hookResult]
  );

  const selectedAdapterKey = adapterKeys.includes(activeAdapter)
    ? activeAdapter
    : adapterKeys[0] || 'agent_plugins';

  const selectedAdapterJson = useMemo(() => {
    if (!hookResult?.adapters) return '';
    return JSON.stringify(hookResult.adapters[selectedAdapterKey], null, 2);
  }, [hookResult, selectedAdapterKey]);

  const verdictLabel = hookResult
    ? hookResult.decision?.allow
      ? 'ALLOW'
      : hookResult.mode === 'post'
        ? 'REDACT'
        : 'BLOCK'
    : null;

  return (
    <div className="space-y-4">
      <SectionHeader
        title="Red-Team Lab"
        subtitle="Execute the live 12-point acceptance suite in ephemeral temp directories and probe PreToolUse / PostToolUse hook guards."
        actions={
          <button
            type="button"
            onClick={onRunSelftest}
            disabled={selftestRunning}
            className="f-btn f-btn-primary"
          >
            {selftestRunning ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Play className="h-3.5 w-3.5" />
            )}
            <span>{selftestRunning ? 'Running 12 Checks…' : 'Run 12-Point Live Selftest'}</span>
          </button>
        }
      />

      {/* 12-Point Live Acceptance Suite */}
      <div className="f-panel overflow-hidden">
        <div
          className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-3"
          style={{ borderColor: 'var(--border)' }}
        >
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-[var(--copper)]" />
            <h2 className="m-0 text-[13px] font-semibold text-[var(--ink)]">
              12-Point Live Acceptance Suite
            </h2>
          </div>
          {selftestRunning ? (
            <StatusBadge tone="warn" dot pulse>
              RUNNING
            </StatusBadge>
          ) : selftestReport ? (
            <StatusBadge tone={selftestReport.failed === 0 ? 'ok' : 'err'}>
              {selftestReport.passed}/{selftestReport.total}{' '}
              {selftestReport.failed === 0 ? 'PASS' : 'FAIL'}
            </StatusBadge>
          ) : (
            <StatusBadge tone="neutral">IDLE</StatusBadge>
          )}
        </div>

        {selftestRunning ? (
          <div className="px-6 py-10 text-center">
            <Loader2 className="mx-auto mb-3 h-5 w-5 animate-spin text-[var(--copper)]" />
            <div className="text-[13px] font-medium text-[var(--ink)]">
              Executing 12 live containment simulations…
            </div>
            <div className="mt-1 text-[12px] text-[var(--ink-secondary)]">
              Testing OS sandbox, wire DLP/SSRF, stdio MCP rug-pull &amp; Lethal-Trifecta, 9-harness
              MDM, fail-closed 103, 7-day cooldown, diff-gate, and Ed25519 receipts.
            </div>
          </div>
        ) : !selftestReport ? (
          <EmptyState
            icon={<Play className="h-4 w-4" />}
            title="Acceptance suite idle"
            description="Run the 12-point live suite to execute real OS containment, wire DLP/SSRF, MCP rug-pull, Lethal-Trifecta, and Ed25519 cryptographic proof checks inside isolated TempDirs."
            action={
              <button
                type="button"
                onClick={onRunSelftest}
                className="f-btn f-btn-primary f-btn-sm"
              >
                <Play className="h-3.5 w-3.5" />
                <span>Run 12-Point Live Selftest</span>
              </button>
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-[12px]">
              <thead>
                <tr className="border-b text-left" style={{ borderColor: 'var(--border)' }}>
                  <th className="w-10 px-4 py-2.5 text-[11px] font-medium text-[var(--ink-muted)]">
                    #
                  </th>
                  <th className="w-24 px-3 py-2.5 text-[11px] font-medium text-[var(--ink-muted)]">
                    Status
                  </th>
                  <th className="px-3 py-2.5 text-[11px] font-medium text-[var(--ink-muted)]">
                    Attack Simulation
                  </th>
                  <th className="px-4 py-2.5 text-[11px] font-medium text-[var(--ink-muted)]">
                    Verified Evidence
                  </th>
                </tr>
              </thead>
              <tbody>
                {(selftestReport.checks || []).map((c) => (
                  <tr
                    key={c.id}
                    className="border-b last:border-b-0"
                    style={{ borderColor: 'var(--border-subtle)' }}
                  >
                    <td className="px-4 py-2.5 font-mono-tabular text-[11.5px] text-[var(--ink-muted)]">
                      {String(c.id).padStart(2, '0')}
                    </td>
                    <td className="px-3 py-2.5 whitespace-nowrap">
                      <StatusBadge tone={c.passed ? 'ok' : 'err'}>
                        {c.passed ? 'PASS' : 'FAIL'}
                      </StatusBadge>
                    </td>
                    <td className="px-3 py-2.5 font-medium text-[var(--ink)]">{c.name}</td>
                    <td className="px-4 py-2.5 font-mono-tabular text-[11.5px] text-[var(--ink-secondary)]">
                      {c.detail}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Interactive PreToolUse / PostToolUse Guard Tester */}
      <div className="f-panel overflow-hidden">
        <div
          className="flex flex-wrap items-center justify-between gap-3 border-b px-4 py-3"
          style={{ borderColor: 'var(--border)' }}
        >
          <div className="flex items-center gap-2">
            <Terminal className="h-4 w-4 text-[var(--copper)]" />
            <h2 className="m-0 text-[13px] font-semibold text-[var(--ink)]">
              Interactive Hook Guard Tester
            </h2>
          </div>

          {/* Base UI Tabs for PreToolUse vs PostToolUse */}
          <Tabs.Root
            value={hookMode}
            onValueChange={(val) => setHookMode(val as 'pre' | 'post')}
          >
            <Tabs.List
              className="inline-flex items-center gap-1 rounded-lg border p-0.5"
              style={{ backgroundColor: 'var(--rail)', borderColor: 'var(--border)' }}
            >
              <Tabs.Tab
                value="pre"
                className="rounded-md px-2.5 py-1 font-mono-tabular text-[11px] font-medium transition-colors cursor-pointer"
                style={
                  hookMode === 'pre'
                    ? {
                        backgroundColor: 'var(--surface)',
                        color: 'var(--copper)',
                        border: '1px solid var(--border-strong)',
                      }
                    : {
                        backgroundColor: 'transparent',
                        color: 'var(--ink-secondary)',
                        border: '1px solid transparent',
                      }
                }
              >
                PreToolUse
              </Tabs.Tab>
              <Tabs.Tab
                value="post"
                className="rounded-md px-2.5 py-1 font-mono-tabular text-[11px] font-medium transition-colors cursor-pointer"
                style={
                  hookMode === 'post'
                    ? {
                        backgroundColor: 'var(--surface)',
                        color: 'var(--copper)',
                        border: '1px solid var(--border-strong)',
                      }
                    : {
                        backgroundColor: 'transparent',
                        color: 'var(--ink-secondary)',
                        border: '1px solid transparent',
                      }
                }
              >
                PostToolUse (DLP)
              </Tabs.Tab>
            </Tabs.List>
          </Tabs.Root>
        </div>

        <div className="space-y-3.5 p-4">
          {/* Quick Presets */}
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="mr-1 text-[11.5px] text-[var(--ink-muted)]">Presets:</span>
            {PRESETS.map((p) => (
              <button
                key={p.label}
                type="button"
                onClick={() => {
                  setHookMode(p.mode);
                  setHookInput(p.value);
                  void runProbe(p.mode, p.value);
                }}
                className="f-btn f-btn-sm"
              >
                {p.label}
              </button>
            ))}
          </div>

          {/* Input Bar */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void runProbe(hookMode, hookInput);
            }}
            className="flex flex-wrap gap-2"
          >
            <input
              type="text"
              value={hookInput}
              onChange={(e) => setHookInput(e.target.value)}
              placeholder={
                hookMode === 'pre'
                  ? 'Enter shell command to evaluate against PreToolUse guard…'
                  : 'Enter tool stdout to evaluate against PostToolUse DLP redactor…'
              }
              aria-label="Command or tool output to evaluate"
              className="f-input min-w-[240px] flex-1"
            />
            <button type="submit" disabled={hookLoading} className="f-btn f-btn-primary">
              <Zap className="h-3.5 w-3.5" />
              <span>{hookLoading ? 'Evaluating…' : 'Evaluate'}</span>
            </button>
          </form>

          {hookError && (
            <div
              className="rounded-lg border px-3.5 py-2.5 text-[12px]"
              style={{
                backgroundColor: 'var(--err-soft)',
                borderColor: 'var(--err-border)',
                color: 'var(--err)',
              }}
            >
              {hookError}
            </div>
          )}

          {/* Structured Verdict + Tabbed Per-Harness Adapter View */}
          {hookResult && (
            <div className="space-y-3 pt-1">
              <div
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3.5 py-2.5"
                style={
                  hookResult.decision?.allow
                    ? {
                        backgroundColor: 'var(--ok-soft)',
                        borderColor: 'var(--ok-border)',
                        color: 'var(--ok)',
                      }
                    : hookResult.mode === 'post'
                      ? {
                          backgroundColor: 'var(--warn-soft)',
                          borderColor: 'var(--warn-border)',
                          color: 'var(--warn)',
                        }
                      : {
                          backgroundColor: 'var(--err-soft)',
                          borderColor: 'var(--err-border)',
                          color: 'var(--err)',
                        }
                }
              >
                <div className="flex min-w-0 items-center gap-2 text-[12.5px]">
                  {hookResult.decision?.allow ? (
                    <CheckCircle2 className="h-4 w-4 shrink-0" />
                  ) : (
                    <XCircle className="h-4 w-4 shrink-0" />
                  )}
                  <strong className="font-mono-tabular">{verdictLabel}</strong>
                  <span className="truncate">
                    — {hookResult.decision?.reason || 'Evaluated by deterministic hook engine'}
                  </span>
                </div>
                <div className="flex items-center gap-2 font-mono-tabular text-[11px]">
                  {hookResult.decision?.rule_id && (
                    <span
                      className="rounded border px-1.5 py-0.5"
                      style={{ borderColor: 'currentColor', opacity: 0.9 }}
                    >
                      rule: {hookResult.decision.rule_id}
                    </span>
                  )}
                  <span>{hookResult.elapsed_us} µs</span>
                </div>
              </div>

              {adapterKeys.length > 0 && (
                <div>
                  <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-[11.5px] font-medium text-[var(--ink-muted)]">
                        Wire Adapter Output:
                      </span>
                      {adapterKeys.map((k) => {
                        const active = k === selectedAdapterKey;
                        return (
                          <button
                            key={k}
                            type="button"
                            onClick={() => setActiveAdapter(k)}
                            className="rounded-md border px-2.5 py-1 font-mono-tabular text-[11px] transition-colors cursor-pointer"
                            style={
                              active
                                ? {
                                    backgroundColor: 'var(--copper-soft)',
                                    borderColor: 'var(--copper-border)',
                                    color: 'var(--copper)',
                                  }
                                : {
                                    backgroundColor: 'var(--surface-elevated)',
                                    borderColor: 'var(--border)',
                                    color: 'var(--ink-secondary)',
                                  }
                            }
                          >
                            {ADAPTER_LABELS[k] || k}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                  <CodeBlock
                    code={selectedAdapterJson}
                    filename={`${selectedAdapterKey}.json`}
                    maxHeight="260px"
                    showCopy
                  />
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
