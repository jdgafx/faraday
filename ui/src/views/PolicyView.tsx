import { useEffect, useState } from 'react';
import { CheckCircle2, AlertTriangle, Save, ShieldCheck, Layers, Globe } from 'lucide-react';
import { toast } from 'sonner';
import type {
  DryRunSummary,
  FaradayPolicy,
  PolicySaveResponse,
  PolicyValidateResponse,
} from '../types';
import { apiPost } from '../lib/api';
import { SectionHeader, StatusBadge } from '../components/Primitives';

interface PolicyViewProps {
  dryRun: DryRunSummary | null;
  policy: FaradayPolicy | null;
  yaml: string;
  onYamlChange: (next: string) => void;
  savedYaml: string;
  onSaved: (nextYaml: string) => void;
  onUnauthorized: () => void;
}

export function PolicyView({
  dryRun,
  policy,
  yaml,
  onYamlChange,
  savedYaml,
  onSaved,
  onUnauthorized,
}: PolicyViewProps) {
  const [validating, setValidating] = useState(false);
  const [saving, setSaving] = useState(false);
  const [banner, setBanner] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);

  const isDirty = yaml !== savedYaml;
  const lineCount = Math.max(1, yaml.split('\n').length);

  const handleValidate = async () => {
    setValidating(true);
    try {
      const { data, unauthorized } = await apiPost<PolicyValidateResponse>(
        '/api/policy/validate',
        { yaml },
        onUnauthorized
      );
      if (unauthorized || !data) return;
      if (data.valid) {
        const msg = `VALID — schema v${data.policy?.version ?? 1} passed strict fail-closed validation (deny_unknown_fields).`;
        setBanner({ kind: 'ok', text: msg });
        toast.success('faraday.yaml schema valid');
      } else {
        const msg = `REJECTED (exit 103): ${data.error || 'invalid schema'}`;
        setBanner({ kind: 'err', text: msg });
        toast.error('Policy rejected by fail-closed validator');
      }
    } finally {
      setValidating(false);
    }
  };

  const handleSave = async () => {
    setSaving(true);
    try {
      const { data, unauthorized } = await apiPost<PolicySaveResponse>(
        '/api/policy/save',
        { yaml },
        onUnauthorized
      );
      if (unauthorized || !data) return;
      if (data.saved) {
        const msg = `SAVED — atomically wrote validated policy to ${data.policy_path || 'faraday.yaml'}.`;
        setBanner({ kind: 'ok', text: msg });
        onSaved(data.yaml ?? yaml);
        toast.success('Saved faraday.yaml');
      } else {
        const msg = `NOT SAVED (exit 103): ${data.error || 'validation failed'}`;
        setBanner({ kind: 'err', text: msg });
        toast.error('Could not save faraday.yaml');
      }
    } finally {
      setSaving(false);
    }
  };

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 's') {
        e.preventDefault();
        void handleSave();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  });

  const rules = policy?.network?.rules || [];
  const lim = policy?.limits || {};

  return (
    <div className="space-y-4">
      <SectionHeader
        title="Policy & Kernel Sandbox"
        subtitle={
          <>
            Effective Linux/macOS containment layers and fail-closed{' '}
            <code className="font-mono-tabular text-[var(--ink)]">faraday.yaml</code> studio.
          </>
        }
      />

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* Effective Containment Layers */}
        <div className="f-panel overflow-hidden">
          <div
            className="flex items-center justify-between border-b px-4 py-3"
            style={{ borderColor: 'var(--border)' }}
          >
            <h2 className="m-0 flex items-center gap-2 text-[13px] font-semibold text-[var(--ink)]">
              <Layers className="h-3.5 w-3.5 text-[var(--copper)]" />
              <span>Effective Containment Layers</span>
            </h2>
            {dryRun && (
              <StatusBadge tone="ok">
                {dryRun.landlock_abi != null ? `Landlock v${dryRun.landlock_abi}` : 'bwrap'}
              </StatusBadge>
            )}
          </div>
          <div className="space-y-4 p-4">
            {dryRun ? (
              <>
                <div className="grid grid-cols-[120px_1fr] gap-x-3 gap-y-2 text-[12px]">
                  <span className="font-mono-tabular text-[11px] text-[var(--ink-muted)]">
                    backend
                  </span>
                  <span className="font-mono-tabular text-[11.5px] text-[var(--ok)]">
                    {dryRun.backend}
                  </span>
                  <span className="font-mono-tabular text-[11px] text-[var(--ink-muted)]">
                    namespaces
                  </span>
                  <span className="font-mono-tabular text-[11.5px] text-[var(--ink)]">
                    {dryRun.namespaces.join(', ')}
                  </span>
                  <span className="font-mono-tabular text-[11px] text-[var(--ink-muted)]">
                    unset_sockets
                  </span>
                  <span className="font-mono-tabular text-[11.5px] text-[var(--ink-secondary)] break-all">
                    {dryRun.unset_sockets.join(', ') || '—'}
                  </span>
                  <span className="font-mono-tabular text-[11px] text-[var(--ink-muted)]">
                    masked_files
                  </span>
                  <span className="font-mono-tabular text-[11.5px] text-[var(--ink-secondary)] break-all">
                    {dryRun.masked_secret_files.length
                      ? dryRun.masked_secret_files.join(', ')
                      : 'none in workspace root'}
                  </span>
                  <span className="font-mono-tabular text-[11px] text-[var(--ink-muted)]">
                    pid_limit
                  </span>
                  <span className="font-mono-tabular text-[11.5px] text-[var(--ink-secondary)]">
                    {dryRun.pid_limit_note}
                  </span>
                </div>

                <div className="border-t pt-3.5" style={{ borderColor: 'var(--border)' }}>
                  <div className="mb-2 text-[11.5px] font-medium text-[var(--ink-muted)]">
                    seccomp-bpf Blocked Syscalls ({dryRun.seccomp_blocked_syscalls.length})
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {dryRun.seccomp_blocked_syscalls.map((s) => (
                      <span
                        key={s}
                        className="rounded border px-2 py-0.5 font-mono-tabular text-[11px]"
                        style={{
                          backgroundColor: 'var(--warn-soft)',
                          borderColor: 'var(--warn-border)',
                          color: 'var(--warn)',
                        }}
                      >
                        {s}
                      </span>
                    ))}
                  </div>
                </div>

                <div className="border-t pt-3.5" style={{ borderColor: 'var(--border)' }}>
                  <div className="mb-2 text-[11.5px] font-medium text-[var(--ink-muted)]">
                    Read-Only Intra-Repo Subpaths ({dryRun.read_only_subpaths.length})
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {dryRun.read_only_subpaths.map((s) => (
                      <span
                        key={s}
                        className="rounded border px-2 py-0.5 font-mono-tabular text-[11px]"
                        style={{
                          backgroundColor: 'var(--code-bg)',
                          borderColor: 'var(--border)',
                          color: 'var(--ink-secondary)',
                        }}
                      >
                        {s}
                      </span>
                    ))}
                  </div>
                </div>
              </>
            ) : (
              <div className="text-[12px] text-[var(--ink-muted)]">
                Platform dry-run telemetry unavailable on this host.
              </div>
            )}
          </div>
        </div>

        {/* L7 Network Rules & Resource Limits */}
        <div className="f-panel flex flex-col overflow-hidden">
          <div
            className="flex items-center justify-between border-b px-4 py-3"
            style={{ borderColor: 'var(--border)' }}
          >
            <h2 className="m-0 flex items-center gap-2 text-[13px] font-semibold text-[var(--ink)]">
              <Globe className="h-3.5 w-3.5 text-[var(--copper)]" />
              <span>L7 Network Rules &amp; Resource Limits</span>
            </h2>
            <StatusBadge tone="copper">{rules.length} rules</StatusBadge>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-[12px]">
              <thead>
                <tr className="border-b text-left" style={{ borderColor: 'var(--border)' }}>
                  <th className="px-4 py-2 text-[11px] font-medium text-[var(--ink-muted)]">
                    Host
                  </th>
                  <th className="px-3 py-2 text-[11px] font-medium text-[var(--ink-muted)]">
                    Tools
                  </th>
                  <th className="px-3 py-2 text-[11px] font-medium text-[var(--ink-muted)]">
                    Methods
                  </th>
                  <th className="px-4 py-2 text-[11px] font-medium text-[var(--ink-muted)]">
                    Write Paths
                  </th>
                </tr>
              </thead>
              <tbody>
                {rules.map((r, i) => (
                  <tr
                    key={`${r.host}-${i}`}
                    className="border-b last:border-b-0"
                    style={{ borderColor: 'var(--border-subtle)' }}
                  >
                    <td className="px-4 py-2 font-mono-tabular text-[11.5px] text-[var(--copper)]">
                      {r.host}
                    </td>
                    <td className="px-3 py-2 font-mono-tabular text-[11.5px] text-[var(--ink-secondary)]">
                      {(r.tools || []).join(', ') || '*'}
                    </td>
                    <td className="px-3 py-2 font-mono-tabular text-[11.5px] text-[var(--ink-secondary)]">
                      {(r.methods || []).join(', ') || '—'}
                    </td>
                    <td className="px-4 py-2 font-mono-tabular text-[11.5px] text-[var(--ink-muted)]">
                      {(r.write_paths_allow || []).join(', ') || 'none'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div
            className="mt-auto grid grid-cols-2 gap-3 border-t p-4 sm:grid-cols-3"
            style={{ borderColor: 'var(--border)', backgroundColor: 'var(--surface-elevated)' }}
          >
            <LimitItem
              label="Session Budget"
              value={`$${Number(lim.max_session_usd || 0).toFixed(2)}`}
            />
            <LimitItem
              label="Max Requests"
              value={String(lim.max_requests_per_session ?? '—')}
            />
            <LimitItem
              label="MCP Retries"
              value={String(lim.max_mcp_retries_per_tool ?? '—')}
            />
            <LimitItem label="Memory Cap" value={`${lim.max_memory_mb ?? '—'} MiB`} />
            <LimitItem label="Max PIDs" value={String(lim.max_pids ?? '—')} />
          </div>
        </div>
      </div>

      {/* faraday.yaml Fail-Closed Editor */}
      <div className="f-panel overflow-hidden">
        <div
          className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-3"
          style={{ borderColor: 'var(--border)' }}
        >
          <div className="flex items-center gap-2.5">
            <h2 className="m-0 font-mono-tabular text-[13px] font-semibold text-[var(--ink)]">
              faraday.yaml
            </h2>
            {isDirty ? (
              <StatusBadge tone="warn">Unsaved</StatusBadge>
            ) : (
              <StatusBadge tone="ok">Synced</StatusBadge>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleValidate}
              disabled={validating}
              className="f-btn f-btn-sm"
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              <span>{validating ? 'Validating…' : 'Validate Schema'}</span>
            </button>
            <button
              type="button"
              onClick={handleSave}
              disabled={saving}
              className="f-btn f-btn-primary f-btn-sm"
            >
              <Save className="h-3.5 w-3.5" />
              <span>{saving ? 'Saving…' : 'Save faraday.yaml'}</span>
              <span className="f-kbd ml-0.5 !border-black/20 !bg-black/15 !text-current">⌘S</span>
            </button>
          </div>
        </div>

        <div className="p-4 space-y-3">
          {banner && (
            <div
              className="flex items-start gap-2 rounded-lg border px-3 py-2 text-[12px]"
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
                <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              ) : (
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              )}
              <span className="font-mono-tabular break-words">{banner.text}</span>
            </div>
          )}

          <div
            className="grid grid-cols-[44px_1fr] overflow-hidden rounded-lg border"
            style={{ backgroundColor: 'var(--code-bg)', borderColor: 'var(--border)' }}
          >
            <div
              aria-hidden="true"
              className="select-none border-r py-3 pr-2.5 text-right font-mono-tabular text-[11px] leading-[1.55]"
              style={{
                borderColor: 'var(--border)',
                color: 'var(--ink-muted)',
                backgroundColor: 'var(--rail)',
              }}
            >
              {Array.from({ length: lineCount }, (_, idx) => (
                <div key={idx}>{idx + 1}</div>
              ))}
            </div>
            <textarea
              value={yaml}
              onChange={(e) => onYamlChange(e.target.value)}
              spellCheck={false}
              aria-label="faraday.yaml editor"
              className="min-h-[320px] w-full resize-y border-0 bg-transparent px-3.5 py-3 font-mono-tabular text-[12px] leading-[1.55] text-[var(--ink)] outline-none"
            />
          </div>
        </div>
      </div>
    </div>
  );
}

function LimitItem({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <div className="text-[11px] text-[var(--ink-muted)]">{label}</div>
      <div className="mt-0.5 font-mono-tabular text-[13px] font-semibold text-[var(--ink)]">
        {value}
      </div>
    </div>
  );
}
