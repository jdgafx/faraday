import {
  Shield,
  Globe,
  Lock,
  Fingerprint,
  RefreshCw,
  Wrench,
  ChevronRight,
  Radio,
  Play,
} from 'lucide-react';
import type { NavTab, OcsfEvent, OverviewResponse, TelemetrySnapshot } from '../types';
import { EmptyState, SectionHeader, StatusBadge, decisionTone } from '../components/Primitives';
import { TelemetryChart } from '../components/TelemetryChart';

interface OverviewViewProps {
  overview: OverviewResponse | null;
  telemetry: TelemetrySnapshot | null;
  onNavigate: (tab: NavTab) => void;
  onRefresh: () => void;
  onInspectEvent: (ev: OcsfEvent) => void;
}

export function OverviewView({
  overview,
  telemetry,
  onNavigate,
  onRefresh,
  onInspectEvent,
}: OverviewViewProps) {
  const dr = overview?.dry_run;
  const pol = overview?.policy;
  const tlsActive = Boolean(overview?.tls_status?.startsWith('ACTIVE'));
  const ed = telemetry?.receipt_verification;

  const backendTitle = dr
    ? dr.landlock_abi != null
      ? `Linux Landlock v${dr.landlock_abi}`
      : 'Linux bwrap (no Landlock)'
    : 'Platform adapter';
  const backendSub = dr
    ? `${dr.namespaces.length} namespaces · ${dr.seccomp_blocked_syscalls.length} syscalls blocked`
    : 'No Linux bwrap dry-run';

  const netMode = (pol?.network?.mode || 'proxy-only').toUpperCase();
  const netRulesCount = pol?.network?.rules?.length ?? 0;

  let edTitle = '0 RECEIPTS';
  let edSub = 'No signed receipts yet';
  let edTone: 'ok' | 'err' | 'neutral' = 'neutral';
  if (ed && ed.total_receipts > 0) {
    if (ed.invalid_receipts === 0) {
      edTitle = `${ed.valid_receipts}/${ed.total_receipts} VALID`;
      edSub = 'Offline Ed25519 verified';
      edTone = 'ok';
    } else {
      edTitle = `${ed.invalid_receipts} TAMPERED`;
      edSub = 'Signature mismatch detected';
      edTone = 'err';
    }
  }

  const bc = telemetry?.blocks_by_category || {};
  const categories: Array<[string, number]> = [
    ['DLP', bc.dlp || 0],
    ['SSRF', bc.ssrf || 0],
    ['Policy', bc.policy || 0],
    ['Rug-Pull', bc.mcp_rug_pull || 0],
    ['Trifecta', bc.lethal_trifecta || 0],
    ['Hooks', bc.hooks || 0],
    ['Budget', bc.budget || 0],
    ['Other', bc.other || 0],
  ];
  const maxCat = Math.max(1, ...categories.map(([, c]) => c));

  const recentEvents = (telemetry?.recent_events || []).slice(0, 10);

  const signalMetrics = [
    { label: 'Total', value: telemetry?.total_events ?? 0, color: 'var(--ink)' },
    { label: 'Blocked', value: telemetry?.blocked_events ?? 0, color: 'var(--err)' },
    { label: 'Redacted', value: telemetry?.redacted_events ?? 0, color: 'var(--warn)' },
    { label: 'Allowed', value: telemetry?.allowed_events ?? 0, color: 'var(--ok)' },
    {
      label: 'Tainted',
      value: telemetry?.tainted_sessions ?? 0,
      color: (telemetry?.tainted_sessions ?? 0) > 0 ? 'var(--warn)' : 'var(--ink-secondary)',
    },
  ];

  return (
    <div className="space-y-4">
      <SectionHeader
        title="Security Console"
        subtitle="Outer-process OS containment, pre-DNS wire/MCP enforcement, and offline Ed25519 receipt integrity."
        actions={
          <>
            <button type="button" onClick={onRefresh} className="f-btn">
              <RefreshCw className="h-3.5 w-3.5" />
              <span>Refresh</span>
            </button>
            <button
              type="button"
              onClick={() => onNavigate('setup')}
              className="f-btn f-btn-primary"
            >
              <Wrench className="h-3.5 w-3.5" />
              <span>Setup &amp; Manage</span>
            </button>
          </>
        }
      />

      {/* Signature Move: Unified 4-Layer Containment Barrier Strip */}
      <div className="f-panel overflow-hidden">
        <div className="grid grid-cols-1 divide-y sm:grid-cols-2 sm:divide-y-0 lg:grid-cols-4 lg:divide-x" style={{ borderColor: 'var(--border)' }}>
          <BarrierCell
            icon={<Shield className="h-3.5 w-3.5" />}
            label="Kernel Sandbox"
            value={backendTitle}
            sub={backendSub}
            tone={dr ? 'ok' : 'neutral'}
            onClick={() => onNavigate('policy')}
          />
          <BarrierCell
            icon={<Globe className="h-3.5 w-3.5" />}
            label="Network & Wire"
            value={netMode}
            sub={`${netRulesCount} L7 rule${netRulesCount === 1 ? '' : 's'} · pre-DNS DLP`}
            tone="copper"
            onClick={() => onNavigate('policy')}
          />
          <BarrierCell
            icon={<Lock className="h-3.5 w-3.5" />}
            label="TLS Body Inspection"
            value={tlsActive ? 'CA ACTIVE' : 'HOSTNAME-ONLY'}
            sub={tlsActive ? 'Local Root CA inspecting bodies' : 'Initialize Root CA for body DLP'}
            tone={tlsActive ? 'ok' : 'warn'}
            onClick={() => onNavigate('setup')}
          />
          <BarrierCell
            icon={<Fingerprint className="h-3.5 w-3.5" />}
            label="Audit Chain (Ed25519)"
            value={edTitle}
            sub={edSub}
            tone={edTone}
            onClick={() => onNavigate('audit')}
          />
        </div>
      </div>

      {/* Main Telemetry Band: 60s Enforcement Activity + Inline Signal Ledger | Blocks by Category */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,1.65fr)_minmax(0,1fr)]">
        <div className="f-panel overflow-hidden">
          <div
            className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-3"
            style={{ borderColor: 'var(--border)' }}
          >
            <h2 className="m-0 text-[13px] font-semibold text-[var(--ink)]">
              Enforcement Activity
            </h2>
            <div className="flex flex-wrap items-center gap-3.5">
              {signalMetrics.map((m) => (
                <div key={m.label} className="flex items-baseline gap-1.5">
                  <span className="text-[11px] text-[var(--ink-muted)]">{m.label}</span>
                  <span
                    className="font-mono-tabular text-[13px] font-semibold"
                    style={{ color: m.color }}
                  >
                    {m.value}
                  </span>
                </div>
              ))}
            </div>
          </div>
          <div className="p-4">
            <TelemetryChart buckets={telemetry?.buckets_60s || []} />
          </div>
        </div>

        <div className="f-panel overflow-hidden">
          <div
            className="flex items-center justify-between gap-2 border-b px-4 py-3"
            style={{ borderColor: 'var(--border)' }}
          >
            <h2 className="m-0 text-[13px] font-semibold text-[var(--ink)]">
              Blocks by Category
            </h2>
            <span className="font-mono-tabular text-[11px] text-[var(--ink-muted)]">
              {categories.reduce((acc, [, v]) => acc + v, 0)} total
            </span>
          </div>
          <div className="space-y-2.5 p-4">
            {categories.map(([name, count]) => {
              const pct = count > 0 ? Math.max(5, Math.round((count / maxCat) * 100)) : 0;
              return (
                <div
                  key={name}
                  className="grid grid-cols-[74px_1fr_32px] items-center gap-3 text-[12px]"
                >
                  <span className="text-[var(--ink-secondary)]">{name}</span>
                  <div
                    className="h-1.5 overflow-hidden rounded-full"
                    style={{ backgroundColor: 'var(--bg)', border: '1px solid var(--border)' }}
                  >
                    <div
                      className="h-full rounded-full"
                      style={{
                        width: `${pct}%`,
                        backgroundColor: count > 0 ? 'var(--copper)' : 'transparent',
                        transition: 'width 220ms var(--ease-out)',
                      }}
                    />
                  </div>
                  <span
                    className="text-right font-mono-tabular text-[12px]"
                    style={{ color: count > 0 ? 'var(--ink)' : 'var(--ink-muted)' }}
                  >
                    {count}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Recent OCSF Events Feed */}
      <div className="f-panel overflow-hidden">
        <div
          className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-3"
          style={{ borderColor: 'var(--border)' }}
        >
          <div className="flex items-center gap-2">
            <h2 className="m-0 text-[13px] font-semibold text-[var(--ink)]">
              Recent OCSF Events
            </h2>
            <span className="font-mono-tabular text-[11px] text-[var(--ink-muted)]">
              class_uid 2004
            </span>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('audit')}
            className="f-btn f-btn-ghost f-btn-sm"
          >
            <span>All receipts</span>
            <ChevronRight className="h-3.5 w-3.5" />
          </button>
        </div>

        {recentEvents.length === 0 ? (
          <EmptyState
            icon={<Radio className="h-4 w-4" />}
            title="No OCSF events recorded yet"
            description={
              <>
                Run a caged agent via{' '}
                <code className="font-mono-tabular text-[var(--ink)]">
                  faraday run -- &lt;agent&gt;
                </code>
                , configure presets in Setup &amp; Manage, or execute the live 12-point suite in
                Red-Team Lab.
              </>
            }
            action={
              <button
                type="button"
                onClick={() => onNavigate('redteam')}
                className="f-btn f-btn-sm"
              >
                <Play className="h-3.5 w-3.5 text-[var(--copper)]" />
                <span>Open Red-Team Lab</span>
              </button>
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-[12px]">
              <thead>
                <tr className="border-b text-left" style={{ borderColor: 'var(--border)' }}>
                  <th className="px-4 py-2.5 text-[11px] font-medium text-[var(--ink-muted)]">
                    Time (UTC)
                  </th>
                  <th className="px-3 py-2.5 text-[11px] font-medium text-[var(--ink-muted)]">
                    Decision
                  </th>
                  <th className="px-3 py-2.5 text-[11px] font-medium text-[var(--ink-muted)]">
                    Event
                  </th>
                  <th className="px-3 py-2.5 text-[11px] font-medium text-[var(--ink-muted)]">
                    Tool
                  </th>
                  <th className="px-3 py-2.5 text-[11px] font-medium text-[var(--ink-muted)]">
                    Target
                  </th>
                  <th className="px-4 py-2.5 text-[11px] font-medium text-[var(--ink-muted)]">
                    Message
                  </th>
                </tr>
              </thead>
              <tbody>
                {recentEvents.map((ev, idx) => (
                  <tr
                    key={`${ev.time}-${idx}`}
                    onClick={() => onInspectEvent(ev)}
                    className="cursor-pointer border-b last:border-b-0 transition-colors hover:bg-[var(--surface-hover)]"
                    style={{ borderColor: 'var(--border-subtle)' }}
                  >
                    <td className="px-4 py-2.5 font-mono-tabular text-[11.5px] text-[var(--ink-muted)] whitespace-nowrap">
                      {(ev.time || '').slice(11, 19) || '—'}
                    </td>
                    <td className="px-3 py-2.5 whitespace-nowrap">
                      <StatusBadge tone={decisionTone(ev.status)}>
                        {ev.status || 'event'}
                      </StatusBadge>
                    </td>
                    <td className="px-3 py-2.5 font-mono-tabular text-[11.5px] text-[var(--ink)] whitespace-nowrap">
                      {ev.activity_name || '—'}
                    </td>
                    <td className="px-3 py-2.5 font-mono-tabular text-[11.5px] text-[var(--ink-secondary)] whitespace-nowrap">
                      {ev.faraday?.actor_tool || '—'}
                    </td>
                    <td className="max-w-[220px] truncate px-3 py-2.5 font-mono-tabular text-[11.5px] text-[var(--ink-secondary)]">
                      {ev.faraday?.target || '—'}
                    </td>
                    <td className="max-w-[360px] truncate px-4 py-2.5 text-[var(--ink-secondary)]">
                      {ev.message || '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

function BarrierCell({
  icon,
  label,
  value,
  sub,
  tone,
  onClick,
}: {
  icon: React.ReactNode;
  label: string;
  value: string;
  sub: string;
  tone: 'ok' | 'warn' | 'err' | 'copper' | 'neutral';
  onClick: () => void;
}) {
  const toneColor: Record<typeof tone, string> = {
    ok: 'var(--ok)',
    warn: 'var(--warn)',
    err: 'var(--err)',
    copper: 'var(--copper)',
    neutral: 'var(--ink-secondary)',
  };

  return (
    <button
      type="button"
      onClick={onClick}
      className="group flex flex-col justify-between p-4 text-left transition-colors hover:bg-[var(--surface-hover)] focus-visible:outline-2 focus-visible:outline-[var(--copper)]"
      style={{
        backgroundColor: 'transparent',
        borderColor: 'var(--border)',
        cursor: 'pointer',
      }}
    >
      <div className="flex items-center justify-between gap-2">
        <span className="flex items-center gap-1.5 text-[11.5px] font-medium text-[var(--ink-muted)]">
          <span style={{ color: toneColor[tone] }}>{icon}</span>
          {label}
        </span>
        <ChevronRight className="h-3.5 w-3.5 text-[var(--ink-muted)] opacity-0 transition-opacity group-hover:opacity-100" />
      </div>
      <div
        className="mt-2 font-mono-tabular text-[14px] font-semibold tracking-[-0.01em]"
        style={{ color: toneColor[tone] }}
      >
        {value}
      </div>
      <div className="mt-1 truncate text-[11.5px] text-[var(--ink-secondary)]">{sub}</div>
    </button>
  );
}
