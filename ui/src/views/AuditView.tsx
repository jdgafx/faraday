import { useMemo, useRef, useState } from 'react';
import {
  ShieldCheck,
  Search,
  FileKey2,
  CheckCircle2,
  AlertTriangle,
  Fingerprint,
} from 'lucide-react';
import { toast } from 'sonner';
import type { ReceiptVerification, SignedReceipt, TelemetrySnapshot } from '../types';
import { apiPost } from '../lib/api';
import { EmptyState, SectionHeader, StatusBadge, decisionTone } from '../components/Primitives';

interface AuditViewProps {
  telemetry: TelemetrySnapshot | null;
  selectedSignature: string | null;
  onSelectReceipt: (receipt: SignedReceipt) => void;
  onUnauthorized: () => void;
  searchInputRef: React.RefObject<HTMLInputElement | null>;
}

const DECISIONS = ['all', 'deny', 'terminate', 'redact', 'allow'] as const;

export function AuditView({
  telemetry,
  selectedSignature,
  onSelectReceipt,
  onUnauthorized,
  searchInputRef,
}: AuditViewProps) {
  const [query, setQuery] = useState('');
  const [decFilter, setDecFilter] = useState<(typeof DECISIONS)[number]>('all');
  const [verifying, setVerifying] = useState(false);
  const [verifyReport, setVerifyReport] = useState<ReceiptVerification | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const localRef = useRef<HTMLInputElement | null>(null);
  const inputRef = searchInputRef || localRef;

  const receipts = telemetry?.recent_receipts || [];

  const counts = useMemo(() => {
    const map: Record<string, number> = { all: receipts.length };
    for (const r of receipts) {
      map[r.decision] = (map[r.decision] || 0) + 1;
    }
    return map;
  }, [receipts]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return receipts.filter((r) => {
      if (decFilter !== 'all' && r.decision !== decFilter) return false;
      if (!q) return true;
      return `${r.event_type} ${r.actor_tool} ${r.target} ${r.reason} ${r.session_id}`
        .toLowerCase()
        .includes(q);
    });
  }, [receipts, query, decFilter]);

  const handleVerify = async () => {
    setVerifying(true);
    setVerifyError(null);
    try {
      const { res, data, unauthorized } = await apiPost<ReceiptVerification & { error?: string }>(
        '/api/verify-receipts',
        {},
        onUnauthorized
      );
      if (unauthorized) return;
      if (!res.ok || !data) {
        const msg = data?.error || `HTTP ${res.status}`;
        setVerifyError(msg);
        toast.error(`Verification failed: ${msg}`);
        return;
      }
      setVerifyReport(data);
      if (data.invalid_receipts === 0 && data.total_receipts > 0) {
        toast.success(`Verified ${data.valid_receipts}/${data.total_receipts} Ed25519 receipts`);
      } else if (data.total_receipts === 0) {
        toast.info('No signed receipts stored yet');
      } else {
        toast.error(`${data.invalid_receipts} invalid receipt signature(s) detected`);
      }
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="space-y-4">
      <SectionHeader
        title="Audit & Ed25519 Receipts"
        subtitle="Filter signed enforcement receipts and re-verify Ed25519 signatures offline. Click any row to open the cryptographic inspector."
        actions={
          <button
            type="button"
            onClick={handleVerify}
            disabled={verifying}
            className="f-btn f-btn-primary"
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            <span>{verifying ? 'Verifying…' : 'Verify Ed25519 Signatures'}</span>
          </button>
        }
      />

      {verifyError && (
        <div
          className="flex items-start gap-2.5 rounded-lg border px-3.5 py-2.5 text-[12.5px]"
          style={{
            backgroundColor: 'var(--err-soft)',
            borderColor: 'var(--err-border)',
            color: 'var(--err)',
          }}
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          <span>{verifyError}</span>
        </div>
      )}

      {verifyReport && (
        <div
          className="flex flex-wrap items-center gap-2.5 rounded-lg border px-3.5 py-2.5 text-[12.5px]"
          style={
            verifyReport.invalid_receipts > 0
              ? {
                  backgroundColor: 'var(--err-soft)',
                  borderColor: 'var(--err-border)',
                  color: 'var(--err)',
                }
              : verifyReport.total_receipts === 0
                ? {
                    backgroundColor: 'var(--warn-soft)',
                    borderColor: 'var(--warn-border)',
                    color: 'var(--warn)',
                  }
                : {
                    backgroundColor: 'var(--ok-soft)',
                    borderColor: 'var(--ok-border)',
                    color: 'var(--ok)',
                  }
          }
        >
          {verifyReport.invalid_receipts === 0 && verifyReport.total_receipts > 0 ? (
            <CheckCircle2 className="h-4 w-4 shrink-0" />
          ) : (
            <AlertTriangle className="h-4 w-4 shrink-0" />
          )}
          <span>
            Offline Ed25519 Verification:{' '}
            <strong className="font-mono-tabular">
              {verifyReport.valid_receipts}/{verifyReport.total_receipts} valid
            </strong>{' '}
            · {verifyReport.invalid_receipts} invalid
            {verifyReport.errors?.length ? ` — ${verifyReport.errors.join('; ')}` : ''}
          </span>
        </div>
      )}

      {/* Search + Segmented Decision Filters */}
      <div className="flex flex-wrap items-center gap-2.5">
        <div className="relative min-w-[220px] flex-1">
          <Search
            className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2"
            style={{ color: 'var(--ink-muted)' }}
          />
          <input
            ref={inputRef}
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search event, tool, target, reason, session…"
            className="f-input w-full !pl-8 !pr-10"
            aria-label="Filter Ed25519 receipts"
          />
          <span className="f-kbd pointer-events-none absolute right-2.5 top-1/2 -translate-y-1/2">
            /
          </span>
        </div>

        <div
          className="inline-flex flex-wrap items-center gap-1 rounded-lg border p-1"
          style={{ backgroundColor: 'var(--rail)', borderColor: 'var(--border)' }}
          role="tablist"
          aria-label="Filter by decision"
        >
          {DECISIONS.map((dec) => {
            const active = decFilter === dec;
            const count = counts[dec] || 0;
            return (
              <button
                key={dec}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => setDecFilter(dec)}
                className="flex items-center gap-1.5 rounded-md px-2.5 py-1 font-mono-tabular text-[11px] font-medium transition-colors"
                style={
                  active
                    ? {
                        backgroundColor: 'var(--surface)',
                        color: 'var(--ink)',
                        border: '1px solid var(--border-strong)',
                      }
                    : {
                        backgroundColor: 'transparent',
                        color: 'var(--ink-secondary)',
                        border: '1px solid transparent',
                      }
                }
              >
                <span>{dec === 'all' ? 'All' : dec}</span>
                <span className="text-[10px]" style={{ color: 'var(--ink-muted)' }}>
                  {count}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Receipt Table */}
      <div className="f-panel overflow-hidden">
        {filtered.length === 0 ? (
          <EmptyState
            icon={<FileKey2 className="h-4 w-4" />}
            title="No matching Ed25519 receipts"
            description="Adjust your search filter or run a caged session to generate cryptographically signed action receipts."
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
                    Reason
                  </th>
                  <th className="px-3 py-2.5 text-right text-[11px] font-medium text-[var(--ink-muted)]">
                    Proof
                  </th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((r, i) => {
                  const selected = selectedSignature === r.signature_hex;
                  return (
                    <tr
                      key={`${r.signature_hex}-${i}`}
                      onClick={() => onSelectReceipt(r)}
                      className="cursor-pointer border-b last:border-b-0 transition-colors"
                      style={{
                        borderColor: 'var(--border-subtle)',
                        backgroundColor: selected ? 'var(--copper-soft)' : undefined,
                      }}
                    >
                      <td className="px-4 py-2.5 font-mono-tabular text-[11.5px] text-[var(--ink-muted)] whitespace-nowrap">
                        {(r.timestamp || '').slice(11, 19) || '—'}
                      </td>
                      <td className="px-3 py-2.5 whitespace-nowrap">
                        <StatusBadge tone={decisionTone(r.decision)}>{r.decision}</StatusBadge>
                      </td>
                      <td className="px-3 py-2.5 font-mono-tabular text-[11.5px] text-[var(--ink)] whitespace-nowrap">
                        {r.event_type}
                      </td>
                      <td className="px-3 py-2.5 font-mono-tabular text-[11.5px] text-[var(--ink-secondary)] whitespace-nowrap">
                        {r.actor_tool}
                      </td>
                      <td className="max-w-[200px] truncate px-3 py-2.5 font-mono-tabular text-[11.5px] text-[var(--ink-secondary)]">
                        {r.target}
                      </td>
                      <td className="max-w-[300px] truncate px-4 py-2.5 text-[var(--ink-secondary)]">
                        {r.reason}
                      </td>
                      <td className="px-3 py-2.5 text-right whitespace-nowrap">
                        <span className="inline-flex items-center gap-1 font-mono-tabular text-[11px] text-[var(--copper)]">
                          <Fingerprint className="h-3.5 w-3.5" />
                          {(r.signature_hex || '').slice(0, 8)}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
