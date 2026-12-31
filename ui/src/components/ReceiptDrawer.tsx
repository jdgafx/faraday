import { useEffect } from 'react';
import { X, ShieldCheck, Fingerprint, Clock, Terminal, Hash } from 'lucide-react';
import type { OcsfEvent, SignedReceipt } from '../types';
import { CopyButton, StatusBadge, decisionTone } from './Primitives';

export type InspectorItem =
  | { kind: 'receipt'; receipt: SignedReceipt }
  | { kind: 'event'; event: OcsfEvent };

interface ReceiptDrawerProps {
  item: InspectorItem | null;
  onClose: () => void;
  onVerifyAll?: () => void;
}

export function ReceiptDrawer({ item, onClose, onVerifyAll }: ReceiptDrawerProps) {
  const open = item !== null;

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  return (
    <>
      <div
        className="f-drawer-backdrop"
        data-open={open ? 'true' : 'false'}
        onClick={onClose}
        aria-hidden={!open}
      />
      <aside
        className="f-drawer-panel"
        data-open={open ? 'true' : 'false'}
        role="dialog"
        aria-modal={open}
        aria-label="Cryptographic Inspector"
        aria-hidden={!open}
      >
        {item && (
          <>
            <div
              className="flex items-center justify-between gap-3 border-b px-5 py-4"
              style={{ borderColor: 'var(--border)' }}
            >
              <div className="flex min-w-0 items-center gap-2.5">
                <div
                  className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border"
                  style={{
                    backgroundColor: 'var(--copper-soft)',
                    borderColor: 'var(--copper-border)',
                    color: 'var(--copper)',
                  }}
                >
                  <Fingerprint className="h-4 w-4" strokeWidth={1.7} />
                </div>
                <div className="min-w-0">
                  <div className="truncate text-[13.5px] font-semibold text-[var(--ink)]">
                    {item.kind === 'receipt' ? 'Ed25519 Signed Receipt' : 'OCSF Security Event'}
                  </div>
                  <div className="font-mono-tabular text-[11px] text-[var(--ink-muted)]">
                    {item.kind === 'receipt'
                      ? item.receipt.event_type
                      : item.event.activity_name || 'class_uid 2004'}
                  </div>
                </div>
              </div>
              <button
                type="button"
                onClick={onClose}
                className="f-btn f-btn-ghost f-btn-sm !px-1.5"
                aria-label="Close inspector"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto px-5 py-4">
              {item.kind === 'receipt' ? (
                <div className="space-y-4">
                  <div
                    className="flex items-center justify-between rounded-lg border px-3.5 py-2.5"
                    style={{
                      backgroundColor: 'var(--surface-elevated)',
                      borderColor: 'var(--border)',
                    }}
                  >
                    <div className="flex items-center gap-2">
                      <StatusBadge tone={decisionTone(item.receipt.decision)}>
                        {item.receipt.decision}
                      </StatusBadge>
                      <span className="font-mono-tabular text-[11.5px] text-[var(--ink-secondary)]">
                        {item.receipt.actor_tool}
                      </span>
                    </div>
                    <span className="flex items-center gap-1 font-mono-tabular text-[11px] text-[var(--ink-muted)]">
                      <Clock className="h-3 w-3" />
                      {item.receipt.timestamp}
                    </span>
                  </div>

                  <DetailField label="Target" value={item.receipt.target} mono />
                  <DetailField label="Enforcement Reason" value={item.receipt.reason} />
                  <DetailField label="Session ID" value={item.receipt.session_id} mono copyable />

                  <div
                    className="border-t pt-4 space-y-3"
                    style={{ borderColor: 'var(--border)' }}
                  >
                    <div className="flex items-center gap-1.5 text-[11.5px] font-semibold text-[var(--ink)]">
                      <Hash className="h-3.5 w-3.5 text-[var(--copper)]" />
                      <span>Cryptographic Proof</span>
                    </div>
                    <DetailField
                      label="SHA-256 Payload Digest"
                      value={item.receipt.sha256_payload}
                      mono
                      accent="copper"
                      copyable
                    />
                    <DetailField
                      label="Ed25519 Public Key"
                      value={item.receipt.pubkey_hex}
                      mono
                      copyable
                    />
                    <DetailField
                      label="Ed25519 Signature"
                      value={item.receipt.signature_hex}
                      mono
                      accent="ok"
                      copyable
                    />
                  </div>
                </div>
              ) : (
                <div className="space-y-4">
                  <div
                    className="flex items-center justify-between rounded-lg border px-3.5 py-2.5"
                    style={{
                      backgroundColor: 'var(--surface-elevated)',
                      borderColor: 'var(--border)',
                    }}
                  >
                    <StatusBadge tone={decisionTone(item.event.status)}>
                      {item.event.status || 'event'}
                    </StatusBadge>
                    <span className="font-mono-tabular text-[11px] text-[var(--ink-muted)]">
                      {item.event.time || '—'}
                    </span>
                  </div>
                  <DetailField
                    label="Activity"
                    value={item.event.activity_name || '—'}
                    mono
                  />
                  <DetailField
                    label="Actor Tool"
                    value={item.event.faraday?.actor_tool || '—'}
                    mono
                  />
                  <DetailField
                    label="Target"
                    value={item.event.faraday?.target || '—'}
                    mono
                    copyable
                  />
                  <DetailField label="Message" value={item.event.message || '—'} />
                  <div
                    className="border-t pt-4"
                    style={{ borderColor: 'var(--border)' }}
                  >
                    <div className="mb-2 flex items-center gap-1.5 text-[11.5px] font-semibold text-[var(--ink)]">
                      <Terminal className="h-3.5 w-3.5 text-[var(--copper)]" />
                      <span>OCSF Payload (class_uid 2004)</span>
                    </div>
                    <pre
                      className="m-0 overflow-auto rounded-lg border p-3 font-mono-tabular text-[11.5px] leading-relaxed text-[var(--ink-secondary)]"
                      style={{
                        backgroundColor: 'var(--code-bg)',
                        borderColor: 'var(--border)',
                        maxHeight: '240px',
                      }}
                    >
                      {JSON.stringify(item.event, null, 2)}
                    </pre>
                  </div>
                </div>
              )}
            </div>

            <div
              className="flex items-center justify-between gap-2 border-t px-5 py-3"
              style={{
                borderColor: 'var(--border)',
                backgroundColor: 'var(--rail)',
              }}
            >
              <span className="font-mono-tabular text-[11px] text-[var(--ink-muted)]">
                Press Esc to close
              </span>
              {item.kind === 'receipt' && onVerifyAll && (
                <button
                  type="button"
                  onClick={onVerifyAll}
                  className="f-btn f-btn-primary f-btn-sm"
                >
                  <ShieldCheck className="h-3.5 w-3.5" />
                  <span>Verify All Signatures</span>
                </button>
              )}
            </div>
          </>
        )}
      </aside>
    </>
  );
}

function DetailField({
  label,
  value,
  mono = false,
  accent,
  copyable = false,
}: {
  label: string;
  value: string;
  mono?: boolean;
  accent?: 'copper' | 'ok';
  copyable?: boolean;
}) {
  const color =
    accent === 'copper'
      ? 'var(--copper)'
      : accent === 'ok'
        ? 'var(--ok)'
        : 'var(--ink)';

  return (
    <div>
      <div className="mb-1 flex items-center justify-between">
        <span className="text-[11px] font-medium text-[var(--ink-muted)]">{label}</span>
        {copyable && value && <CopyButton text={value} size="icon" label={`Copy ${label}`} />}
      </div>
      <div
        className={`rounded-md border px-3 py-2 text-[12px] break-all ${
          mono ? 'font-mono-tabular' : ''
        }`}
        style={{
          backgroundColor: 'var(--code-bg)',
          borderColor: 'var(--border)',
          color,
        }}
      >
        {value || '—'}
      </div>
    </div>
  );
}
