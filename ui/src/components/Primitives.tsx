import React, { useMemo, useState } from 'react';
import { clsx } from 'clsx';
import { Check, Copy, Shield, Lock, AlertTriangle } from 'lucide-react';
import { toast } from 'sonner';

export type BadgeTone = 'ok' | 'warn' | 'err' | 'copper' | 'neutral';

export function decisionTone(dec?: string): BadgeTone {
  const d = (dec || '').toLowerCase();
  if (['deny', 'block', 'terminate', 'fail', 'tampered', 'error'].includes(d)) return 'err';
  if (['redact', 'warn', 'warning', 'needs-isolated-login'].includes(d)) return 'warn';
  if (['allow', 'pass', 'valid', 'active', 'installed', 'overlay-ready', 'api-key-phantom-ready'].includes(d)) {
    return 'ok';
  }
  return 'neutral';
}

export function StatusBadge({
  children,
  tone = 'neutral',
  dot = false,
  pulse = false,
  className,
}: {
  children: React.ReactNode;
  tone?: BadgeTone;
  dot?: boolean;
  pulse?: boolean;
  className?: string;
}) {
  const styles: Record<BadgeTone, React.CSSProperties> = {
    ok: {
      color: 'var(--ok)',
      backgroundColor: 'var(--ok-soft)',
      borderColor: 'var(--ok-border)',
    },
    warn: {
      color: 'var(--warn)',
      backgroundColor: 'var(--warn-soft)',
      borderColor: 'var(--warn-border)',
    },
    err: {
      color: 'var(--err)',
      backgroundColor: 'var(--err-soft)',
      borderColor: 'var(--err-border)',
    },
    copper: {
      color: 'var(--copper)',
      backgroundColor: 'var(--copper-soft)',
      borderColor: 'var(--copper-border)',
    },
    neutral: {
      color: 'var(--ink-secondary)',
      backgroundColor: 'var(--surface-elevated)',
      borderColor: 'var(--border)',
    },
  };

  return (
    <span
      style={styles[tone]}
      className={clsx(
        'inline-flex items-center gap-1.5 rounded-[5px] border px-2 py-0.5 font-mono-tabular text-[10.5px] font-semibold uppercase tracking-[0.04em] whitespace-nowrap leading-tight',
        className
      )}
    >
      {dot && (
        <span
          className={clsx('inline-block h-1.5 w-1.5 rounded-full bg-current', pulse && 'f-live-dot')}
        />
      )}
      {children}
    </span>
  );
}

export function SectionHeader({
  title,
  subtitle,
  actions,
}: {
  title: string;
  subtitle: React.ReactNode;
  actions?: React.ReactNode;
}) {
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-3">
      <div className="min-w-0">
        <h1 className="m-0 text-[18px] font-semibold tracking-[-0.02em] text-[var(--ink)] leading-snug">
          {title}
        </h1>
        <p className="mt-1 mb-0 text-[12.5px] text-[var(--ink-secondary)] max-w-[72ch]">
          {subtitle}
        </p>
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export function EmptyState({
  icon,
  title,
  description,
  action,
}: {
  icon?: React.ReactNode;
  title: string;
  description: React.ReactNode;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center px-6 py-10 text-center">
      {icon && (
        <div
          className="mb-3 flex h-9 w-9 items-center justify-center rounded-lg border"
          style={{
            backgroundColor: 'var(--surface-elevated)',
            borderColor: 'var(--border)',
            color: 'var(--ink-muted)',
          }}
        >
          {icon}
        </div>
      )}
      <div className="text-[13px] font-medium text-[var(--ink)]">{title}</div>
      <div className="mt-1 max-w-[52ch] text-[12px] text-[var(--ink-secondary)]">{description}</div>
      {action && <div className="mt-3.5">{action}</div>}
    </div>
  );
}

export function CopyButton({
  text,
  label = 'Copy',
  size = 'sm',
}: {
  text: string;
  label?: string;
  size?: 'sm' | 'icon';
}) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      toast.success('Copied to clipboard');
      window.setTimeout(() => setCopied(false), 1400);
    } catch {
      toast.error('Clipboard unavailable in this browser context');
    }
  };

  if (size === 'icon') {
    return (
      <button
        type="button"
        onClick={handleCopy}
        className="f-btn f-btn-ghost f-btn-sm !px-1.5"
        aria-label={label}
        title={label}
      >
        {copied ? <Check className="h-3.5 w-3.5 text-[var(--ok)]" /> : <Copy className="h-3.5 w-3.5" />}
      </button>
    );
  }

  return (
    <button type="button" onClick={handleCopy} className="f-btn f-btn-sm">
      {copied ? <Check className="h-3.5 w-3.5 text-[var(--ok)]" /> : <Copy className="h-3.5 w-3.5" />}
      <span>{copied ? 'Copied' : label}</span>
    </button>
  );
}

/**
 * Pure-React syntax-tinted code block (zero dangerouslySetInnerHTML).
 * Highlights JSON keys/strings/booleans, YAML keys/comments, and shell comments cleanly.
 */
function renderHighlightedLine(line: string, lang: 'json' | 'yaml' | 'code'): React.ReactNode {
  if (lang === 'yaml') {
    const trimmed = line.trimStart();
    if (trimmed.startsWith('#')) {
      return <span style={{ color: 'var(--ink-muted)' }}>{line}</span>;
    }
    const m = /^(\s*[-]?\s*)([A-Za-z0-9_.-]+)(:)(.*)$/.exec(line);
    if (m) {
      return (
        <>
          <span>{m[1]}</span>
          <span style={{ color: 'var(--copper)' }}>{m[2]}</span>
          <span style={{ color: 'var(--ink-muted)' }}>{m[3]}</span>
          <span style={{ color: 'var(--ink)' }}>{m[4]}</span>
        </>
      );
    }
    return <span style={{ color: 'var(--ink)' }}>{line}</span>;
  }

  if (lang === 'json') {
    const m = /^(\s*)("[^"]+")(:)(.*)$/.exec(line);
    if (m) {
      const val = m[4];
      const valTrim = val.trim().replace(/,$/, '');
      let valColor = 'var(--ink)';
      if (valTrim === 'true') valColor = 'var(--ok)';
      else if (valTrim === 'false') valColor = 'var(--err)';
      else if (valTrim === 'null') valColor = 'var(--ink-muted)';
      else if (/^-?\d+(\.\d+)?$/.test(valTrim)) valColor = 'var(--warn)';
      return (
        <>
          <span>{m[1]}</span>
          <span style={{ color: 'var(--copper)' }}>{m[2]}</span>
          <span style={{ color: 'var(--ink-muted)' }}>{m[3]}</span>
          <span style={{ color: valColor }}>{val}</span>
        </>
      );
    }
    return <span style={{ color: 'var(--ink-secondary)' }}>{line}</span>;
  }

  const trimmed = line.trimStart();
  if (trimmed.startsWith('#') || trimmed.startsWith('//')) {
    return <span style={{ color: 'var(--ink-muted)' }}>{line}</span>;
  }
  return <span style={{ color: 'var(--ink)' }}>{line}</span>;
}

export function CodeBlock({
  code,
  filename,
  maxHeight = '460px',
  showCopy = false,
}: {
  code: string;
  filename?: string;
  maxHeight?: string;
  showCopy?: boolean;
}) {
  const lang = useMemo<'json' | 'yaml' | 'code'>(() => {
    const lower = (filename || '').toLowerCase();
    if (lower.endsWith('.json')) return 'json';
    if (lower.endsWith('.yaml') || lower.endsWith('.yml')) return 'yaml';
    const trimmed = code.trimStart();
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) return 'json';
    return 'code';
  }, [code, filename]);

  const lines = useMemo(() => code.split('\n'), [code]);

  return (
    <div
      className="relative overflow-hidden rounded-lg border"
      style={{
        backgroundColor: 'var(--code-bg)',
        borderColor: 'var(--border)',
      }}
    >
      {showCopy && (
        <div className="absolute right-2.5 top-2 z-10">
          <CopyButton text={code} size="sm" />
        </div>
      )}
      <div className="overflow-auto py-3 font-mono-tabular text-[12px] leading-[1.55]" style={{ maxHeight }}>
        <table className="w-full border-collapse">
          <tbody>
            {lines.map((line, idx) => (
              <tr key={idx}>
                <td
                  className="select-none pr-3 pl-3.5 text-right align-top text-[11px]"
                  style={{ color: 'var(--ink-muted)', width: '1%', opacity: 0.65 }}
                >
                  {idx + 1}
                </td>
                <td className="pr-4 align-top whitespace-pre-wrap break-words">
                  {line === '' ? '\u00A0' : renderHighlightedLine(line, lang)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function AuthGate({
  error,
  onSubmit,
}: {
  error: string | null;
  onSubmit: (token: string) => void;
}) {
  const [val, setVal] = useState('');

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    onSubmit(val);
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-5"
      style={{ backgroundColor: 'var(--bg)' }}
      role="dialog"
      aria-modal="true"
      aria-labelledby="auth-gate-title"
    >
      <div
        className="w-full max-w-[460px] rounded-xl border p-6"
        style={{
          backgroundColor: 'var(--surface)',
          borderColor: 'var(--border-strong)',
          boxShadow: 'var(--shadow-float)',
        }}
      >
        <div className="mb-4 flex items-center gap-2.5">
          <div
            className="flex h-8 w-8 items-center justify-center rounded-lg border"
            style={{
              backgroundColor: 'var(--copper-soft)',
              borderColor: 'var(--copper-border)',
              color: 'var(--copper)',
            }}
          >
            <Shield className="h-4 w-4" strokeWidth={1.75} />
          </div>
          <span className="text-[14px] font-semibold tracking-[-0.01em] text-[var(--ink)]">
            Faraday Console
          </span>
          <StatusBadge tone="warn" className="ml-auto">
            HTTP 401
          </StatusBadge>
        </div>

        <h1
          id="auth-gate-title"
          className="m-0 text-[16px] font-semibold tracking-[-0.015em] text-[var(--ink)]"
        >
          Session Token Required
        </h1>
        <p className="mt-2 mb-4 text-[12.5px] leading-relaxed text-[var(--ink-secondary)]">
          This loopback console is protected by a per-session 256-bit CSPRNG token. Open the
          tokenized URL printed by{' '}
          <code className="font-mono-tabular text-[var(--ink)]">faraday ui</code> or paste your
          64-character hex token below:
        </p>

        <form onSubmit={handleSubmit} className="flex flex-wrap gap-2">
          <div className="relative min-w-[200px] flex-1">
            <Lock
              className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2"
              style={{ color: 'var(--ink-muted)' }}
            />
            <input
              type="password"
              value={val}
              onChange={(e) => setVal(e.target.value)}
              placeholder="Paste 64-hex session token"
              autoComplete="off"
              autoFocus
              className="f-input w-full !pl-8"
              aria-label="Faraday session token"
            />
          </div>
          <button type="submit" className="f-btn f-btn-primary">
            Authenticate
          </button>
        </form>

        {error && (
          <div
            className="mt-3 flex items-start gap-2 rounded-lg border px-3 py-2 text-[12px]"
            style={{
              backgroundColor: 'var(--err-soft)',
              borderColor: 'var(--err-border)',
              color: 'var(--err)',
            }}
          >
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            <span>{error}</span>
          </div>
        )}
      </div>
    </div>
  );
}
