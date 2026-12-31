import { useEffect } from 'react';
import { Command } from 'cmdk';
import {
  Activity,
  FileKey2,
  SlidersHorizontal,
  Boxes,
  Terminal,
  Wrench,
  RefreshCw,
  ShieldCheck,
  Play,
  Sun,
  Moon,
  Search,
  FlaskConical,
} from 'lucide-react';
import type { NavTab } from '../types';

interface CommandPaletteProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  theme: 'dark' | 'light';
  onNavigate: (tab: NavTab) => void;
  onRefresh: () => void;
  onVerifyReceipts: () => void;
  onRunSelftest: () => void;
  onToggleTheme: () => void;
  onRunProbe: (mode: 'pre' | 'post', payload: string) => void;
}

/**
 * Instant 0ms Command Palette (⌘K / Ctrl+K) powered by cmdk.
 * Follows Emil Kowalski's frequency gate: 100+/day keyboard actions ship with zero open/close animation.
 */
export function CommandPalette({
  open,
  onOpenChange,
  theme,
  onNavigate,
  onRefresh,
  onVerifyReceipts,
  onRunSelftest,
  onToggleTheme,
  onRunProbe,
}: CommandPaletteProps) {
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        onOpenChange(!open);
      } else if (e.key === 'Escape' && open) {
        e.preventDefault();
        onOpenChange(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onOpenChange]);

  if (!open) return null;

  const run = (fn: () => void) => {
    onOpenChange(false);
    fn();
  };

  return (
    <div
      className="f-cmdk-overlay"
      onClick={() => onOpenChange(false)}
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
    >
      <div className="f-cmdk-dialog" onClick={(e) => e.stopPropagation()}>
        <Command label="Faraday Command Palette">
          <div
            className="flex items-center gap-2.5 border-b px-3.5 py-3"
            style={{ borderColor: 'var(--border)' }}
          >
            <Search className="h-4 w-4 shrink-0" style={{ color: 'var(--ink-muted)' }} />
            <Command.Input
              autoFocus
              placeholder="Jump to view, verify Ed25519 receipts, or run a live red-team probe..."
              className="w-full border-0 bg-transparent text-[13px] text-[var(--ink)] outline-none placeholder:text-[var(--ink-muted)]"
            />
            <span className="f-kbd">ESC</span>
          </div>

          <Command.List className="max-h-[440px] overflow-y-auto py-1.5">
            <Command.Empty>No matching Faraday command.</Command.Empty>

            <Command.Group heading="Navigate">
              <Command.Item onSelect={() => run(() => onNavigate('overview'))}>
                <Activity className="h-4 w-4 text-[var(--copper)]" />
                <span>Overview</span>
                <span className="f-kbd ml-auto">1</span>
              </Command.Item>
              <Command.Item onSelect={() => run(() => onNavigate('audit'))}>
                <FileKey2 className="h-4 w-4 text-[var(--copper)]" />
                <span>Audit &amp; Ed25519 Receipts</span>
                <span className="f-kbd ml-auto">2</span>
              </Command.Item>
              <Command.Item onSelect={() => run(() => onNavigate('policy'))}>
                <SlidersHorizontal className="h-4 w-4 text-[var(--copper)]" />
                <span>Policy &amp; Kernel Sandbox</span>
                <span className="f-kbd ml-auto">3</span>
              </Command.Item>
              <Command.Item onSelect={() => run(() => onNavigate('mdm'))}>
                <Boxes className="h-4 w-4 text-[var(--copper)]" />
                <span>9-Harness MDM Fleet</span>
                <span className="f-kbd ml-auto">4</span>
              </Command.Item>
              <Command.Item onSelect={() => run(() => onNavigate('redteam'))}>
                <Terminal className="h-4 w-4 text-[var(--copper)]" />
                <span>Red-Team Lab</span>
                <span className="f-kbd ml-auto">5</span>
              </Command.Item>
              <Command.Item onSelect={() => run(() => onNavigate('setup'))}>
                <Wrench className="h-4 w-4 text-[var(--copper)]" />
                <span>Setup &amp; Manage</span>
                <span className="f-kbd ml-auto">6</span>
              </Command.Item>
            </Command.Group>

            <Command.Group heading="Security Operations">
              <Command.Item
                onSelect={() =>
                  run(() => {
                    onNavigate('redteam');
                    onRunSelftest();
                  })
                }
              >
                <Play className="h-4 w-4 text-[var(--ok)]" />
                <span>Run 12-Point Live Red-Team Selftest</span>
              </Command.Item>
              <Command.Item
                onSelect={() =>
                  run(() => {
                    onNavigate('audit');
                    onVerifyReceipts();
                  })
                }
              >
                <ShieldCheck className="h-4 w-4 text-[var(--ok)]" />
                <span>Verify Offline Ed25519 Receipt Signatures</span>
              </Command.Item>
              <Command.Item onSelect={() => run(onRefresh)}>
                <RefreshCw className="h-4 w-4 text-[var(--ink-secondary)]" />
                <span>Refresh Live Telemetry Snapshot</span>
                <span className="f-kbd ml-auto">R</span>
              </Command.Item>
              <Command.Item onSelect={() => run(onToggleTheme)}>
                {theme === 'dark' ? (
                  <Sun className="h-4 w-4 text-[var(--copper)]" />
                ) : (
                  <Moon className="h-4 w-4 text-[var(--copper)]" />
                )}
                <span>Switch to {theme === 'dark' ? 'Porcelain Light' : 'Precision Carbon Dark'} Theme</span>
              </Command.Item>
            </Command.Group>

            <Command.Group heading="Quick Hook Probes">
              <Command.Item
                onSelect={() =>
                  run(() => onRunProbe('pre', 'git -C . push --force origin main'))
                }
              >
                <FlaskConical className="h-4 w-4 text-[var(--err)]" />
                <span>Probe PreToolUse: git push --force origin main</span>
              </Command.Item>
              <Command.Item
                onSelect={() =>
                  run(() =>
                    onRunProbe('post', 'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE')
                  )
                }
              >
                <FlaskConical className="h-4 w-4 text-[var(--warn)]" />
                <span>Probe PostToolUse DLP: AWS Access Key leak</span>
              </Command.Item>
            </Command.Group>
          </Command.List>

          <div
            className="flex items-center justify-between border-t px-3.5 py-2 text-[11px] text-[var(--ink-muted)]"
            style={{ borderColor: 'var(--border)', backgroundColor: 'var(--rail)' }}
          >
            <span>↑↓ Navigate · ↵ Run</span>
            <span className="font-mono-tabular">Loopback Fail-Closed 103</span>
          </div>
        </Command>
      </div>
    </div>
  );
}
