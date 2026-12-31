import { useMemo, useState } from 'react';
import { Download, FileCode2, AlertTriangle, Search, Boxes } from 'lucide-react';
import { toast } from 'sonner';
import type { MdmResponse } from '../types';
import { CodeBlock, CopyButton, EmptyState, SectionHeader, StatusBadge } from '../components/Primitives';

interface MdmViewProps {
  mdm: MdmResponse | null;
  loading: boolean;
}

export function MdmView({ mdm, loading }: MdmViewProps) {
  const [harnessIdx, setHarnessIdx] = useState(0);
  const [fileIdx, setFileIdx] = useState(0);
  const [filter, setFilter] = useState('');

  const harnesses = mdm?.harnesses || [];
  const filteredHarnesses = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return harnesses.map((h, i) => ({ h, origIdx: i }));
    return harnesses
      .map((h, i) => ({ h, origIdx: i }))
      .filter(
        ({ h }) =>
          h.name.toLowerCase().includes(q) ||
          h.files.some((f) => f.name.toLowerCase().includes(q) || f.path.toLowerCase().includes(q))
      );
  }, [harnesses, filter]);

  const activeHarness = harnesses[harnessIdx] || harnesses[0];
  const activeFile = activeHarness?.files[fileIdx] || activeHarness?.files[0];

  const handleDownload = () => {
    if (!activeFile) return;
    const blob = new Blob([activeFile.content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = activeFile.name;
    a.click();
    URL.revokeObjectURL(url);
    toast.success(`Downloaded ${activeFile.name}`);
  };

  return (
    <div className="space-y-4">
      <SectionHeader
        title="9-Harness MDM Fleet"
        subtitle="In-memory fail-closed enterprise policy bundles across all 9 coding agents and Agent Plugins 1.1.0."
        actions={
          mdm ? (
            <StatusBadge tone="copper">
              {mdm.total_files} files · {mdm.harnesses.length} harnesses
            </StatusBadge>
          ) : null
        }
      />

      {loading && !mdm ? (
        <div className="f-panel p-8">
          <div className="space-y-3 animate-pulse">
            <div className="h-4 w-48 rounded bg-[var(--surface-hover)]" />
            <div className="h-64 w-full rounded bg-[var(--surface-hover)]" />
          </div>
        </div>
      ) : !mdm || harnesses.length === 0 ? (
        <div className="f-panel">
          <EmptyState
            icon={<Boxes className="h-4 w-4" />}
            title="No MDM bundle loaded"
            description="Faraday generates policy bundles on demand from your active faraday.yaml."
          />
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-[260px_minmax(0,1fr)]">
          {/* Left Harness Rail */}
          <div className="f-panel flex flex-col overflow-hidden self-start">
            <div
              className="border-b p-2.5"
              style={{ borderColor: 'var(--border)' }}
            >
              <div className="relative">
                <Search
                  className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2"
                  style={{ color: 'var(--ink-muted)' }}
                />
                <input
                  type="search"
                  value={filter}
                  onChange={(e) => setFilter(e.target.value)}
                  placeholder="Filter harnesses or files…"
                  className="f-input w-full !py-1.5 !pl-8 !text-[11.5px]"
                  aria-label="Filter MDM harnesses"
                />
              </div>
            </div>

            <div className="divide-y" style={{ borderColor: 'var(--border-subtle)' }}>
              {filteredHarnesses.map(({ h, origIdx }) => {
                const active = origIdx === harnessIdx;
                return (
                  <button
                    key={h.name}
                    type="button"
                    onClick={() => {
                      setHarnessIdx(origIdx);
                      setFileIdx(0);
                    }}
                    className="flex w-full items-center justify-between gap-2 px-3.5 py-2.5 text-left font-mono-tabular text-[12px] transition-colors"
                    style={{
                      backgroundColor: active ? 'var(--copper-soft)' : 'transparent',
                      color: active ? 'var(--ink)' : 'var(--ink-secondary)',
                      borderColor: 'var(--border-subtle)',
                      cursor: 'pointer',
                    }}
                  >
                    <span className="truncate font-medium">{h.name}</span>
                    <span
                      className="rounded px-1.5 py-0.5 text-[10.5px]"
                      style={{
                        backgroundColor: active ? 'var(--surface)' : 'var(--surface-elevated)',
                        color: active ? 'var(--copper)' : 'var(--ink-muted)',
                        border: '1px solid var(--border)',
                      }}
                    >
                      {h.files.length}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Right File Inspector */}
          <div className="f-panel overflow-hidden">
            <div
              className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-3"
              style={{ borderColor: 'var(--border)' }}
            >
              <div className="flex min-w-0 items-center gap-2">
                <FileCode2 className="h-4 w-4 shrink-0 text-[var(--copper)]" />
                <span className="truncate font-mono-tabular text-[12.5px] font-semibold text-[var(--ink)]">
                  {activeFile?.path || 'Select a file'}
                </span>
              </div>
              {activeFile && (
                <div className="flex items-center gap-2">
                  <CopyButton text={activeFile.content} label="Copy" />
                  <button type="button" onClick={handleDownload} className="f-btn f-btn-sm">
                    <Download className="h-3.5 w-3.5" />
                    <span>Download</span>
                  </button>
                </div>
              )}
            </div>

            {activeHarness && (
              <div
                className="flex flex-wrap gap-1.5 border-b px-4 py-2.5"
                style={{ borderColor: 'var(--border)', backgroundColor: 'var(--rail)' }}
              >
                {activeHarness.files.map((f, idx) => {
                  const active = idx === fileIdx;
                  return (
                    <button
                      key={f.path}
                      type="button"
                      onClick={() => setFileIdx(idx)}
                      className="rounded-md border px-2.5 py-1 font-mono-tabular text-[11.5px] transition-colors"
                      style={
                        active
                          ? {
                              backgroundColor: 'var(--surface)',
                              borderColor: 'var(--copper-border)',
                              color: 'var(--copper)',
                            }
                          : {
                              backgroundColor: 'transparent',
                              borderColor: 'var(--border)',
                              color: 'var(--ink-secondary)',
                            }
                      }
                    >
                      {f.name}
                    </button>
                  );
                })}
              </div>
            )}

            <div className="p-3.5">
              {activeFile ? (
                <CodeBlock
                  code={activeFile.content}
                  filename={activeFile.name}
                  maxHeight="520px"
                />
              ) : (
                <EmptyState
                  title="No file selected"
                  description="Choose a harness and policy artifact on the left to inspect it."
                />
              )}
            </div>
          </div>
        </div>
      )}

      {mdm && mdm.warnings && mdm.warnings.length > 0 && (
        <div
          className="rounded-lg border px-4 py-3 text-[12px]"
          style={{
            backgroundColor: 'var(--warn-soft)',
            borderColor: 'var(--warn-border)',
            color: 'var(--warn)',
          }}
        >
          <div className="flex items-center gap-2 font-semibold">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>Vendor Admin Warnings</span>
          </div>
          <ul className="mt-1.5 mb-0 list-disc space-y-1 pl-5">
            {mdm.warnings.map((w, i) => (
              <li key={i}>{w}</li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
