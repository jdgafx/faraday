import { useId, useMemo, useState } from 'react';

interface TelemetryChartProps {
  buckets: number[];
}

/**
 * Precision 60-second Enforcement Activity Chart (12 x 5-second buckets).
 * Combines subtle copper area gradient, crisp polyline, discrete pulse columns,
 * and interactive hover crosshair without chart-library bloat.
 */
export function TelemetryChart({ buckets }: TelemetryChartProps) {
  const gradId = useId();
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const safeBuckets = useMemo(() => {
    if (Array.isArray(buckets) && buckets.length === 12) return buckets;
    return new Array<number>(12).fill(0);
  }, [buckets]);

  const maxV = Math.max(1, ...safeBuckets);
  const sum60 = safeBuckets.reduce((a, b) => a + b, 0);

  const W = 640;
  const H = 176;
  const padL = 32;
  const padR = 14;
  const padT = 18;
  const padB = 26;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;
  const step = plotW / safeBuckets.length;

  const points = safeBuckets.map((val, i) => {
    const cx = padL + i * step + step / 2;
    const cy = padT + plotH - (val / maxV) * plotH;
    return { val, cx, cy, label: `-${(12 - i) * 5}s` };
  });

  const linePath = points
    .map((p, idx) => `${idx === 0 ? 'M' : 'L'} ${p.cx.toFixed(1)} ${p.cy.toFixed(1)}`)
    .join(' ');

  const areaPath =
    `${linePath} L ${points[points.length - 1].cx.toFixed(1)} ${(padT + plotH).toFixed(1)} ` +
    `L ${points[0].cx.toFixed(1)} ${(padT + plotH).toFixed(1)} Z`;

  const midTick = Math.ceil(maxV / 2);
  const yTicks: Array<{ ratio: number; label: number; baseline: boolean }> =
    maxV <= 1
      ? [
          { ratio: 0, label: maxV, baseline: false },
          { ratio: 1, label: 0, baseline: true },
        ]
      : [
          { ratio: 0, label: maxV, baseline: false },
          { ratio: 0.5, label: midTick, baseline: false },
          { ratio: 1, label: 0, baseline: true },
        ];
  const hovered = hoverIdx !== null ? points[hoverIdx] : null;

  return (
    <div className="relative select-none">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-x-3 gap-y-1 text-[11.5px]">
        <span className="font-mono-tabular text-[var(--ink-secondary)]">
          {hovered ? (
            <>
              Window <strong className="text-[var(--ink)]">{hovered.label}</strong> ·{' '}
              <strong className="text-[var(--copper)]">{hovered.val}</strong> event
              {hovered.val === 1 ? '' : 's'}
            </>
          ) : (
            <>
              <strong className="text-[var(--ink)]">{sum60}</strong> event{sum60 === 1 ? '' : 's'}{' '}
              in rolling 60s window
            </>
          )}
        </span>
        <span className="font-mono-tabular text-[11px] text-[var(--ink-muted)]">
          5s buckets · peak {Math.max(...safeBuckets)}
        </span>
      </div>

      <svg
        viewBox={`0 0 ${W} ${H}`}
        className="block w-full"
        style={{ maxHeight: '188px' }}
        role="img"
        aria-label="60-second enforcement activity chart"
        onMouseLeave={() => setHoverIdx(null)}
      >
        <defs>
          <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="var(--copper)" stopOpacity="0.24" />
            <stop offset="100%" stopColor="var(--copper)" stopOpacity="0.01" />
          </linearGradient>
        </defs>

        {/* Horizontal hairline grid */}
        {yTicks.map((tick, idx) => {
          const y = padT + plotH * tick.ratio;
          return (
            <g key={idx}>
              <line
                x1={padL}
                y1={y}
                x2={W - padR}
                y2={y}
                stroke="var(--border)"
                strokeDasharray={tick.baseline ? undefined : '2 4'}
              />
              <text
                x={padL - 8}
                y={y + 3.5}
                textAnchor="end"
                fill="var(--ink-muted)"
                fontSize="10"
                fontFamily="var(--font-mono)"
              >
                {tick.label}
              </text>
            </g>
          );
        })}

        {/* Area gradient & trend line when any activity exists */}
        {sum60 > 0 && (
          <>
            <path d={areaPath} fill={`url(#${gradId})`} />
            <path
              d={linePath}
              fill="none"
              stroke="var(--copper)"
              strokeWidth="1.6"
              strokeLinejoin="round"
              strokeLinecap="round"
            />
          </>
        )}

        {/* Discrete bucket pulse bars + hover targets */}
        {points.map((p, i) => {
          const barW = Math.min(20, Math.max(10, step * 0.42));
          const barH = p.val === 0 ? 2 : Math.max(5, (p.val / maxV) * plotH);
          const x = p.cx - barW / 2;
          const y = padT + plotH - barH;
          const isHover = hoverIdx === i;

          return (
            <g key={i} onMouseEnter={() => setHoverIdx(i)} style={{ cursor: 'crosshair' }}>
              {/* Full-column invisible hover hit target */}
              <rect
                x={padL + i * step}
                y={padT}
                width={step}
                height={plotH}
                fill={isHover ? 'var(--copper-soft)' : 'transparent'}
                opacity={isHover ? 0.45 : 1}
                rx="3"
              />
              <rect
                x={x}
                y={y}
                width={barW}
                height={barH}
                rx="2.5"
                fill={p.val > 0 ? 'var(--copper)' : 'var(--border-strong)'}
                fillOpacity={p.val > 0 ? (isHover ? 0.95 : 0.7) : 0.55}
              />
              {p.val > 0 && (
                <circle
                  cx={p.cx}
                  cy={p.cy}
                  r={isHover ? 3.5 : 2.3}
                  fill="var(--surface)"
                  stroke="var(--copper)"
                  strokeWidth="1.6"
                />
              )}
              {(i % 2 === 0 || i === 11) && (
                <text
                  x={p.cx}
                  y={H - 7}
                  textAnchor="middle"
                  fill={isHover ? 'var(--ink)' : 'var(--ink-muted)'}
                  fontSize="10"
                  fontFamily="var(--font-mono)"
                >
                  {p.label}
                </text>
              )}
            </g>
          );
        })}
      </svg>
    </div>
  );
}
