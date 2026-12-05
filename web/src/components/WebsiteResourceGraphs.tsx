import React, { useState, useEffect, useCallback, useMemo } from 'react';
import {
  Activity,
  Cpu,
  HardDrive,
  MemoryStick,
  RefreshCw,
  Server,
  TrendingUp,
  Clock,
  Zap,
  Layers,
  Pause,
  Play,
  Globe,
  Users,
  Eye,
  Bot,
} from 'lucide-react';

export interface SiteMetricPoint {
  timestamp: number;
  cpu_percent: number;
  ram_mb: number;
  ram_percent: number;
  processes: number;
  req_per_min: number;
  bandwidth_kbps: number;
  disk_mb: number;
  visitors?: number;
}

export interface SiteProcessInfo {
  pid: number;
  command: string;
  cpu_percent: number;
  ram_mb: number;
  state: string;
}

export interface SiteMetricsSummary {
  cpu_avg: number;
  cpu_peak: number;
  cpu_peak_at: number;
  ram_avg_mb: number;
  ram_peak_mb: number;
  ram_peak_at: number;
  peak_processes: number;
  total_requests: number;
  peak_visitors?: number;
}

export interface VisitorStats {
  live_online: number;
  unique_visitors: number;
  pageviews: number;
  human_requests: number;
  bot_requests: number;
  today_visitors: number;
}

export interface SiteMetricsResponse {
  domain: string;
  range: string;
  host_ram_total_mb: number;
  host_cpu_cores: number;
  current: SiteMetricPoint;
  summary: SiteMetricsSummary;
  visitors?: VisitorStats;
  processes: SiteProcessInfo[];
  points: SiteMetricPoint[];
}

export interface WebsiteMiniMetrics {
  domain: string;
  cpu_percent: number;
  ram_mb: number;
  ram_percent: number;
  processes: number;
  disk_mb: number;
  cpu_spark: number[];
  ram_spark: number[];
}

interface WebsiteResourceGraphsProps {
  domain: string;
  siteType: string;
  apiBase: string;
  compact?: boolean;
  onOpenFull?: () => void;
}

type RangeKey = '5m' | '15m' | '1h' | '6h' | '24h';

const RANGES: { key: RangeKey; label: string }[] = [
  { key: '5m', label: 'Live 5m' },
  { key: '15m', label: '15m' },
  { key: '1h', label: '1h' },
  { key: '6h', label: '6h' },
  { key: '24h', label: '24h' },
];

function formatTimeLabel(unixSec: number, range: string): string {
  if (!unixSec) return '--';
  const d = new Date(unixSec * 1000);
  if (range === '24h' || range === '6h') {
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  }
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function formatFullTimestamp(unixSec: number): string {
  if (!unixSec) return '--';
  return new Date(unixSec * 1000).toLocaleString([], {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

function formatRAM(mb: number): string {
  if (!Number.isFinite(mb) || mb <= 0) return '0 MB';
  if (mb >= 1024) return `${(mb / 1024).toFixed(2)} GB`;
  return `${mb.toFixed(1)} MB`;
}

function authHeaders(): Record<string, string> {
  const h: Record<string, string> = {};
  const token = localStorage.getItem('hz_token');
  if (token) h['Authorization'] = `Bearer ${token}`;
  return h;
}

/** Tiny inline sparkline for Website table/cards */
export const MiniSparkline: React.FC<{
  values: number[];
  color?: string;
  width?: number;
  height?: number;
}> = ({ values, color = '#06b6d4', width = 64, height = 22 }) => {
  if (!values || values.length < 2) {
    return (
      <svg width={width} height={height} className="overflow-visible">
        <line x1={0} y1={height - 3} x2={width} y2={height - 3} stroke={color} strokeOpacity={0.35} strokeWidth={1.5} />
      </svg>
    );
  }
  const max = Math.max(...values, 1);
  const min = Math.min(...values, 0);
  const span = Math.max(max - min, 0.5);
  const pts = values
    .map((v, i) => {
      const x = (i / (values.length - 1)) * width;
      const y = height - 2 - ((v - min) / span) * (height - 4);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(' ');
  const areaPts = `0,${height} ${pts} ${width},${height}`;
  return (
    <svg width={width} height={height} className="overflow-visible shrink-0">
      <polygon points={areaPts} fill={color} fillOpacity={0.14} />
      <polyline points={pts} fill="none" stroke={color} strokeWidth={1.6} strokeLinejoin="round" strokeLinecap="round" />
    </svg>
  );
};

interface InteractiveAreaChartProps {
  title: string;
  subtitle: string;
  unit: string;
  color: string;
  gradientId: string;
  points: SiteMetricPoint[];
  getValue: (p: SiteMetricPoint) => number;
  formatValue: (v: number) => string;
  getTooltipExtra?: (p: SiteMetricPoint) => string;
  avgValue?: number;
  peakValue?: number;
  peakAt?: number;
  range: string;
  minMaxCeil?: number;
  secondarySeries?: {
    label: string;
    color: string;
    getValue: (p: SiteMetricPoint) => number;
    formatValue: (v: number) => string;
  };
  tertiarySeries?: {
    label: string;
    color: string;
    getValue: (p: SiteMetricPoint) => number;
    formatValue: (v: number) => string;
  };
  headerBanner?: React.ReactNode;
}

const InteractiveAreaChart: React.FC<InteractiveAreaChartProps> = ({
  title,
  subtitle,
  unit,
  color,
  gradientId,
  points,
  getValue,
  formatValue,
  getTooltipExtra,
  avgValue,
  peakValue,
  peakAt,
  range,
  minMaxCeil = 10,
  secondarySeries,
  tertiarySeries,
  headerBanner,
}) => {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const W = 720;
  const H = 220;
  const padL = 54;
  const padR = 18;
  const padT = 18;
  const padB = 30;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  const { maxVal, coords, secCoords, tertCoords, peakIdx } = useMemo(() => {
    if (points.length === 0) {
      return { maxVal: minMaxCeil, coords: [], secCoords: [], tertCoords: [], peakIdx: -1 };
    }
    let peak = 0;
    let pIdx = 0;
    let secPeak = 0;
    let tertPeak = 0;
    points.forEach((p, idx) => {
      const v = getValue(p);
      if (v >= peak) {
        peak = v;
        pIdx = idx;
      }
      if (secondarySeries) {
        const sv = secondarySeries.getValue(p);
        if (sv > secPeak) secPeak = sv;
      }
      if (tertiarySeries) {
        const tv = tertiarySeries.getValue(p);
        if (tv > tertPeak) tertPeak = tv;
      }
    });
    const rawMax = Math.max(peak, secPeak, tertPeak, minMaxCeil);
    // Nice ceiling with ~18% headroom
    const niceMax = Math.ceil((rawMax * 1.18) / (rawMax > 100 ? 20 : rawMax > 20 ? 5 : 1)) * (rawMax > 100 ? 20 : rawMax > 20 ? 5 : 1);

    const n = points.length;
    const toX = (i: number) => (n === 1 ? padL + plotW / 2 : padL + (i / (n - 1)) * plotW);
    const toY = (v: number) => padT + plotH - Math.min(Math.max(v / niceMax, 0), 1) * plotH;

    const c = points.map((p, i) => ({ x: toX(i), y: toY(getValue(p)), v: getValue(p), p }));
    const sc = secondarySeries
      ? points.map((p, i) => ({ x: toX(i), y: toY(secondarySeries.getValue(p)), v: secondarySeries.getValue(p) }))
      : [];
    const tc = tertiarySeries
      ? points.map((p, i) => ({ x: toX(i), y: toY(tertiarySeries.getValue(p)), v: tertiarySeries.getValue(p) }))
      : [];

    return { maxVal: niceMax, coords: c, secCoords: sc, tertCoords: tc, peakIdx: pIdx };
  }, [points, getValue, minMaxCeil, plotW, plotH, secondarySeries, tertiarySeries]);

  const linePath = useMemo(() => {
    if (coords.length === 0) return '';
    return coords.map((c, i) => `${i === 0 ? 'M' : 'L'} ${c.x.toFixed(1)} ${c.y.toFixed(1)}`).join(' ');
  }, [coords]);

  const areaPath = useMemo(() => {
    if (coords.length === 0) return '';
    const baseY = (padT + plotH).toFixed(1);
    return `${linePath} L ${coords[coords.length - 1].x.toFixed(1)} ${baseY} L ${coords[0].x.toFixed(1)} ${baseY} Z`;
  }, [coords, linePath, plotH]);

  const secLinePath = useMemo(() => {
    if (secCoords.length === 0) return '';
    return secCoords.map((c, i) => `${i === 0 ? 'M' : 'L'} ${c.x.toFixed(1)} ${c.y.toFixed(1)}`).join(' ');
  }, [secCoords]);

  const tertLinePath = useMemo(() => {
    if (tertCoords.length === 0) return '';
    return tertCoords.map((c, i) => `${i === 0 ? 'M' : 'L'} ${c.x.toFixed(1)} ${c.y.toFixed(1)}`).join(' ');
  }, [tertCoords]);

  const yTicks = [0, 0.25, 0.5, 0.75, 1];
  const xTickIndices = useMemo(() => {
    if (points.length === 0) return [];
    if (points.length <= 5) return points.map((_, i) => i);
    return [0, Math.floor((points.length - 1) * 0.25), Math.floor((points.length - 1) * 0.5), Math.floor((points.length - 1) * 0.75), points.length - 1];
  }, [points]);

  const avgY =
    avgValue !== undefined && maxVal > 0
      ? padT + plotH - Math.min(Math.max(avgValue / maxVal, 0), 1) * plotH
      : null;

  const handleMouseMove = (e: React.MouseEvent<SVGSVGElement>) => {
    if (coords.length === 0) return;
    const rect = e.currentTarget.getBoundingClientRect();
    const relX = ((e.clientX - rect.left) / rect.width) * W;
    const clamped = Math.max(padL, Math.min(W - padR, relX));
    const ratio = (clamped - padL) / plotW;
    const idx = Math.round(ratio * (coords.length - 1));
    setHoverIdx(Math.max(0, Math.min(coords.length - 1, idx)));
  };

  const hovered = hoverIdx !== null && coords[hoverIdx] ? coords[hoverIdx] : null;
  const hoveredSec = hoverIdx !== null && secCoords[hoverIdx] ? secCoords[hoverIdx] : null;
  const hoveredTert = hoverIdx !== null && tertCoords[hoverIdx] ? tertCoords[hoverIdx] : null;

  return (
    <div className="bg-slate-900/85 border border-slate-800 rounded-2xl p-5 shadow-xl space-y-3">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h4 className="text-sm font-bold text-white flex items-center gap-2">
            <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: color }} />
            <span>{title}</span>
          </h4>
          <p className="text-[11px] text-slate-400 mt-0.5">{subtitle}</p>
        </div>

        <div className="flex items-center gap-3 text-[11px] font-mono">
          {avgValue !== undefined && (
            <div className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1">
              <span className="text-slate-500">Avg: </span>
              <span className="text-slate-200 font-bold">{formatValue(avgValue)}</span>
            </div>
          )}
          {peakValue !== undefined && (
            <div
              className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1"
              title={peakAt ? `Peak at ${formatFullTimestamp(peakAt)}` : ''}
            >
              <span className="text-slate-500">Peak: </span>
              <span className="font-bold" style={{ color }}>
                {formatValue(peakValue)}
              </span>
            </div>
          )}
          {secondarySeries && (
            <div className="flex items-center gap-1.5 text-slate-300">
              <span className="w-2 h-2 rounded-full" style={{ backgroundColor: secondarySeries.color }} />
              <span>{secondarySeries.label}</span>
            </div>
          )}
          {tertiarySeries && (
            <div className="flex items-center gap-1.5 text-slate-300">
              <span className="w-2 h-2 rounded-full" style={{ backgroundColor: tertiarySeries.color }} />
              <span>{tertiarySeries.label}</span>
            </div>
          )}
        </div>
      </div>

      {headerBanner}

      <div className="relative">
        {points.length === 0 ? (
          <div className="h-[220px] flex flex-col items-center justify-center bg-slate-950/60 border border-slate-800/70 rounded-xl text-xs font-mono text-slate-500">
            <Activity className="w-6 h-6 text-slate-600 mb-2 animate-pulse" />
            <span>Collecting initial telemetry samples...</span>
          </div>
        ) : (
          <>
            <svg
              viewBox={`0 0 ${W} ${H}`}
              className="w-full h-[220px] select-none cursor-crosshair"
              onMouseMove={handleMouseMove}
              onMouseLeave={() => setHoverIdx(null)}
            >
              <defs>
                <linearGradient id={gradientId} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor={color} stopOpacity="0.34" />
                  <stop offset="100%" stopColor={color} stopOpacity="0.02" />
                </linearGradient>
              </defs>

              {/* Horizontal Gridlines + Y-axis Labels */}
              {yTicks.map((t) => {
                const y = padT + plotH - t * plotH;
                const val = maxVal * t;
                return (
                  <g key={t}>
                    <line
                      x1={padL}
                      y1={y}
                      x2={W - padR}
                      y2={y}
                      stroke="#1e293b"
                      strokeWidth="1"
                      strokeDasharray={t === 0 ? undefined : '3 4'}
                    />
                    <text
                      x={padL - 8}
                      y={y + 3.5}
                      textAnchor="end"
                      fill="#64748b"
                      fontSize="10"
                      fontFamily="monospace"
                    >
                      {val >= 100 ? Math.round(val) : val.toFixed(val < 10 && val > 0 ? 1 : 0)}
                      {unit}
                    </text>
                  </g>
                );
              })}

              {/* X-axis Timestamps */}
              {xTickIndices.map((idx) => {
                const c = coords[idx];
                if (!c) return null;
                return (
                  <text
                    key={idx}
                    x={c.x}
                    y={H - 8}
                    textAnchor={idx === 0 ? 'start' : idx === points.length - 1 ? 'end' : 'middle'}
                    fill="#64748b"
                    fontSize="10"
                    fontFamily="monospace"
                  >
                    {formatTimeLabel(c.p.timestamp, range)}
                  </text>
                );
              })}

              {/* Average Reference Line */}
              {avgY !== null && avgValue !== undefined && avgValue > 0 && (
                <line
                  x1={padL}
                  y1={avgY}
                  x2={W - padR}
                  y2={avgY}
                  stroke={color}
                  strokeOpacity="0.45"
                  strokeWidth="1"
                  strokeDasharray="5 5"
                />
              )}

              {/* Area & Line */}
              {areaPath && <path d={areaPath} fill={`url(#${gradientId})`} />}
              {linePath && (
                <path
                  d={linePath}
                  fill="none"
                  stroke={color}
                  strokeWidth="2.2"
                  strokeLinejoin="round"
                  strokeLinecap="round"
                />
              )}

              {/* Secondary Line (if dual series) */}
              {secondarySeries && secLinePath && (
                <path
                  d={secLinePath}
                  fill="none"
                  stroke={secondarySeries.color}
                  strokeWidth="1.8"
                  strokeDasharray="4 2"
                  strokeLinejoin="round"
                  strokeLinecap="round"
                />
              )}

              {/* Tertiary Line (e.g. Real Visitors) */}
              {tertiarySeries && tertLinePath && (
                <path
                  d={tertLinePath}
                  fill="none"
                  stroke={tertiarySeries.color}
                  strokeWidth="2.1"
                  strokeLinejoin="round"
                  strokeLinecap="round"
                />
              )}

              {/* Peak Marker */}
              {peakIdx >= 0 && coords[peakIdx] && coords[peakIdx].v > 0 && (
                <circle
                  cx={coords[peakIdx].x}
                  cy={coords[peakIdx].y}
                  r="3.5"
                  fill={color}
                  stroke="#0f172a"
                  strokeWidth="1.5"
                />
              )}

              {/* Hover Crosshair + Active Point */}
              {hovered && (
                <g>
                  <line
                    x1={hovered.x}
                    y1={padT}
                    x2={hovered.x}
                    y2={padT + plotH}
                    stroke="#94a3b8"
                    strokeOpacity="0.5"
                    strokeWidth="1"
                    strokeDasharray="3 3"
                  />
                  <circle cx={hovered.x} cy={hovered.y} r="7" fill={color} fillOpacity="0.2" />
                  <circle cx={hovered.x} cy={hovered.y} r="4" fill={color} stroke="#0f172a" strokeWidth="2" />
                  {hoveredSec && secondarySeries && (
                    <circle
                      cx={hoveredSec.x}
                      cy={hoveredSec.y}
                      r="3.5"
                      fill={secondarySeries.color}
                      stroke="#0f172a"
                      strokeWidth="1.5"
                    />
                  )}
                  {hoveredTert && tertiarySeries && (
                    <circle
                      cx={hoveredTert.x}
                      cy={hoveredTert.y}
                      r="3.8"
                      fill={tertiarySeries.color}
                      stroke="#0f172a"
                      strokeWidth="1.5"
                    />
                  )}
                </g>
              )}
            </svg>

            {/* Floating Hover Tooltip */}
            {hovered && (
              <div
                style={{
                  left: `${Math.min(Math.max((hovered.x / W) * 100, 12), 78)}%`,
                }}
                className="pointer-events-none absolute top-2 -translate-x-1/2 bg-slate-950/95 border border-slate-700 rounded-xl px-3 py-2 shadow-2xl text-[11px] font-mono z-20 whitespace-nowrap"
              >
                <div className="text-slate-400 text-[10px] mb-1">
                  {formatFullTimestamp(hovered.p.timestamp)}
                </div>
                <div className="flex items-center gap-2 font-bold" style={{ color }}>
                  <span className="w-2 h-2 rounded-full" style={{ backgroundColor: color }} />
                  <span>{formatValue(hovered.v)}</span>
                </div>
                {secondarySeries && hoveredSec && (
                  <div className="flex items-center gap-2 font-bold mt-0.5" style={{ color: secondarySeries.color }}>
                    <span className="w-2 h-2 rounded-full" style={{ backgroundColor: secondarySeries.color }} />
                    <span>
                      {secondarySeries.label}: {secondarySeries.formatValue(hoveredSec.v)}
                    </span>
                  </div>
                )}
                {tertiarySeries && hoveredTert && (
                  <div className="flex items-center gap-2 font-bold mt-0.5" style={{ color: tertiarySeries.color }}>
                    <span className="w-2 h-2 rounded-full" style={{ backgroundColor: tertiarySeries.color }} />
                    <span>
                      {tertiarySeries.label}: {tertiarySeries.formatValue(hoveredTert.v)}
                    </span>
                  </div>
                )}
                {getTooltipExtra && (
                  <div className="text-slate-400 text-[10px] mt-1 border-t border-slate-800 pt-1">
                    {getTooltipExtra(hovered.p)}
                  </div>
                )}
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
};

export const WebsiteResourceGraphs: React.FC<WebsiteResourceGraphsProps> = ({
  domain,
  siteType,
  apiBase,
  compact = false,
  onOpenFull,
}) => {
  const [range, setRange] = useState<RangeKey>(compact ? '5m' : '15m');
  const [autoRefresh, setAutoRefresh] = useState<boolean>(true);
  const [metrics, setMetrics] = useState<SiteMetricsResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const fetchMetrics = useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
      try {
        const res = await fetch(
          `${apiBase}/api/v1/website/metrics?domain=${encodeURIComponent(domain)}&range=${range}`,
          { headers: authHeaders() }
        );
        const json = await res.json();
        if (!res.ok) {
          setError(json?.error || `Failed to load metrics (${res.status})`);
        } else {
          setMetrics(json.data);
          setError(null);
        }
      } catch {
        setError('Cannot reach metrics API.');
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [apiBase, domain, range]
  );

  useEffect(() => {
    fetchMetrics(false);
  }, [fetchMetrics]);

  useEffect(() => {
    if (!autoRefresh) return;
    const id = setInterval(() => fetchMetrics(true), 4000);
    return () => clearInterval(id);
  }, [autoRefresh, fetchMetrics]);

  const cur = metrics?.current;
  const sum = metrics?.summary;
  const vis = metrics?.visitors;
  const pts = metrics?.points || [];
  const procs = metrics?.processes || [];
  const hostRamMB = metrics?.host_ram_total_mb || 4096;
  const totalClassifiedReqs = (vis?.human_requests ?? 0) + (vis?.bot_requests ?? 0);
  const humanTrafficPct =
    totalClassifiedReqs > 0 ? Math.round(((vis?.human_requests ?? 0) / totalClassifiedReqs) * 100) : 0;

  // Compact Overview Widget mode
  if (compact) {
    return (
      <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-5 space-y-4 shadow-xl">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="font-bold text-sm text-white flex items-center gap-2">
              <Activity className="w-4 h-4 text-cyan-400" />
              <span>Live Website Resource Usage (CPU & RAM)</span>
              <span className="inline-flex items-center gap-1 bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 text-[10px] font-mono px-2 py-0.5 rounded-full">
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
                LIVE
              </span>
            </h3>
            <p className="text-[11px] text-slate-400 mt-0.5">
              Real-time process telemetry for <span className="font-mono text-slate-200">{domain}</span>
            </p>
          </div>
          {onOpenFull && (
            <button
              onClick={onOpenFull}
              className="bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/30 text-xs font-bold px-3.5 py-1.5 rounded-xl flex items-center gap-1.5 cursor-pointer transition-all"
            >
              <TrendingUp className="w-3.5 h-3.5" /> Open Full Graphs
            </button>
          )}
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {/* CPU Mini Card */}
          <div className="bg-slate-950/90 border border-slate-800 rounded-xl p-4 flex items-center justify-between gap-3">
            <div>
              <div className="text-[11px] text-slate-400 font-semibold flex items-center gap-1.5">
                <Cpu className="w-3.5 h-3.5 text-cyan-400" /> CPU Usage
              </div>
              <div className="text-xl font-extrabold text-white font-mono mt-1">
                {(cur?.cpu_percent ?? 0).toFixed(1)}%
              </div>
              <div className="text-[10px] text-slate-500 font-mono mt-0.5">
                Peak: {(sum?.cpu_peak ?? 0).toFixed(1)}% · {metrics?.host_cpu_cores || '-'} cores
              </div>
            </div>
            <MiniSparkline values={pts.map((p) => p.cpu_percent)} color="#06b6d4" width={88} height={36} />
          </div>

          {/* RAM Mini Card */}
          <div className="bg-slate-950/90 border border-slate-800 rounded-xl p-4 flex items-center justify-between gap-3">
            <div>
              <div className="text-[11px] text-slate-400 font-semibold flex items-center gap-1.5">
                <MemoryStick className="w-3.5 h-3.5 text-emerald-400" /> RAM Usage
              </div>
              <div className="text-xl font-extrabold text-emerald-400 font-mono mt-1">
                {formatRAM(cur?.ram_mb ?? 0)}
              </div>
              <div className="text-[10px] text-slate-500 font-mono mt-0.5">
                {(cur?.ram_percent ?? 0).toFixed(2)}% of {formatRAM(hostRamMB)}
              </div>
            </div>
            <MiniSparkline values={pts.map((p) => p.ram_mb)} color="#10b981" width={88} height={36} />
          </div>

          {/* Workers & Disk Mini Card */}
          <div className="bg-slate-950/90 border border-slate-800 rounded-xl p-4 flex items-center justify-between gap-3">
            <div>
              <div className="text-[11px] text-slate-400 font-semibold flex items-center gap-1.5">
                <Layers className="w-3.5 h-3.5 text-amber-400" /> Workers & Disk
              </div>
              <div className="text-xl font-extrabold text-amber-400 font-mono mt-1">
                {cur?.processes ?? 0} <span className="text-xs font-normal text-slate-400">procs</span>
              </div>
              <div className="text-[10px] text-slate-500 font-mono mt-0.5">
                Disk: {formatRAM(cur?.disk_mb ?? 0)} · {(cur?.req_per_min ?? 0).toFixed(0)} req/m ·{' '}
                <span className="text-emerald-400">{vis?.live_online ?? cur?.visitors ?? 0} live</span>
              </div>
            </div>
            <MiniSparkline values={pts.map((p) => p.req_per_min)} color="#f59e0b" width={88} height={36} />
          </div>
        </div>
      </div>
    );
  }

  // Full Resource Graphs Tab
  return (
    <div className="space-y-5">
      {/* Control Header */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-4 flex flex-wrap items-center justify-between gap-4 shadow-xl">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
            <Activity className="w-5 h-5" />
          </div>
          <div>
            <h3 className="text-base font-bold text-white flex items-center gap-2">
              <span>Individual Resource Monitor — {domain}</span>
              <span className="text-[10px] font-mono uppercase bg-slate-800 text-cyan-300 border border-slate-700 px-2 py-0.5 rounded-full">
                {siteType}
              </span>
            </h3>
            <p className="text-xs text-slate-400">
              Live CPU, RAM, active worker processes &amp; Nginx request rate tracked every 5 seconds
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {/* Range Pills */}
          <div className="flex items-center bg-slate-950 p-1 rounded-xl border border-slate-800">
            {RANGES.map((r) => (
              <button
                key={r.key}
                onClick={() => setRange(r.key)}
                className={`px-3 py-1.5 rounded-lg text-xs font-mono font-bold transition-all cursor-pointer ${
                  range === r.key
                    ? 'bg-cyan-500 text-slate-950 shadow-md'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                {r.label}
              </button>
            ))}
          </div>

          <button
            onClick={() => setAutoRefresh((v) => !v)}
            className={`px-3 py-2 rounded-xl text-xs font-bold border flex items-center gap-1.5 cursor-pointer transition-all ${
              autoRefresh
                ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                : 'bg-slate-800 text-slate-400 border-slate-700 hover:text-white'
            }`}
          >
            {autoRefresh ? (
              <>
                <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
                <Pause className="w-3 h-3" /> Live
              </>
            ) : (
              <>
                <Play className="w-3 h-3" /> Paused
              </>
            )}
          </button>

          <button
            onClick={() => fetchMetrics(false)}
            className="p-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 cursor-pointer"
            title="Refresh now"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
          </button>
        </div>
      </div>

      {error && (
        <div className="bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs font-mono p-3.5 rounded-xl">
          {error}
        </div>
      )}

      {/* 4 KPI SUMMARY CARDS */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {/* CPU Card */}
        <div className="bg-slate-900/85 border border-slate-800 rounded-2xl p-5 space-y-3 shadow-lg">
          <div className="flex items-center justify-between">
            <span className="text-xs font-bold text-slate-400 uppercase tracking-wider">CPU Consumption</span>
            <Cpu className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="flex items-baseline gap-2">
            <span className="text-3xl font-extrabold text-white font-mono">
              {(cur?.cpu_percent ?? 0).toFixed(1)}%
            </span>
            <span className="text-xs font-mono text-slate-500">/ {(metrics?.host_cpu_cores || 1) * 100}%</span>
          </div>
          <div className="w-full h-1.5 bg-slate-950 rounded-full overflow-hidden">
            <div
              className="h-full bg-gradient-to-r from-cyan-500 to-blue-400 transition-all duration-300"
              style={{ width: `${Math.min(cur?.cpu_percent ?? 0, 100)}%` }}
            />
          </div>
          <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
            <span>Avg: {(sum?.cpu_avg ?? 0).toFixed(1)}%</span>
            <span className="text-cyan-300">Peak: {(sum?.cpu_peak ?? 0).toFixed(1)}%</span>
          </div>
        </div>

        {/* RAM Card */}
        <div className="bg-slate-900/85 border border-slate-800 rounded-2xl p-5 space-y-3 shadow-lg">
          <div className="flex items-center justify-between">
            <span className="text-xs font-bold text-slate-400 uppercase tracking-wider">RAM Consumption</span>
            <MemoryStick className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="flex items-baseline gap-2">
            <span className="text-3xl font-extrabold text-emerald-400 font-mono">
              {formatRAM(cur?.ram_mb ?? 0)}
            </span>
            <span className="text-xs font-mono text-slate-400">({(cur?.ram_percent ?? 0).toFixed(2)}%)</span>
          </div>
          <div className="w-full h-1.5 bg-slate-950 rounded-full overflow-hidden">
            <div
              className="h-full bg-gradient-to-r from-emerald-500 to-teal-300 transition-all duration-300"
              style={{ width: `${Math.min(Math.max(cur?.ram_percent ?? 0, (cur?.ram_mb ?? 0) > 0 ? 2 : 0), 100)}%` }}
            />
          </div>
          <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
            <span>Avg: {formatRAM(sum?.ram_avg_mb ?? 0)}</span>
            <span className="text-emerald-300">Peak: {formatRAM(sum?.ram_peak_mb ?? 0)}</span>
          </div>
        </div>

        {/* Processes Card */}
        <div className="bg-slate-900/85 border border-slate-800 rounded-2xl p-5 space-y-3 shadow-lg">
          <div className="flex items-center justify-between">
            <span className="text-xs font-bold text-slate-400 uppercase tracking-wider">Active Workers</span>
            <Server className="w-4 h-4 text-amber-400" />
          </div>
          <div className="flex items-baseline gap-2">
            <span className="text-3xl font-extrabold text-amber-400 font-mono">
              {cur?.processes ?? 0}
            </span>
            <span className="text-xs font-mono text-slate-400">processes</span>
          </div>
          <div className="text-[11px] font-mono text-slate-400 pt-1">
            Host: {metrics?.host_cpu_cores || '-'} vCPU · {formatRAM(hostRamMB)} RAM
          </div>
          <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
            <span>Peak Workers: {sum?.peak_processes ?? 0}</span>
            <span className="text-amber-300">{procs.length > 0 ? 'RUNNING' : 'IDLE'}</span>
          </div>
        </div>

        {/* Traffic & Disk Card */}
        <div className="bg-slate-900/85 border border-slate-800 rounded-2xl p-5 space-y-3 shadow-lg">
          <div className="flex items-center justify-between">
            <span className="text-xs font-bold text-slate-400 uppercase tracking-wider">Traffic &amp; Storage</span>
            <HardDrive className="w-4 h-4 text-violet-400" />
          </div>
          <div className="flex items-baseline gap-2">
            <span className="text-3xl font-extrabold text-violet-300 font-mono">
              {(cur?.req_per_min ?? 0).toFixed(0)}
            </span>
            <span className="text-xs font-mono text-slate-400">req/min</span>
          </div>
          <div className="flex items-center justify-between text-[11px] font-mono text-slate-400 pt-1">
            <span>
              Bandwidth: <span className="text-slate-200">{(cur?.bandwidth_kbps ?? 0).toFixed(1)} KB/s</span>
            </span>
            <span className="inline-flex items-center gap-1 text-emerald-300 font-bold">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
              {vis?.live_online ?? cur?.visitors ?? 0} live
            </span>
          </div>
          <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
            <span>Disk Used: {formatRAM(cur?.disk_mb ?? 0)}</span>
            <span className="text-violet-300">{vis?.unique_visitors ?? 0} unique ({range})</span>
          </div>
        </div>
      </div>

      {/* PRIMARY GRAPHS: CPU & RAM SIDE-BY-SIDE ON WIDE SCREENS */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        <InteractiveAreaChart
          title="CPU Usage Over Time (%)"
          subtitle="Real per-website CPU utilization across PHP-FPM / Node / Python workers"
          unit="%"
          color="#06b6d4"
          gradientId={`cpu-grad-${domain.replace(/[^a-z0-9]/gi, '')}`}
          points={pts}
          getValue={(p) => p.cpu_percent}
          formatValue={(v) => `${v.toFixed(2)}%`}
          getTooltipExtra={(p) => `RAM: ${formatRAM(p.ram_mb)} · Workers: ${p.processes} · ${p.req_per_min.toFixed(0)} req/m`}
          avgValue={sum?.cpu_avg}
          peakValue={sum?.cpu_peak}
          peakAt={sum?.cpu_peak_at}
          range={range}
          minMaxCeil={10}
        />

        <InteractiveAreaChart
          title="RAM Consumption Over Time (MB)"
          subtitle={`Resident Set Size (RSS) memory allocated to ${domain} processes`}
          unit="M"
          color="#10b981"
          gradientId={`ram-grad-${domain.replace(/[^a-z0-9]/gi, '')}`}
          points={pts}
          getValue={(p) => p.ram_mb}
          formatValue={(v) => formatRAM(v)}
          getTooltipExtra={(p) =>
            `${p.ram_percent.toFixed(2)}% of ${formatRAM(hostRamMB)} · CPU: ${p.cpu_percent.toFixed(1)}% · Workers: ${p.processes}`
          }
          avgValue={sum?.ram_avg_mb}
          peakValue={sum?.ram_peak_mb}
          peakAt={sum?.ram_peak_at}
          range={range}
          minMaxCeil={64}
        />
      </div>

      {/* TRAFFIC, BANDWIDTH & REAL VISITORS CORRELATION GRAPH */}
      <InteractiveAreaChart
        title="HTTP Traffic & Bandwidth Load"
        subtitle="Real human visitor count (bots filtered) correlated with Nginx requests & bandwidth"
        unit=""
        color="#f59e0b"
        gradientId={`req-grad-${domain.replace(/[^a-z0-9]/gi, '')}`}
        points={pts}
        getValue={(p) => p.req_per_min}
        formatValue={(v) => `${v.toFixed(1)} req/min`}
        getTooltipExtra={(p) => `CPU: ${p.cpu_percent.toFixed(1)}% · RAM: ${formatRAM(p.ram_mb)}`}
        range={range}
        minMaxCeil={10}
        secondarySeries={{
          label: 'Bandwidth',
          color: '#a855f7',
          getValue: (p) => p.bandwidth_kbps,
          formatValue: (v) => `${v.toFixed(1)} KB/s`,
        }}
        tertiarySeries={{
          label: 'Real Visitors',
          color: '#10b981',
          getValue: (p) => p.visitors ?? 0,
          formatValue: (v) => `${Math.round(v)} online`,
        }}
        headerBanner={
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 pt-1">
            {/* Live Real Visitors Online */}
            <div className="bg-emerald-500/5 border border-emerald-500/20 rounded-xl px-3.5 py-2.5 flex items-center justify-between gap-2">
              <div>
                <div className="text-[10px] font-bold uppercase tracking-wider text-emerald-300/90 flex items-center gap-1.5">
                  <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
                  <span>Live Visitors</span>
                </div>
                <div className="text-2xl font-extrabold font-mono text-emerald-400 leading-tight mt-0.5">
                  {(vis?.live_online ?? cur?.visitors ?? 0).toLocaleString()}
                </div>
                <div className="text-[10px] font-mono text-slate-400 mt-0.5">
                  Active now (5m window)
                </div>
              </div>
              <div className="w-9 h-9 rounded-xl bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center text-emerald-400 shrink-0">
                <Users className="w-4 h-4" />
              </div>
            </div>

            {/* Unique Real Visitors in Selected Range */}
            <div className="bg-cyan-500/5 border border-cyan-500/20 rounded-xl px-3.5 py-2.5 flex items-center justify-between gap-2">
              <div>
                <div className="text-[10px] font-bold uppercase tracking-wider text-cyan-300/90">
                  Unique Visitors ({range})
                </div>
                <div className="text-2xl font-extrabold font-mono text-white leading-tight mt-0.5">
                  {(vis?.unique_visitors ?? 0).toLocaleString()}
                </div>
                <div className="text-[10px] font-mono text-slate-400 mt-0.5">
                  Today: <span className="text-cyan-300 font-bold">{(vis?.today_visitors ?? 0).toLocaleString()}</span> unique
                </div>
              </div>
              <div className="w-9 h-9 rounded-xl bg-cyan-500/10 border border-cyan-500/20 flex items-center justify-center text-cyan-400 shrink-0">
                <Globe className="w-4 h-4" />
              </div>
            </div>

            {/* Real Human Pageviews */}
            <div className="bg-amber-500/5 border border-amber-500/20 rounded-xl px-3.5 py-2.5 flex items-center justify-between gap-2">
              <div>
                <div className="text-[10px] font-bold uppercase tracking-wider text-amber-300/90">
                  Real Pageviews
                </div>
                <div className="text-2xl font-extrabold font-mono text-amber-300 leading-tight mt-0.5">
                  {(vis?.pageviews ?? 0).toLocaleString()}
                </div>
                <div className="text-[10px] font-mono text-slate-400 mt-0.5">
                  {(vis?.human_requests ?? 0).toLocaleString()} human reqs
                </div>
              </div>
              <div className="w-9 h-9 rounded-xl bg-amber-500/10 border border-amber-500/20 flex items-center justify-center text-amber-400 shrink-0">
                <Eye className="w-4 h-4" />
              </div>
            </div>

            {/* Bots & Automated Traffic Filtered */}
            <div className="bg-slate-950/70 border border-slate-800 rounded-xl px-3.5 py-2.5 flex items-center justify-between gap-2">
              <div>
                <div className="text-[10px] font-bold uppercase tracking-wider text-slate-400">
                  Bots Filtered
                </div>
                <div className="text-2xl font-extrabold font-mono text-slate-200 leading-tight mt-0.5">
                  {(vis?.bot_requests ?? 0).toLocaleString()}
                </div>
                <div className="text-[10px] font-mono text-slate-400 mt-0.5">
                  {totalClassifiedReqs > 0 ? (
                    <>
                      <span className="text-emerald-300 font-bold">{humanTrafficPct}%</span> real human traffic
                    </>
                  ) : (
                    'No traffic in window'
                  )}
                </div>
              </div>
              <div className="w-9 h-9 rounded-xl bg-slate-800/80 border border-slate-700 flex items-center justify-center text-slate-400 shrink-0">
                <Bot className="w-4 h-4" />
              </div>
            </div>
          </div>
        }
      />

      {/* ACTIVE PER-WEBSITE PROCESSES TABLE */}
      <div className="bg-slate-900/85 border border-slate-800 rounded-2xl overflow-hidden shadow-xl">
        <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h4 className="text-sm font-bold text-white flex items-center gap-2">
              <Zap className="w-4 h-4 text-amber-400" />
              <span>Active Site Processes ({procs.length})</span>
            </h4>
            <p className="text-[11px] text-slate-400">
              Individual OS workers (PHP-FPM pool / Node / Python) currently serving <span className="font-mono text-slate-200">{domain}</span>
            </p>
          </div>
          {sum?.cpu_peak_at ? (
            <div className="text-[11px] font-mono text-slate-400 flex items-center gap-1.5">
              <Clock className="w-3.5 h-3.5 text-cyan-400" />
              <span>Last CPU peak: {formatFullTimestamp(sum.cpu_peak_at)}</span>
            </div>
          ) : null}
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-950/90 text-slate-400 border-b border-slate-800 uppercase text-[11px]">
              <tr>
                <th className="py-3 px-4">PID</th>
                <th className="py-3 px-4">Process / Pool</th>
                <th className="py-3 px-4">State</th>
                <th className="py-3 px-4">CPU %</th>
                <th className="py-3 px-4">RAM (RSS)</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 text-slate-200">
              {procs.length === 0 ? (
                <tr>
                  <td colSpan={5} className="p-8 text-center text-slate-500">
                    <Globe className="w-6 h-6 text-slate-600 mx-auto mb-2" />
                    No active dedicated worker processes detected for <span className="text-slate-300">{domain}</span> right now.
                  </td>
                </tr>
              ) : (
                procs.map((proc) => (
                  <tr key={proc.pid} className="hover:bg-slate-800/40">
                    <td className="py-3 px-4 text-cyan-400 font-bold">{proc.pid}</td>
                    <td className="py-3 px-4 text-slate-200 max-w-md truncate" title={proc.command}>
                      {proc.command}
                    </td>
                    <td className="py-3 px-4">
                      <span
                        className={`px-2 py-0.5 rounded-md text-[10px] font-bold border ${
                          proc.state === 'R'
                            ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                            : 'bg-slate-800 text-slate-300 border-slate-700'
                        }`}
                      >
                        {proc.state === 'R' ? 'RUNNING' : proc.state === 'S' ? 'SLEEPING' : proc.state}
                      </span>
                    </td>
                    <td className="py-3 px-4">
                      <div className="flex items-center gap-2">
                        <span className="w-12">{proc.cpu_percent.toFixed(1)}%</span>
                        <div className="w-20 h-1.5 bg-slate-950 rounded-full overflow-hidden">
                          <div
                            className="h-full bg-cyan-400"
                            style={{ width: `${Math.min(proc.cpu_percent, 100)}%` }}
                          />
                        </div>
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      <div className="flex items-center gap-2">
                        <span className="w-16 text-emerald-400 font-bold">{formatRAM(proc.ram_mb)}</span>
                        <div className="w-20 h-1.5 bg-slate-950 rounded-full overflow-hidden">
                          <div
                            className="h-full bg-emerald-400"
                            style={{ width: `${Math.min((proc.ram_mb / Math.max(hostRamMB * 0.25, 256)) * 100, 100)}%` }}
                          />
                        </div>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
