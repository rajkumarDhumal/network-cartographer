import { useRef, useState, type MouseEvent } from 'react';
import type { SketchRoom } from '../../api/survey.types';
import { rectFromDrag } from './survey';

export interface GridPoint {
  x: number;
  y: number;
}

interface Props {
  gridW: number;
  gridH: number;
  rooms: SketchRoom[];
  /** 'draw' drags room boxes; 'pick' clicks a position. */
  tool: 'draw' | 'pick';
  onDraw?: (rect: { x: number; y: number; w: number; h: number }) => void;
  onPick?: (p: GridPoint) => void;
  marker?: GridPoint | null;
  router?: GridPoint | null;
  spots?: GridPoint[];
  label: string;
}

const PX = 30;

/** Blank grid: drag to sketch rooms, or click to pick where you stand. Units are grid units. */
export function GridCanvas({ gridW, gridH, rooms, tool, onDraw, onPick, marker, router, spots = [], label }: Props) {
  const ref = useRef<SVGSVGElement>(null);
  const [drag, setDrag] = useState<{ a: GridPoint; b: GridPoint } | null>(null);

  const toPoint = (e: MouseEvent): GridPoint => {
    const r = ref.current?.getBoundingClientRect();
    if (!r || r.width === 0 || r.height === 0) return { x: e.clientX, y: e.clientY }; // no layout (tests)
    return { x: ((e.clientX - r.left) / r.width) * gridW, y: ((e.clientY - r.top) / r.height) * gridH };
  };

  const down = (e: MouseEvent) => {
    const p = toPoint(e);
    if (tool === 'pick') {
      onPick?.({ x: Math.round(p.x * 10) / 10, y: Math.round(p.y * 10) / 10 });
    } else setDrag({ a: p, b: p });
  };
  const move = (e: MouseEvent) => {
    if (drag) setDrag({ a: drag.a, b: toPoint(e) });
  };
  const up = (e: MouseEvent) => {
    if (!drag) return;
    const rect = rectFromDrag(drag.a, toPoint(e), gridW, gridH);
    setDrag(null);
    if (rect.w >= 1 && rect.h >= 1) onDraw?.(rect);
  };

  const preview = drag ? rectFromDrag(drag.a, drag.b, gridW, gridH) : null;
  return (
    <svg
      ref={ref}
      className="survey-svg survey-grid"
      data-testid="survey-grid"
      viewBox={`0 0 ${gridW} ${gridH}`}
      style={{ maxWidth: Math.max(240, gridW * PX) }}
      role="img"
      aria-label={label}
      onMouseDown={down}
      onMouseMove={move}
      onMouseUp={up}
      onMouseLeave={() => setDrag(null)}
    >
      {
        Array.from({ length: gridW + 1 }, (_, i) => (
          <line key={`v${i}`} x1={i} y1={0} x2={i} y2={gridH} stroke="currentColor" strokeOpacity={0.12} strokeWidth={0.04} />
        ))}
      {Array.from({ length: gridH + 1 }, (_, i) => (
        <line key={`h${i}`} x1={0} y1={i} x2={gridW} y2={i} stroke="currentColor" strokeOpacity={0.12} strokeWidth={0.04} />
      ))}
      {rooms.map((r, i) => (
        <g key={`${r.name}-${i}`} data-testid={`sketch-room-${r.name}`}>
          <rect x={r.x} y={r.y} width={r.w} height={r.h} fill="#4a7bd0" fillOpacity={0.12} stroke="#4a7bd0" strokeWidth={0.1} />
          <text x={r.x + 0.2} y={r.y + 0.8} fontSize={0.7} fill="currentColor">
            {r.name}
          </text>
        </g>
      ))}
      {preview && (
        <rect x={preview.x} y={preview.y} width={preview.w} height={preview.h} fill="none" stroke="#4a7bd0" strokeDasharray="0.3" strokeWidth={0.1} />
      )}
      {spots.map((s, i) => (
        <circle key={i} cx={s.x} cy={s.y} r={0.3} fill="currentColor" fillOpacity={0.6} />
      ))}
      {router && (
        <g data-testid="grid-router">
          <rect x={router.x - 0.35} y={router.y - 0.35} width={0.7} height={0.7} fill="#7a3fb0" />
          <text x={router.x + 0.5} y={router.y + 0.25} fontSize={0.7} fill="#7a3fb0">
            Router
          </text>
        </g>
      )}
      {marker && <circle data-testid="grid-marker" cx={marker.x} cy={marker.y} r={0.45} fill="#d03030" stroke="#fff" strokeWidth={0.1} />}
    </svg>
  );
}
