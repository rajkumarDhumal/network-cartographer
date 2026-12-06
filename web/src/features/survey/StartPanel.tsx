import { useState } from 'react';
import { useStartSurvey } from '../../api/survey';
import type { SketchRoom, SurveyMode, WalkSurvey } from '../../api/survey.types';
import { ActionError } from '../../components/QueryState';
import { GridCanvas, type GridPoint } from './GridCanvas';
import { DEFAULT_GRID_H, DEFAULT_GRID_W, MODE_HELP, MODE_LABEL } from './survey';

const MODES: SurveyMode[] = ['room_labels', 'grid_sketch', 'continuous_walk'];

const numOrNull = (s: string): number | null => {
  const n = Number(s);
  return s.trim() !== '' && Number.isFinite(n) && n > 0 ? n : null;
};

export function StartPanel({ networkId, onStarted }: { networkId: string | undefined; onStarted: (s: WalkSurvey) => void }) {
  const start = useStartSurvey(networkId);
  const [name, setName] = useState('');
  const [mode, setMode] = useState<SurveyMode>('room_labels');
  const [routerRoom, setRouterRoom] = useState('');
  const [gridW, setGridW] = useState(String(DEFAULT_GRID_W));
  const [gridH, setGridH] = useState(String(DEFAULT_GRID_H));
  const [unitM, setUnitM] = useState('');
  const [rooms, setRooms] = useState<SketchRoom[]>([]);
  const [roomName, setRoomName] = useState('');
  const [tool, setTool] = useState<'draw' | 'router'>('draw');
  const [routerPos, setRouterPos] = useState<GridPoint | null>(null);

  const grid = mode === 'grid_sketch';
  const gw = Math.round(numOrNull(gridW) ?? DEFAULT_GRID_W);
  const gh = Math.round(numOrNull(gridH) ?? DEFAULT_GRID_H);
  const gridValid = !grid || (gw >= 2 && gw <= 100 && gh >= 2 && gh <= 100);

  const submit = () => {
    const body = {
      name: name.trim() || null,
      mode,
      router_room: routerRoom.trim() || null,
      ...(grid
        ? {
            grid_w: gw,
            grid_h: gh,
            unit_m: numOrNull(unitM),
            rooms,
            router_x: routerPos?.x ?? null,
            router_y: routerPos?.y ?? null,
          }
        : {}),
    };
    start.mutate(body, { onSuccess: onStarted });
  };

  return (
    <section className="card section-gap" aria-label="Start a survey" data-testid="survey-start">
      <h2>Start a walk survey</h2>
      <div className="survey-row">
        <label className="small">
          Name{' '}
          <input type="text" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Ground floor" aria-label="Survey name" />
        </label>
        <label className="small">
          Mode{' '}
          <select value={mode} onChange={(e) => setMode(e.target.value as SurveyMode)} aria-label="Survey mode">
            {MODES.map((m) => (
              <option key={m} value={m}>
                {MODE_LABEL[m]}
              </option>
            ))}
          </select>
        </label>
        <label className="small">
          Router is in (optional){' '}
          <input type="text" value={routerRoom} onChange={(e) => setRouterRoom(e.target.value)} placeholder="e.g. Hall" aria-label="Router room" />
        </label>
      </div>
      <p className="small muted">{MODE_HELP[mode]}</p>

      {grid && (
        <div data-testid="survey-grid-setup">
          <div className="survey-row">
            <label className="small">
              Grid width{' '}
              <input type="number" min={2} max={100} value={gridW} onChange={(e) => setGridW(e.target.value)} aria-label="Grid width" />
            </label>
            <label className="small">
              Grid height{' '}
              <input type="number" min={2} max={100} value={gridH} onChange={(e) => setGridH(e.target.value)} aria-label="Grid height" />
            </label>
            <label className="small">
              Metres per unit (optional){' '}
              <input type="number" min={0} step={0.1} value={unitM} onChange={(e) => setUnitM(e.target.value)} aria-label="Metres per unit" />
            </label>
          </div>
          {!gridValid && <p className="error-note">Grid size must be between 2 and 100 units.</p>}
          <div className="survey-row">
            <span className="small">Sketch tool:</span>
            <label className="small">
              <input type="radio" name="sketch-tool" checked={tool === 'draw'} onChange={() => setTool('draw')} /> Draw room boxes
            </label>
            <label className="small">
              <input type="radio" name="sketch-tool" checked={tool === 'router'} onChange={() => setTool('router')} /> Place router
            </label>
            <label className="small">
              Next room name{' '}
              <input type="text" value={roomName} onChange={(e) => setRoomName(e.target.value)} placeholder="Kitchen" aria-label="Next room name" />
            </label>
          </div>
          <p className="small muted">Optional: drag rectangles on the grid to outline rooms (a rough sketch, not a floor plan).</p>
          {gridValid && (
            <GridCanvas
              gridW={gw}
              gridH={gh}
              rooms={rooms}
              tool={tool === 'draw' ? 'draw' : 'pick'}
              router={routerPos}
              label="Sketch grid"
              onDraw={(r) =>
                setRooms((rs) => [...rs, { ...r, name: roomName.trim() || `Room ${rs.length + 1}` }])
              }
              onPick={(p) => setRouterPos(p)}
            />
          )}
          {rooms.length > 0 && (
            <ul className="small" data-testid="sketch-rooms">
              {rooms.map((r, i) => (
                <li key={i}>
                  {r.name} ({r.w}×{r.h}){' '}
                  <button type="button" className="btn btn-small" onClick={() => setRooms((rs) => rs.filter((_, j) => j !== i))}>
                    Remove {r.name}
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      <button type="button" className="btn btn-primary" disabled={start.isPending || networkId === undefined || !gridValid} onClick={submit}>
        {start.isPending ? 'Starting…' : 'Start survey'}
      </button>
      {start.isError && <ActionError error={start.error} action="Could not start the survey" />}
    </section>
  );
}
