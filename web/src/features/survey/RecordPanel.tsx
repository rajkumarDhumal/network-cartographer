import { useEffect, useRef, useState } from 'react';
import { useDeleteSpot, useFinishSurvey, useRecordSpot } from '../../api/survey';
import type { SurveyAnalysis, SurveySpot } from '../../api/survey.types';
import { ApiProblem } from '../../api/problem';
import { EpistemicBadge } from '../../components/EpistemicBadge';
import { ActionError } from '../../components/QueryState';
import { formatDateTime } from '../sessions/format';
import { GridCanvas, type GridPoint } from './GridCanvas';
import {
  DEFAULT_SECONDS,
  fmtBand,
  fmtNum,
  gridDims,
  neighbourCount,
  redactHw,
  roomNames,
  TIPS,
  WALK_GAP_MS,
  WALK_PINGS,
  WALK_SECONDS,
} from './survey';

export function RecordError({ error }: { error: unknown }) {
  if (error instanceof ApiProblem && error.status === 409)
    return (
      <p className="error-note" role="alert" data-testid="record-409">
        Another spot is still being recorded. Wait for it to finish, then try again.
      </p>
    );
  if (error instanceof ApiProblem && error.status === 503)
    return (
      <p className="error-note" role="alert" data-testid="record-503">
        Wi-Fi is unavailable on this computer, so no reading could be taken. Check that the Wi-Fi adapter is on and connected.
      </p>
    );
  return <ActionError error={error} action="Could not record the spot" />;
}

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

export function ReadingCard({ spot }: { spot: SurveySpot }) {
  const l = spot.link;
  return (
    <div className="small" data-testid="last-reading">
      <strong>Last reading</strong> <EpistemicBadge status="observed" showLabel />:{' '}
      <span data-testid="lr-rssi">{fmtNum(l.rssi_dbm, 0, ' dBm')}</span> · <span data-testid="lr-band">{fmtBand(l.band)}</span> ·{' '}
      <span data-testid="lr-rate">{fmtNum(l.rx_rate_mbps, 0, ' Mbps')}</span> link rate ·{' '}
      <span data-testid="lr-ping">{fmtNum(l.gw_rtt_ms, 1, ' ms')}</span> router ping
      {l.connected_bssid && <> · AP {redactHw(l.connected_bssid)}</>}
      {l.roamed && <> · roamed during this spot</>}
      {spot.room && <> · in {spot.room}</>}
    </div>
  );
}

export function RecordPanel({ networkId, analysis }: { networkId: string | undefined; analysis: SurveyAnalysis }) {
  const survey = analysis.survey;
  const id = survey.id;
  const finished = survey.finished_at !== null;
  const rec = useRecordSpot(networkId, id);
  const del = useDeleteSpot(networkId, id);
  const fin = useFinishSurvey(networkId);
  const [room, setRoom] = useState('');
  const [pos, setPos] = useState<GridPoint | null>(null);
  const [remaining, setRemaining] = useState(DEFAULT_SECONDS);
  const [walking, setWalking] = useState(false);
  const [walkCount, setWalkCount] = useState(0);
  const [walkRoom, setWalkRoom] = useState('');
  const [newRoom, setNewRoom] = useState('');
  const walkingRef = useRef(false);
  const walkRoomRef = useRef('');
  const recRef = useRef(rec);
  recRef.current = rec;

  const names = roomNames(analysis);
  const mode = survey.mode;
  const single = !walking && rec.isPending;

  useEffect(() => {
    if (!single) return;
    setRemaining(DEFAULT_SECONDS);
    const t = setInterval(() => setRemaining((r) => Math.max(0, r - 1)), 1000);
    return () => clearInterval(t);
  }, [single]);

  useEffect(
    () => () => {
      walkingRef.current = false;
    },
    [],
  );

  const stopWalk = () => {
    walkingRef.current = false;
    setWalking(false);
  };
  const startWalk = () => {
    if (walkingRef.current) return;
    walkingRef.current = true;
    setWalking(true);
    setWalkCount(0);
    void (async () => {
      while (walkingRef.current) {
        try {
          await recRef.current.mutateAsync({
            room: walkRoomRef.current || null,
            seconds: WALK_SECONDS,
            pings: WALK_PINGS,
          });
          setWalkCount((c) => c + 1);
        } catch {
          stopWalk();
          return;
        }
        if (walkingRef.current) await sleep(WALK_GAP_MS);
      }
    })();
  };
  const nowIn = (name: string) => {
    walkRoomRef.current = name;
    setWalkRoom(name);
  };

  const record = () =>
    rec.mutate({
      room: room.trim() || null,
      x: mode === 'grid_sketch' ? (pos?.x ?? null) : null,
      y: mode === 'grid_sketch' ? (pos?.y ?? null) : null,
      seconds: DEFAULT_SECONDS,
    });

  const last = rec.data ?? [...analysis.spots].sort((a, b) => a.at.localeCompare(b.at)).at(-1);
  const gd = gridDims(survey);
  const noPos = mode === 'grid_sketch' && pos === null;
  const neighbours = neighbourCount(analysis.spots);

  return (
    <section className="card section-gap" aria-label="Recording" data-testid="survey-record">
      <h2>
        Recording: {survey.name} {finished && <span className="tag tag-info">finished</span>}
      </h2>
      <ul className="small muted" data-testid="survey-tips">
        {TIPS.map((t) => (
          <li key={t}>{t}</li>
        ))}
      </ul>

      {!finished && mode !== 'continuous_walk' && (
        <>
          {mode === 'grid_sketch' && (
            <>
              <p className="small">Click the grid where you are standing{pos ? ` (selected ${pos.x}, ${pos.y})` : ''}.</p>
              <GridCanvas
                gridW={gd.w}
                gridH={gd.h}
                rooms={survey.rooms}
                tool="pick"
                marker={pos}
                router={survey.router_x !== null && survey.router_y !== null ? { x: survey.router_x, y: survey.router_y } : null}
                spots={analysis.spots.filter((s) => s.x !== null && s.y !== null).map((s) => ({ x: s.x!, y: s.y! }))}
                onPick={setPos}
                label="Recording grid"
              />
            </>
          )}
          <div className="survey-row">
            <label className="small">
              Room{mode === 'grid_sketch' ? ' (optional)' : ''}{' '}
              <input
                type="text"
                role="combobox"
                list="survey-room-names"
                value={room}
                onChange={(e) => setRoom(e.target.value)}
                placeholder="e.g. Kitchen"
                aria-label="Room name"
              />
              <datalist id="survey-room-names">
                {names.map((n) => (
                  <option key={n} value={n} />
                ))}
              </datalist>
            </label>
            <button type="button" className="btn btn-primary" disabled={rec.isPending || noPos || (mode === 'room_labels' && room.trim() === '')} onClick={record}>
              Record here
            </button>
          </div>
          {single && (
            <p className="survey-measuring" role="status" data-testid="survey-measuring">
              {remaining > 0 ? `Hold still… measuring (${remaining} s)` : 'Hold still… finishing the measurement'}
            </p>
          )}
        </>
      )}

      {!finished && mode === 'continuous_walk' && (
        <div data-testid="survey-walk">
          <div className="survey-row">
            {walking ? (
              <button type="button" className="btn btn-danger" onClick={stopWalk}>
                Stop walk
              </button>
            ) : (
              <button type="button" className="btn btn-primary" onClick={startWalk}>
                Start walk
              </button>
            )}
            <span className="small" role="status" data-testid="walk-status">
              {walking ? `Walking… ${walkCount} spot${walkCount === 1 ? '' : 's'} recorded` : 'Not walking'}
            </span>
          </div>
          <div className="survey-row" data-testid="walk-rooms">
            <span className="small">Now in: <strong data-testid="walk-current">{walkRoom || 'unlabelled'}</strong></span>
            {names.map((n) => (
              <button key={n} type="button" className="btn btn-small" onClick={() => nowIn(n)}>
                Now in: {n}
              </button>
            ))}
            <input
              type="text"
              value={newRoom}
              onChange={(e) => setNewRoom(e.target.value)}
              placeholder="New room"
              aria-label="New room name"
            />
            <button
              type="button"
              className="btn btn-small"
              disabled={newRoom.trim() === ''}
              onClick={() => {
                nowIn(newRoom.trim());
                setNewRoom('');
              }}
            >
              Set room
            </button>
          </div>
        </div>
      )}

      {rec.isError && <RecordError error={rec.error} />}
      {last && <ReadingCard spot={last} />}
      {neighbours > 0 && (
        <p className="small muted" data-testid="neighbour-count">
          {neighbours} neighbouring network{neighbours === 1 ? '' : 's'} used as landmarks (identities never shown).
        </p>
      )}

      <h3>Spots ({analysis.spots.length})</h3>
      {analysis.spots.length === 0 ? (
        <p className="small muted">No spots yet.</p>
      ) : (
        <div className="table-wrap">
          <table className="table" data-testid="spot-list">
            <thead>
              <tr>
                <th>#</th>
                <th>Room</th>
                <th>Position</th>
                <th>RSSI</th>
                <th>Band</th>
                <th>Time</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {analysis.spots.map((s, i) => (
                <tr key={s.id} data-testid={`spot-${s.id}`}>
                  <td>{i + 1}</td>
                  <td>{s.room ?? '—'}</td>
                  <td>{s.x !== null && s.y !== null ? `${s.x}, ${s.y}` : '—'}</td>
                  <td>{fmtNum(s.link.rssi_dbm, 0, ' dBm')}</td>
                  <td>{fmtBand(s.link.band)}</td>
                  <td>{formatDateTime(s.at)}</td>
                  <td>
                    <button type="button" className="btn btn-small" aria-label={`Delete spot ${i + 1}`} disabled={del.isPending} onClick={() => del.mutate(s.id)}>
                      Delete
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {del.isError && <ActionError error={del.error} action="Could not delete the spot" />}

      {!finished && (
        <p>
          <button
            type="button"
            className="btn"
            disabled={fin.isPending || walking || rec.isPending}
            onClick={() => fin.mutate(id)}
          >
            Finish survey
          </button>
        </p>
      )}
      {fin.isError && <ActionError error={fin.error} action="Could not finish the survey" />}
    </section>
  );
}
