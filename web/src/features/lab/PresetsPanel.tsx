import { useId, useState } from 'react';
import { useLabPresets, useLabRun, useRunExperiment } from '../../api/lab';
import type { ExperimentManifest } from '../../api/types';
import { ActionError, ErrorNote, Loading } from '../../components/QueryState';
import { kindLabel, parseManifest } from './lab';

/** Built-in experiment manifests, one card each, with Run and an advanced JSON editor. */
export function PresetsPanel() {
  const presets = useLabPresets();
  return (
    <section className="section-gap" aria-labelledby="lab-presets-h">
      <h2 id="lab-presets-h">Presets</h2>
      {presets.isPending ? (
        <Loading what="presets" />
      ) : presets.isError ? (
        <ErrorNote error={presets.error} what="presets" />
      ) : presets.data.items.length === 0 ? (
        <p className="muted">No presets available.</p>
      ) : (
        <div className="grid">
          {presets.data.items.map((p, i) => (
            <PresetCard key={`${p.kind}-${p.name}-${i}`} preset={p} />
          ))}
        </div>
      )}
    </section>
  );
}

export function PresetCard({ preset }: { preset: ExperimentManifest }) {
  const run = useRunExperiment();
  const active = useLabRun();
  const [text, setText] = useState(() => JSON.stringify(preset, null, 2));
  const [parseError, setParseError] = useState<string | null>(null);
  const uid = useId();
  const busy = active !== null || run.isPending;

  const runEdited = () => {
    const parsed = parseManifest(text);
    if (!parsed.ok) {
      setParseError(parsed.error);
      return;
    }
    setParseError(null);
    run.mutate(parsed.manifest);
  };

  return (
    <article className="card lab-card" data-testid="preset-card" aria-labelledby={`${uid}-h`}>
      <h3 id={`${uid}-h`}>{preset.name}</h3>
      <dl className="kv small">
        <dt>Kind</dt>
        <dd>{kindLabel(preset.kind)}</dd>
        <dt>Seed</dt>
        <dd className="mono">{preset.seed}</dd>
        <dt>Replicates</dt>
        <dd>{preset.replicates}</dd>
      </dl>
      <div className="actions">
        <button
          type="button"
          className="btn btn-primary"
          disabled={busy}
          aria-label={`Run ${preset.name}`}
          onClick={() => {
            setParseError(null);
            run.mutate(preset);
          }}
        >
          {run.isPending ? 'Starting…' : 'Run'}
        </button>
      </div>
      <details className="lab-editor">
        <summary>Edit manifest</summary>
        <div className="field">
          <label htmlFor={`${uid}-json`} className="small">
            Manifest JSON (advanced)
          </label>
          <textarea
            id={`${uid}-json`}
            className="mono lab-json"
            rows={14}
            spellCheck={false}
            value={text}
            aria-invalid={parseError !== null}
            onChange={(e) => {
              setText(e.target.value);
              setParseError(null);
            }}
          />
          {parseError && (
            <p className="field-error" role="alert" data-testid="manifest-error">
              {parseError}
            </p>
          )}
        </div>
        <div className="actions">
          <button type="button" className="btn" disabled={busy} onClick={runEdited}>
            Run edited manifest
          </button>
          <button
            type="button"
            className="btn"
            onClick={() => {
              setText(JSON.stringify(preset, null, 2));
              setParseError(null);
            }}
          >
            Reset
          </button>
        </div>
      </details>
      {run.isError && <ActionError error={run.error} action="Could not start the experiment" />}
    </article>
  );
}
