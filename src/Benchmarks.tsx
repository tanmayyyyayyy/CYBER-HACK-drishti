import { useEffect, useState } from 'react';
import { api, BenchmarkRun, Clip } from './api';
import { useLocale } from './i18n';

export default function Benchmarks({ clips }: { clips: Clip[] }) {
  const { t } = useLocale();
  const [runs, setRuns] = useState<BenchmarkRun[]>([]);
  const [clip, setClip] = useState('');
  const [count, setCount] = useState(8);
  const [annotations, setAnnotations] = useState<unknown>(null);
  const [labelFile, setLabelFile] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [download, setDownload] = useState('');
  useEffect(() => {
    let alive = true;
    const refresh = () => api.benchmarks().then(rows => { if (alive) setRuns(rows); }).catch(err => { if (alive) setError(String(err.message)); });
    void refresh();
    const timer = window.setInterval(() => void refresh(), 2500);
    return () => { alive = false; clearInterval(timer); };
  }, []);
  useEffect(() => {
    const url = URL.createObjectURL(new Blob([JSON.stringify(runs, null, 2)], { type: 'application/json' }));
    setDownload(url);
    return () => URL.revokeObjectURL(url);
  }, [runs]);
  const selected = clip || clips[0]?.id || '';
  const active = runs.some(run => ['queued', 'running'].includes(run.status));
  return <section className="panel benchmark-panel" style={{ padding: '1.25rem' }}>
    <h2>{t('Benchmarks')}</h2>
    <p>{t('Measure person and face detection on your video. Add checked labels to calculate precision, recall and F1.')}</p>
    <form className="intake-form" onSubmit={async event => {
      event.preventDefault(); setBusy(true); setError('');
      try { const run = await api.startBenchmark(selected, count, annotations); setRuns(rows => [run, ...rows.filter(row => row.id !== run.id)]); }
      catch (err) { setError(err instanceof Error ? err.message : String(err)); }
      finally { setBusy(false); }
    }}>
      <label className="field-group"><span>{t('CCTV video')}</span><select value={selected} onChange={e => { setClip(e.target.value); setAnnotations(null); setLabelFile(''); }}>{clips.map(item => <option key={item.id} value={item.id}>{item.filename}</option>)}</select></label>
      <label className="field-group"><span>{t('Frames to test')}</span><input type="number" min={1} max={30} required value={count} onChange={e => setCount(Number(e.target.value))} disabled={annotations !== null} /></label>
      <details><summary>{t('Add accuracy labels')}</summary>
        <p>{t('Label every visible person and face in each selected frame. Boxes use left, top, right, bottom between 0 and 1. Empty arrays mean no object is present. Labels override frame count.')}</p>
        <pre style={{ whiteSpace: 'pre-wrap' }}>{JSON.stringify([{ time: 20, person: [[0.1,0.2,0.6,0.9]], face: [[0.2,0.2,0.3,0.4]] }], null, 2)}</pre>
        <p>{t('The example only explains the format. Supply your own checked boxes.')}</p>
        <input key={selected + labelFile} type="file" accept=".json,application/json" aria-label={t('Add accuracy labels')} onChange={async e => {
          const file = e.target.files?.[0]; setAnnotations(null); setLabelFile(''); setError('');
          if (!file) return;
          try { if (file.size > 1000000) throw new Error('Label file must be smaller than 1 MB.'); const data = JSON.parse(await file.text()); if (!Array.isArray(data) || !data.length) throw new Error('Provide an array of labelled frames.'); setAnnotations(data); setLabelFile(file.name); }
          catch (err) { setError(err instanceof Error ? err.message : String(err)); }
        }} />
        {labelFile && <p>{labelFile} <button type="button" className="text-button" onClick={() => { setAnnotations(null); setLabelFile(''); }}>{t('Clear')}</button></p>}
      </details>
      <button className="button button-primary" disabled={!selected || busy || active}>{t(busy || active ? 'Benchmark in progress' : 'Run benchmark')}</button>
    </form>
    {error && <p role="alert" className="error-banner">{error}</p>}
    <a className="text-button" href={download} download="drishti-benchmarks.json">{t('Download results')}</a>
    {runs.map(run => <article key={run.id} style={{ borderTop: '1px solid #ccd5de', marginTop: '1rem', paddingTop: '1rem' }}>
      <strong>{run.clipName}</strong><p role="status">{t(run.status)} · {run.completedFrames}/{run.sampleCount} · {new Date(run.createdAt).toLocaleString()}</p>
      {run.error && <p className="error-banner">{run.error}</p>}
      {run.rows && <div className="table-scroll"><table className="data-table"><thead><tr>{['Model','Mean ms','P95 ms','Inference FPS','Precision','Recall','F1','TP / FP / FN'].map(title => <th key={title}>{title}</th>)}</tr></thead><tbody>{run.rows.map(row => {
        const percent = (value: number | null | undefined) => value == null ? '—' : (value * 100).toFixed(1) + '%';
        return <tr key={row.model}><td>{row.model}</td><td>{row.meanMs.toFixed(1)}</td><td>{row.p95Ms.toFixed(1)}</td><td>{row.inferenceFPS.toFixed(1)}</td><td>{percent(row.accuracy?.precision)}</td><td>{percent(row.accuracy?.recall)}</td><td>{percent(row.accuracy?.f1)}</td><td>{row.accuracy ? `${row.accuracy.tp} / ${row.accuracy.fp} / ${row.accuracy.fn}` : t('Labels needed')}</td></tr>;
      })}</tbody></table></div>}
      {run.methodology && <p>{run.methodology}</p>}
    </article>)}
  </section>;
}
