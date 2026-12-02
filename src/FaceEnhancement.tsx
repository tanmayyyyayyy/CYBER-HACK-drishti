import { useState } from 'react';
import './face-comparison.css';
import { api, type Analysis, type Candidate, type FaceEnhancement, type PersonReviewGroup } from './api';
import { useLocale } from './i18n';

export default function CrossCameraFaceReview({ analyses, initialCandidateId }: { analyses: Analysis[]; initialCandidateId?: string }) {
  const [ids, setIds] = useState<string[]>(initialCandidateId ? [initialCandidateId] : []);
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<FaceEnhancement | null>(null);
  const sources = analyses.filter((item) =>
    item.status === 'completed' && item.candidates.some((crop) => crop.trackId > 0),
  );
  const selected = sources.flatMap((item) => item.candidates.filter((crop) => ids.includes(crop.id)));
  const ready = selected.length >= 4 && selected.length <= 5;

  function toggle(crop: Candidate) {
    setIds(ids.includes(crop.id) ? ids.filter((id) => id !== crop.id) : [...ids, crop.id]);
    setConfirmed(false);
    setResult(null);
    setError('');
  }

  async function combine() {
    setBusy(true);
    setError('');
    setResult(null);
    try {
      setResult(await api.enhanceFaces(selected.map((crop) => crop.id)));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Face enhancement failed.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel intake-panel cross-camera-review">
      <h2>Best face from 4–5 frames</h2>
      <p>Choose four or five frames of the same person from one clip or several clips. Pick one person track per clip.</p>
      {sources.map((item) => (
        <details key={item.id}>
          <summary title={item.clipName}>
            <span className="cross-camera-source-name">{item.clipName}</span>
            <small>{item.transactionTime} · {item.candidates.length} face crops</small>
          </summary>
          <div className="cross-camera-crops">
            {item.candidates.filter((crop) => crop.trackId > 0).map((crop) => {
              const checked = ids.includes(crop.id);
              const otherTrack = selected.some((other) => other.clipId === crop.clipId &&
                (other.trackId !== crop.trackId || other.analysisId !== crop.analysisId));
              return (
                <label key={crop.id} className="cross-camera-crop" data-selected={checked}>
                  <img src={crop.imageUrl} alt={`Track ${crop.trackId} at ${crop.timeLabel}`} loading="lazy" />
                  <span><input type="checkbox" checked={checked} onChange={() => toggle(crop)}
                    disabled={busy || (!checked && (otherTrack || selected.length >= 5))} /> Track {crop.trackId} · {crop.timeLabel}</span>
                </label>
              );
            })}
          </div>
        </details>
      ))}
      {!sources.length && <p>Complete footage analysis to see tracks with visible face crops.</p>}
      {selected.length > 0 && (
        <div className="cross-camera-crops">
          {selected.map((crop) => (
            <figure key={crop.id} className="cross-camera-selected">
              <img src={crop.imageUrl} alt={`Selected track ${crop.trackId}`} />
              <figcaption>
                <a href={`/api/clips/${crop.clipId}/video#t=${crop.time}`} target="_blank" rel="noreferrer" title={sources.find((item) => item.id === crop.analysisId)?.clipName}>
                  Video dekhein · {crop.timeLabel}
                </a>
                {result?.frameScores.find((item) => item.id === crop.id)?.score != null &&
                  <small> · {result.frameScores.find((item) => item.id === crop.id)?.score}/100</small>}
              </figcaption>
            </figure>
          ))}
        </div>
      )}
      <label className="cross-camera-confirm">
        <input type="checkbox" checked={confirmed && ready} disabled={!ready || busy}
          onChange={(event) => setConfirmed(event.target.checked)} /> I confirm these frames show the same person.
      </label>
      <div>
        <button className="button button-compact cross-camera-action" type="button" disabled={!ready || !confirmed || busy}
          onClick={() => void combine()}>{busy ? 'Aligning and scoring frames…' : 'Generate best face image'}</button>
      </div>
      {error && <p role="alert">{error}</p>}
      {result && <FaceResult result={result} sources={sources} />}
    </section>
  );
}


function FaceResult({ result, sources }: { result: FaceEnhancement; sources: Analysis[] }) {
  const frames = result.sourceFrames ?? result.sources;
  return (
    <figure className="cross-camera-result">
      {result.bestOriginal ? (
        <div className="face-result-comparison">
          <figure><img src={result.bestOriginal.imageUrl} alt="Highest-scoring original face crop" />
            <figcaption>Best original · {result.bestOriginalScore}/100 · {result.bestOriginal.timeLabel}</figcaption>
          </figure>
          <figure><img src={result.imageUrl} alt="Multi-frame face picture for review" />
            <figcaption>{result.fused ? 'Aligned local blend' : 'Drishti local enhancement'} · review only</figcaption>
          </figure>
        </div>
      ) : <img src={result.imageUrl} alt={result.fused ? 'Multi-frame enhanced crop' : 'Best original face crop'} />}
      <figcaption>
        <strong>{result.fused ? `Combined from ${frames.length} frames` : 'Best picture · locally enhanced'} · {result.quality.score}/100</strong>
        {result.fallbackReason && <p>{result.fallbackReason}</p>}
        {result.nearbyFusion && <p>Aligned nearby source frames around a selected crop. Review image.</p>}
        <p>Best original {result.bestOriginalScore}/100. Quality estimates how usable the image is for face comparison.</p>
        {result.quality.metrics && <p>
          Sharpness {result.quality.metrics.sharpness} · Lighting {result.quality.metrics.illumination} ·
          Pose {result.quality.metrics.pose} · Size {result.quality.metrics.faceSize} ·
          Detector confidence {result.quality.metrics.confidence}
        </p>}
        <details>
          <summary>How the score works</summary>
          <p>Sharpness 32%, lighting 22%, pose 20%, face size 14%, and detector confidence 12%. Possible occlusion reduces the score.</p>
        </details>
        {result.quality.flags.length > 0 && <p>{result.quality.flags.join(' · ')}</p>}
        <a href={result.imageUrl} download="drishti-final-face.png">Download final image</a>
        <ul>{frames.map((source) => (
          <li key={`${source.clipId}:${source.time}`}>{sources.find((item) => item.id === source.analysisId)?.clipName ?? 'Source video'} · <a href={`/api/clips/${source.clipId}/video#t=${source.time}`} target="_blank" rel="noreferrer">{source.timeLabel}</a> · Track {source.trackId}</li>
        ))}</ul>
      </figcaption>
    </figure>
  );
}

const enhancementFlags = new Set([
  'low resolution', 'low face confidence', 'partial face', 'possible mask', 'possible helmet', 'possible cap / headgear',
]);

export function compareReviewFrames(a: Candidate, b: Candidate) {
  const rank = (frame: Candidate) => frame.score + (frame.metrics.pose || 0) * .12
    - frame.flags.reduce((penalty, flag) => penalty + (enhancementFlags.has(flag) ? 12 : flag === 'turned face' ? 10 : 0), 0);
  return Number(a.flags.includes('green line artifact')) - Number(b.flags.includes('green line artifact'))
    || Number(b.flags.every((flag) => !enhancementFlags.has(flag)))
    - Number(a.flags.every((flag) => !enhancementFlags.has(flag)))
    || rank(b) - rank(a) || a.time - b.time || a.id.localeCompare(b.id);
}

export function SelectedBestPicture({ frame }: { frame: Candidate }) {
  const [stage, setStage] = useState<'choose' | 'extracted' | 'enhanced'>('choose');
  const enhancedUrl = `${frame.enhancedUrl}?single_frame=true`;
  const canEnhance = !frame.flags.some((flag) => enhancementFlags.has(flag));
  if (frame.reviewStatus === 'rejected') return null;
  return <section className="track-face-picture" aria-label="Best picture">
    <h3>Best picture for this group</h3>
    <p>Top-ranked shortlisted frame · {frame.timeLabel} · {Math.round(frame.score)}/100</p>
    {stage === 'choose' ? <button type="button" className="button button-primary" onClick={() => setStage('extracted')}>
      Extract best picture from shortlist
    </button> : <>
      <div className="face-result-comparison">
        <figure>
          <img src={frame.imageUrl} alt="Original best picture from the shortlist" />
          <figcaption>Original best picture · {frame.timeLabel}</figcaption>
        </figure>
        {stage === 'enhanced' && canEnhance && <figure>
          <img src={enhancedUrl} alt="Enhanced version of the same best picture" />
          <figcaption>Enhanced best picture · review only</figcaption>
        </figure>}
      </div>
      <a className="button button-outline button-compact" href={frame.imageUrl} download="drishti-best-original.jpg">Download original crop</a>{' '}
      {stage === 'extracted' && canEnhance ? <button type="button" className="button button-primary" onClick={() => setStage('enhanced')}>
        Enhance best picture
      </button> : stage === 'enhanced' && canEnhance ? <a className="button button-outline button-compact" href={enhancedUrl} download="drishti-best-enhanced.jpg">Download enhanced picture</a> : null}
      {frame.flags.some((flag) => enhancementFlags.has(flag) || flag === 'green line artifact') && <p>Limited source detail. Check the original crop when reviewing the enhancement.</p>}
    </>}
  </section>;
}

export function TrackFacePicture({ analysis, frames, personGroup, onResult }: { analysis: Analysis; frames: Candidate[]; personGroup?: PersonReviewGroup; onResult?: (result: FaceEnhancement) => void }) {
  const { t } = useLocale();
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<FaceEnhancement | null>(null);
  const [framePage, setFramePage] = useState(0);
  const track = String(frames[0].trackId).padStart(2, '0');
  const personLabel = personGroup?.label ?? `Track ${track}`;
  const chronologicalFrames = [...frames].sort((a, b) => a.time - b.time);
  const visibleFrames = chronologicalFrames.slice(framePage * 24, (framePage + 1) * 24);
  const scope = frames.every((frame) => frame.reviewStatus === 'selected') ? 'marked' : 'available';
  const reviewRank = (frame: Candidate) => {
    const flagPenalty: Record<string, number> = {
      'turned face': 12,
      'partial face': 18,
      'possible cap / headgear': 18,
      'possible helmet': 18,
      'possible mask': 10,
      'low face confidence': 4,
      'soft focus': 3,
    };
    const penalty = frame.flags.reduce((sum, flag) => sum + (flagPenalty[flag] || 0), 0);
    const pose = frame.metrics.pose || 0;
    return frame.score + Math.max(0, pose - 50) * 0.12 - penalty;
  };
  const bestFrame = [...frames].sort((a, b) => reviewRank(b) - reviewRank(a) || b.time - a.time)[0];
  const fusionFrames = [...frames].sort((a, b) => reviewRank(b) - reviewRank(a) || a.time - b.time).slice(0, 5);
  const enhancementLimited = bestFrame.flags.some((flag) =>
    ['low resolution', 'low face confidence', 'partial face', 'possible mask', 'possible helmet', 'possible cap / headgear'].includes(flag),
  );

  async function generate() {
    setBusy(true);
    setResult(null);
    setError('');
    try {
      const picture = await api.enhanceFaces(fusionFrames.map((frame) => frame.id), true);
      setResult(picture);
      onResult?.(picture);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Could not generate the review picture.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="track-face-picture" aria-label="Drishti Image Enhancer">
      <h3>{t('Drishti Image Enhancer')} · {personLabel}</h3>
      <p>{t('Local processing only. Original CCTV frames stay unchanged; the enhanced review image is clearly labelled.')}</p>
      <div className="face-result-comparison">
        <figure><img src={bestFrame.imageUrl} alt="Best ranked original CCTV face crop" /><figcaption>Best original · {bestFrame.timeLabel} · {Math.round(bestFrame.score)}/100</figcaption></figure>
        {enhancementLimited ? <div className="enhancement-withheld" role="note">
          <strong>{t('Enhanced view withheld')}</strong>
          <span>{bestFrame.flags.join(' · ')}. {t('Enlarging this frame may create misleading detail, including eyewear. Review the original video instead.')}</span>
        </div> : <figure><img src={bestFrame.enhancedUrl} alt="Drishti locally enhanced face crop" /><figcaption>{t('Locally enhanced crop | review only')}</figcaption></figure>}
      </div>
      <a className="button button-outline button-compact" href={bestFrame.imageUrl} download={`drishti-best-frame-${bestFrame.timeLabel.replace(/:/g, '-')}.jpg`}>{t('Download best image')}</a>
      {!enhancementLimited && <a className="button button-outline button-compact" href={bestFrame.enhancedUrl} download={`drishti-track-${track}-enhanced.jpg`}>{t('Download enhanced review image')}</a>}
      <p>{t('Glasses, masks, and clothing are not reliably classified here. Enhancement can also alter fine detail; verify observations against the unedited original video.')}</p>
      <details className="source-frame-disclosure">
        <summary><strong>{t('All extracted source frames')} · {frames.length}</strong><span>{t('Show frames, notes and review options')}</span></summary>
        <div className="source-frame-disclosure-content">
          <div className="person-frame-heading"><span>{personGroup?.groupingMethod ?? 'Grouped by person track'} · {t('Same-person grouping is a review aid and requires investigator confirmation.')}</span>
            {personGroup && <a className="button button-outline button-compact" href={`/api/analyses/${analysis.id}/persons/${personGroup.id}/frames.zip`} download={`${personGroup.id}-all-frames.zip`}>{t('Download frames + review context')}</a>}
          </div>
          <div className="person-source-frame-grid">{visibleFrames.map((frame) => <a key={frame.id} href={frame.frameUrl} target="_blank" rel="noreferrer" title={`Open original video frame at ${frame.timeLabel}`}>
            <img src={frame.frameUrl} alt={`Original source frame at ${frame.timeLabel}, track ${frame.trackId}`} loading="lazy" />
            <span>{frame.timeLabel} · Track {String(frame.trackId).padStart(2, '0')}</span>
          </a>)}</div>
          {chronologicalFrames.length > 24 && <div className="candidate-pagination"><span>Showing {framePage * 24 + 1}–{Math.min((framePage + 1) * 24, chronologicalFrames.length)} of {chronologicalFrames.length}</span>
            <button type="button" className="button button-outline button-compact" disabled={framePage === 0} onClick={() => setFramePage((page) => Math.max(0, page - 1))}>{t('Previous')}</button>
            <button type="button" className="button button-outline button-compact" disabled={(framePage + 1) * 24 >= chronologicalFrames.length} onClick={() => setFramePage((page) => page + 1)}>{t('Next')}</button>
          </div>}
          <p>{frames.length} {scope} {frames.length === 1 ? 'frame' : 'frames'} available for review. {t('The combined review image uses up to five highest-ranked frames. Every original remains available above.')}</p>
          {frames.length >= 4 ? <>
            <label className="cross-camera-confirm">
              <input type="checkbox" checked={confirmed} disabled={busy}
                onChange={(event) => setConfirmed(event.target.checked)} /> {t('I confirm these frames show the same person.')}
            </label>
            <button type="button" className="button button-outline button-compact cross-camera-action" disabled={!confirmed || busy}
              onClick={() => void generate()}>{busy ? 'Combining frames locally…' : 'Create combined review image'}</button>
          </> : <p>{t('Four compatible frames are required to combine images. The single-frame enhancement is available above.')}</p>}
          {busy && <span className="sr-only" role="status">{t('Checking frame quality')}</span>}
          {error && <p role="alert">{error}</p>}
          {result && <FaceResult result={result} sources={[analysis]} />}
        </div>
      </details>
    </section>
  );
}
