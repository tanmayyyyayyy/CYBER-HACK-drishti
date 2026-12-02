import Benchmarks from './Benchmarks';
import ClipVisibilityPanel, { useClipVisibility } from './ClipVisibility';
import LoginHeadline from './LoginHeadline';
import Logo from './Logo';
import CrossCameraFaceReview, { SelectedBestPicture, compareReviewFrames } from './FaceEnhancement';
import GeometryResearch from './GeometryResearch';
import { LocaleProvider, ProductLanguage, useLocale } from './i18n';
import { ChangeEvent, FormEvent, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import {
  Activity, AlertCircle, AlertTriangle, ArrowDownRight, ArrowRight, BadgeCheck, BarChart3,
  Camera, Check, CheckCircle2, ChevronDown, ChevronRight, Clock3, Crosshair,
  Database, Download, Eye, EyeOff, FileClock, FileCode2, FileSearch, FileSpreadsheet, FileVideo2,
  Fingerprint, FolderOpen, Gauge, HardDrive, History, House, Link2, LoaderCircle, LogOut,
  LockKeyhole, Menu, Pencil, Play, Plus, Radio, RefreshCw, RotateCcw, Search, ScanFace,
  Shield, ShieldAlert, ShieldCheck, SlidersHorizontal, Sparkles, Square, Trash2, Upload, UserRoundCheck,
  UsersRound, Video, X,
} from 'lucide-react';
import {
  api, Analysis, AuditIntegrity, AuditItem, AuthUser, CameraSlot, Candidate, CaseDossier, CaseJourney, Clip,
  DatabaseBackup, EventItem, FaceVisibility, formatBytes, formatDuration, Health, JournalRow, MAX_CLIP_BYTES,
  LiveEvidenceResponse, LiveEvidenceSubject, LiveIncident, ReportsData, SecurityOverview, StreamDetection, StreamsResponse, WatchlistEntry,
} from './api';

type Page = 'benchmarks' | 'surveillance' | 'desk' | 'intel' | 'library' | 'search' | 'reports' | 'audit' | 'review' | 'geometry' | 'visibility' | 'accounts' | 'security';
type Toast = { kind: 'success' | 'error'; message: string } | null;
type SlotModalTarget = { channelId: string; streamId: string; replaceClipId?: string; mode?: 'file' | 'ipcam' } | null;

const pageCopy: Record<Page, { title: string; subtitle: string }> = {
  benchmarks: { title: 'Benchmarks', subtitle: 'Model speed and labelled detection results' },
  desk: { title: 'ATM video review', subtitle: 'Review CCTV footage, transaction windows, face frames, and case evidence.' },
  surveillance: { title: 'Real-Time Detection Console (Local Sandbox)', subtitle: 'Optional real-time local/IP-Webcam AI monitor that collects suspicious scene & face DB evidence automatically and alerts on repeat appearances (no live bank CCTV link).' },
  intel: { title: 'Case intel & journey', subtitle: 'Multi-camera suspect reconstruction, live SFace watchlist & courtroom readiness brief.' },
  library: { title: 'Video library', subtitle: 'Four local evidence channels with upload, replace, delete, FFmpeg normalization & container forensics.' },
  search: { title: 'Cross-clip search', subtitle: 'Search SFace 128-D face embeddings across other uploaded clips.' },
  reports: { title: 'Reports & analytics', subtitle: 'Forensic metrics, reliability flags, and 4-stream person detection telemetry.' },
  audit: { title: 'Audit trail', subtitle: 'Tamper-evident hash-linked operator actions and surveillance alerts.' },
  review: { title: 'Review face pictures', subtitle: 'Choose a picture to check it against the original video.' },
  visibility: { title: 'CCTV visibility screening', subtitle: 'Review sampled frames and possible covering cues.' },
  geometry: { title: '3D facial geometry & occlusion research', subtitle: 'Inspect source-linked facial observations, time alignment, and analysis limits.' },
  accounts: { title: 'Access control', subtitle: 'Approve local investigator accounts and revoke access.' },
  security: { title: 'Security center', subtitle: 'Database health, SHA-256 sweeps, AES-256-GCM backups, and manifest seal verification.' },
};

function localOffsetSuffix(date: Date): string {
  const offset = -date.getTimezoneOffset();
  const sign = offset >= 0 ? '+' : '-';
  const minutes = Math.abs(offset);
  return `${sign}${String(Math.floor(minutes / 60)).padStart(2, '0')}:${String(minutes % 60).padStart(2, '0')}`;
}

function toDateTimeLocal(date: Date): string {
  const pad = (value: number) => String(value).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

function readableContainerName(formatName: string | undefined, filename: string): string {
  const extension = filename.split('.').pop()?.toLowerCase() || '';
  const aliases = (formatName || '').toLowerCase().split(',');
  if (aliases.includes('mov') || aliases.includes('mp4') || aliases.includes('3gp') || aliases.includes('3g2') || aliases.includes('mj2')) {
    if (extension === 'mov') return 'QuickTime MOV';
    if (extension === '3gp' || extension === '3g2') return '3GPP video';
    if (extension === 'mj2') return 'Motion JPEG 2000';
    return 'MP4 (ISO Base Media)';
  }
  if (aliases.includes('matroska') || extension === 'mkv') return 'Matroska (MKV)';
  if (aliases.includes('avi') || extension === 'avi') return 'AVI';
  if (aliases.includes('webm') || extension === 'webm') return 'WebM';
  if (aliases.includes('mpegts') || extension === 'ts' || extension === 'm2ts') return 'MPEG transport stream';
  if (aliases.includes('asf') || extension === 'wmv') return 'ASF / WMV';
  if (aliases.includes('h264') || extension === '264') return 'Raw H.264 stream';
  return formatName?.split(',').join(' / ') || (extension ? `${extension.toUpperCase()} video` : 'Undetermined');
}

function App() {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [setupRequired, setSetupRequired] = useState(false);
  const [authLoading, setAuthLoading] = useState(true);
  const [loginLanguage, setLoginLanguage] = useState<ProductLanguage>(() => {
    const saved = localStorage.getItem('drishti-login-language');
    return saved === 'hi' || saved === 'hinglish' || saved === 'en' ? saved : 'en';
  });
  useEffect(() => {
    let alive = true;
    void api.authBootstrap().then(async (bootstrap) => {
      if (!alive) return;
      setSetupRequired(bootstrap.needsAdministrator);
      if (bootstrap.authenticated) {
        try {
          const session = await api.authMe();
          if (alive) { setUser(session.user); setSetupRequired(false); }
        } catch {
          /* unauthenticated */
        }
      }
      if (alive) setAuthLoading(false);
    }).catch(() => {
      if (alive) setAuthLoading(false);
    });
    const expire = () => { setUser(null); setSetupRequired(false); };
    window.addEventListener('drishti:session-expired', expire);
    return () => { alive = false; window.removeEventListener('drishti:session-expired', expire); };
  }, []);

  const signOut = async () => {
    try { await api.authLogout(); } finally { setUser(null); }
  };
  if (authLoading) return <div className="auth-loading"><Logo /><strong>DRISHTI</strong><span>Checking local access…</span></div>;
  if (!user) return <AuthPortal setupRequired={setupRequired} language={loginLanguage} onLanguageChange={(language) => { setLoginLanguage(language); localStorage.setItem('drishti-login-language', language); }} onAuthenticated={(account) => { setSetupRequired(false); setUser(account); }} />;
  return <LocaleProvider language={loginLanguage} onLanguageChange={(language) => { setLoginLanguage(language); localStorage.setItem('drishti-login-language', language); }}><Workspace user={user} onSignOut={signOut} /></LocaleProvider>;
}

function Workspace({ user, onSignOut }: { user: AuthUser; onSignOut: () => Promise<void> }) {
  const { language, setLanguage, t } = useLocale();
  const [page, setPage] = useState<Page>('desk');
  const [clips, setClips] = useState<Clip[]>([]);
  const latestClipId = clips[0]?.id ?? '';
  const { data: latestVisibility } = useClipVisibility(latestClipId);
  const [cameras, setCameras] = useState<CameraSlot[]>([]);
  const [analyses, setAnalyses] = useState<Analysis[]>([]);
  const [events, setEvents] = useState<EventItem[]>([]);
  const [audit, setAudit] = useState<AuditItem[]>([]);
  const [auditIntegrity, setAuditIntegrity] = useState<AuditIntegrity | null>(null);
  const [health, setHealth] = useState<Health | null>(null);
  const [reportData, setReportData] = useState<ReportsData | null>(null);
  const [streamsState, setStreamsState] = useState<StreamsResponse | null>(null);
  const [watchlist, setWatchlist] = useState<WatchlistEntry[]>([]);
  const [selectedAnalysisId, setSelectedAnalysisId] = useState('');
  const [selectedCandidateId, setSelectedCandidateId] = useState('');
  const [searchReference, setSearchReference] = useState<(Candidate & { clipName: string }) | null>(null);
  const [toast, setToast] = useState<Toast>(null);
  const [clipUpload, setClipUpload] = useState<{ filename: string; percent: number } | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [smallNavOpen, setSmallNavOpen] = useState(false);
  const fileInput = useRef<HTMLInputElement>(null);
  const [uploadCameraId, setUploadCameraId] = useState('ATM-01');
  const [replaceClipId, setReplaceClipId] = useState('');
  const [slotModal, setSlotModal] = useState<SlotModalTarget>(null);
  const refreshInFlight = useRef(false);

  const refresh = useCallback(async (quiet = true) => {
    if (quiet && refreshInFlight.current) return;
    refreshInFlight.current = true;
    if (!quiet) setRefreshing(true);
    try {
      const [
        healthResult, clipsResult, camerasResult, analysesResult,
        eventsResult, auditResult, auditIntegrityResult, reportsResult,
        streamsResult, watchlistResult,
      ] = await Promise.allSettled([
        api.health(), api.clips(), api.cameras(), api.analyses(),
        api.events(), api.audit(), api.auditIntegrity(), api.reports(),
        api.streams(), api.watchlist(),
      ]);
      if (healthResult.status === 'fulfilled') setHealth(healthResult.value);
      if (clipsResult.status === 'fulfilled') setClips(clipsResult.value);
      if (camerasResult.status === 'fulfilled') setCameras(camerasResult.value);
      if (analysesResult.status === 'fulfilled') setAnalyses(analysesResult.value);
      if (eventsResult.status === 'fulfilled') setEvents(eventsResult.value);
      if (auditResult.status === 'fulfilled') setAudit(auditResult.value);
      if (auditIntegrityResult.status === 'fulfilled') setAuditIntegrity(auditIntegrityResult.value);
      if (reportsResult.status === 'fulfilled') setReportData(reportsResult.value);
      if (streamsResult.status === 'fulfilled') setStreamsState(streamsResult.value);
      if (watchlistResult.status === 'fulfilled') setWatchlist(watchlistResult.value);
      if ([healthResult, clipsResult, camerasResult, analysesResult].some((result) => result.status === 'rejected')) {
        if (!quiet) setToast({ kind: 'error', message: 'Could not reach the local API. Start the local server and retry.' });
      }
    } finally {
      refreshInFlight.current = false;
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void refresh(false);
    const timer = window.setInterval(() => void refresh(), 7000);
    return () => window.clearInterval(timer);
  }, [refresh]);

  useEffect(() => {
    if (!toast) return;
    const timer = window.setTimeout(() => setToast(null), 4500);
    return () => window.clearTimeout(timer);
  }, [toast]);

  const openReview = (analysisId: string) => {
    setSelectedAnalysisId(analysisId);
    setPage('review');
    setSmallNavOpen(false);
  };

  const openSearch = (candidate?: Candidate & { clipName: string }) => {
    setSearchReference(candidate ?? null);
    setSelectedCandidateId(candidate?.id ?? '');
    setPage('search');
    setSmallNavOpen(false);
  };

  const openSlotPicker = (cameraId: string, replaceId = '', defaultTab: 'file' | 'ipcam' = 'file') => {
    const streamId = cameraId.replace('ATM-', 'CAM-');
    setSlotModal({ channelId: cameraId, streamId, replaceClipId: replaceId, mode: defaultTab });
  };

  const triggerFilePicker = (cameraId: string, replaceId = '') => {
    setUploadCameraId(cameraId);
    setReplaceClipId(replaceId);
    setSlotModal(null);
    fileInput.current?.click();
  };

  const handleUpload = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    if (file.size > MAX_CLIP_BYTES) {
      setToast({ kind: 'error', message: 'This clip is larger than 20 GB. Export a shorter transaction window and retry.' });
      return;
    }
    setClipUpload({ filename: file.name, percent: 0 });
    setToast({ kind: 'success', message: `Uploading ${file.name}… keep this page open while the local video check finishes.` });
    try {
      const clip = await api.upload(file, uploadCameraId, replaceClipId, (percent) => setClipUpload({ filename: file.name, percent }));
      setClips((current) => [clip, ...current.filter((item) => item.id !== clip.id && item.id !== replaceClipId)]);
      setToast({ kind: 'success', message: replaceClipId ? `Replaced ${uploadCameraId} footage with ${clip.filename}.` : `${clip.filename} added to ${uploadCameraId}.` });
      setReplaceClipId('');
      await refresh();
    } catch (error) {
      setToast({ kind: 'error', message: error instanceof Error ? error.message : 'Upload failed.' });
    } finally { setClipUpload(null); }
  };

  const deleteSlotClip = async (clip: Clip) => {
    try {
      await api.deleteClip(clip.id);
      setToast({ kind: 'success', message: `${clip.filename} removed from ${clip.cameraId}.` });
      await refresh();
    } catch (error) {
      setToast({ kind: 'error', message: error instanceof Error ? error.message : 'Could not delete clip.' });
    }
  };

  const selectedAnalysis = analyses.find((item) => item.id === selectedAnalysisId);
  const pageMeta = pageCopy[page];

  const navButtons = (
    <nav className="main-nav" aria-label="Main navigation">
      <NavItem active={page === 'desk' || page === 'review'} label={t('Case desk')} icon={<House size={15} />} onClick={() => { setPage('desk'); setSmallNavOpen(false); }} />
      <NavItem active={page === 'library'} label={t('Saved videos')} icon={<Camera size={15} />} onClick={() => { setPage('library'); setSmallNavOpen(false); }} />
      <NavItem active={page === 'search'} label={t('Face search')} icon={<ScanFace size={15} />} onClick={() => openSearch()} />
      <details className="more-nav">
        <summary>{t('More tools')} <ChevronDown size={14} /></summary>
        <div className="more-nav-list" onClick={(event) => {
          if ((event.target as HTMLElement).closest('button')) event.currentTarget.closest('details')?.removeAttribute('open');
        }}>
          <NavItem active={page === 'surveillance'} label={t('Live cameras')} icon={<Radio size={15} />} onClick={() => { setPage('surveillance'); setSmallNavOpen(false); }} />
          <NavItem active={page === 'intel'} label={t('Case history')} icon={<ShieldAlert size={15} />} onClick={() => { setPage('intel'); setSmallNavOpen(false); }} />
          <NavItem active={page === 'benchmarks'} label={t('Benchmarks')} icon={<Gauge size={15} />} onClick={() => { setPage('benchmarks'); setSmallNavOpen(false); }} />
          <NavItem active={page === 'reports'} label={t('Reports')} icon={<BarChart3 size={15} />} onClick={() => { setPage('reports'); setSmallNavOpen(false); }} />
          <NavItem active={page === 'audit'} label={t('Activity log')} icon={<FileClock size={15} />} onClick={() => { setPage('audit'); setSmallNavOpen(false); }} />
          <NavItem active={page === 'visibility'} label={t('CCTV visibility')} icon={<Eye size={15} />} onClick={() => { setPage('visibility'); setSmallNavOpen(false); }} />
          <NavItem active={page === 'geometry'} label={t('Geometry & occlusion')} icon={<Eye size={15} />} onClick={() => { setPage('geometry'); setSmallNavOpen(false); }} />
          {user.role === 'administrator' && <NavItem active={page === 'accounts'} label={t('Manage accounts')} icon={<UsersRound size={15} />} onClick={() => { setPage('accounts'); setSmallNavOpen(false); }} />}
          {user.role === 'administrator' && <NavItem active={page === 'security'} label={t('Security')} icon={<ShieldCheck size={15} />} onClick={() => { setPage('security'); setSmallNavOpen(false); }} />}
        </div>
      </details>
    </nav>
  );

  return (
    <div className="app-shell">
      <input id="clip-file-upload" name="clip_file" aria-hidden="true" tabIndex={-1} ref={fileInput} className="sr-only" type="file" accept="video/*,.mpeg,.mpg,.dav,.h264,.264,.ts,.m4v,.asf,.vob" onChange={handleUpload} />
      {clipUpload && <div className="clip-upload-status" role="status"><strong>{clipUpload.percent < 100 ? `Uploading ${clipUpload.filename} · ${clipUpload.percent}%` : `Preparing ${clipUpload.filename} · checking video`}</strong><progress max={100} value={clipUpload.percent} /><span>The clip appears in the list when local video validation is complete. Keep this page open.</span></div>}

      <header className="top-nav-shell">
        <div className="top-nav-inner">
          <div className="top-utility-row">
            <div className="brand-lockup">
              <button className="icon-button menu-toggle" aria-label="Open navigation" onClick={() => setSmallNavOpen(true)}><Menu size={20} /></button>
<Logo tone="light" />
              <div><strong>{t('Drishti')}</strong><span>{t('ATM video review')}</span></div>
            </div>

            <div className="top-utility-right">
              <div className="local-status"><span className={`status-orb ${health ? 'status-ready' : 'status-loading'}`} /><span>{health ? t('OFFLINE / LOCAL') : t('CONNECTING')}</span></div>
              <label className="language-switch"><span>{t('Language')}</span><select aria-label={t('Language')} value={language} onChange={(event) => setLanguage(event.target.value as ProductLanguage)}><option value="hi">हिन्दी</option><option value="en">English</option><option value="hinglish">Hinglish</option></select></label>
              <div className="profile-pill">
                <div className="profile-avatar">{user.displayName.slice(0, 2).toUpperCase()}</div>
                <div className="profile-copy"><strong>{user.displayName}</strong><span>{user.role === 'administrator' ? 'Administrator' : 'Investigator'}</span></div>
              </div>
              <button className="icon-button" aria-label="Sign out" title="Sign out" onClick={() => void onSignOut()}><LogOut size={18} /></button>
            </div>
          </div>

          <div className="top-tabs-row">
            {navButtons}
            {latestVisibility?.possibleCover && page !== 'visibility' && (
              <button type="button" className="button button-outline button-compact" onClick={() => setPage('visibility')}>
                Review possible face covering
              </button>
            )}

          </div>
        </div>
      </header>

      <aside className={`mobile-drawer ${smallNavOpen ? 'mobile-drawer-open' : ''}`}>
        <div className="form-row">
          <div className="brand-lockup"><Logo tone="light" /><div><strong>DRISHTI</strong><span>PS04 COMMAND</span></div></div>
          <button className="icon-button" aria-label="Close navigation" onClick={() => setSmallNavOpen(false)}><X size={18} /></button>
        </div>
        {navButtons}
      </aside>
      {smallNavOpen && <button className="nav-scrim" aria-label="Close navigation" onClick={() => setSmallNavOpen(false)} />}

      <main className="main-column">
        <div className="page-wrap">
          {page !== 'desk' && <div className="page-heading">
            <div><h1>{t(pageMeta.title)}</h1><p>{t(pageMeta.subtitle)}</p></div>
            <div className="page-actions">

              <button className="button button-primary button-compact" onClick={() => setPage('desk')}>{t('Back to case review')}</button>

              <button className="button button-outline button-compact" onClick={() => void refresh(false)} disabled={refreshing}>
                <RefreshCw size={15} className={refreshing ? 'spin' : ''} /> Refresh
              </button>
            </div>
          </div>}

          {page === 'surveillance' && (
            <SurveillanceWall
              state={streamsState}
              events={events}
              watchlist={watchlist}
              onRefresh={refresh}
              onOpenSlotModal={(streamId, mode) => setSlotModal({ channelId: streamId.replace('CAM-', 'ATM-'), streamId, mode })}
              onCaptureToDesk={() => { setPage('desk'); void refresh(); }}
              onToast={setToast}
            />
          )}
          {page === 'desk' && (
            <CaseDesk
              clips={clips}
              cameras={cameras}
              analyses={analyses}
              health={health}
              events={events}
              onAddOrChange={(camId, replaceId) => openSlotPicker(camId, replaceId, 'file')}
              onDeleteClip={(clip) => void deleteSlotClip(clip)}
              onReview={openReview}
              onRefresh={() => refresh(false)}
              onToast={setToast}
            />
          )}
          {page === 'intel' && (
            <CaseIntel
              watchlist={watchlist}
              onReview={openReview}
              onOpenSurveillance={() => setPage('surveillance')}
              onRefresh={refresh}
              onToast={setToast}
            />
          )}
          {page === 'library' && (
            <Library
              clips={clips}
              cameras={cameras}
              onAddOrChange={(camId, replaceId) => openSlotPicker(camId, replaceId, 'file')}
              onDelete={(clip) => void deleteSlotClip(clip)}
            />
          )}
          {page === 'review' && <Review analysisId={selectedAnalysisId} analysisSummary={selectedAnalysis} canAnchor={user.role === 'administrator'} onOpenSearch={openSearch} onToast={setToast} onRefresh={refresh} />}
          {page === 'visibility' && <section className="clip-visibility-page"><ClipVisibilityPanel clips={clips} /></section>}
          {page === 'geometry' && <GeometryResearch analyses={analyses} analysisId={selectedAnalysisId} onSelect={setSelectedAnalysisId} />}
          {page === 'search' && <SearchWorkspace analyses={analyses} candidateId={selectedCandidateId} reference={searchReference} onCandidateChange={setSelectedCandidateId} onReview={openReview} />}
          {page === 'benchmarks' && <Benchmarks clips={clips} />}
          {page === 'reports' && <Reports data={reportData} analyses={analyses} events={events} />}
          {page === 'audit' && <Audit items={audit} events={events} integrity={auditIntegrity} />}
          {page === 'accounts' && user.role === 'administrator' && <AccessControl currentUser={user} onToast={setToast} />}
          {page === 'security' && user.role === 'administrator' && <SecurityCenter onToast={setToast} />}
        </div>
      </main>

      {slotModal && (
        <SlotSourceModal
          target={slotModal}
          onClose={() => setSlotModal(null)}
          onChooseUpload={() => triggerFilePicker(slotModal.channelId, slotModal.replaceClipId || '')}
          onConnectIpCam={async (sourceUrl) => {
            await api.setStreamSource(slotModal.streamId, sourceUrl);
            if (!streamsState?.running) {
              await api.toggleStreams(true);
            }
            setToast({ kind: 'success', message: `${slotModal.streamId} connected to ${sourceUrl} with live AI detection.` });
            setSlotModal(null);
            setPage('surveillance');
            await refresh();
          }}
        />
      )}

      {toast && <div className={`toast toast-${toast.kind}`} role="status"><span>{toast.kind === 'success' ? <CheckCircle2 size={18} /> : <AlertCircle size={18} />}</span><p>{toast.message}</p><button aria-label="Dismiss message" onClick={() => setToast(null)}><X size={16} /></button></div>}
    </div>
  );
}

function SlotSourceModal({ target, onClose, onChooseUpload, onConnectIpCam }: {
  target: NonNullable<SlotModalTarget>;
  onClose: () => void;
  onChooseUpload: () => void;
  onConnectIpCam: (url: string) => Promise<void>;
}) {
  const [tab, setTab] = useState<'choose' | 'ipcam'>(target.mode === 'ipcam' ? 'ipcam' : 'choose');
  const [url, setUrl] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');

  const connect = async (e: FormEvent) => {
    e.preventDefault();
    if (!url.trim()) return;
    setBusy(true);
    setErr('');
    try {
      await onConnectIpCam(url.trim());
    } catch (error) {
      setErr(error instanceof Error ? error.message : 'Failed to connect stream.');
    } finally {
      setBusy(false);
    }
  };

  return createPortal(
    <div className="privacy-modal-backdrop" role="dialog" aria-modal="true" aria-label={`Assign footage or IP Webcam to ${target.channelId}`}>
      <div className="privacy-modal slot-modal">
        <div className="section-title">
          <div>
            <h2>{target.replaceClipId ? `Change ${target.channelId} / ${target.streamId} Source` : `Add Footage to ${target.channelId} / ${target.streamId}`}</h2>
            <p>Upload a recorded ATM CCTV video file or attach a live IP Webcam / local camera stream.</p>
          </div>
          <button className="icon-button" aria-label="Close source dialog" onClick={onClose}><X size={18} /></button>
        </div>

        {tab === 'choose' ? (
          <div className="slot-modal-tabs">
            <button type="button" className="slot-modal-option" onClick={onChooseUpload}>
              <strong><Upload size={17} /> Upload Video File</strong>
              <span>MP4, AVI, MOV, MKV, DAV, H264, TS. Stored locally with SHA-256 chain-of-custody.</span>
            </button>
            <button type="button" className="slot-modal-option" onClick={() => setTab('ipcam')}>
              <strong><Radio size={17} /> Connect IP Webcam / USB Cam</strong>
              <span>Paste Android IP Webcam (`http://...:8080` or `/video`), DroidCam, RTSP, or camera `0`.</span>
            </button>
          </div>
        ) : (
          <form className="intake-form" onSubmit={(e) => void connect(e)}>
            <label className="field-group" htmlFor="modal-ipcam-url">
              <span className="field-label">IP Webcam URL or Camera Index ({target.streamId})</span>
              <input
                id="modal-ipcam-url"
                name="modal_ipcam_url"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="e.g. http://192.168.1.50:8080/video or rtsp://... or 0"
                required
              />
            </label>
            {err && <div className="auth-error" style={{ margin: 0 }}><AlertCircle size={15} />{err}</div>}
            <div className="form-row">
              <button type="button" className="button button-outline button-compact" onClick={() => setTab('choose')}>Back</button>
              <button type="submit" className="button button-primary button-compact" disabled={busy || !url.trim()}>
                {busy ? <LoaderCircle size={14} className="spin" /> : <Radio size={14} />} Connect Live Stream
              </button>
            </div>
          </form>
        )}
      </div>
    </div>,
    document.body
  );
}

function SurveillanceWall({ state, events, watchlist, onRefresh, onOpenSlotModal, onCaptureToDesk, onToast }: {
  state: StreamsResponse | null;
  events: EventItem[];
  watchlist: WatchlistEntry[];
  onRefresh: () => void;
  onOpenSlotModal: (streamId: string, mode: 'file' | 'ipcam') => void;
  onCaptureToDesk: () => void;
  onToast: (toast: Toast) => void;
}) {
  const [detections, setDetections] = useState<StreamDetection[]>([]);
  const [liveDb, setLiveDb] = useState<LiveEvidenceResponse | null>(null);
  const [incidents, setIncidents] = useState<LiveIncident[]>([]);
  const [previewIncident, setPreviewIncident] = useState<LiveIncident | null>(null);
  const [busy, setBusy] = useState(false);
  const [capturing, setCapturing] = useState('');
  const [tick, setTick] = useState(0);
  const [frameTick, setFrameTick] = useState(0);
  const [camTarget, setCamTarget] = useState('CAM-03');
  const [ipUrl, setIpUrl] = useState('');
  const [camSaving, setCamSaving] = useState(false);
  const pollInFlight = useRef(false);

  const loadDetections = useCallback(async () => {
    if (pollInFlight.current) return;
    pollInFlight.current = true;
    try {
      const [detList, dbEvidence, incList] = await Promise.all([api.streamDetections(), api.liveEvidence(), api.liveIncidents()]);
      setDetections(detList);
      setLiveDb(dbEvidence);
      setIncidents(incList);
    } catch {
      /* ignore transient poll error */
    } finally {
      pollInFlight.current = false;
    }
  }, []);

  useEffect(() => {
    void loadDetections();
    const timer = window.setInterval(() => {
      void loadDetections();
      onRefresh();
      setTick((v) => v + 1);
    }, 3000);
    const frameTimer = window.setInterval(() => {
      if (state?.running) setFrameTick((v) => v + 1);
    }, 360);
    return () => { window.clearInterval(timer); window.clearInterval(frameTimer); };
  }, [loadDetections, onRefresh, state?.running]);

  const promoteLive = async (subject: LiveEvidenceSubject) => {
    try {
      await api.promoteLiveToWatchlist(subject.id, subject.subjectCode);
      onToast({ kind: 'success', message: `${subject.subjectCode} armed on live SFace watchlist across all cameras.` });
      await loadDetections();
      onRefresh();
    } catch (err) {
      onToast({ kind: 'error', message: err instanceof Error ? err.message : 'Could not arm live subject.' });
    }
  };

  const deleteLive = async (subject: LiveEvidenceSubject) => {
    try {
      await api.deleteLiveEvidence(subject.id);
      onToast({ kind: 'success', message: `Removed ${subject.subjectCode} from live DB evidence.` });
      await loadDetections();
      onRefresh();
    } catch (err) {
      onToast({ kind: 'error', message: err instanceof Error ? err.message : 'Could not remove live evidence.' });
    }
  };

  const clearLiveDb = async () => {
    try {
      await api.clearLiveEvidence();
      onToast({ kind: 'success', message: 'Cleared auto-collected live DB evidence & incident captures.' });
      await loadDetections();
      onRefresh();
    } catch (err) {
      onToast({ kind: 'error', message: err instanceof Error ? err.message : 'Could not clear live DB evidence.' });
    }
  };

  const deleteIncident = async (id: string) => {
    try {
      await api.deleteLiveIncident(id);
      await loadDetections();
    } catch (err) {
      onToast({ kind: 'error', message: err instanceof Error ? err.message : 'Could not delete incident snapshot.' });
    }
  };

  const toggle = async (running: boolean) => {
    setBusy(true);
    try {
      await api.toggleStreams(running);
      onToast({ kind: 'success', message: running ? 'Live person, face, occlusion & watchlist AI started.' : 'Surveillance streams paused.' });
      onRefresh();
    } catch (err) {
      onToast({ kind: 'error', message: err instanceof Error ? err.message : 'Could not toggle surveillance streams.' });
    } finally {
      setBusy(false);
    }
  };

  const applyCameraSource = async (streamId: string, sourceValue: string) => {
    setCamSaving(true);
    try {
      await api.setStreamSource(streamId, sourceValue);
      if (sourceValue !== 'default' && sourceValue !== 'clear' && !state?.running) {
        await api.toggleStreams(true);
      }
      const msg = sourceValue === 'clear'
        ? `${streamId} feed cleared.`
        : sourceValue === 'default'
          ? `${streamId} reset to default pilot state.`
          : `${streamId} connecting to ${sourceValue}…`;
      onToast({ kind: 'success', message: msg });
      onRefresh();
    } catch (err) {
      onToast({ kind: 'error', message: err instanceof Error ? err.message : 'Could not update camera feed.' });
    } finally {
      setCamSaving(false);
    }
  };

  const autoDiscoverPhone = async () => {
    setCamSaving(true);
    try {
      const res = await api.discoverStreams();
      if (!res.cameras.length) {
        onToast({ kind: 'error', message: 'No active IP Webcam found on Wi-Fi/hotspot (:8080/:4747). Start server in the app first.' });
        return;
      }
      const best = res.cameras[0];
      setIpUrl(best.streamUrl);
      await api.setStreamSource(camTarget, best.streamUrl);
      if (!state?.running) {
        await api.toggleStreams(true);
      }
      onToast({ kind: 'success', message: `Found ${best.server} on ${best.baseUrl} -> streaming on ${camTarget}!` });
      onRefresh();
    } catch (err) {
      onToast({ kind: 'error', message: err instanceof Error ? err.message : 'Auto-scan failed.' });
    } finally {
      setCamSaving(false);
    }
  };

  const clearAlerts = async () => {
    try {
      await api.clearStreamAlerts();
      onToast({ kind: 'success', message: 'Cleared stream alert notifications.' });
      onRefresh();
    } catch (err) {
      onToast({ kind: 'error', message: err instanceof Error ? err.message : 'Could not clear alerts.' });
    }
  };

  const capture = async (streamId: string) => {
    setCapturing(streamId);
    try {
      const clip = await api.captureStream(streamId);
      onToast({ kind: 'success', message: `Captured ${streamId} clip (${clip.filename}) into Case Desk.` });
      onCaptureToDesk();
    } catch (err) {
      onToast({ kind: 'error', message: err instanceof Error ? err.message : 'Capture failed.' });
    } finally {
      setCapturing('');
    }
  };

  const running = Boolean(state?.running);
  const totalPersons = (state?.streams || []).reduce((sum, s) => sum + s.personCount, 0);
  const totalFaces = (state?.streams || []).reduce((sum, s) => sum + (s.faceCount || 0), 0);
  const streamAlerts = events.filter((e) => e.kind.startsWith('stream.') || e.kind.startsWith('suspicious.'));
  const faceStreams = (state?.streams || []).filter((s) => s.hasFaceCapture);
  const activeWatchlistHits = (state?.streams || []).filter((s) => s.watchlistHit);
  const activeRepeatHits = (state?.streams || []).filter((s) => s.repeatHit);
  const dbSubjects = liveDb?.subjects || [];

  return (
    <div className="wall-layout">
      <div className="wall-control-bar">
        <div className="wall-control-top">
          <div className="wall-banner-left">
            <div className="wall-banner-icon"><Video size={20} /></div>
            <div>
              <strong>God&apos;s Eye 4-Stream Live AI &amp; IP Webcam Console</strong>
              <span>2 default pilot feeds (`CAM-01`, `CAM-02`) + 2 open slots (`CAM-03`, `CAM-04`). Faces auto-save to DB &amp; alert on repeat entry.</span>
            </div>
          </div>
          <div className="wall-banner-actions">
            <span className="recorded-chip">
              <span /> {totalPersons} PERSONS · {totalFaces} FACES · {liveDb?.summary.totalSubjects ?? 0} DB ({liveDb?.summary.repeatSubjects ?? 0} REPEAT) · {watchlist.length} WATCHLIST
            </span>
            {running ? (
              <button className="button button-outline" disabled={busy} onClick={() => void toggle(false)}>
                <Square size={15} /> Stop 4-Stream Pilot
              </button>
            ) : (
              <button className="button button-primary" disabled={busy} onClick={() => void toggle(true)}>
                <Play size={15} /> Start 4-Stream Live AI
              </button>
            )}
          </div>
        </div>

        <form className="ipcam-bar" onSubmit={(e) => { e.preventDefault(); if (ipUrl.trim()) void applyCameraSource(camTarget, ipUrl.trim()); }}>
          <label className="ipcam-label" htmlFor="ipcam-target"><Link2 size={15} /> Connect Live IP Webcam / USB Cam:</label>
          <select id="ipcam-target" name="cam_target" className="ipcam-select" value={camTarget} onChange={(e) => setCamTarget(e.target.value)}>
            <option value="CAM-01">CAM-01 · Vestibule</option>
            <option value="CAM-02">CAM-02 · Keypad</option>
            <option value="CAM-03">CAM-03 · Dispenser (Open)</option>
            <option value="CAM-04">CAM-04 · Exit (Open)</option>
          </select>
          <input
            id="ipcam-url"
            name="ipcam_url"
            aria-label="IP Webcam URL or local camera index"
            className="ipcam-input"
            value={ipUrl}
            onChange={(e) => setIpUrl(e.target.value)}
            placeholder="e.g. http://192.168.1.50:8080/video or rtsp://... or 0 (Mac webcam)"
          />
          <button type="submit" className="button button-primary button-compact" disabled={camSaving || !ipUrl.trim()}>
            {camSaving ? <LoaderCircle size={14} className="spin" /> : <Radio size={14} />} Connect Feed
          </button>
          <button type="button" className="button button-outline button-compact" disabled={camSaving} onClick={() => void autoDiscoverPhone()}>
            {camSaving ? <LoaderCircle size={14} className="spin" /> : <Search size={14} />} Auto-Find Phone
          </button>
          <button type="button" className="button button-outline button-compact" disabled={camSaving} onClick={() => { setIpUrl(''); void applyCameraSource(camTarget, 'default'); }}>
            <RotateCcw size={14} /> Reset Slot
          </button>
          <span className="ipcam-hint">IP Webcam / DroidCam: paste <code>http://&lt;phone-ip&gt;:8080</code> or <code>192.168.x.x:8080</code> (auto-finds <code>/video</code> &amp; <code>/shot.jpg</code>)</span>
        </form>
      </div>

      <div className="wall-split">
        <div className="wall-grid">
          {(state?.streams || []).map((stream) => (
            <article className={`stream-card ${stream.alertState === 'alert' ? 'stream-card-alert' : ''}`} key={stream.id}>
              <div className="stream-viewport">
                {stream.sourceAvailable ? (
                  <img
                    src={running ? `${stream.snapshotUrl}?f=${frameTick}` : `${stream.snapshotUrl}?t=${tick}`}
                    alt={`${stream.id} ${stream.name} surveillance feed`}
                  />
                ) : (
                  <div className="stream-empty-overlay">
                    <Camera size={24} />
                    <span>{stream.id} · Open Slot</span>
                    <div className="stream-actions-row">
                      <button className="button button-outline button-compact" onClick={() => onOpenSlotModal(stream.id, 'file')}>
                        <Upload size={13} /> Add Video
                      </button>
                      <button className="button button-primary button-compact" onClick={() => onOpenSlotModal(stream.id, 'ipcam')}>
                        <Radio size={13} /> Add IP Webcam
                      </button>
                    </div>
                  </div>
                )}
                <span className={`stream-badge ${stream.alertState === 'alert' ? 'stream-badge-alert' : running && stream.sourceAvailable ? 'stream-badge-live' : ''}`}>
                  <i />
                  {stream.watchlistHit ? `WATCHLIST · ${stream.id}` : stream.repeatHit ? `REPEAT · ${stream.id}` : stream.alertState === 'alert' ? `ALERT · ${stream.id}` : stream.securityStage === 'observing_rule1' ? `RULE 1 OBS · ${stream.id}` : !stream.sourceAvailable ? `OPEN · ${stream.id}` : running ? `LIVE AI · ${stream.id}` : `STANDBY · ${stream.id}`}
                </span>
                {stream.sourceAvailable && (
                  <span className="stream-count-pill">
                    P:{stream.personCount} · F:{stream.faceCount ?? 0}{running && stream.fps > 0 ? ` · ${stream.fps} FPS` : ''}
                  </span>
                )}
              </div>
              <div className="stream-footer">
                <div className="stream-footer-meta">
                  <strong>{stream.name} ({stream.zone})</strong>
                  <small>
                    {stream.sourceLabel}
                    {stream.trackingEngine ? ` · ${stream.trackingEngine}` : ''}
                    {stream.status === 'reconnecting' && stream.lastError
                      ? ` · ${stream.lastError}`
                      : stream.lastAlert
                        ? ` · ${stream.lastAlert}`
                        : ''}
                  </small>
                </div>
                <div className="camera-actions-inline">
                  <button
                    className="icon-button"
                    aria-label={`Change ${stream.id} footage or IP Webcam`}
                    title="Add / Change footage or IP Webcam"
                    onClick={() => onOpenSlotModal(stream.id, 'ipcam')}
                  >
                    <Pencil size={14} />
                  </button>
                  {stream.sourceAvailable && (
                    <>
                      <button
                        className="icon-button danger-hover"
                        aria-label={`Remove ${stream.id} feed`}
                        title="Remove / Clear slot"
                        onClick={() => void applyCameraSource(stream.id, 'clear')}
                      >
                        <Trash2 size={14} />
                      </button>
                      <button
                        className="button button-outline button-compact"
                        disabled={capturing === stream.id}
                        onClick={() => void capture(stream.id)}
                      >
                        {capturing === stream.id ? <LoaderCircle size={13} className="spin" /> : <Plus size={13} />}
                        Capture
                      </button>
                    </>
                  )}
                </div>
              </div>
            </article>
          ))}
        </div>

        <aside className="wall-telemetry-col">
          {activeWatchlistHits.map((hit) => (
            <div className="watchlist-alert-banner" key={`hit-${hit.id}`}>
              <ShieldAlert size={18} />
              <span>LIVE SUSPECT MATCH on {hit.id}: {hit.watchlistHit}</span>
            </div>
          ))}

          {activeRepeatHits.map((hit) => (
            <div className="repeat-alert-banner" key={`rep-${hit.id}`}>
              <AlertTriangle size={18} />
              <span>REPEAT PERSON ALERT on {hit.id}: {hit.repeatHit}</span>
            </div>
          ))}

          <section className="panel telemetry-panel">
            <SectionTitle
              title="Live DB evidence &amp; repeat tracker"
              detail={`${liveDb?.summary.totalSubjects ?? 0} saved in DB · ${liveDb?.summary.repeatSubjects ?? 0} repeat · ${liveDb?.summary.totalSightings ?? 0} crops`}
              action={dbSubjects.length > 0 ? <button className="text-button" onClick={() => void clearLiveDb()}>Reset DB</button> : undefined}
            />
            {dbSubjects.length ? (
              <div className="live-db-list">
                {dbSubjects.map((sub) => (
                  <div className={`live-db-card ${sub.isRepeat ? 'live-db-card-repeat' : ''}`} key={sub.id}>
                    <img src={`${sub.imageUrl}?v=${sub.sightingCount}`} alt={sub.subjectCode} />
                    <div className="live-db-meta">
                      <div className="live-db-top">
                        <strong>{sub.subjectCode}</strong>
                        <span className={`repeat-count-pill ${sub.isRepeat ? 'is-repeat' : 'is-single'}`}>
                          {sub.isRepeat ? `REPEAT ${sub.appearanceCount}×` : 'SAVED 1×'}
                        </span>
                      </div>
                      <small>{sub.cameras.join(' → ')} · Q {Math.round(sub.bestScore)}/100 · {sub.sightingCount} crop(s)</small>
                      <small>Last: {new Date(sub.lastSeenAt).toLocaleTimeString('en-IN')}{sub.flags.length ? ` · ${sub.flags[0]}` : ''}</small>
                    </div>
                    <div className="live-db-actions">
                      <button
                        className="button button-outline button-compact"
                        title="Arm on persistent Watchlist"
                        onClick={() => void promoteLive(sub)}
                      >
                        <ShieldAlert size={12} /> Arm
                      </button>
                      <button
                        className="icon-button danger-hover"
                        aria-label={`Remove ${sub.subjectCode}`}
                        onClick={() => void deleteLive(sub)}
                      >
                        <Trash2 size={14} />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            ) : faceStreams.length ? (
              <div className="face-capture-strip">
                {faceStreams.map((fs) => (
                  <div className="face-capture-card" key={fs.id}>
                    <img src={`${fs.latestFaceUrl}?v=${encodeURIComponent(fs.latestFaceAt || '')}`} alt={`Latest face from ${fs.id}`} />
                    <div className="face-capture-info">
                      <strong>{fs.id} · Q {Math.round(fs.latestFaceScore || 0)}/100</strong>
                      <span>{fs.latestFaceAt ? new Date(fs.latestFaceAt).toLocaleTimeString('en-IN') : 'Live'}</span>
                      {fs.latestFaceFlags && fs.latestFaceFlags.length > 0 && (
                        <div className="face-capture-flags">
                          {fs.latestFaceFlags.slice(0, 2).map((fl) => <small key={fl}>{fl}</small>)}
                        </div>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <EmptyLine icon={<ScanFace size={18} />} title="No live faces captured in DB yet" detail="Start 4-Stream Live AI or connect your IP Webcam. Clear faces save to SQLite DB and alert if they appear again." />
            )}
          </section>

          <section className="panel telemetry-panel">
            <SectionTitle
              title="Auto-captured incident snapshots"
              detail={`${incidents.length} suspicious scene(s) saved in DB`}
            />
            {incidents.length ? (
              <div className="incident-list">
                {incidents.slice(0, 10).map((inc) => (
                  <div className={`incident-card ${inc.severity === 'critical' ? 'incident-card-critical' : ''}`} key={inc.id}>
                    <button className="incident-thumb-btn" onClick={() => setPreviewIncident(inc)} title="Inspect saved evidence frame">
                      <img src={inc.imageUrl} alt={inc.summary} />
                    </button>
                    <div className="incident-meta">
                      <strong>{inc.summary}</strong>
                      <small>{inc.cameraId} · {inc.kind.replace('stream.', '')}{inc.subjectCode ? ` · ${inc.subjectCode}` : ''}</small>
                      <small>SHA {inc.sha256.slice(0, 10)} · {new Date(inc.occurredAt).toLocaleTimeString('en-IN')}</small>
                    </div>
                    <button className="icon-button danger-hover" aria-label="Remove incident" onClick={() => void deleteIncident(inc.id)}>
                      <Trash2 size={14} />
                    </button>
                  </div>
                ))}
              </div>
            ) : (
              <EmptyLine icon={<Camera size={18} />} title="No suspicious scene snapshots yet" detail="Shoulder-surfing, repeat visitor, mask/helmet, loitering & keypad tampering automatically save full scene photos here." />
            )}
          </section>

          <section className="panel telemetry-panel">
            <SectionTitle
              title="Live suspicious alerts"
              detail={`${streamAlerts.length} alert(s)`}
              action={streamAlerts.length > 0 ? <button className="text-button" onClick={() => void clearAlerts()}>Clear</button> : undefined}
            />
            {streamAlerts.length ? (
              <div className="activity-list telemetry-scroll">
                {streamAlerts.slice(0, 12).map((alert) => (
                  <div className="activity-item" key={alert.id}>
                    <span className="activity-pin pin-amber" />
                    <div>
                      <strong>{alert.message}</strong>
                      <time>{alert.kind} · {new Date(alert.occurredAt).toLocaleTimeString('en-IN')}</time>
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <EmptyLine icon={<AlertTriangle size={18} />} title="No suspicious alerts" detail="Watchlist matches, repeat visitors, shoulder-surfing, tampering, mask/cap occlusion & loitering alerts appear here." />
            )}
          </section>

          <section className="panel telemetry-panel">
            <SectionTitle title="Live detection log" detail="Recent person &amp; face hits" />
            {detections.length ? (
              <div className="table-scroll telemetry-scroll">
                <table className="data-table">
                  <thead><tr><th>CAM</th><th>TRACK</th><th>PERSONS</th><th>ALERT</th><th>TIME</th></tr></thead>
                  <tbody>
                    {detections.slice(0, 10).map((row) => (
                      <tr key={row.id}>
                        <td><span className="camera-id-pill">{row.cameraId}</span></td>
                        <td className="mono-data">#{String(row.trackId).padStart(2, '0')}</td>
                        <td className="mono-data">{row.personCount}</td>
                        <td>{row.alertKind ? <span className="severity severity-warning">{row.alertKind.replace('stream.', '')}</span> : 'normal'}</td>
                        <td className="mono-data">{new Date(row.occurredAt).toLocaleTimeString('en-IN')}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyLine icon={<UsersRound size={18} />} title="Awaiting stream detections" detail="Person & face detections log automatically while streams run." />
            )}
          </section>
        </aside>
      </div>
      {previewIncident && createPortal(
        <div className="privacy-modal-backdrop" role="dialog" aria-modal="true" aria-label="Auto-captured incident snapshot" onClick={() => setPreviewIncident(null)}>
          <div className="privacy-modal slot-modal" onClick={(e) => e.stopPropagation()}>
            <div className="section-title">
              <div>
                <h2>{previewIncident.cameraId} · {previewIncident.kind.replace('stream.', '').toUpperCase()}</h2>
                <p>{previewIncident.summary}</p>
              </div>
              <button className="icon-button" aria-label="Close modal" onClick={() => setPreviewIncident(null)}><X size={18} /></button>
            </div>
            <img className="incident-modal-img" src={previewIncident.imageUrl} alt={previewIncident.summary} />
            <div className="review-disclaimer" style={{ marginTop: 10 }}>
              <ShieldCheck size={16} />
              <span>Captured {new Date(previewIncident.occurredAt).toLocaleString('en-IN')} · SHA-256: {previewIncident.sha256.slice(0, 18)}…</span>
            </div>
            <div className="form-row" style={{ marginTop: 10 }}>
              <span className="local-chip"><LockKeyhole size={14} /> AUTO-SAVED DB EVIDENCE</span>
              <div className="stream-actions-row">
                <a className="button button-outline button-compact" href={`/api/live-incidents/${previewIncident.id}.pdf`} download>
                  <FileSearch size={14} /> Incident PDF
                </a>
                <a className="button button-primary button-compact" href={previewIncident.imageUrl} download={`incident-${previewIncident.cameraId}-${previewIncident.id.slice(0, 8)}.jpg`}>
                  <Download size={14} /> Download Snapshot
                </a>
              </div>
            </div>
          </div>
        </div>,
        document.body
      )}
    </div>
  );
}

function CaseIntel({ watchlist, onReview, onOpenSurveillance, onRefresh, onToast }: {
  watchlist: WatchlistEntry[];
  onReview: (id: string) => void;
  onOpenSurveillance: () => void;
  onRefresh: () => void;
  onToast: (toast: Toast) => void;
}) {
  const [journey, setJourney] = useState<CaseJourney | null>(null);
  const [dossier, setDossier] = useState<CaseDossier>({
    id: 'ACTIVE', firNumber: '', ncrpAck: '', policeStation: 'Cyber Crime Police Station',
    ioName: '', ioBadge: '', atmId: '', bankName: '', fraudType: 'ATM Cash-Out / Card Fraud',
    lossInr: 0, notes: '', updatedAt: '',
  });
  const [savingDossier, setSavingDossier] = useState(false);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    try {
      const [j, d] = await Promise.all([api.caseJourney(), api.dossier()]);
      setJourney(j);
      setDossier(d);
    } catch (err) {
      onToast({ kind: 'error', message: err instanceof Error ? err.message : 'Could not load case intelligence.' });
    } finally {
      setLoading(false);
    }
  }, [onToast]);

  useEffect(() => {
    void load();
  }, [load]);

  const saveDossier = async (e: FormEvent) => {
    e.preventDefault();
    if (!dossier) return;
    setSavingDossier(true);
    try {
      const saved = await api.saveDossier({
        fir_number: dossier.firNumber,
        ncrp_ack: dossier.ncrpAck,
        police_station: dossier.policeStation,
        io_name: dossier.ioName,
        io_badge: dossier.ioBadge,
        atm_id: dossier.atmId,
        bank_name: dossier.bankName,
        fraud_type: dossier.fraudType,
        loss_inr: Number(dossier.lossInr) || 0,
        notes: dossier.notes,
      });
      setDossier(saved);
      onToast({ kind: 'success', message: 'Case dossier saved for the forensic evidence sheet.' });
      onRefresh();
    } catch (err) {
      onToast({ kind: 'error', message: err instanceof Error ? err.message : 'Could not save dossier.' });
    } finally {
      setSavingDossier(false);
    }
  };

  const removeWatch = async (id: string) => {
    try {
      await api.removeWatchlist(id);
      onToast({ kind: 'success', message: 'Removed suspect from live watchlist.' });
      onRefresh();
      await load();
    } catch (err) {
      onToast({ kind: 'error', message: err instanceof Error ? err.message : 'Failed to remove watchlist item.' });
    }
  };

  return (
    <>
      <div className="stat-row">
        <Stat label="Case readiness" value={`${journey?.readinessScore ?? 0}%`} detail={journey?.auditVerified ? 'Audit chain verified' : 'Check security center'} icon={<ShieldCheck size={19} />} tone="teal" />
        <Stat label="Camera coverage" value={`${journey?.channelsCovered ?? 0} / 4`} detail={`${journey?.clipCount ?? 0} clip(s) · ${journey?.liveSubjects ?? 0} live DB`} icon={<Camera size={19} />} />
        <Stat label="Cross-cam SFace links" value={journey?.crossLinks.length ?? 0} detail={`${journey?.bestFaceQuality ?? 0}/100 peak face score`} icon={<ScanFace size={19} />} tone="amber" />
        <Stat label="Active watchlist" value={watchlist.length} detail={`${journey?.repeatSubjects ?? 0} repeat · ${journey?.alertCount ?? 0} alert(s)`} icon={<ShieldAlert size={19} />} tone="red" />
      </div>

      <div className="intel-grid">
        <div className="review-side-stack">
          <section className="panel telemetry-panel">
            <SectionTitle
              title="Live Case Suspect Watchlist (Local SFace)"
              detail="Flagged candidates trigger instant alerts across all 4 cameras & IP Webcams"
              action={<button className="button button-outline button-compact" onClick={onOpenSurveillance}><Radio size={13} /> Open Live Wall</button>}
            />
            {watchlist.length ? (
              <div>
                {watchlist.map((w) => (
                  <div className="watchlist-card-row" key={w.id}>
                    <img src={w.imageUrl} alt={w.label} />
                    <div>
                      <strong>{w.label}</strong>
                      <span>{w.caseRef || 'Active local case'} · Armed for live SFace matching</span>
                    </div>
                    <button className="icon-button danger-hover" aria-label={`Remove ${w.label} from watchlist`} onClick={() => void removeWatch(w.id)}>
                      <Trash2 size={15} />
                    </button>
                  </div>
                ))}
              </div>
            ) : (
              <EmptyLine icon={<ShieldAlert size={18} />} title="No suspects armed on live watchlist" detail="No candidates are currently registered for live watchlist comparison." />
            )}
          </section>

          <section className="panel telemetry-panel">
            <SectionTitle
              title="1930 NCRP / FIR &amp; Bank Fraud Dossier"
              detail="Case details appear on the forensic evidence sheet. Card and PIN values are never stored."
            />
            {dossier && (
              <form onSubmit={(e) => void saveDossier(e)}>
                <div className="dossier-grid">
                  <input id="dossier-fir" name="fir_number" placeholder="FIR / GD Ref (e.g. FIR-0412/2026)" value={dossier.firNumber} onChange={(e) => setDossier({ ...dossier, firNumber: e.target.value })} />
                  <input id="dossier-ncrp" name="ncrp_ack" placeholder="NCRP 1930 Ack No." value={dossier.ncrpAck} onChange={(e) => setDossier({ ...dossier, ncrpAck: e.target.value })} />
                  <input id="dossier-station" name="police_station" placeholder="Cyber Police Station / Unit" value={dossier.policeStation} onChange={(e) => setDossier({ ...dossier, policeStation: e.target.value })} />
                  <input id="dossier-io" name="io_name" placeholder="Investigating Officer Name" value={dossier.ioName} onChange={(e) => setDossier({ ...dossier, ioName: e.target.value })} />
                  <input id="dossier-badge" name="io_badge" placeholder="IO Badge / Belt ID" value={dossier.ioBadge} onChange={(e) => setDossier({ ...dossier, ioBadge: e.target.value })} />
                  <input id="dossier-bank" name="bank_name" placeholder="Bank / White-Label ATM Operator" value={dossier.bankName} onChange={(e) => setDossier({ ...dossier, bankName: e.target.value })} />
                  <input id="dossier-atm" name="atm_id" placeholder="ATM Terminal ID (e.g. S1CN4412)" value={dossier.atmId} onChange={(e) => setDossier({ ...dossier, atmId: e.target.value })} />
                  <input id="dossier-loss" name="loss_inr" type="number" min={0} placeholder="Fraud Amount (INR ₹)" value={dossier.lossInr || ''} onChange={(e) => setDossier({ ...dossier, lossInr: Number(e.target.value) || 0 })} />
                </div>
                <div className="dossier-grid">
                  <select id="dossier-fraud" name="fraud_type" value={dossier.fraudType} onChange={(e) => setDossier({ ...dossier, fraudType: e.target.value })}>
                    <option value="ATM Cash-Out / Card Fraud">ATM Cash-Out / Card Fraud</option>
                    <option value="Card Skimming / Shimming">Card Skimming / Shimming</option>
                    <option value="Card Swapping / Shoulder Surfing">Card Swapping / Shoulder Surfing</option>
                    <option value="Mule Account Withdrawal">Mule Account Withdrawal</option>
                  </select>
                  <button className="button button-primary button-compact" type="submit" disabled={savingDossier}>
                    {savingDossier ? <LoaderCircle size={14} className="spin" /> : <BadgeCheck size={14} />} Save Case Dossier
                  </button>
                </div>
              </form>
            )}
          </section>

          <section className="panel telemetry-panel">
            <SectionTitle title="Cross-Camera SFace Re-ID Links" detail="Automated correlation across ATM-01..ATM-04 clips" />
            {journey?.crossLinks.length ? (
              journey.crossLinks.map((link, i) => (
                <div className="crosslink-pill" key={`${link.sourceCandidateId}-${i}`}>
                  <div>
                    <strong>{link.sourceCamera} → {link.targetCamera}</strong>
                    <div><span>{link.similarity}% SFace 128-D match</span></div>
                  </div>
                  <button className="button button-outline button-compact" onClick={() => onReview(link.targetAnalysisId)}>Inspect</button>
                </div>
              ))
            ) : (
              <EmptyLine icon={<Fingerprint size={18} />} title="No cross-camera links yet" detail="Analyze 2+ ATM clips to reconstruct multi-camera suspect movement automatically." />
            )}
          </section>
        </div>

        <section className="panel telemetry-panel">
          <SectionTitle
            title="Multi-Camera Suspect Journey &amp; Fraud Brief"
            detail={loading ? 'Correlating clips, transactions & alerts…' : 'Chronological reconstruction for Cyber Cell briefing'}
            action={<button className="button button-outline button-compact" onClick={() => void load()}><RefreshCw size={13} /> Refresh Intel</button>}
          />
          {journey?.timeline.length ? (
            <div className="activity-list">
              {journey.timeline.map((item) => (
                <div className="activity-item" key={item.id}>
                  <span className={`activity-pin ${item.severity === 'warning' || item.severity === 'critical' ? 'pin-amber' : ''}`} />
                  <div>
                    <strong>
                      <span className={`journey-stage journey-stage-${item.stage}`}>{item.cameraId} · {item.stage.replace('_', ' ')}</span>
                      {item.title}
                    </strong>
                    <time>{item.detail} · {new Date(item.timestamp).toLocaleString('en-IN')}</time>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <EmptyLine icon={<History size={18} />} title="Case timeline empty" detail="Load the Demo Case or upload clips to generate a multi-camera forensic timeline." />
          )}
          <div className="review-disclaimer" style={{ marginTop: 14 }}>
            <Shield size={15} />
            <span>{journey?.notice || 'Decision-support correlation across workspace evidence only. Requires investigator verification.'}</span>
          </div>
        </section>
      </div>
    </>
  );
}

type LoginLanguage = 'hi' | 'en' | 'hinglish';
const loginCopy = {
  hi: { access: 'अधिकृत प्रवेश', setupAccess: 'पहला व्यवस्थापक खाता', welcome: 'फिर से स्वागत है', setupHeading: 'इस जगह को सुरक्षित करें', requestHeading: 'खाते के लिए अनुरोध करें', description: 'आगे बढ़ने के लिए अपने स्थानीय अन्वेषक खाते से लॉगिन करें।', setupDescription: 'पहला व्यवस्थापक खाता बनाएँ। इससे आगे के अन्वेषकों को मंज़ूरी दी जा सकेगी।', requestDescription: 'नए खाते को केस देखने से पहले व्यवस्थापक की मंज़ूरी चाहिए।', name: 'पूरा नाम', namePlaceholder: 'अन्वेषक का नाम', email: 'कार्य ईमेल', password: 'पासफ़्रेज़', passwordLength: 'कम से कम 12 अक्षर', securityNote: 'पासफ़्रेज़ सुरक्षित हैश के रूप में रखा जाता है। पासवर्ड वापस पाने की सुविधा नहीं है।', submit: 'सुरक्षित लॉगिन', setupSubmit: 'व्यवस्थापक खाता बनाएँ', requestSubmit: 'अन्वेषक खाते का अनुरोध करें', request: 'खाता चाहिए? अनुरोध करें', returnToLogin: 'पहले से खाता है? लॉगिन करें', foot: 'केवल स्थानीय लॉगिन' },
  en: { access: 'AUTHORISED ACCESS', setupAccess: 'INITIAL ADMINISTRATOR SETUP', welcome: 'Welcome back', setupHeading: 'Secure this workspace', requestHeading: 'Request an account', description: 'Sign in with your local investigator account to continue.', setupDescription: 'Create the first administrator account. This account can approve future investigators.', requestDescription: 'New accounts require administrator approval before accessing case material.', name: 'Full name', namePlaceholder: 'Investigator name', email: 'Work email', password: 'Passphrase', passwordLength: 'At least 12 characters', securityNote: 'Passphrases are stored as salted scrypt hashes. No password recovery service is configured.', submit: 'Sign in securely', setupSubmit: 'Create administrator account', requestSubmit: 'Request investigator access', request: 'Need access? Request an account', returnToLogin: 'Already authorised? Return to sign in', foot: 'Local-only sign-in' },
  hinglish: {
    access: 'LOCAL ACCESS',
    setupAccess: 'PEHLA ADMIN ACCOUNT',
    welcome: 'Login karein',
    setupHeading: 'Workspace secure karein',
    requestHeading: 'Account ke liye request bhejein',
    description: 'Apne local investigator account se login karein.',
    setupDescription: 'Pehla admin account banayein. Admin naye investigator accounts approve kar sakta hai.',
    requestDescription: 'Case files dekhne ke liye admin se account approval chahiye.',
    name: 'Poora naam',
    namePlaceholder: 'Investigator ka naam',
    email: 'Work email',
    password: 'Passphrase',
    passwordLength: 'Kam se kam 12 characters',
    securityNote: 'Passphrase salted scrypt hash ke roop mein save hoti hai. Password recovery available nahi hai.',
    submit: 'Login karein',
    setupSubmit: 'Admin account banayein',
    requestSubmit: 'Access request bhejein',
    request: 'Account chahiye? Request bhejein',
    returnToLogin: 'Account hai? Login karein',
    foot: 'Login sirf local device par',
  },
};
function AuthPortal({ setupRequired, language, onLanguageChange, onAuthenticated }: { setupRequired: boolean; language: LoginLanguage; onLanguageChange: (language: LoginLanguage) => void; onAuthenticated: (user: AuthUser) => void }) {
  const [mode, setMode] = useState<'login' | 'signup'>(setupRequired ? 'signup' : 'login');
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const copy = loginCopy[language];

  const submit = async (event: FormEvent) => {
    event.preventDefault(); setError(''); setNotice(''); setBusy(true);
    try {
      if (mode === 'signup') {
        const result = await api.authSignup(name, email, password);
        if (result.approvalRequired) {
          setMode('login'); setPassword('');
          setNotice('Request submitted. An administrator must approve this investigator account before sign-in.');
        } else onAuthenticated(result.user);
      } else {
        const result = await api.authLogin(email, password); onAuthenticated(result.user);
      }
    } catch (err) { setError(err instanceof Error ? err.message : 'Could not complete account request.'); }
    finally { setBusy(false); }
  };

return <main className="auth-screen split-login">
    <div className="split-login-brand">
      <div className="split-login-story">
        <Logo variant="full" tone="dark" entrance />
        <LoginHeadline />
        <p>{language === 'hi' ? 'एटीएम वीडियो देखें और अपनी जाँच का विवरण दर्ज करें।' : language === 'en' ? 'Review ATM footage and record your investigation details.' : 'ATM footage dekhein aur apni jaanch ki details record karein.'}</p>
      </div>
    </div>
    <section className="auth-panel">
      <div className="auth-card">
        <div className="login-language-options" role="group" aria-label="Login language"><button type="button" aria-pressed={language === 'hi'} onClick={() => onLanguageChange('hi')}>हिन्दी</button><button type="button" aria-pressed={language === 'en'} onClick={() => onLanguageChange('en')}>English</button><button type="button" aria-pressed={language === 'hinglish'} onClick={() => onLanguageChange('hinglish')}>Hinglish</button></div>
        <span className="auth-kicker">{setupRequired && mode === 'signup' ? copy.setupAccess : copy.access}</span>
        <h2>{mode === 'signup' ? (setupRequired ? copy.setupHeading : copy.requestHeading) : copy.welcome}</h2>
        <p className="auth-description">{mode === 'signup' ? (setupRequired ? copy.setupDescription : copy.requestDescription) : copy.description}</p>
        {notice && <div className="auth-notice" role="status"><CheckCircle2 size={17} />{notice}</div>}
        {error && <div className="auth-error" role="alert"><AlertCircle size={17} />{error}</div>}
        <form className="auth-form" onSubmit={(event) => void submit(event)}>
          {mode === 'signup' && <label htmlFor="auth-name">{copy.name}<input id="auth-name" name="display_name" autoComplete="name" required minLength={2} maxLength={80} value={name} onChange={(event) => setName(event.target.value)} placeholder={copy.namePlaceholder} /></label>}
          <label htmlFor="auth-email">{copy.email}<input id="auth-email" name="email" type="email" autoComplete="email" required maxLength={254} value={email} onChange={(event) => setEmail(event.target.value)} placeholder="officer@cybercell.gov.in" /></label>
          <label htmlFor="auth-password">{copy.password}<input id="auth-password" name="password" type="password" autoComplete={mode === 'signup' ? 'new-password' : 'current-password'} required minLength={mode === 'signup' ? 12 : 1} maxLength={256} value={password} onChange={(event) => setPassword(event.target.value)} placeholder={mode === 'signup' ? copy.passwordLength : copy.password} /></label>
          {mode === 'signup' && <div className="auth-security-note"><Shield size={16} /> {copy.securityNote}</div>}
          <button className="button button-primary auth-submit" type="submit" disabled={busy}>{busy ? <LoaderCircle className="spin" size={17} /> : <LockKeyhole size={16} />}{mode === 'signup' ? (setupRequired ? copy.setupSubmit : copy.requestSubmit) : copy.submit}<ArrowRight size={16} /></button>
        </form>
        <div className="auth-switch">{mode === 'login' ? <button onClick={() => { setMode('signup'); setError(''); setNotice(''); }}>{copy.request}</button> : <button onClick={() => { setMode('login'); setError(''); setNotice(''); }}>{copy.returnToLogin}</button>}</div>
<div className="auth-local-footer"><span><span className="live-dot" /> {copy.foot}</span><span>{language === 'hi' ? 'राजस्थान पुलिस की आधिकारिक प्रणाली नहीं' : language === 'hinglish' ? 'Yeh Rajasthan Police ka official system nahi hai.' : 'Not an official Rajasthan Police system'}</span></div>
      </div>
    </section>
  </main>;
}

function SecurityCenter({ onToast }: { onToast: (toast: Toast) => void }) {
  const [overview, setOverview] = useState<SecurityOverview | null>(null);
  const [backups, setBackups] = useState<DatabaseBackup[]>([]);
  const [loading, setLoading] = useState(true);
  const [working, setWorking] = useState<'check' | 'backup' | 'manifest' | ''>('');
  const [backupPassphrase, setBackupPassphrase] = useState('');
  const [manifestText, setManifestText] = useState('');
  const [manifestResult, setManifestResult] = useState<{ verified: boolean; blockchain: boolean; payloadSha256?: string; reason?: string } | null>(null);
  const [evidenceResult, setEvidenceResult] = useState<Awaited<ReturnType<typeof api.verifyAllEvidence>> | null>(null);

  const load = async () => {
    try {
      const [state, snapshots] = await Promise.all([api.securityOverview(), api.databaseBackups()]);
      setOverview(state); setBackups(snapshots);
    } catch (error) { onToast({ kind: 'error', message: error instanceof Error ? error.message : 'Could not load the security posture.' }); }
    finally { setLoading(false); }
  };
  useEffect(() => { void load(); }, []);

  const verifyEvidence = async () => {
    setWorking('check'); setEvidenceResult(null);
    try {
      const result = await api.verifyAllEvidence(); setEvidenceResult(result); await load();
      onToast({ kind: result.mismatches.length ? 'error' : 'success', message: result.mismatches.length ? `${result.mismatches.length} evidence file integrity mismatch(es) found.` : `${result.checked} evidence clip(s) passed hash verification.` });
    } catch (error) { onToast({ kind: 'error', message: error instanceof Error ? error.message : 'Evidence verification failed.' }); }
    finally { setWorking(''); }
  };

  const createBackup = async (event: FormEvent) => {
    event.preventDefault();
    if (backupPassphrase.length < 16) return;
    setWorking('backup');
    try {
      const created = await api.createDatabaseBackup(backupPassphrase);
      setBackupPassphrase(''); setBackups((items) => [created, ...items]); await load();
      onToast({ kind: 'success', message: 'Encrypted database snapshot created and integrity-checked.' });
    } catch (error) { onToast({ kind: 'error', message: error instanceof Error ? error.message : 'Database snapshot failed.' }); }
    finally { setWorking(''); }
  };

  const checkManifest = async (event: FormEvent) => {
    event.preventDefault();
    setWorking('manifest');
    setManifestResult(null);
    try {
      const parsed = JSON.parse(manifestText);
      const blockchain = typeof parsed?.transactionHash === 'string' || typeof parsed?.chainId === 'string';
      const result = blockchain ? await api.verifyBlockchainEvidence(parsed) : await api.verifyManifest(parsed);
      setManifestResult({ ...result, blockchain });
      onToast({ kind: result.verified ? 'success' : 'error', message: result.verified ? (blockchain ? 'Blockchain fingerprint verified.' : 'Local manifest seal verified.') : (result.reason || 'Manifest verification failed.') });
    } catch (err) {
      onToast({ kind: 'error', message: err instanceof Error ? err.message : 'Paste valid JSON from an exported evidence manifest.' });
    } finally {
      setWorking('');
    }
  };

  const dbHealthy = overview?.database.integrity === 'ok' && overview.database.foreignKeyViolations === 0;
  const permissionsHealthy = Boolean(overview?.database.directoryPermissions.restricted && overview.database.filePermissions.restricted);
  const auditHealthy = Boolean(overview?.audit.verified);
  const formatStamp = (value: string) => new Date(value).toLocaleString('en-IN', { dateStyle: 'medium', timeStyle: 'short' });

  return <div className="security-workspace">
    <div className="security-banner"><div className="security-banner-icon"><ShieldCheck size={22} /></div><div><strong>Defence in depth for local forensic evidence</strong><span>SHA-256 chain of custody, HMAC-SHA256 manifest seals, and AES-256-GCM snapshots.</span></div><button className="button button-outline button-compact" onClick={() => void load()} disabled={loading}><RefreshCw size={14} className={loading ? 'spin' : ''} /> Recheck</button></div>
    <div className="security-cards">
      <SecurityCard icon={<Database size={18} />} title="SQLite health" value={loading ? 'Checking…' : dbHealthy ? 'Healthy' : 'Review required'} detail={overview ? `${overview.database.integrity} · ${overview.database.foreignKeyViolations} foreign-key issues · ${formatBytes(overview.database.sizeBytes)}` : 'Running integrity checks'} ok={dbHealthy} />
      <SecurityCard icon={<Fingerprint size={18} />} title="Audit chain" value={loading ? 'Checking…' : auditHealthy ? 'Verified' : 'Integrity alert'} detail={overview ? `${overview.audit.entriesChecked} linked entries checked` : 'Verifying linked records'} ok={auditHealthy} />
      <SecurityCard icon={<HardDrive size={18} />} title="Local file permissions" value={loading ? 'Checking…' : permissionsHealthy ? 'Restricted' : 'Review permissions'} detail={overview ? `Data folder ${overview.database.directoryPermissions.mode} · DB ${overview.database.filePermissions.mode}` : 'Checking private storage modes'} ok={permissionsHealthy} />
      <SecurityCard icon={<UsersRound size={18} />} title="Account signals" value={overview ? `${overview.accounts.pending} pending approval` : 'Checking…'} detail={overview ? `${overview.accounts.active} active · ${overview.accounts.failedSignins24h} denied sign-ins in 24h` : 'Loading local account status'} ok={Boolean(overview && overview.accounts.failedSignins24h === 0 && overview.accounts.pending === 0)} />
      <SecurityCard icon={<LockKeyhole size={18} />} title="Host disk encryption" value="Verify on device" detail="Enable FileVault, BitLocker or LUKS for the volume storing local evidence." ok={false} />
      <SecurityCard icon={<Shield size={18} />} title="Network exposure" value="Loopback only" detail="Binds strictly to 127.0.0.1. External cloud services and telemetry remain disabled." ok />
    </div>

    <div className="security-tools-grid">
      <section className="panel security-tool-panel"><SectionTitle title="Evidence integrity sweep" detail="Rehash original recordings and analysis copies against ingest fingerprints." />
        <div className="security-tool-body"><div className="security-tool-icon"><Fingerprint size={19} /></div><div className="security-tool-copy"><strong>{overview?.evidence.clipCount ?? 0} clip(s) in local vault</strong><span>{overview?.evidence.lastFullCheck ? `Last full check ${formatStamp(overview.evidence.lastFullCheck.checkedAt)} · ${overview.evidence.lastFullCheck.mismatchCount} mismatch(es)` : 'No full evidence verification has been run yet.'}</span></div></div>
        <button className="button button-primary" onClick={() => void verifyEvidence()} disabled={loading || working !== '' || !overview?.evidence.clipCount}>{working === 'check' ? <LoaderCircle size={15} className="spin" /> : <ShieldCheck size={15} />} Run full evidence check</button>
        {evidenceResult && <div className={`security-result ${evidenceResult.mismatches.length ? 'security-result-error' : ''}`} role="status"><strong>{evidenceResult.verified}/{evidenceResult.checked} files verified</strong><span>{evidenceResult.notice}</span>{evidenceResult.mismatches.map((item) => <small key={item.clipId}>{item.filename} · source {item.sourceMatches ? 'OK' : 'MISMATCH'} · analysis {item.analysisMatches ? 'OK' : 'MISMATCH'}</small>)}</div>}
      </section>

      <section className="panel security-tool-panel"><SectionTitle title="Encrypted database snapshot" detail="Make a portable, authenticated SQLite metadata backup." />
        <form className="security-backup-form" onSubmit={(event) => void createBackup(event)}>
          <input type="text" name="username" autoComplete="username" value="drishti-backup" readOnly className="sr-only" aria-hidden="true" tabIndex={-1} />
          <label htmlFor="backup-passphrase">Backup passphrase<input id="backup-passphrase" name="passphrase" type="password" autoComplete="new-password" minLength={16} maxLength={256} required value={backupPassphrase} onChange={(event) => setBackupPassphrase(event.target.value)} placeholder="Use 16+ characters; keep it safe" /></label>
          <button className="button button-primary" type="submit" disabled={working !== '' || backupPassphrase.length < 16}>{working === 'backup' ? <LoaderCircle size={15} className="spin" /> : <LockKeyhole size={15} />} Create encrypted snapshot</button>
        </form>
        <p className="security-warning"><AlertCircle size={15} /> AES-256-GCM encrypted. The passphrase is not saved. Back up uploaded clips separately.</p>
        {backups.length > 0 && <div className="backup-list"><strong>Recent snapshots</strong>{backups.slice(0, 5).map((backup) => <div className="backup-row" key={backup.id}><div><span>{formatStamp(backup.createdAt)}</span><code>{backup.sha256.slice(0, 20)}…</code></div><a className="button button-outline button-compact" href={`/api/security/database-backups/${backup.id}`}><Download size={14} /> Download</a></div>)}</div>}
        {!backups.length && <div className="security-empty">No encrypted database snapshot yet.</div>}
      </section>
    </div>

    <section className="panel security-tool-panel">
      <SectionTitle title="Evidence verifier" detail="Paste an exported manifest to check its local seal, or paste a blockchain bundle to check its recorded fingerprint." />
      <form className="security-backup-form" onSubmit={(event) => void checkManifest(event)}>
        <textarea id="manifest-json" name="manifest_json" aria-label="Evidence manifest JSON" className="manifest-textarea" value={manifestText} onChange={(e) => { setManifestText(e.target.value); setManifestResult(null); }} placeholder="Paste the downloaded JSON here" required />
        <button className="button button-primary" type="submit" disabled={working !== '' || !manifestText.trim()}>
          {working === 'manifest' ? <LoaderCircle size={15} className="spin" /> : <FileCode2 size={15} />} Verify evidence
        </button>
      </form>
      {manifestResult && (
        <div className={`security-result ${manifestResult.verified ? '' : 'security-result-error'}`} role="status">
          <strong>{manifestResult.verified ? (manifestResult.blockchain ? 'BLOCKCHAIN FINGERPRINT VERIFIED' : 'LOCAL SEAL VERIFIED') : 'VERIFICATION FAILED'}</strong>
          <span>{manifestResult.verified ? `Payload SHA-256: ${manifestResult.payloadSha256}` : manifestResult.reason}</span>
        </div>
      )}
    </section>

    <section className="panel security-tool-panel">
      <SectionTitle
        title="Indian Law Enforcement &amp; Enterprise Compliance Matrix"
        detail="Evidence export, bystander redaction, local security controls and model inventory."
        action={<a className="button button-outline button-compact" href="/api/security/compliance-report.json" download><Download size={14} /> Compliance JSON</a>}
      />
      <div className="compliance-pills">
        <span className="compliance-pill"><ShieldCheck size={14} /> DPDP Bystander Redaction</span>
        <span className="compliance-pill"><LockKeyhole size={14} /> 127.0.0.1 Zero-Cloud Boundary</span>
        <span className="compliance-pill"><Fingerprint size={14} /> Dual SHA-256 + HMAC-SHA256</span>
        <span className="compliance-pill"><CheckCircle2 size={14} /> Apache-2.0 / MIT AI Models (No AGPL)</span>
      </div>
    </section>

    <div className="security-disclaimer"><LockKeyhole size={15} /> This local security layer is not a certified police deployment. Keep evidence on an encrypted host volume and maintain externally signed checkpoints.</div>
  </div>;
}

function SecurityCard({ icon, title, value, detail, ok = false }: { icon: React.ReactNode; title: string; value: string; detail: string; ok?: boolean }) {
  return <article className={`security-card ${ok ? 'security-card-ok' : 'security-card-review'}`}><div className="security-card-top"><span className="security-card-icon">{icon}</span><span className="security-card-state"><i />{ok ? 'PASS' : 'ACTION'}</span></div><span className="security-card-label">{title}</span><strong>{value}</strong><small>{detail}</small></article>;
}

function AccessControl({ currentUser, onToast }: { currentUser: AuthUser; onToast: (toast: Toast) => void }) {
  const [accounts, setAccounts] = useState<Awaited<ReturnType<typeof api.accounts>>>([]);
  const [loading, setLoading] = useState(true);
  const [pendingId, setPendingId] = useState('');
  const load = async () => { try { setAccounts(await api.accounts()); } catch (error) { onToast({ kind: 'error', message: error instanceof Error ? error.message : 'Could not load accounts.' }); } finally { setLoading(false); } };
  useEffect(() => { void load(); }, []);
  const setStatus = async (account: (typeof accounts)[number], status: 'active' | 'disabled') => {
    setPendingId(account.id);
    try {
      await api.updateAccount(account.id, status);
      onToast({ kind: 'success', message: `${account.email} ${status === 'active' ? 'approved' : 'disabled'}.` });
      await load();
    } catch (error) { onToast({ kind: 'error', message: error instanceof Error ? error.message : 'Could not update account.' }); }
    finally { setPendingId(''); }
  };
  return <div className="access-layout"><section className="access-panel"><div className="section-title"><div><h2>Investigator accounts</h2><p>Only approved accounts can open evidence or case history.</p></div><span className="access-count"><UsersRound size={15} /> {accounts.length} local</span></div>
    {loading ? <div className="access-empty">Loading local accounts…</div> : !accounts.length ? <div className="access-empty">No accounts registered.</div> : <div className="account-list">{accounts.map((account) => <article className="account-row" key={account.id}>
      <div className="profile-avatar">{account.displayName.slice(0, 2).toUpperCase()}</div><div className="account-main"><strong>{account.displayName}</strong><span>{account.email}</span></div>
      <span className={`account-status account-${account.status}`}>{account.status === 'active' ? 'Approved' : account.status === 'pending' ? 'Pending approval' : 'Disabled'}</span>
      <span className="account-role">{account.role}</span>
      {account.id !== currentUser.id && account.role !== 'administrator' && <button className={`button ${account.status === 'active' ? 'button-outline-danger' : 'button-outline'}`} disabled={pendingId === account.id} onClick={() => void setStatus(account, account.status === 'active' ? 'disabled' : 'active')}>{pendingId === account.id ? <LoaderCircle className="spin" size={15} /> : account.status === 'active' ? <X size={15} /> : <Check size={15} />}{account.status === 'active' ? 'Disable' : 'Approve'}</button>}
    </article>)}</div>}
    <div className="access-footnote"><ShieldCheck size={16} /> First account is the administrator. New sign-ups remain pending until approved here. Disabling an account ends its active sessions.</div>
  </section></div>;
}

function NavItem({ active, label, icon, count, onClick }: { active: boolean; label: string; icon: React.ReactNode; count?: number; onClick: () => void }) {
  const { t } = useLocale();
  return <button className={`nav-item ${active ? 'nav-active' : ''}`} onClick={onClick}>{icon}<span>{t(label)}</span>{count !== undefined && <small>{count}</small>}</button>;
}

function Stat({ label, value, detail, icon, tone = 'navy' }: { label: string; value: string | number; detail: string; icon: React.ReactNode; tone?: 'navy' | 'amber' | 'teal' | 'red' }) {
  const { t } = useLocale();
  return <div className="stat-block"><div className={`stat-icon stat-${tone}`}>{icon}</div><div className="stat-text"><span>{t(label)}</span><strong>{value}</strong><small>{t(detail)}</small></div></div>;
}

function SectionTitle({ title, detail, action }: { title: string; detail?: string; action?: React.ReactNode }) {
  const { t } = useLocale();
  return <div className="section-title"><div><h2>{t(title)}</h2>{detail && <p>{t(detail)}</p>}</div>{action}</div>;
}

const DEFAULT_JOURNAL_CSV = `timestamp,txn_ref,atm_id,status
2026-11-26T14:20:06,TXN-RJP-8841,ATM-02,DISPUTED_SKIM_ALERT
2026-11-26T14:20:14,TXN-RJP-8842,ATM-02,CASH_WITHDRAWAL`;

function CaseDesk({ clips, cameras, analyses, health, events, onAddOrChange, onDeleteClip, onReview, onRefresh, onToast }: {
  clips: Clip[]; cameras: CameraSlot[]; analyses: Analysis[]; health: Health | null;
  events: EventItem[]; onAddOrChange: (cameraId: string, replaceClipId?: string) => void;
  onDeleteClip: (clip: Clip) => void; onReview: (id: string) => void; onRefresh: () => Promise<void>; onToast: (toast: Toast) => void;
}) {
  const { t } = useLocale();
  const [draft] = useState(() => {
    try { return JSON.parse(sessionStorage.getItem('drishti-case-desk-draft') || '{}') as Record<string, unknown>; }
    catch { return {}; }
  });
  const draftString = (key: string) => typeof draft[key] === 'string' ? draft[key] as string : '';
  const [clipId, setClipId] = useState(() => draftString('clipId'));
  const [time, setTime] = useState(() => draftString('time'));
  const [clipStart, setClipStart] = useState(() => draftString('clipStart'));
  const [reference, setReference] = useState(() => draftString('reference'));
  const [bankSha256, setBankSha256] = useState(() => draftString('bankSha256'));
  const [confirmUnverified, setConfirmUnverified] = useState(() => draft.confirmUnverified === true);
  const [fingerprintDirty, setFingerprintDirty] = useState(() => draft.fingerprintDirty === true);
  const [fingerprintBusy, setFingerprintBusy] = useState(false);
  const [caseRef, setCaseRef] = useState(() => draftString('caseRef'));
  const [windowSeconds, setWindowSeconds] = useState(() => typeof draft.windowSeconds === 'number' ? draft.windowSeconds : 30);
  const [customWindow, setCustomWindow] = useState(() => draft.customWindow === true);
  const [quickScan, setQuickScan] = useState(() => draft.quickScan !== false);
  const [submitting, setSubmitting] = useState(false);
  const [demoBusy, setDemoBusy] = useState(false);
  const [journalCsv, setJournalCsv] = useState(DEFAULT_JOURNAL_CSV);
  const [journalRows, setJournalRows] = useState<JournalRow[]>([]);
  const [journalBusy, setJournalBusy] = useState(false);
  const journalFileRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    // The clip list starts empty while it loads. Keep a saved draft selection until
    // we have a populated list to validate against.
    if (clips.length && !clips.some((clip) => clip.id === clipId)) setClipId(clips[0]?.id || '');
  }, [clips, clipId]);
  useEffect(() => {
    sessionStorage.setItem('drishti-case-desk-draft', JSON.stringify({ clipId, time, clipStart, reference, bankSha256, fingerprintDirty, confirmUnverified, caseRef, windowSeconds, customWindow, quickScan }));
  }, [clipId, time, clipStart, reference, bankSha256, fingerprintDirty, confirmUnverified, caseRef, windowSeconds, customWindow, quickScan]);

  const selectedClip = clips.find((clip) => clip.id === clipId);
  const savedFingerprint = selectedClip?.forensics?.bankFingerprint;
  const fingerprintStatus = savedFingerprint && savedFingerprint.bankSha256 === bankSha256.trim().toLowerCase()
    ? savedFingerprint.status : 'unverified';
  const parsedClipStart = clipStart ? new Date(clipStart) : null;
  const clipEnd = parsedClipStart && !Number.isNaN(parsedClipStart.getTime()) && selectedClip
    ? new Date(parsedClipStart.getTime() + selectedClip.duration * 1000) : null;
  const incidentOffset = parsedClipStart && time ? (new Date(time).getTime() - parsedClipStart.getTime()) / 1000 : NaN;
  const incidentInsideClip = Boolean(selectedClip && Number.isFinite(incidentOffset) && incidentOffset >= 0 && incidentOffset < selectedClip.duration);
  const windowStart = incidentInsideClip && selectedClip ? Math.max(0, incidentOffset - windowSeconds) : 0;
  const windowEnd = incidentInsideClip && selectedClip ? Math.min(selectedClip.duration, incidentOffset + windowSeconds) : 0;
  useEffect(() => {
    if (selectedClip?.forensics?.bankFingerprint && !fingerprintDirty && !bankSha256) setBankSha256(selectedClip.forensics.bankFingerprint.bankSha256);
  }, [selectedClip, fingerprintDirty, bankSha256]);
  const recordFingerprint = async () => {
    if (!clipId) return;
    setFingerprintBusy(true);
    setConfirmUnverified(false);
    try {
      await api.verifyBankFingerprint(clipId, bankSha256.trim());
      setFingerprintDirty(false);
      await onRefresh();
      onToast({ kind: 'success', message: bankSha256.trim() ? 'Bank fingerprint check recorded.' : 'Clip recorded as unverified because no bank fingerprint was supplied.' });
    } catch (error) {
      onToast({ kind: 'error', message: error instanceof Error ? error.message : 'Could not verify the bank fingerprint.' });
    } finally { setFingerprintBusy(false); }
  };
  const explicitlyRecordedUnverified = savedFingerprint?.status === 'unverified' && !savedFingerprint.bankSha256 && !bankSha256.trim();

  const loadDemo = async (judges = false) => {
    setDemoBusy(true);
    try {
      const demo = await api.loadDemo(judges);
      if (!demo.clips.length) throw new Error(t('No sample clips are installed. Add a video to continue.'));
      await onRefresh();
      setClipId(demo.clips[0]?.id || '');
      setBankSha256(demo.clips[0]?.forensics?.bankFingerprint?.bankSha256 || '');
      setFingerprintDirty(false);
      setConfirmUnverified(false);
      setJournalCsv(demo.sampleJournalCsv);
      setClipStart(demo.recommendedClipStart);
      const offsetParts = demo.recommendedClipTime.split(':').map(Number);
      const recommendedOffset = offsetParts.length === 3 ? offsetParts[0] * 3600 + offsetParts[1] * 60 + offsetParts[2] : 0;
      setTime(toDateTimeLocal(new Date(new Date(demo.recommendedClipStart).getTime() + recommendedOffset * 1000)));
      setQuickScan(true);
      setWindowSeconds(30);
      setCustomWindow(false);
      setJournalRows([]);
      setReference(judges ? 'DEMO-TXN-001' : 'TXN-RJP-8841');
      setCaseRef(judges ? 'DEMO-CAMPUS-1161' : 'FIR-JPR-2026-PS04');
      onToast({ kind: 'success', message: t(judges ? 'Review the clip and acknowledge the missing bank reference.' : 'Sample video and time are ready.') });
    } catch (err) {
      onToast({ kind: 'error', message: err instanceof Error ? err.message : 'Could not load demo dataset.' });
    } finally {
      setDemoBusy(false);
    }
  };

  const matchJournal = async (autoQueue: boolean) => {
    if (!clipId) { onToast({ kind: 'error', message: 'Select or upload a clip first.' }); return; }
    setJournalBusy(true);
    try {
      const res = await api.matchJournal({
        clip_id: clipId,
        clip_start_time: clipStart || '2026-11-26T14:20:00',
        csv_text: journalCsv,
        window_seconds: windowSeconds,
        auto_queue: autoQueue,
      });
      setJournalRows(res.rows);
      onToast({
        kind: 'success',
        message: autoQueue && res.queuedAnalyses.length
          ? `Matched ${res.inClipCount} journal row(s) and queued ${res.queuedAnalyses.length} investigation(s).`
          : `Matched ${res.inClipCount} of ${res.totalRows} journal transactions inside this clip.`,
      });
      if (autoQueue && res.queuedAnalyses.length) {
        onRefresh();
        onReview(res.queuedAnalyses[0]);
      }
    } catch (err) {
      onToast({ kind: 'error', message: err instanceof Error ? err.message : 'Journal matching failed.' });
    } finally {
      setJournalBusy(false);
    }
  };

  const createCase = async (event: FormEvent) => {
    event.preventDefault();
    if (!clipId) { onToast({ kind: 'error', message: 'Upload an ATM clip before starting analysis.' }); return; }
    if (fingerprintStatus === 'mismatch') { onToast({ kind: 'error', message: 'The bank fingerprint does not match this upload. Resolve the discrepancy before analysis.' }); return; }
    if (fingerprintStatus === 'unverified' && (!explicitlyRecordedUnverified || !confirmUnverified)) { onToast({ kind: 'error', message: 'Record the reference fingerprint result, or explicitly acknowledge an unverified clip before analysis.' }); return; }
    if (!clipStart) { onToast({ kind: 'error', message: 'Enter the CCTV clip start timestamp to link the bank transaction.' }); return; }
    setSubmitting(true);
    try {
      const result = await api.analyze({
        clip_id: clipId,
        transaction_time: time + localOffsetSuffix(new Date(time)),
        time_mode: 'absolute',
        clip_start_time: clipStart + localOffsetSuffix(new Date(clipStart)),
        transaction_ref: reference,
        case_ref: caseRef,
        window_seconds: windowSeconds,
        quick_scan: quickScan,
        allow_unverified: explicitlyRecordedUnverified && confirmUnverified,
        time_zone: Intl.DateTimeFormat().resolvedOptions().timeZone || 'local device time',
      });
      onToast({ kind: 'success', message: 'Analysis started on the local machine.' });
      onReview(result.id);
    } catch (error) {
      onToast({ kind: 'error', message: error instanceof Error ? error.message : 'Could not start analysis.' });
    } finally { setSubmitting(false); }
  };

  return (
    <div className="simple-desk">
      <section className="panel campus-demo">
        <div><strong>{t('College Campus ATM demo')}</strong><p>{t('Follow a practice transaction from footage to evidence sheet.')}</p></div>
        <button type="button" className="button button-primary" disabled={demoBusy} onClick={() => void loadDemo(true)}>{demoBusy ? <LoaderCircle size={16} className="spin" /> : <Play size={16} />}{t('Load judge demo')}</button>
        {demoBusy && <small role="status">{t('Preparing video. First-time playback conversion can take a few minutes.')}</small>}
      </section>
      <section className="panel intake-panel evidence-intake">
        <SectionTitle title={t('1. Video and evidence verification')} detail={t('Original footage is preserved; normalized review media is a separate derivative.')} action={<div className="form-row"><button type="button" className="button button-outline button-compact" onClick={() => { const free = cameras.find((camera) => !camera.clips.length); onAddOrChange(free?.id ?? 'ATM-01'); }}><Upload size={14} /> {t('Add video')}</button>{selectedClip?.originalUrl && <a className="button button-outline button-compact" href={selectedClip.originalUrl} download><Download size={14} /> {t('Download original')}</a>}</div>} />
        <div className="select-wrap"><FileVideo2 size={17} /><select id="clip-select" name="clip_id" value={clipId} onChange={(event) => { const nextClip = clips.find((clip) => clip.id === event.target.value); setClipId(event.target.value); setClipStart(''); setTime(''); setBankSha256(nextClip?.forensics?.bankFingerprint?.bankSha256 || ''); setFingerprintDirty(false); setConfirmUnverified(false); }} disabled={!clips.length} aria-label={t('CCTV video')}>
          {clips.length ? clips.map((clip) => <option key={clip.id} value={clip.id}>{clip.cameraId} · {clip.filename}</option>) : <option value="">{t('No clips uploaded')}</option>}
        </select><ChevronDown size={16} /></div>
        {!selectedClip ? <p className="desk-scan-note">Upload a video to inspect its format and verify its bank fingerprint.</p> : <>
          <dl className="clip-inspection-grid">
            <div><dt>{t('Container / format')}</dt><dd title={selectedClip.forensics?.container?.formatName ? `ffprobe identifiers: ${selectedClip.forensics.container.formatName}` : undefined}>{readableContainerName(selectedClip.forensics?.container?.formatName, selectedClip.filename)}</dd></div>
            <div><dt>Codec</dt><dd>{selectedClip.forensics?.container?.codecName || selectedClip.codec || 'Undetermined'}</dd></div>
            <div><dt>{t('Resolution · frame rate')}</dt><dd>{selectedClip.width} × {selectedClip.height} · {selectedClip.fps} FPS</dd></div>
            <div><dt>{t('Duration · size')}</dt><dd>{formatDuration(selectedClip.duration)} · {formatBytes(selectedClip.sizeBytes)}</dd></div>
            <div><dt>{t('Colour content')}</dt><dd>{selectedClip.forensics?.colorMode === 'color' ? t('Colour') : selectedClip.forensics?.colorMode === 'grayscale' ? t('Black & white') : t('Undetermined')}</dd></div>
            <div><dt>{t('Normalization')}</dt><dd>{selectedClip.normalized ? `Complete · ${selectedClip.playbackCodec.toUpperCase()} derivative` : selectedClip.previewReady ? 'Original is browser-ready' : 'Unavailable'}</dd></div>
          </dl>
          {(selectedClip.forensics?.container?.cues?.length || !selectedClip.previewReady) ? <p className="time-sync-hint">{selectedClip.forensics?.container?.cues?.join(' ') || 'Video decoding or browser playback needs attention.'}</p> : null}
          <ATMClipSettings key={selectedClip.id} clip={selectedClip} onRefresh={onRefresh} />
          <label className="field-group" htmlFor="bank-sha256"><span className="field-label">{t('Bank-provided SHA-256 fingerprint')}</span><input id="bank-sha256" name="bank_sha256" type="text" autoComplete="off" spellCheck={false} maxLength={64} placeholder="64 hexadecimal characters" value={bankSha256} onChange={(event) => { setBankSha256(event.target.value); setFingerprintDirty(true); setConfirmUnverified(false); }} /></label>
          <div className="fingerprint-review-row"><div><span className={`integrity-status ${fingerprintStatus === 'match' ? 'integrity-ok' : fingerprintStatus === 'mismatch' ? 'integrity-mismatch' : ''}`}><i />{t(fingerprintStatus === 'match' ? 'Verified' : fingerprintStatus === 'mismatch' ? 'Mismatch' : 'Unverified')}</span><code className="hash-code" title={selectedClip.sha256}>Uploaded SHA-256 · {selectedClip.sha256}</code></div><button className="button button-outline button-compact" type="button" onClick={() => void recordFingerprint()} disabled={fingerprintBusy || Boolean(bankSha256.trim() && bankSha256.trim().length !== 64)}>{fingerprintBusy ? <LoaderCircle size={14} className="spin" /> : <ShieldCheck size={14} />}{t(bankSha256.trim() ? 'Verify fingerprint' : 'Record as unverified')}</button></div>
          <p className="desk-scan-note">A match confirms these uploaded bytes match the bank reference. It does not establish whether footage was changed before the reference hash was created.</p>
        </>}
      </section>
      <div className="desk-grid simple-desk-main">
        <section className="panel intake-panel">
          <SectionTitle
            title={t('2. Map incident time to footage')}
            action={
              <button type="button" className="button button-compact demo-cta" onClick={() => void loadDemo()} disabled={demoBusy}>
                {demoBusy ? <LoaderCircle size={14} className="spin" /> : <Sparkles size={14} />} {t('Use sample video')}
              </button>
            }
          />
          <form className="intake-form" onSubmit={createCase}>
            {!clips.length && <button type="button" className="text-button" onClick={() => { const free = cameras.find((camera) => !camera.clips.length); onAddOrChange(free?.id ?? 'ATM-01'); }}><Upload size={14} /> {t('Add video')}</button>}
            <label className="field-label" htmlFor="transaction-time">{t('Time on the bank record')}</label>
            <div className="time-entry"><Clock3 size={17} /><input id="transaction-time" name="transaction_time" type="datetime-local" step={1} value={time} onChange={(event) => setTime(event.target.value)} required /></div>
            <>
              <label className="field-group" htmlFor="clip-start-time"><span className="field-label">{t('CCTV recording date and start time (From)')}</span><input id="clip-start-time" name="clip_start_time" type="datetime-local" step={1} value={clipStart} onChange={(event) => setClipStart(event.target.value)} required /></label>
              <div className="mapped-time-summary"><span>{t('Calculated recording end (To)')}</span><strong>{clipEnd ? clipEnd.toLocaleString() : 'Enter the recording start time'}</strong><small>Uses detected clip duration {selectedClip ? formatDuration(selectedClip.duration) : ''}. Cross-midnight dates are calculated automatically. Time zone: {Intl.DateTimeFormat().resolvedOptions().timeZone || 'local device time'}.</small></div>
            </>
            <p className="time-sync-hint">{t('Use the same clock and timezone for both timestamps. Example: clip starts 2:00 PM, incident is 4:00 PM → scan at 02:00:00 in the clip.')}</p>
            {incidentInsideClip && selectedClip && <div className="footage-timeline" aria-label={'Investigation window from ' + formatDuration(windowStart) + ' to ' + formatDuration(windowEnd) + ' in the clip'}>
              <div className="footage-timeline-labels"><span>{parsedClipStart ? parsedClipStart.toLocaleString() : '—'}</span><span>{clipEnd ? clipEnd.toLocaleString() : formatDuration(selectedClip.duration)}</span></div>
              <div className="footage-track"><span className="footage-window" style={{ left: (windowStart / selectedClip.duration * 100) + '%', width: (Math.max(0, (windowEnd - windowStart) / selectedClip.duration * 100)) + '%' }} /><i className="footage-incident" style={{ left: (incidentOffset / selectedClip.duration * 100) + '%' }} /></div>
              <small>Video offset {formatDuration(incidentOffset)} · analysis from {formatDuration(windowStart)} to {formatDuration(windowEnd)}</small>
            </div>}
            {selectedClip?.filename.startsWith('Judge demo - ') && <figure className="campus-scene">
              <video key={selectedClip.id} src={selectedClip.videoUrl} controls muted playsInline preload="metadata" onLoadedMetadata={event => { event.currentTarget.currentTime = 20; }} />
              <figcaption>{t('Practice clock and journal. Original clip opens at 00:00:20.')}</figcaption>
            </figure>}
            {Number.isFinite(incidentOffset) && selectedClip && !incidentInsideClip && <p className="error-banner" role="alert">{formatDuration(Math.abs(incidentOffset < 0 ? incidentOffset : incidentOffset - selectedClip.duration))} {t(incidentOffset < 0 ? 'before the recording starts.' : 'outside the recording end.')} {t('Check both clocks or choose footage covering the bank time.')}</p>}

            <details className="desk-scan-options">
              <summary>{t('Scan options')}</summary>
              <div className="simple-desk-options">
              <label className="field-group" htmlFor="desk-scan-mode"><span className="field-label">{t('Scan mode')}</span><select id="desk-scan-mode" value={quickScan ? 'quick' : 'detailed'} onChange={(event) => setQuickScan(event.target.value === 'quick')}><option value="quick">{t('Quick scan')}</option><option value="detailed">{t('Detailed scan')}</option></select></label>
            <div className="form-grid-two">
              <label className="field-group" htmlFor="case-ref"><span className="field-label">{t('Case / FIR Ref')} <i>{t('optional')}</i></span><input id="case-ref" name="case_ref" type="text" maxLength={40} placeholder="e.g. FIR-JPR-2026-0412" value={caseRef} onChange={(event) => setCaseRef(event.target.value)} /></label>
              <label className="field-group" htmlFor="window-seconds"><span className="field-label">{t('Search window')}</span><select id="window-seconds" name="window_seconds" value={customWindow ? 'custom' : windowSeconds} onChange={(event) => { if (event.target.value === 'custom') { setCustomWindow(true); setWindowSeconds((value) => Math.min(value, 600)); } else { setCustomWindow(false); setWindowSeconds(Number(event.target.value)); } }}><option value={30}>±30 {t('seconds')}</option><option value={60}>±1 {t('minutes')}</option><option value={120}>±2 {t('minutes')}</option><option value={300}>±5 {t('minutes')}</option><option value={600}>±10 {t('minutes')}</option><option value="custom">{t('Custom duration')}</option></select></label>
              {customWindow && <label className="field-group" htmlFor="custom-window"><span className="field-label">Custom window per side (seconds)</span><input id="custom-window" type="number" min="5" max="1800" value={windowSeconds} onChange={(event) => setWindowSeconds(Math.max(5, Math.min(1800, Number(event.target.value) || 5)))} /></label>}
            </div>
            <label className="field-group" htmlFor="txn-ref"><span className="field-label">{t('Bank Transaction Ref / RRN')} <i>{t('optional')}</i></span><input id="txn-ref" name="transaction_ref" type="text" maxLength={40} placeholder="e.g. TXN-RJP-8841" value={reference} onChange={(event) => setReference(event.target.value)} /></label>
              </div>
            </details>
            <p className="desk-scan-note">{quickScan ? 'Quick scan' : 'Detailed scan'} · checks {windowSeconds} seconds before and after this time.</p>
            {fingerprintStatus === 'unverified' && explicitlyRecordedUnverified && <label className="unverified-confirm"><input type="checkbox" checked={confirmUnverified} onChange={(event) => setConfirmUnverified(event.target.checked)} /> I acknowledge that no matching bank reference fingerprint has been verified and want to continue.</label>}
            <button className="button button-primary intake-submit" disabled={submitting || !clipId || !time || !health || fingerprintStatus === 'mismatch' || (fingerprintStatus === 'unverified' && (!explicitlyRecordedUnverified || !confirmUnverified)) || !incidentInsideClip} type="submit">{submitting ? <LoaderCircle size={17} className="spin" /> : <ScanFace size={17} />}{submitting ? 'Starting scan…' : t('Scan investigation window')}<ArrowRight size={17} /></button>
          </form>
        </section>

        <section className="panel recent-panel">
          <SectionTitle title="Recent scans" />
          {analyses.length ? <ul className="desk-results">
            {analyses.slice(0, 5).map((item) => <li key={item.id}>
              <div><strong title={item.clipName}>{item.clipName}</strong>
                <span>{item.transactionTime} · {item.status === 'completed' ? `${item.candidates.length} face pictures` : item.status === 'failed' ? 'Scan needs attention' : item.status === 'queued' ? 'Waiting to scan' : 'Scanning'}</span>
              </div>
              <button type="button" className="button button-outline button-compact" aria-label={`Open scan for ${item.clipName} at ${item.transactionTime}`} onClick={() => onReview(item.id)}>Open <ChevronRight size={14} /></button>
            </li>)}
          </ul> : <p className="desk-scan-note">Your scans will appear here.</p>}
        </section>
      </div>
      <details className="desk-disclosure">
              <summary><Camera size={16} /> {t('Manage camera slots')}</summary>
        <section className="panel camera-panel">
          <SectionTitle title="Four ATM evidence channels" detail="Add footage / IP Webcam, change clips, or delete per slot" action={<span className="recorded-chip"><span /> {clips.length} CLIPS</span>} />
          <CameraWall cameras={cameras} onAddOrChange={onAddOrChange} onDeleteClip={onDeleteClip} compact />
          <div className="camera-footnote"><LockKeyhole size={14} /> No live bank CCTV connection · no cloud stream proxy</div>
        </section>
      </details>
      <details className="desk-disclosure">
        <summary><ScanFace size={16} /> {t('Combine photos from different scans')}</summary>
        <CrossCameraFaceReview analyses={analyses} />
      </details>
      <details className="desk-disclosure">
        <summary><FileSpreadsheet size={16} /> {t('Match a bank transactions file')}</summary>
      <section className="panel journal-panel">
        <SectionTitle
          title="ATM Transaction Journal (EJ / Bank CSV) Matcher"
          detail="Paste bank switch / ATM EJ CSV rows to automatically link disputed withdrawals to CCTV offsets"
          action={<span className="sorted-indicator"><FileSpreadsheet size={14} /> BATCH LINKER</span>}
        />
        <div className="journal-grid">
          <div className="intake-form">
            <label className="field-group" htmlFor="journal-clip-start"><span className="field-label">{t('Clip start timestamp (for journal alignment)')}</span><input id="journal-clip-start" name="journal_clip_start" type="datetime-local" step={1} value={clipStart} onChange={(e) => setClipStart(e.target.value)} /></label>
            <input ref={journalFileRef} className="sr-only" type="file" accept=".txt,.log,.csv,text/plain,text/csv" aria-label="Upload ATM EJ or bank transaction journal" onChange={async (event) => {
              const input = event.currentTarget;
              const file = input.files?.[0];
              if (!file) return;
              if (file.size > 5_000_000) { onToast({ kind: 'error', message: 'Journal file is larger than 5 MB.' }); input.value = ''; return; }
              try { setJournalCsv(await file.text()); setJournalRows([]); onToast({ kind: 'success', message: `${file.name} loaded locally. Check the clip start time, then preview matches.` }); }
              catch { onToast({ kind: 'error', message: 'Could not read this local journal file.' }); }
              input.value = '';
            }} />
            <div className="form-row journal-file-actions">
              <button type="button" className="button button-outline button-compact" onClick={() => journalFileRef.current?.click()}><Upload size={14} /> {t('Upload EJ / CSV')}</button>
              <a className="text-button" href="/api/journal/sample.txt" download><Download size={14} /> {t('Synthetic EJ sample')}</a>
            </div>
            <label className="field-group" htmlFor="journal-csv"><span className="field-label">{t('Transaction Journal CSV')}</span>
              <textarea id="journal-csv" name="journal_csv" className="journal-textarea" value={journalCsv} onChange={(e) => setJournalCsv(e.target.value)} />
            </label>
            <div className="form-row">
              <button type="button" className="button button-outline button-compact" disabled={journalBusy || !clips.length} onClick={() => void matchJournal(false)}>
                <FileSearch size={15} /> {t('Preview Matches')}
              </button>
              <button type="button" className="button button-primary button-compact" disabled={journalBusy || !clips.length} onClick={() => void matchJournal(true)}>
                {journalBusy ? <LoaderCircle size={15} className="spin" /> : <ScanFace size={15} />} {t('Auto-Queue Disputed')}
              </button>
            </div>
          </div>
          <div>
            {journalRows.length ? (
              <div className="table-scroll">
                <table className="data-table">
                  <thead><tr><th>TXN REF</th><th>TIMESTAMP</th><th>OFFSET</th><th>STATUS</th><th>MATCH</th></tr></thead>
                  <tbody>
                    {journalRows.map((row) => (
                      <tr key={`${row.row}-${row.txnRef}`}>
                        <td><strong>{row.txnRef}</strong><span>{row.atmId}</span></td>
                        <td className="mono-data">{row.timestamp}</td>
                        <td className="mono-data">{row.offsetSeconds >= 0 ? `+${row.offsetSeconds}s` : '—'}</td>
                        <td>{row.status}{row.disputed && <span className="journal-badge-disputed">FLAGGED</span>}</td>
                        <td>
                          {row.analysisId ? (
                            <button className="text-button" onClick={() => onReview(row.analysisId!)}>Open review <ArrowRight size={13} /></button>
                          ) : (
                            <span className={row.inClip ? 'journal-badge-in' : 'journal-badge-out'} title={row.error}>{row.error ? 'INVALID' : row.inClip ? 'IN CLIP' : 'OUTSIDE'}</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyLine icon={<FileSpreadsheet size={18} />} title="Journal matcher ready" detail="Click 'Preview Matches' or 'Auto-Queue Disputed' to link bank switch timestamps against the selected CCTV clip." />
            )}
          </div>
        </div>
      </section>
      </details>
      <details className="desk-disclosure">
        <summary><Activity size={16} /> Recent activity and alerts</summary>
        <section className="panel activity-panel">
          <SectionTitle title="Local activity &amp; alerts" detail="Recent system events" action={<span className="activity-clock"><Activity size={14} /> {events.length} EVENTS</span>} />
          {events.length ? <div className="activity-list">{events.slice(0, 5).map((event) => <div className="activity-item" key={event.id}><span className={`activity-pin ${event.severity === 'warning' || event.severity === 'critical' ? 'pin-amber' : ''}`} /><div><strong>{event.message}</strong><time>{new Date(event.occurredAt).toLocaleString('en-IN', { dateStyle: 'medium', timeStyle: 'short' })}</time></div></div>)}</div> : <EmptyLine icon={<Activity size={18} />} title="Activity will appear here" detail="Uploads, analyses and review decisions are recorded locally." />}
        </section>
      </details>
    </div>
  );
}

function CameraWall({ cameras, onAddOrChange, onDeleteClip, compact = false }: {
  cameras: CameraSlot[];
  onAddOrChange: (cameraId: string, replaceClipId?: string) => void;
  onDeleteClip: (clip: Clip) => void;
  compact?: boolean;
}) {
  const labels = [
    { id: 'ATM-01', label: 'Entry view', icon: <Eye size={16} /> },
    { id: 'ATM-02', label: 'Keypad view', icon: <Crosshair size={16} /> },
    { id: 'ATM-03', label: 'Cash slot', icon: <Database size={16} /> },
    { id: 'ATM-04', label: 'Exit view', icon: <ArrowDownRight size={16} /> },
  ];
  return <div className={`camera-grid ${compact ? 'camera-grid-compact' : ''}`}>
    {labels.map((item) => {
      const slot = cameras.find((camera) => camera.id === item.id);
      const clip = slot?.clips?.[0];
      return <article className={`camera-tile ${clip ? 'camera-has-clip' : ''}`} key={item.id}>
        <div className="camera-video-area">
          {clip ? clip.previewReady ? <video src={clip.videoUrl} poster={clip.posterUrl} muted controls playsInline preload="none" aria-label={`${item.id} ${item.label} local recording`} /> : <div className="camera-poster-preview"><img src={clip.posterUrl} alt={`${item.id} ${item.label} video poster`} /><span>Playback needs FFmpeg H.264 conversion</span></div> : <div className="camera-empty"><Camera size={20} /><span>No local clip assigned</span><button onClick={() => onAddOrChange(item.id)}><Plus size={14} /> Add footage / IP cam</button></div>}
          <span className={`camera-state ${clip ? 'camera-recorded' : ''}`}><i />{clip ? (clip.previewReady ? 'RECORDED' : 'POSTER ONLY') : 'EMPTY'}</span>
        </div>
        <div className="camera-meta">
          <div className="camera-label-icon">{item.icon}</div>
          <div>
            <strong>{item.id} <span>{item.label}</span></strong>
            <small>{clip ? `${clip.filename} · ${formatDuration(clip.duration)}` : 'Waiting for file or IP Webcam'}</small>
          </div>
          <div className="camera-actions-inline">
            <button
              className="icon-button"
              aria-label={clip ? `Change footage on ${item.id}` : `Add footage to ${item.id}`}
              title={clip ? 'Change footage or connect IP Webcam' : 'Add footage or connect IP Webcam'}
              onClick={() => onAddOrChange(item.id, clip?.id || '')}
            >
              {clip ? <Pencil size={14} /> : <Upload size={15} />}
            </button>
            {clip && (
              <button
                className="icon-button danger-hover"
                aria-label={`Delete footage from ${item.id}`}
                title="Delete footage"
                onClick={() => onDeleteClip(clip)}
              >
                <Trash2 size={14} />
              </button>
            )}
          </div>
        </div>
      </article>;
    })}
  </div>;
}

function EmptyLine({ icon, title, detail }: { icon: React.ReactNode; title: string; detail: string }) {
  const { t } = useLocale();
  return <div className="empty-line"><span>{icon}</span><div><strong>{t(title)}</strong><p>{t(detail)}</p></div></div>;
}

function StatusBadge({ status }: { status: string }) {
  const { t } = useLocale();
  const labels: Record<string, string> = { running: 'Processing', completed: 'Ready for review', failed: 'Needs attention', queued: 'Queued' };
  return <span className={`status-badge badge-${status}`}><i />{t(labels[status] || status)}</span>;
}

function Library({ clips, cameras, onAddOrChange, onDelete }: {
  clips: Clip[];
  cameras: CameraSlot[];
  onAddOrChange: (id: string, replaceClipId?: string) => void;
  onDelete: (clip: Clip) => void;
}) {
  const [confirmDelete, setConfirmDelete] = useState('');
  const [integrity, setIntegrity] = useState<Record<string, { verified: boolean; checkedAt: string; notice: string }>>({});
  const [checking, setChecking] = useState('');
  const [guidance, setGuidance] = useState<{ vendor: string; steps: string }[]>([]);
  const [showDvr, setShowDvr] = useState(false);

  useEffect(() => {
    void api.dvrGuidance().then((res) => setGuidance(res.guidance)).catch(() => {});
  }, []);

  const verify = async (clip: Clip) => {
    setChecking(clip.id);
    try {
      const result = await api.integrity(clip.id);
      setIntegrity((current) => ({ ...current, [clip.id]: result }));
    } catch (error) {
      setIntegrity((current) => ({ ...current, [clip.id]: { verified: false, checkedAt: new Date().toISOString(), notice: error instanceof Error ? error.message : 'Hash verification failed.' } }));
    } finally { setChecking(''); }
  };
  return <>
    <div className="library-callout"><div className="callout-mark"><ShieldCheck size={20} /></div><div><strong>Local vault with SHA-256 &amp; container forensics</strong><span>Supports MP4, AVI, MOV, MKV, WMV, FLV, MPEG, MPG, plus unencrypted DAV/H264/TS DVR exports normalized locally via FFmpeg.</span></div><button className="button button-outline button-compact" onClick={() => setShowDvr((v) => !v)}>{showDvr ? 'Hide DVR Guide' : 'DVR/NVR Export Guide'}</button></div>
    {showDvr && (
      <section className="panel library-panel">
        <SectionTitle title="Proprietary DVR / NVR Export Instructions" detail="If an ATM DVR export is encrypted or vendor-wrapped, convert using these local steps" />
        <div className="dvr-guidance-grid">
          {guidance.map((g) => (
            <div className="dvr-card" key={g.vendor}>
              <strong>{g.vendor}</strong>
              <span>{g.steps}</span>
            </div>
          ))}
        </div>
      </section>
    )}
    <section className="panel library-panel"><SectionTitle title="ATM evidence channels" detail="Add, replace, or delete footage per slot; or attach your IP Webcam." action={<button className="button button-primary button-compact" onClick={() => onAddOrChange('ATM-01')}><Upload size={15} /> Add footage / IP Cam</button>} />
      <CameraWall cameras={cameras} onAddOrChange={onAddOrChange} onDeleteClip={onDelete} />
    </section>
    <section className="panel library-files"><SectionTitle title="Uploaded footage &amp; container forensics" detail={`${clips.length} clip${clips.length === 1 ? '' : 's'} in this workspace`} />
      {clips.length ? <div className="table-scroll"><table className="data-table"><thead><tr><th>FILE &amp; FORENSICS</th><th>CAMERA</th><th>DURATION</th><th>RESOLUTION</th><th>SHA-256 · SOURCE</th><th>INTEGRITY</th><th>UPLOADED</th><th /></tr></thead><tbody>{clips.map((clip) => <tr key={clip.id}><td><div className="file-cell"><FileVideo2 size={17} /><div><strong>{clip.filename}</strong><span>{clip.codec.toUpperCase()} · {clip.fps} FPS · {clip.forensics?.container?.bitRateKbps ? `${clip.forensics.container.bitRateKbps} kbps` : formatBytes(clip.sizeBytes)}{clip.forensics?.continuity?.spliceCues ? ` · ${clip.forensics.continuity.spliceCues} splice cue(s)` : ''}</span></div></div></td><td><span className="camera-id-pill">{clip.cameraId}</span></td><td className="mono-data">{formatDuration(clip.duration)}</td><td>{clip.width} × {clip.height}</td><td><code className="hash-code" title={clip.sha256}>{clip.sha256.slice(0, 18)}…</code></td><td>{integrity[clip.id] ? <span className={`integrity-status ${integrity[clip.id].verified ? 'integrity-ok' : 'integrity-mismatch'}`} title={integrity[clip.id].notice}><i />{integrity[clip.id].verified ? 'Verified' : 'Mismatch'}</span> : <button className="verify-button" disabled={checking === clip.id} onClick={() => void verify(clip)}>{checking === clip.id ? <LoaderCircle size={13} className="spin" /> : <ShieldCheck size={13} />} Verify</button>}</td><td>{new Date(clip.uploadedAt).toLocaleDateString('en-IN')}</td><td className="delete-cell">{confirmDelete === clip.id ? <span className="confirm-delete"><button onClick={() => { onDelete(clip); setConfirmDelete(''); }}>Remove</button><button aria-label="Cancel remove" onClick={() => setConfirmDelete('')}><X size={15} /></button></span> : <button className="icon-button danger-hover" aria-label={`Remove ${clip.filename}`} onClick={() => setConfirmDelete(clip.id)}><Trash2 size={16} /></button>}</td></tr>)}</tbody></table></div> : <EmptyLine icon={<FolderOpen size={18} />} title="No video files uploaded" detail="Upload MP4, AVI, MOV, MKV, WMV, FLV, MPEG, or DAV/H264 footage to start a review." />}
    </section>
  </>;
}

function Review({ analysisId, analysisSummary, canAnchor, onOpenSearch, onToast, onRefresh }: {
  analysisId: string; analysisSummary?: Analysis; canAnchor: boolean; onOpenSearch: (candidate: Candidate & { clipName: string }) => void; onToast: (toast: Toast) => void; onRefresh: () => void;
}) {
  const { t } = useLocale();
  const [record, setRecord] = useState<Analysis | null>(null);
  const [selectedId, setSelectedId] = useState('');
  const [personFilter, setPersonFilter] = useState('all');
  const [candidatePage, setCandidatePage] = useState(0);
  const [showAllCandidates, setShowAllCandidates] = useState(false);
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [anchoring, setAnchoring] = useState(false);
  const [showFilters, setShowFilters] = useState(false);
  const [brightness, setBrightness] = useState(100);
  const [contrast, setContrast] = useState(100);
  const [showPrivacyModal, setShowPrivacyModal] = useState(false);
  const videoRef = useRef<HTMLVideoElement>(null);
  const [observationTime, setObservationTime] = useState('');
  const [visibility, setVisibility] = useState<FaceVisibility>('unavailable');
  const [observationNote, setObservationNote] = useState('');
  const [savingObservation, setSavingObservation] = useState(false);

  const load = useCallback(async () => {
    if (!analysisId) return;
    try { const result = await api.analysis(analysisId); setRecord(result); }
    catch (error) { onToast({ kind: 'error', message: error instanceof Error ? error.message : 'Could not load analysis.' }); }
  }, [analysisId, onToast]);

  useEffect(() => {
    setRecord(null);
    setSelectedId('');
    setPersonFilter('all');
    setCandidatePage(0);
    setShowAllCandidates(false);
    setBrightness(100);
    setContrast(100);
    setObservationTime('');
    setVisibility('unavailable');
    setObservationNote('');
    void load();
  }, [analysisId, load]);

  useEffect(() => {
    if (!analysisId || (record && (record.status === 'completed' || record.status === 'failed'))) return;
    const timer = window.setInterval(() => void load(), 2200);
    return () => window.clearInterval(timer);
  }, [analysisId, record?.status, load]);

  const rankedFrames = (record?.candidates ?? []).filter((frame) => frame.reviewStatus !== 'rejected').sort(compareReviewFrames);
  const bestCandidate = rankedFrames[0];
  const selected = record?.candidates.find((candidate) => candidate.id === selectedId) || bestCandidate;
  const selectedPerson = selected ? record?.persons?.find((person) => person.candidateIds.includes(selected.id)) : undefined;
  const group = record?.persons?.find((person) => person.id === personFilter);
  const inFilter = (frame: Candidate) => personFilter === 'all' || !!group?.candidateIds.includes(frame.id);
  const filteredCandidates = (record?.candidates ?? []).filter(inFilter).sort(compareReviewFrames);
  const groupByFrame = new Map<string, string>();
  for (const person of record?.persons ?? []) {
    for (const id of person.candidateIds) groupByFrame.set(id, person.id);
  }
  const frameBuckets = new Map<string, Candidate[]>();
  for (const frame of rankedFrames.filter(inFilter)) {
    const key = groupByFrame.get(frame.id) ?? (frame.trackId > 0 ? `track-${frame.trackId}` : 'unassigned');
    const bucket = frameBuckets.get(key) ?? [];
    bucket.push(frame);
    frameBuckets.set(key, bucket);
  }
  const shortlist = [...frameBuckets.values()].flatMap((frames) => {
    const picks = frames.slice(0, 4);
    const intervals = new Set(picks.map((frame) => Math.floor(frame.time / 2)));
    for (const frame of frames.slice(4)) {
      const interval = Math.floor(frame.time / 2);
      if (frame.flags.length || frame.score < frames[0].score - 5 || intervals.has(interval)) continue;
      picks.push(frame);
      intervals.add(interval);
    }
    return picks;
  });
  const pictureWinner = selected
    ? (frameBuckets.get(groupByFrame.get(selected.id) ?? (selected.trackId > 0 ? `track-${selected.trackId}` : 'unassigned'))?.[0])
    : undefined;
  const bestFirstCandidates = showAllCandidates ? filteredCandidates : shortlist;
  const candidatePageSize = 12;
  const lastCandidatePage = Math.max(0, Math.ceil(bestFirstCandidates.length / candidatePageSize) - 1);
  const displayedCandidatePage = Math.min(candidatePage, lastCandidatePage);
  const visibleCandidates = bestFirstCandidates.slice(displayedCandidatePage * candidatePageSize, (displayedCandidatePage + 1) * candidatePageSize);
  useEffect(() => { if (candidatePage > lastCandidatePage) setCandidatePage(lastCandidatePage); }, [candidatePage, lastCandidatePage]);
  useEffect(() => { if (selected) setNote(selected.note || ''); }, [selected?.id]);

  const mark = async (status: Candidate['reviewStatus']) => {
    if (!selected) return;
    setBusy(true);
    try { await api.review(selected.id, status, note); await load(); onRefresh(); onToast({ kind: 'success', message: `Candidate marked ${status}. Review action recorded.` }); }
    catch (error) { onToast({ kind: 'error', message: error instanceof Error ? error.message : 'Could not save review.' }); }
    finally { setBusy(false); }
  };

  const inspectSourceAt = (seconds: number) => {
    if (!videoRef.current) return;
    videoRef.current.currentTime = seconds;
    videoRef.current.pause();
    videoRef.current.scrollIntoView({ block: 'nearest' });
  };

  const saveObservation = async (event: FormEvent) => {
    event.preventDefault();
    if (!observationTime.trim()) return;
    setSavingObservation(true);
    try {
      await api.recordFootageObservation(analysisId, { time: Number(observationTime), visibility, note: observationNote.trim() });
      setObservationNote('');
      await load();
      onRefresh();
      onToast({ kind: 'success', message: 'Footage observation saved to the case and audit log.' });
    } catch (error) {
      onToast({ kind: 'error', message: error instanceof Error ? error.message : 'Could not save footage observation.' });
    } finally { setSavingObservation(false); }
  };

  const anchorEvidence = async () => {
    setAnchoring(true);
    try {
      const bundle = await api.publishBlockchainEvidence(analysisId);
      const url = URL.createObjectURL(new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' }));
      const link = document.createElement('a');
      link.href = url;
      link.download = `drishti-${analysisId}-blockchain.json`;
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      onToast({ kind: 'success', message: 'Fingerprint submitted. Verify the downloaded blockchain bundle in Security.' });
      onRefresh();
    } catch (error) {
      onToast({ kind: 'error', message: error instanceof Error ? error.message : 'Could not submit the fingerprint.' });
    } finally {
      setAnchoring(false);
    }
  };

  if (!analysisId) return <section className="panel no-analysis"><ScanFace size={32} /><h2>Select an investigation</h2><p>Choose a completed investigation from Case desk to review the extracted candidates.</p></section>;
  const active = record || analysisSummary;
  const alerts = record?.result?.alerts || [];
  const missingFaces = record?.result?.personWithoutFaceSamples;
  const visibilityLabels: Record<FaceVisibility, string> = { visible: t('Face visible'), covered: t('Face visibly covered'), unavailable: t('Face unavailable for review') };

  return <>
    <div className="review-context-bar"><div className="context-icon"><FileVideo2 size={18} /></div><div><strong>{active?.clipName || t('Loading clip record…')}</strong><span>{active?.caseRef ? `${active.caseRef} · ` : ''}{active?.transactionRef || t('No transaction reference')} · {active?.timeMode === 'absolute' ? t('Bank timestamp') : t('Clip-relative time')} {active?.transactionTime}</span></div><div className="context-window"><Clock3 size={15} /> ±{active?.windowSeconds || 0}{t('s window')}</div><StatusBadge status={record?.status || active?.status || 'running'} />{record?.status === 'completed' && <><a className="button button-outline button-compact" href={`/api/evidence/${record.id}/manifest.json`} download><FileCode2 size={15} />{t('Manifest JSON')}</a><a className="button button-outline button-compact" href={`/api/evidence/${record.id}/manifest.csv`} download><FileSpreadsheet size={15} />{t('Manifest CSV')}</a><a className="button button-outline button-compact evidence-download" href={`/api/evidence/${record.id}.pdf`} download><Download size={15} />{t('Forensic evidence sheet')}</a></>}</div>
    {record && (record.status === 'queued' || record.status === 'running') && <div className="processing-banner"><LoaderCircle size={18} className="spin" /><div><strong>{record.status === 'queued' ? 'Waiting for the previous scan' : 'Scanning the transaction window'}</strong><span>{record.status === 'queued' ? 'This scan will start automatically.' : `${record.result.sampledFrames ?? 0} frames checked`}</span></div><span className="process-time">{record.status === 'queued' ? 'QUEUED' : `${record.result.progressPercent ?? 0}%`}</span></div>}
    {record?.status === 'failed' && <div className="error-banner"><AlertCircle size={18} /><div><strong>Analysis could not complete</strong><span>{record.error}</span></div></div>}
    {canAnchor && record?.status === 'completed' && <button type="button" className="button button-outline button-compact" disabled={anchoring} onClick={() => void anchorEvidence()}><Fingerprint size={15} />{anchoring ? 'Submitting fingerprint…' : 'Anchor manifest on blockchain'}</button>}
    {alerts.length > 0 && (
      <div className="alert-stack">
        {alerts.map((alert, idx) => (
          <div className="alert-banner-warn" key={`${alert.kind}-${idx}`}>
            <AlertTriangle size={17} />
            <strong>{alert.message}</strong>
          </div>
        ))}
      </div>
    )}
    {record?.status === 'completed' && <nav className="review-workflow-progress" aria-label="Investigation stages">
      <span className="stage-done">1 · {t('Video verification')}</span><span className="stage-done">2 · {t('Footage mapping')}</span>
      <span className={record.candidates.length ? 'stage-current' : 'stage-done'}>3 · {t('Person frames')}</span>
      <span className={!record.candidates.length ? 'stage-current' : ''}>4 · {t(record.candidates.length ? 'Best image review' : 'Visual evidence review')}</span>
      <span>5 · {t('Evidence exports')}</span>
    </nav>}
    {record?.status === 'completed' && <details className="footage-review-details">
      <summary>
        <span><strong>{t('Optional: add a video note')}</strong><small>{(record.observations ?? []).length} {t('saved')} · {missingFaces === undefined ? t('face visibility not measured') : `${missingFaces.length} ${t('missed face detections')}`}</small></span>
        <ChevronDown size={17} />
      </summary>
      <div className="footage-review-content">
        {missingFaces && missingFaces.length > 0 && <p className="footage-assessment-summary">A missed face can result from angle, cover, lighting, or image quality. <button type="button" className="text-button" onClick={() => { inspectSourceAt(missingFaces[0]); setObservationTime(String(missingFaces[0])); }}>Review {formatDuration(missingFaces[0])}</button></p>}
        <form className="footage-observation-form" onSubmit={(event) => void saveObservation(event)}>
          <label>{t('Clip time (seconds)')}<input type="number" min="0" step="0.001" required value={observationTime} onChange={(e) => setObservationTime(e.target.value)} /></label>
          <button type="button" className="button button-outline button-compact" onClick={() => { if (videoRef.current?.readyState) { videoRef.current.pause(); setObservationTime(videoRef.current.currentTime.toFixed(3)); } }}>{t('Use player time')}</button>
          <label>{t('What did you observe?')}<select value={visibility} onChange={(e) => setVisibility(e.target.value as FaceVisibility)}>{Object.entries(visibilityLabels).map(([value, label]) => <option value={value} key={value}>{label}</option>)}</select></label>
          <label>{t('Note (optional)')}<input value={observationNote} maxLength={500} onChange={(e) => setObservationNote(e.target.value)} placeholder={t('Add a short note')} /></label>
          <button className="button button-primary button-compact" type="submit" disabled={savingObservation}>{savingObservation ? t('Saving…') : t('Save note')}</button>
        </form>
        {(record.observations ?? []).map((ob) => <p key={ob.id} className="footage-assessment-summary"><button type="button" className="text-button" onClick={() => inspectSourceAt(ob.time)}>{formatDuration(ob.time)}</button> · <strong>{visibilityLabels[ob.visibility]}</strong>{ob.note && ` · ${ob.note}`}{ob.incident && <> · <a href={`/api/live-incidents/${ob.incident.id}/image`}>Linked incident snapshot</a></>}</p>)}
      </div>
    </details>}
    <div className="review-grid">
      <section className="panel candidate-panel"><SectionTitle title="Extracted face frames" detail={record?.status === 'completed' ? `${record.candidates.length} face frames extracted from ${record.result.sampledFrames || 0} sampled video frames · ${record.persons?.length || 0} review groups` : 'Waiting for analysis results'} action={record?.status === 'completed' && record.candidates.length > 0 ? <span className="sorted-indicator"><SlidersHorizontal size={14} /> BEST FIRST</span> : undefined} />
        {record?.status === 'completed' && record.candidates.length ? <>
          <div className="person-review-groups" aria-label="Review groups in this analysis">
            <button type="button" className={`button button-outline button-compact ${personFilter === 'all' ? 'person-filter-active' : ''}`} onClick={() => { setPersonFilter('all'); setCandidatePage(0); }}>{t('All candidates')} · {record.candidates.length}</button>
            {(record.persons ?? []).map((person) => <div className="person-review-group" key={person.id}>
              <button type="button" className={`button button-outline button-compact ${personFilter === person.id ? 'person-filter-active' : ''}`} onClick={() => { setPersonFilter(person.id); setSelectedId(rankedFrames.find((frame) => person.candidateIds.includes(frame.id))?.id ?? person.bestCandidateId); setCandidatePage(0); }}>
                {person.label} · {person.frameCount} {person.frameCount === 1 ? 'frame' : 'frames'} · {person.trackIds.length ? `Track${person.trackIds.length > 1 ? 's' : ''} ${person.trackIds.map((id) => String(id).padStart(2, '0')).join(', ')}` : 'untracked'}
              </button>
              <a className="person-frames-download" href={`/api/analyses/${record.id}/persons/${person.id}/frames.zip`} download={`${person.id}-all-frames.zip`}><Download size={14} /> Download all frames</a>
            </div>)}
          </div>
          <details className="footage-review-details">
            <summary><strong>Scoring breakdown{selected ? ` · ${selected.timeLabel}` : ''}</strong><ChevronDown size={16} /></summary>
            <div className="footage-review-content">
              <p className="quality-method-note">Base score: sharpness 32%, illumination 22%, pose 20%, face size 14%, detector confidence 12%. Occlusion and low resolution reduce it. The shortlist prioritizes clear crops.</p>
              {selected && <QualityBars metrics={selected.metrics} />}
            </div>
          </details>
          <div className="candidate-display-toolbar"><span>{showAllCandidates ? `${filteredCandidates.length} extracted frames` : `${shortlist.length} shortlisted frames · 4 per group when available`}</span>
            <button type="button" className="button button-outline button-compact" onClick={() => { setShowAllCandidates((value) => !value); setCandidatePage(0); }}>
              {showAllCandidates ? 'Show shortlist' : `${t('Show all extracted frames')} · ${filteredCandidates.length}`}
            </button>
          </div>
          <div className="candidate-grid">{visibleCandidates.map((candidate, index) => <button className={`candidate-card ${selected?.id === candidate.id ? 'candidate-selected' : ''}`} onClick={() => setSelectedId(candidate.id)} key={candidate.id}>
          <div className="candidate-image-wrap"><img src={candidate.imageUrl} alt={`Face candidate at ${candidate.timeLabel}`} /><span className="candidate-rank">{String(index + 1 + displayedCandidatePage * candidatePageSize).padStart(2, '0')}</span><span className={`quality-badge ${candidate.score >= 75 ? 'quality-high' : candidate.score >= 50 ? 'quality-mid' : 'quality-low'}`}>{Math.round(candidate.score)}<small> / 100</small></span></div>
          <div className="candidate-card-meta"><strong>{candidate.timeLabel}</strong><span>TRACK {String(candidate.trackId).padStart(2, '0')}</span></div>
          <div className="candidate-mini-metrics"><i style={{ width: `${candidate.score}%` }} /></div>
          {candidate.flags.length > 0 && <div className="candidate-flags">{candidate.flags.slice(0, 2).map((flag) => <span key={flag}>{flag}</span>)}</div>}
        </button>)}</div>
          {bestFirstCandidates.length > candidatePageSize && <div className="candidate-pagination"><span>Showing {displayedCandidatePage * candidatePageSize + 1}–{Math.min((displayedCandidatePage + 1) * candidatePageSize, bestFirstCandidates.length)} of {bestFirstCandidates.length}</span><button type="button" className="button button-outline button-compact" disabled={displayedCandidatePage === 0} onClick={() => setCandidatePage(Math.max(0, displayedCandidatePage - 1))}>Previous</button><button type="button" className="button button-outline button-compact" disabled={displayedCandidatePage >= lastCandidatePage} onClick={() => setCandidatePage(displayedCandidatePage + 1)}>Next</button></div>}
        </> : record?.status === 'completed' ? <>
          <div className="no-candidates"><div className="no-candidate-icon"><ScanFace size={24} /></div><h3>{t('No usable facial image available')}</h3><p>{t('Face extraction did not produce a reviewable face image. The original source footage remains available below; no facial image will be represented as evidence.')}</p><div className="no-candidate-meta"><span>{record.result.sampledFrames || 0} frames sampled</span><span>{record.result.peopleSeen || 0} person tracks</span></div></div>
          <section className="alternative-visual-review"><h3>{t('Visual evidence review')}</h3>
            {record.clipColorMode === 'color' ? <>
              <p>{t('Colour cues are coarse measurements of visible body regions. Review each time in the original footage and record only details you can confirm.')}</p>
              {Object.entries(record.result.trackAppearance || {}).flatMap(([trackId, cues]) => cues.map((cue, index) => ({ trackId, cue, index }))).slice(0, 24).map(({ trackId, cue, index }) => <div className="appearance-cue-row" key={`${trackId}-${cue.time}-${index}`}>
                <button type="button" className="text-button" onClick={() => inspectSourceAt(cue.time)}>{formatDuration(cue.time)} · Track {trackId} <Play size={13} /></button>
                <span>{Object.entries(cue.colors).map(([region, color]) => <span className="appearance-color-cue" key={region}>{region}: {color}</span>)}</span>
              </div>)}
              {!Object.values(record.result.trackAppearance || {}).some((cues) => cues.some((cue) => Object.keys(cue.colors).length > 0)) && <p>{t('No sufficiently clear dominant colour-region cues were measured. Inspect the source video manually.')}</p>}
            </> : <p>{t(record.clipColorMode === 'grayscale' ? 'This recording was classified as grayscale. Colour-specific observations are unavailable.' : 'Colour classification is undetermined. Do not infer garment colours from this footage.')} {t('Inspect the original frames and record other visible details below.')}</p>}
            <p className="quality-method-note">{t('Automated colour cues are not confirmed clothing or accessory descriptions. They do not identify a person. Verify observations in the original footage.')}</p>
          </section>
        </> : <div className="candidate-loading"><LoaderCircle size={22} className="spin" /><span>Candidate frames appear here when analysis finishes.</span></div>}
      </section>

      <aside className="review-side-stack">
        <section className="panel selected-panel"><SectionTitle title="Selected frame" detail={selected ? `${selectedPerson?.label ?? `Track ${String(selected.trackId).padStart(2, '0')}`} · ${selected.timeLabel}` : 'Choose a candidate'} />
          {selected ? <>
            <div className="enhance-toggle">
              <button type="button" className="text-button" onClick={() => setShowFilters((v) => !v)}><SlidersHorizontal size={13} /> {t('Light')}</button>
              <button type="button" className="text-button" onClick={() => setShowPrivacyModal(true)} title="Blur bystander faces for privacy-compliant sharing">
                <EyeOff size={14} /> {t('Privacy Frame')}
              </button>
            </div>
            {showFilters && (
              <div className="forensic-sliders">
                <div className="forensic-slider-row"><label htmlFor="light-brightness">{t('Brightness')}</label><input id="light-brightness" name="brightness" type="range" min={60} max={200} value={brightness} onChange={(e) => setBrightness(Number(e.target.value))} /><strong>{brightness}%</strong></div>
                <div className="forensic-slider-row"><label htmlFor="light-contrast">{t('Contrast')}</label><input id="light-contrast" name="contrast" type="range" min={60} max={220} value={contrast} onChange={(e) => setContrast(Number(e.target.value))} /><strong>{contrast}%</strong></div>
              </div>
            )}
            <div className="selected-image"><img style={{ filter: `brightness(${brightness}%) contrast(${contrast}%)` }} src={selected.imageUrl} alt="Selected original face crop" /><span className="selected-score">{Math.round(selected.score)}<small> QUALITY</small></span></div>
            <button className="text-button frame-link" onClick={() => inspectSourceAt(selected.time)}><Play size={14} /> {t('Find this time in clip')} <span>{selected.timeLabel}</span></button>
            <button className="button button-search" disabled={selected.searchEligible === false} title={selected.searchEligible === false ? "Choose a clear face crop with an SFace descriptor." : undefined} onClick={() => onOpenSearch({ ...selected, clipName: record?.clipName ?? '' })}><Search size={16} /> {t('Search SFace embeddings')} <ArrowRight size={16} /></button>
            <details className="quality-details">
              <summary>How this frame was scored <ChevronDown size={15} /></summary>
              <QualityBars metrics={selected.metrics} />
              <p className="quality-method-note">Base quality: sharpness 32%, illumination 22%, pose 20%, face size 14%, detector confidence 12%. Occlusion and low eye resolution reduce the score. The shortlist also prefers fewer reliability flags and clearer pose.</p>
              <div className="review-flags"><strong>Reliability flags</strong>{selected.flags.length ? selected.flags.map((flag) => <span className="flag-chip" key={flag}><AlertCircle size={13} />{flag}</span>) : <span className="clear-flag"><Check size={13} /> No occlusion or quality flags</span>}</div>
            </details>
            {pictureWinner && <SelectedBestPicture key={pictureWinner.id} frame={pictureWinner} />}
            <label className="review-note" htmlFor="investigator-note"><span>{t('Investigator note')}</span><textarea id="investigator-note" name="note" value={note} maxLength={500} onChange={(event) => setNote(event.target.value)} placeholder={t('Add an observation or comparison note…')} /></label>
            <div className="review-actions"><button className={`button button-outline ${selected.reviewStatus === 'rejected' ? 'button-rejected' : ''}`} disabled={busy} onClick={() => void mark('rejected')}><X size={15} /> {t('Exclude')}</button><button className="button button-primary" disabled={busy} onClick={() => void mark('selected')}><UserRoundCheck size={16} /> {t('Mark for review')}</button></div>
          </> : <div className="selected-empty"><ScanFace size={24} /><p>Candidate details and review actions appear here.</p></div>}
        </section>
        <section className="panel clip-player-panel"><SectionTitle title="Normalized review copy" detail="Playback uses the normalized derivative. Download the original uploaded file from the Case desk for source preservation." />{record ? <video ref={videoRef} src={`/api/clips/${record.clipId}/video`} controls muted playsInline preload="metadata" /> : <div className="video-skeleton"><LoaderCircle size={20} className="spin" /></div>}<div className="source-meta"><span><LockKeyhole size={13} /> LOCAL DERIVATIVE</span><span>{record?.result?.windowStart !== undefined ? `${formatDuration(record.result.windowStart)}–${formatDuration(record.result.windowEnd || 0)}` : 'Transaction window'}</span></div></section>
      </aside>
    </div>
    {record?.status === 'completed' && <section className="panel timeline-panel"><SectionTitle title="Transaction timeline" detail="Candidate frames within the selected time window" />
      <div className="timeline-track"><div className="timeline-range"><span>{formatDuration(record.result.windowStart || 0)}</span><div className="timeline-line"><i /><i /><i /></div><span>{formatDuration(record.result.windowEnd || 0)}</span></div><div className="transaction-marker" style={{ left: `${(() => {
        const ws = record.result.windowStart || 0;
        const we = Math.max(record.result.windowEnd ?? ws, ws + 0.001);
        const offset = record.transactionOffsetSeconds ?? ws;
        return Math.min(100, Math.max(0, ((offset - ws) / (we - ws)) * 100));
      })()}%` }}><span>{record.transactionTime}</span><i /></div>{record.candidates.map((candidate, index) => <button key={candidate.id} className="timeline-candidate" style={{ left: `${Math.min(96, Math.max(2, ((candidate.time - (record.result.windowStart || 0)) / Math.max((record.result.windowEnd || 1) - (record.result.windowStart || 0), 1)) * 100))}%` }} title={`${candidate.timeLabel} · score ${Math.round(candidate.score)}`} onClick={() => setSelectedId(candidate.id)}><i style={{ height: `${22 + candidate.score * 0.55}px` }} /><span>{index === 0 ? candidate.timeLabel : ''}</span></button>)}</div>
      <div className="timeline-legend"><span><i className="legend-transaction" />Transaction time</span><span><i className="legend-candidate" />Detected face frame</span><span>{record.result.sampledFrames || 0} frames sampled</span></div>
    </section>}
    <div className="review-disclaimer"><Shield size={15} /><span>Human verification required. Visual similarity and quality scores are aids for authorised review, not identity verification or guilt findings.</span></div>
    {showPrivacyModal && selected && createPortal(
      <div className="privacy-modal-backdrop" role="dialog" aria-modal="true" aria-label="Bystander-redacted privacy frame">
        <div className="privacy-modal">
          <div className="section-title">
            <div><h2>Privacy-Preserving Bystander Redaction</h2><p>Target candidate stays visible; non-target bystander faces are Gaussian-blurred with SHA-256 provenance.</p></div>
            <button className="icon-button" aria-label="Close privacy frame" onClick={() => setShowPrivacyModal(false)}><X size={18} /></button>
          </div>
          <img src={selected.redactedFrameUrl} alt="Bystander-redacted evidence frame" />
          <div className="form-row">
            <span className="local-chip"><ShieldCheck size={14} /> DPDP PRIVACY EXPORT</span>
            <a className="button button-primary button-compact" href={selected.redactedFrameUrl} download={`redacted-${selected.id.slice(0, 10)}.jpg`}>
              <Download size={14} /> Download Redacted Frame
            </a>
          </div>
        </div>
      </div>,
      document.body
    )}
  </>;
}

function ATMClipSettings({ clip, onRefresh }: { clip: Clip; onRefresh: () => Promise<unknown> }) {
  const [terminalId, setTerminalId] = useState(clip.forensics?.atm?.terminalId ?? '');
  const [location, setLocation] = useState(clip.forensics?.atm?.location ?? '');
  const [region, setRegion] = useState(clip.forensics?.atm?.boundary ?? null);
  const [corner, setCorner] = useState<[number, number] | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');

  async function update(action: () => Promise<unknown>, success: string) {
    setBusy(true);
    setMessage('');
    try {
      await action();
      await onRefresh();
      setMessage(success);
    } catch (error) {
      setMessage(error instanceof Error ? error.message : 'Could not update the clip.');
    } finally {
      setBusy(false);
    }
  }

  return <details className="footage-review-details">
    <summary><strong>ATM details and glass boundary</strong><ChevronDown size={17} /></summary>
    <div className="footage-review-content">
      <form className="atm-settings-grid" onSubmit={(event) => {
        event.preventDefault();
        void update(() => api.saveATMDetails(clip.id, { terminalId: terminalId.trim(), location: location.trim(), region: clip.forensics?.atm?.region ?? null, boundary: region }), 'ATM details saved.');
      }}>
        <div className="atm-boundary-editor">
          <p id="atm-boundary-help">Click two opposite corners around the area inside the glass enclosure.</p>
          <div className="atm-camera-preview">
          <img src={clip.posterUrl} alt="Camera preview for marking the ATM region" aria-describedby="atm-boundary-help" onClick={(event) => {
            const bounds = event.currentTarget.getBoundingClientRect();
            const x = (event.clientX - bounds.left) / bounds.width;
            const y = (event.clientY - bounds.top) / bounds.height;
            if (!corner) setCorner([x, y]);
            else {
              if (x !== corner[0] && y !== corner[1]) setRegion([Math.min(x, corner[0]), Math.min(y, corner[1]), Math.max(x, corner[0]), Math.max(y, corner[1])]);
              setCorner(null);
            }
          }} />
          {corner && <span aria-hidden="true" className="atm-corner-marker" style={{ left: `${corner[0] * 100}%`, top: `${corner[1] * 100}%` }} />}
          {region && <div aria-hidden="true" style={{ position: 'absolute', pointerEvents: 'none', border: '2px solid #f8b443', left: `${region[0] * 100}%`, top: `${region[1] * 100}%`, width: `${(region[2] - region[0]) * 100}%`, height: `${(region[3] - region[1]) * 100}%` }} />}
          </div>
          <div className="atm-boundary-footer">
            <small role="status">{corner ? 'Choose the opposite corner.' : region ? 'Boundary marked' : 'Full frame selected'}</small>
            <button type="button" className="button button-outline button-compact" onClick={() => { setCorner(null); setRegion(null); }} disabled={busy || (!region && !corner)}>Clear boundary</button>
          </div>
        </div>
        <div className="atm-record-fields">
        <label className="field-group">ATM terminal ID<input value={terminalId} maxLength={80} onChange={(event) => setTerminalId(event.target.value)} /></label>
        <label className="field-group">Branch or location<input value={location} maxLength={200} onChange={(event) => setLocation(event.target.value)} /></label>
          <p className="time-sync-hint">New scans use the saved boundary to include people whose feet are inside it.</p>
          <button type="submit" className="button button-primary button-compact" disabled={busy || !!corner}>{busy ? 'Saving…' : 'Save ATM details'}</button>
          <p role="status" hidden={!message}>{message}</p>
        </div>
      </form>
    </div>
  </details>;
}

function QualityBars({ metrics }: { metrics: Candidate['metrics'] }) {
  const { t } = useLocale();
  const rows: [string, number][] = [
    ['Sharpness', metrics.sharpness],
    ...(typeof metrics.resolution === 'number' ? [['Resolution', metrics.resolution] as [string, number]] : []),
    ['Illumination', metrics.illumination],
    ['Pose', metrics.pose],
    ['Face size', metrics.faceSize],
    ['Detector confidence', metrics.confidence],
  ];
  if (typeof metrics.occlusionFree === 'number') {
    rows.push(['Clear face', metrics.occlusionFree]);
  }
  return <div className="quality-breakdown"><div className="quality-heading"><strong>{t('Frame quality signals')}</strong><span>0–100</span></div>{rows.map(([label, value]) => <div className="quality-row" key={label}><span>{t(label)}</span><div><i style={{ width: `${value}%` }} /></div><strong>{value}</strong></div>)}</div>;
}

function SearchWorkspace({ analyses, candidateId, reference, onCandidateChange, onReview }: {
  analyses: Analysis[]; candidateId: string; reference: (Candidate & { clipName: string }) | null;
  onCandidateChange: (id: string) => void; onReview: (id: string) => void;
}) {
  const [matches, setMatches] = useState<(Candidate & { similarity: number; filename: string; sameSourceVideo?: boolean })[]>([]);
  const [notice, setNotice] = useState('');
  const [threshold, setThreshold] = useState(52);
  const [busy, setBusy] = useState(false);
  const candidates = useMemo(() => {
    const recent = analyses.flatMap((analysis) => analysis.candidates.filter((candidate) => candidate.searchEligible !== false).map((candidate) => ({ ...candidate, clipName: analysis.clipName })));
    return reference?.searchEligible !== false && reference && !recent.some((candidate) => candidate.id === reference.id)
      ? [reference, ...recent] : recent;
  }, [analyses, reference]);
  const selected = candidates.find((candidate) => candidate.id === candidateId);

  useEffect(() => { setMatches([]); setNotice(''); }, [candidateId]);

  const search = async () => {
    if (!selected) return;
    setBusy(true);
    try { const result = await api.search(candidateId, threshold / 100); setMatches(result.matches); setNotice(result.notice); }
    catch (error) { setNotice(error instanceof Error ? error.message : 'Search failed.'); }
    finally { setBusy(false); }
  };

  return <div className="search-layout">
    <section className="panel search-source-panel"><SectionTitle title="Choose a face frame" detail="Select a reviewed candidate as the SFace embedding reference." />
      <label className="field-label" htmlFor="candidate-source">Reference candidate</label>
      <div className="select-wrap"><ScanFace size={17} /><select id="candidate-source" name="candidate_id" value={candidateId} onChange={(event) => onCandidateChange(event.target.value)}><option value="">Select candidate…</option>{candidates.map((candidate) => <option key={candidate.id} value={candidate.id}>{candidate.clipName} · {candidate.timeLabel} · Track {String(candidate.trackId).padStart(2, '0')} · score {Math.round(candidate.score)}</option>)}</select><ChevronDown size={16} /></div>
      {candidateId && !selected && <p role="alert" className="search-notice">This face frame is no longer available for search. Choose another reference frame.</p>}
      {selected && <div className="search-reference"><img src={selected.imageUrl} alt="Search reference candidate" /><div><strong>{selected.clipName}</strong><span>{selected.timeLabel} · Track {selected.trackId}</span><b>Frame quality {Math.round(selected.score)}/100</b></div></div>}
      <label className="field-group" htmlFor="similarity-threshold">
        <span className="field-label">Minimum similarity score</span>
        <select id="similarity-threshold" name="threshold" value={threshold} onChange={(e) => setThreshold(Number(e.target.value))}>
          <option value={35}>35% · Broad review</option>
          <option value={45}>45% · Exploratory</option>
          <option value={52}>52% · Balanced</option>
          <option value={60}>60% · Focused</option>
          <option value={70}>70% · Strict</option>
          <option value={80}>80% · Very strict</option>
          <option value={90}>90% · Highest similarity</option>
        </select>
      </label>
      <div className="search-method"><Fingerprint size={18} /><div><strong>Local SFace 128-D embedding search</strong><span>Compares saved face embeddings from scanned videos. Scan each new upload first. Same-source copies are labelled.</span></div></div>
      <button className="button button-primary search-submit" disabled={!selected || busy} onClick={() => void search()}>{busy ? <LoaderCircle size={17} className="spin" /> : <Search size={17} />}{busy ? 'Searching embeddings…' : 'Search other clips'}<ArrowRight size={17} /></button>
    </section>

    <section className="panel search-results-panel"><SectionTitle title="Similar candidates" detail={matches.length ? `${matches.length} results from other clips` : 'Search results appear here'} action={matches.length > 0 ? <span className="sorted-indicator">BEST MATCH FIRST</span> : undefined} />
      {notice && <div className="search-notice"><AlertCircle size={15} />{notice}</div>}
      {matches.length ? <div className="match-list">{matches.map((match) => <article className="match-row" key={match.id}><img src={match.imageUrl} alt="Similar candidate frame" /><div className="match-main"><strong>{match.filename}</strong>{match.sameSourceVideo && <small>Same source video · duplicate upload</small>}<span>{match.timeLabel} · Track {match.trackId} · Frame quality {Math.round(match.score)}</span><div className="match-flags">{match.flags.map((flag) => <small key={flag}>{flag}</small>)}</div></div><div className="similarity-score"><strong>{Math.round(match.similarity)}%</strong><span>similarity score</span></div><button className="button button-outline button-compact" onClick={() => onReview(match.analysisId)}>Review clip <ChevronRight size={15} /></button></article>)}</div> : <div className="search-empty"><div className="search-empty-icon"><Search size={24} /></div><h3>{busy ? 'Searching local clips' : candidateId ? 'No matches found' : 'Choose a reference candidate'}</h3><p>{busy ? 'Comparing 128-D embeddings across other clips in this local workspace.' : candidateId ? 'No eligible face crossed the threshold. Try a clearer reference or another recording.' : 'Run an analysis and choose a candidate frame to compare it across other uploaded clips.'}</p></div>}
    </section>
  </div>;
}

function Reports({ data, analyses, events }: { data: ReportsData | null; analyses: Analysis[]; events: EventItem[] }) {
  const completed = data?.analyses.completed || 0;
  const failed = data?.analyses.failed || 0;
  const reviewed = data?.reviews.selected || 0;
  const rejected = data?.reviews.rejected || 0;
  const weeks = analyses.slice(0, 6).reverse();
  const flagEntries = Object.entries(data?.flags || {}).sort((a, b) => b[1] - a[1]);
  const streamEntries = Object.entries(data?.streams || {});

  return <>
    <div className="report-summary"><Stat label="Analyses completed" value={completed} detail="Local processing jobs" icon={<BadgeCheck size={19} />} tone="teal" /><Stat label="Candidates marked" value={reviewed} detail="For further human review" icon={<UserRoundCheck size={19} />} tone="amber" /><Stat label="Average frame score" value={`${data?.quality.average ?? 0}`} detail="Across extracted candidates" icon={<Gauge size={19} />} /><Stat label="Processing issues" value={failed} detail="Jobs needing attention" icon={<AlertCircle size={19} />} tone={failed ? 'red' : 'navy'} /></div>
    <div className="reports-grid">
      <section className="panel report-panel"><SectionTitle title="Review outcomes" detail="Candidate status distribution" />
        {[['Marked for review', reviewed, 'bar-teal'], ['Excluded by reviewer', rejected, 'bar-red'], ['Not yet reviewed', data?.reviews.unreviewed || 0, 'bar-amber']].map(([label, value, color]) => <div className="report-bar-row" key={String(label)}><div><span>{label}</span><strong>{value}</strong></div><div className="report-bar-track"><i className={String(color)} style={{ width: `${Math.max(value ? 4 : 0, (Number(value) / Math.max(reviewed + rejected + (data?.reviews.unreviewed || 0), 1)) * 100)}%` }} /></div></div>)}
        <div className="report-footnote"><ShieldCheck size={15} /> Review labels are operator decisions, not automated verdicts.</div>
      </section>
      <section className="panel report-panel"><SectionTitle title="Recent analysis windows" detail="Transaction-linked review activity" />
        {weeks.length ? <div className="mini-timeline">{weeks.map((item) => <div className="mini-time-item" key={item.id}><div className="mini-time-bar"><i style={{ height: `${Math.max(10, (item.result?.candidateCount || 1) * 18)}px` }} className={item.status === 'failed' ? 'bar-fill-red' : 'bar-fill-navy'} /></div><span>{new Date(item.createdAt).toLocaleDateString('en-IN', { day: '2-digit', month: 'short' })}</span><small>{item.result?.candidateCount ?? '—'} frames</small></div>)}</div> : <EmptyLine icon={<BarChart3 size={18} />} title="No analysis history" detail="Reports build from completed local investigations." />}
        <div className="chart-axis"><span>Older</span><span>Each bar = one investigation</span><span>Recent</span></div>
      </section>
    </div>
    <div className="reports-grid">
      <section className="panel report-panel">
        <SectionTitle title="Reliability &amp; occlusion flags" detail="Masks, caps, helmets, and lighting flags observed" />
        {flagEntries.length ? flagEntries.slice(0, 6).map(([flag, count]) => (
          <div className="report-bar-row" key={flag}><div><span>{flag}</span><strong>{count}</strong></div><div className="report-bar-track"><i className="bar-amber" style={{ width: `${Math.min(100, count * 14)}%` }} /></div></div>
        )) : <EmptyLine icon={<AlertTriangle size={18} />} title="No reliability flags logged" detail="Occlusion and lighting flags appear after candidate extraction." />}
      </section>
      <section className="panel report-panel">
        <SectionTitle title="4-Stream surveillance telemetry" detail="Person &amp; face detection events per CCTV camera" />
        {streamEntries.length ? streamEntries.map(([camId, info]) => (
          <div className="report-bar-row" key={camId}><div><span>{camId}</span><strong>{info.detections} person hits ({info.events} logs)</strong></div><div className="report-bar-track"><i className="bar-teal" style={{ width: `${Math.min(100, Math.max(8, info.events * 10))}%` }} /></div></div>
        )) : <EmptyLine icon={<Radio size={18} />} title="No live stream telemetry yet" detail="Run the 4-Stream Surveillance Wall to gather camera statistics." />}
      </section>
    </div>
    <section className="panel report-events"><SectionTitle title="Event register" detail="Processing and surveillance alert events with timestamps" />{events.length ? <div className="table-scroll"><table className="data-table"><thead><tr><th>EVENT</th><th>DETAIL</th><th>SEVERITY</th><th>TIME</th></tr></thead><tbody>{events.slice(0, 20).map((event) => <tr key={event.id}><td><strong>{event.kind}</strong></td><td>{event.message}</td><td><span className={`severity severity-${event.severity}`}>{event.severity}</span></td><td className="mono-data">{new Date(event.occurredAt).toLocaleString('en-IN', { dateStyle: 'medium', timeStyle: 'short' })}</td></tr>)}</tbody></table></div> : <EmptyLine icon={<Activity size={18} />} title="No system events yet" detail="Processing events are recorded here once a clip is analysed." />}</section>
  </>;
}

function Audit({ items, events, integrity }: { items: AuditItem[]; events: EventItem[]; integrity: AuditIntegrity | null }) {
  const [filter, setFilter] = useState('all');
  const combined = useMemo(() => [
    ...items.map((item) => ({ id: item.id, kind: item.action, message: item.description ?? item.note, time: item.occurredAt, source: 'Audit entry', severity: '', actor: item.actorId, subject: item.subjectId })),
    ...events.map((item) => ({ id: item.id, kind: item.kind, message: item.message, time: item.occurredAt, source: 'System event', severity: item.severity, actor: null, subject: '' })),
  ].sort((a, b) => b.time.localeCompare(a.time)), [items, events]);
  const visible = filter === 'all' ? combined : combined.filter((item) => item.source === filter);
  return <section className="panel audit-panel">
    <SectionTitle
      title="Audit log"
      detail="Local record of file handling, analysis, surveillance, and candidate review actions"
      action={
        <div className="page-actions">
          <a className="button button-outline button-compact" href="/api/audit/export?format=csv" download><Download size={14} /> CSV</a>
          <a className="button button-outline button-compact" href="/api/audit/export?format=json" download><FileCode2 size={14} /> Signed JSON</a>
          <div className="audit-filters"><button className={filter === 'all' ? 'filter-active' : ''} onClick={() => setFilter('all')}>All</button><button className={filter === 'Audit entry' ? 'filter-active' : ''} onClick={() => setFilter('Audit entry')}>Audit entries</button><button className={filter === 'System event' ? 'filter-active' : ''} onClick={() => setFilter('System event')}>System events</button></div>
        </div>
      }
    />
    <div className={`audit-chain ${integrity?.verified ? 'audit-chain-ok' : integrity ? 'audit-chain-failed' : ''}`} role="status">
      {integrity?.verified ? <BadgeCheck size={17} /> : <ShieldCheck size={17} />}
      <strong>{integrity ? (integrity.verified ? 'AUDIT CHAIN VERIFIED' : 'AUDIT CHAIN CHECK FAILED') : 'CHECKING AUDIT CHAIN'}</strong>
      {integrity && <span>{integrity.entriesChecked} entries checked</span>}
      {!integrity?.verified && integrity?.reason && <span>{integrity.reason}</span>}
    </div>
    {visible.length ? <div className="table-scroll"><table className="data-table audit-table"><thead><tr><th>TIME</th><th>ACTION</th><th>DETAIL</th><th>SUBJECT / ACCOUNT ID</th><th>TYPE</th><th>SEVERITY</th></tr></thead><tbody>{visible.map((item) => <tr key={`${item.source}-${item.id}`}><td className="mono-data">{new Date(item.time).toLocaleString('en-IN', { dateStyle: 'short', timeStyle: 'medium' })}</td><td><strong>{item.kind}</strong></td><td>{item.message}</td><td>{item.subject || '—'}{item.actor && <><br />Account: {item.actor}</>}</td><td><span className="source-label">{item.source}</span></td><td>{item.severity ? <span className={`severity severity-${item.severity}`}>{item.severity}</span> : '—'}</td></tr>)}</tbody></table></div> : <EmptyLine icon={<FileClock size={18} />} title="No audit entries" detail="Upload, analysis and review actions appear here." />}
    <div className="audit-footnote"><LockKeyhole size={15} /> Hash-linked audit records reveal accidental or partial changes; privileged database rewrites require external signed checkpoints to detect.</div>
  </section>;
}

export default App;
