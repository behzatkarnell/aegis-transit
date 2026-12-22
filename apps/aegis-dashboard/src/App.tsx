import React, { useCallback, useEffect, useRef, useState } from 'react';
import { AlertCircle, Moon, RefreshCw, Sun, X } from 'lucide-react';
import {
  aegisApi,
  ApiError,
  applyWsEventToState,
  buildWsUrl,
  createDefaultTimeline,
} from './api/client';
import type {
  QuickScenarioKind,
  SimTelemetryEvent,
} from './components/NetworkCanvas';
import { SendView } from './components/SendView';
import { SimulationView } from './components/SimulationView';
import { VerifyView } from './components/VerifyView';
import type {
  AegisSystemState,
  AuditVerifyResult,
  Language,
  RelayNodeState,
  StartTransferRequest,
  TabId,
  ThemeMode,
  WsServerEvent,
  ZkDeliveryProof,
} from './types/aegis';
import { truncateHash } from './utils/cryptoFormat';

const THEME_STORAGE_KEY = 'aegis-theme';

const INITIAL_STATE: AegisSystemState = {
  backend_online: false,
  timeline: createDefaultTimeline(),
  chunks: [],
  relays: [],
  vouchers: [],
  session: null,
  settlement: null,
  last_fraud_proof: null,
  zkp_certificate: null,
};

const TAB_LABELS: Record<Language, Record<TabId, string>> = {
  tr: {
    send: 'Gönder',
    simulate: 'Simülasyon',
    verify: 'Doğrula',
  },
  en: {
    send: 'Send',
    simulate: 'Simulation',
    verify: 'Verify',
  },
};

function getInitialTheme(): ThemeMode {
  try {
    return localStorage.getItem(THEME_STORAGE_KEY) === 'light' ? 'light' : 'dark';
  } catch {
    return 'dark';
  }
}

function formatClockNow(): string {
  const d = new Date();
  return d.toTimeString().slice(0, 8);
}

function buildSyntheticPayloadBase64(byteLen: number): string {
  const bytes = new Uint8Array(byteLen);
  for (let i = 0; i < byteLen; i += 1) {
    bytes[i] = ((i * 73) ^ (i >> 5) ^ 0x5a) & 0xff;
  }
  let binary = '';
  const chunk = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunk) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + chunk));
  }
  return window.btoa(binary);
}

const BrandMark: React.FC = () => (
  <svg
    width="22"
    height="22"
    viewBox="0 0 24 24"
    fill="none"
    aria-hidden="true"
    className="shrink-0 text-ink"
  >
    <rect
      x="1.75"
      y="1.75"
      width="20.5"
      height="20.5"
      rx="6"
      stroke="currentColor"
      strokeOpacity="0.16"
      strokeWidth="1.25"
    />
    <path
      d="M12 5.75L17.25 12L12 18.25L6.75 12L12 5.75Z"
      stroke="currentColor"
      strokeWidth="1.45"
      strokeLinejoin="round"
    />
    <circle cx="12" cy="12" r="2" className="fill-ok" />
  </svg>
);

export const App: React.FC = () => {
  const [lang, setLang] = useState<Language>('tr');
  const [theme, setTheme] = useState<ThemeMode>(getInitialTheme);
  const [activeTab, setActiveTab] = useState<TabId>('send');
  const [systemState, setSystemState] = useState<AegisSystemState>(INITIAL_STATE);
  const [wsStatus, setWsStatus] = useState<'connecting' | 'connected' | 'offline'>('connecting');

  const [isRefreshing, setIsRefreshing] = useState(false);
  const [isSubmittingTransfer, setIsSubmittingTransfer] = useState(false);
  const [isMutatingRelays, setIsMutatingRelays] = useState(false);
  const [isSimulatingFraud, setIsSimulatingFraud] = useState(false);
  const [isVerifyingAudit, setIsVerifyingAudit] = useState(false);
  const [activeScenario, setActiveScenario] = useState<string | null>(null);

  const [apiError, setApiError] = useState<string | null>(null);
  const [auditResult, setAuditResult] = useState<AuditVerifyResult | null>(null);
  const [preloadedZkp, setPreloadedZkp] = useState<ZkDeliveryProof | null>(null);
  const [simEvents, setSimEvents] = useState<SimTelemetryEvent[]>([
    {
      id: 'boot-1',
      ts: formatClockNow(),
      level: 'info',
      message: 'AegisTransit hazır — ML-KEM-768, FairSwap & Groth16 BN254',
    },
  ]);

  const langRef = useRef<Language>(lang);
  langRef.current = lang;
  const wsRef = useRef<WebSocket | null>(null);
  const reconnectTimerRef = useRef<number | null>(null);
  const reconnectDelayRef = useRef<number>(1500);

  const pushEvent = useCallback((level: SimTelemetryEvent['level'], message: string) => {
    setSimEvents((prev) => [
      { id: `${Date.now()}-${Math.random()}`, ts: formatClockNow(), level, message },
      ...prev.slice(0, 15),
    ]);
  }, []);

  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);

  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
    try {
      localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // Storage unavailable
    }
  }, [theme]);

  const fetchStatus = useCallback(async () => {
    setIsRefreshing(true);
    try {
      const next = await aegisApi.getStatus();
      setSystemState((prev) => ({ ...prev, ...next, backend_online: true }));
      setApiError(null);
      pushEvent(
        'info',
        langRef.current === 'tr'
          ? `Durum senkronize edildi · Blok #${next.ledger_height ?? 0} · ${next.relays.length} röle`
          : `Status synced · Block #${next.ledger_height ?? 0} · ${next.relays.length} relays`
      );
    } catch (err) {
      setSystemState((prev) => ({ ...prev, backend_online: false }));
      if (err instanceof ApiError) {
        setApiError(`${err.endpoint}: ${err.message} (HTTP ${err.statusCode})`);
      } else {
        setApiError(err instanceof Error ? err.message : 'Unable to reach backend /api/status');
      }
    } finally {
      setIsRefreshing(false);
    }
  }, [pushEvent]);

  useEffect(() => {
    void fetchStatus();
  }, [fetchStatus]);

  useEffect(() => {
    let unmounted = false;

    const connectWs = () => {
      if (unmounted) return;
      setWsStatus('connecting');

      try {
        const ws = new WebSocket(buildWsUrl());
        wsRef.current = ws;

        ws.onopen = () => {
          if (unmounted) return;
          setWsStatus('connected');
          reconnectDelayRef.current = 1500;
          setSystemState((prev) => ({ ...prev, backend_online: true }));
          pushEvent(
            'ok',
            langRef.current === 'tr'
              ? 'Canlı telemetri akışı bağlandı (/api/ws)'
              : 'WebSocket telemetry stream connected (/api/ws)'
          );
        };

        ws.onmessage = (msgEvent) => {
          if (unmounted) return;
          try {
            const parsed = JSON.parse(String(msgEvent.data)) as WsServerEvent;
            setSystemState((prev) => applyWsEventToState(prev, parsed));
          } catch {
            // Ignore non-JSON heartbeat frames
          }
        };

        ws.onerror = () => {
          if (unmounted) return;
          setWsStatus('offline');
        };

        ws.onclose = () => {
          if (unmounted) return;
          setWsStatus('offline');
          const delay = reconnectDelayRef.current;
          reconnectDelayRef.current = Math.min(10_000, Math.round(delay * 1.5));
          reconnectTimerRef.current = window.setTimeout(connectWs, delay);
        };
      } catch {
        setWsStatus('offline');
      }
    };

    connectWs();

    return () => {
      unmounted = true;
      if (reconnectTimerRef.current !== null) {
        window.clearTimeout(reconnectTimerRef.current);
      }
      if (wsRef.current) {
        wsRef.current.close();
      }
    };
  }, [pushEvent]);

  const handleStartTransfer = async (req: StartTransferRequest) => {
    setIsSubmittingTransfer(true);
    setApiError(null);
    pushEvent(
      'info',
      langRef.current === 'tr'
        ? `Aktarım başlatılıyor: ${req.filename} (${req.file_size} B)`
        : `Starting transfer: ${req.filename} (${req.file_size} B, ${req.routing_mode})`
    );
    try {
      const next = await aegisApi.startTransfer(req, systemState);
      setSystemState(next);
      if (next.session?.completed) {
        pushEvent(
          'ok',
          langRef.current === 'tr'
            ? `Aktarım tamamlandı · Oturum ${truncateHash(next.session.session_id, 6, 4)} · ${next.chunks.length} parça`
            : `Transfer settled · Session ${truncateHash(next.session.session_id, 6, 4)} · ${next.chunks.length} chunks`
        );
      } else if (next.last_fraud_proof) {
        pushEvent(
          'slash',
          langRef.current === 'tr'
            ? `Bozuk parça #${next.last_fraud_proof.corrupted_chunk_idx} yakalandı (-${next.last_fraud_proof.slashed_collateral})`
            : `Fraud slashed on chunk #${next.last_fraud_proof.corrupted_chunk_idx} (-${next.last_fraud_proof.slashed_collateral})`
        );
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Transfer start request failed';
      setApiError(msg);
      pushEvent('slash', langRef.current === 'tr' ? `Aktarım hatası: ${msg}` : `Transfer error: ${msg}`);
    } finally {
      setIsSubmittingTransfer(false);
    }
  };

  const handleQuickScenario = async (kind: QuickScenarioKind) => {
    setActiveScenario(kind);
    const payloadSize = 256 * 1024 + 4096;
    const req: StartTransferRequest = {
      filename: kind === 'crash4' ? 'telemetry-rs64-crash4.bin' : 'sample-payload-260kb.bin',
      mime_type: 'application/octet-stream',
      file_size: payloadSize,
      data_base64: buildSyntheticPayloadBase64(payloadSize),
      routing_mode: 'BlindRelaySwarm',
      data_shards: 6,
      parity_shards: 4,
      escrow_amount: 50_000,
      collateral_amount: 50_000,
      simulate_crashes: kind === 'crash4' ? 4 : 0,
      corrupt_chunk_test: false,
    };
    try {
      await handleStartTransfer(req);
      if (kind === 'crash4') {
        pushEvent(
          'warn',
          langRef.current === 'tr'
            ? '4/10 röle çevrimdışı bırakıldı — RS(6, 4) ile eksiksiz kurtarıldı'
            : '4/10 relays simulated offline — reconstructed via RS(6, 4)'
        );
      }
    } finally {
      setActiveScenario(null);
    }
  };

  const handleToggleRelay = async (relay: RelayNodeState) => {
    setIsMutatingRelays(true);
    setApiError(null);
    const nextOnline = relay.status !== 'ONLINE_STORING';
    try {
      const nextRelays = await aegisApi.toggleRelay({
        relay_index: relay.index,
        relay_id: relay.relay_id,
        online: nextOnline,
      });
      setSystemState((prev) => ({ ...prev, relays: nextRelays }));
      pushEvent(
        nextOnline ? 'ok' : 'warn',
        langRef.current === 'tr'
          ? `Röle R${relay.index + 1} ${nextOnline ? 'çevrimiçi' : 'çevrimdışı'} yapıldı`
          : `Relay R${relay.index + 1} switched ${nextOnline ? 'online' : 'offline'}`
      );
    } catch (err) {
      setApiError(err instanceof Error ? err.message : 'Failed to toggle relay state');
    } finally {
      setIsMutatingRelays(false);
    }
  };

  const handlePurgeRelays = async () => {
    setIsMutatingRelays(true);
    setActiveScenario('purge');
    setApiError(null);
    try {
      const res = await aegisApi.purgeRelays({
        session_id: systemState.session?.session_id,
        mailbox_id: systemState.session?.mailbox_id,
      });
      setSystemState((prev) => ({
        ...prev,
        relays: res.relays.length > 0 ? res.relays : prev.relays,
        session: prev.session ? { ...prev.session, purge_executed: true } : prev.session,
      }));
      pushEvent(
        'purge',
        langRef.current === 'tr'
          ? 'PurgeToken çalıştırıldı — röle parça belleği sıfırlandı'
          : 'PurgeToken executed — relay shard memory zeroized'
      );
    } catch (err) {
      setApiError(err instanceof Error ? err.message : 'Failed to purge relays');
    } finally {
      setIsMutatingRelays(false);
      setActiveScenario(null);
    }
  };

  const handleSimulateFraud = async () => {
    setIsSimulatingFraud(true);
    setActiveScenario('fraud');
    setApiError(null);
    try {
      const result = await aegisApi.simulateFraud({
        session_id: systemState.session?.session_id ?? systemState.settlement?.session_id,
      });
      setSystemState((prev) => ({
        ...prev,
        last_fraud_proof: result,
        settlement:
          result.settlement ??
          (prev.settlement ? { ...prev.settlement, status: result.status } : prev.settlement),
      }));
      pushEvent(
        'slash',
        langRef.current === 'tr'
          ? `FairSwap ceza kanıtı doğrulandı: parça #${result.corrupted_chunk_idx} (-${result.slashed_collateral})`
          : `FairSwap slash verified on chunk #${result.corrupted_chunk_idx} (-${result.slashed_collateral})`
      );
    } catch (err) {
      setApiError(err instanceof Error ? err.message : 'Fraud proof simulation failed');
    } finally {
      setIsSimulatingFraud(false);
      setActiveScenario(null);
    }
  };

  const handleVerifyAudit = async (cert: ZkDeliveryProof) => {
    setIsVerifyingAudit(true);
    setApiError(null);
    try {
      const result = await aegisApi.verifyAudit(cert);
      setAuditResult(result);
      pushEvent(
        result.valid ? 'ok' : 'slash',
        langRef.current === 'tr'
          ? `ZK doğrulaması ${result.valid ? 'geçti' : 'başarısız'} (Groth16=${String(result.groth16_snark_valid)})`
          : `ZK verification ${result.valid ? 'passed' : 'failed'} (Groth16=${String(result.groth16_snark_valid)})`
      );
    } catch (err) {
      setApiError(err instanceof Error ? err.message : 'ZK audit verification failed');
    } finally {
      setIsVerifyingAudit(false);
    }
  };

  const handleOpenZkpInVerify = (cert: ZkDeliveryProof) => {
    setPreloadedZkp(cert);
    setActiveTab('verify');
  };

  const simBusy =
    isSubmittingTransfer || isMutatingRelays || isSimulatingFraud || activeScenario !== null;

  const tabs: Array<{ id: TabId; label: string }> = [
    { id: 'send', label: TAB_LABELS[lang].send },
    { id: 'simulate', label: TAB_LABELS[lang].simulate },
    { id: 'verify', label: TAB_LABELS[lang].verify },
  ];

  const statusTitle =
    lang === 'tr'
      ? `${systemState.backend_online ? 'Backend çevrimiçi' : 'Backend çevrimdışı'} · WS: ${wsStatus} (Yenilemek için tıklayın)`
      : `${systemState.backend_online ? 'Backend online' : 'Backend offline'} · WS: ${wsStatus} (Click to refresh)`;

  const themeToggleLabel =
    theme === 'dark'
      ? lang === 'tr'
        ? 'Açık temaya geç'
        : 'Switch to light theme'
      : lang === 'tr'
        ? 'Koyu temaya geç'
        : 'Switch to dark theme';

  return (
    <div className="min-h-screen bg-canvas text-ink">
      {/* Crisp Sticky Top Header */}
      <header className="sticky top-0 z-40 border-b border-line bg-canvas/85 backdrop-blur-md">
        <div className="mx-auto flex max-w-5xl flex-wrap items-center justify-between gap-3 px-5 py-3 sm:px-8">
          {/* Left: Brand */}
          <div className="flex items-center gap-2.5">
            <BrandMark />
            <span className="text-[15px] font-semibold tracking-tight text-ink">
              AegisTransit
            </span>
          </div>

          {/* Center: 3-Tab Pill Segmented Control */}
          <nav
            aria-label="Primary navigation"
            className="order-3 flex w-full justify-center sm:order-2 sm:w-auto"
          >
            <div className="inline-flex items-center rounded-full border border-line bg-subtle p-1">
              {tabs.map((tab) => {
                const isActive = activeTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setActiveTab(tab.id)}
                    aria-current={isActive ? 'page' : undefined}
                    className={`rounded-full px-4 py-1 text-[13px] font-medium transition-all ${
                      isActive
                        ? 'bg-surface text-ink shadow-sm'
                        : 'text-muted hover:text-ink'
                    }`}
                  >
                    {tab.label}
                  </button>
                );
              })}
            </div>
          </nav>

          {/* Right: Status Refresh, TR/EN, Theme Toggle */}
          <div className="order-2 flex items-center gap-2 sm:order-3">
            <button
              type="button"
              onClick={() => void fetchStatus()}
              disabled={isRefreshing}
              title={statusTitle}
              aria-label={statusTitle}
              className="inline-flex h-8 items-center gap-1.5 rounded-full border border-line bg-surface px-2.5 text-xs text-muted transition hover:border-ink/25 hover:text-ink disabled:opacity-50"
            >
              <span
                className={`h-2 w-2 rounded-full ${
                  systemState.backend_online
                    ? 'bg-ok'
                    : wsStatus === 'connecting' && !apiError
                      ? 'bg-warn'
                      : 'bg-err'
                } ${wsStatus === 'connected' && systemState.backend_online ? 'animate-pulse' : ''}`}
              />
              {isRefreshing && <RefreshCw className="h-3 w-3 animate-spin" />}
            </button>

            <div
              className="inline-flex h-8 items-center rounded-full border border-line bg-subtle p-0.5 text-[11px] font-medium"
              role="group"
              aria-label="Language"
            >
              <button
                type="button"
                onClick={() => setLang('tr')}
                className={`rounded-full px-2.5 py-1 transition ${
                  lang === 'tr' ? 'bg-surface text-ink shadow-sm' : 'text-muted hover:text-ink'
                }`}
              >
                TR
              </button>
              <button
                type="button"
                onClick={() => setLang('en')}
                className={`rounded-full px-2.5 py-1 transition ${
                  lang === 'en' ? 'bg-surface text-ink shadow-sm' : 'text-muted hover:text-ink'
                }`}
              >
                EN
              </button>
            </div>

            <button
              type="button"
              onClick={() => setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'))}
              title={themeToggleLabel}
              aria-label={themeToggleLabel}
              className="inline-flex h-8 w-8 items-center justify-center rounded-full border border-line bg-surface text-muted transition hover:border-ink/25 hover:text-ink"
            >
              {theme === 'dark' ? (
                <Sun className="h-3.5 w-3.5" />
              ) : (
                <Moon className="h-3.5 w-3.5" />
              )}
            </button>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto max-w-5xl space-y-6 px-5 py-8 sm:px-8">
        {apiError && (
          <div
            role="alert"
            className="flex items-start justify-between gap-3 rounded-xl border border-err/25 bg-err/10 px-4 py-3 text-xs"
          >
            <div className="flex items-start gap-2.5">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-err" />
              <div>
                <div className="font-medium text-err">
                  {lang === 'tr' ? 'Backend Bağlantı Hatası' : 'Backend Connection Error'}
                </div>
                <div className="mt-0.5 font-mono text-ink">{apiError}</div>
                <div className="mt-1 text-muted">
                  {lang === 'tr'
                    ? 'AegisTransit sunucusunun çalıştığını ve /api uç noktalarının erişilebilir olduğunu doğrulayın.'
                    : 'Verify that the AegisTransit server is running and /api endpoints are reachable.'}
                </div>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setApiError(null)}
              className="rounded p-1 text-muted transition hover:bg-ink/10 hover:text-ink"
              aria-label={lang === 'tr' ? 'Hatayı kapat' : 'Dismiss error'}
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        )}

        {activeTab === 'send' && (
          <SendView
            lang={lang}
            systemState={systemState}
            isSubmitting={isSubmittingTransfer}
            onStartTransfer={handleStartTransfer}
            onOpenZkpInVerify={handleOpenZkpInVerify}
          />
        )}

        {activeTab === 'simulate' && (
          <SimulationView
            lang={lang}
            theme={theme}
            systemState={systemState}
            events={simEvents}
            isSimBusy={simBusy}
            activeScenario={activeScenario}
            isMutatingRelays={isMutatingRelays}
            onQuickScenario={handleQuickScenario}
            onToggleRelay={handleToggleRelay}
            onPurgeRelays={handlePurgeRelays}
          />
        )}

        {activeTab === 'verify' && (
          <VerifyView
            lang={lang}
            systemState={systemState}
            preloadedCertificate={preloadedZkp}
            auditResult={auditResult}
            isVerifying={isVerifyingAudit}
            isSimulatingFraud={isSimulatingFraud}
            onVerifyAudit={handleVerifyAudit}
            onSimulateFraud={handleSimulateFraud}
          />
        )}
      </main>
    </div>
  );
};

export default App;
