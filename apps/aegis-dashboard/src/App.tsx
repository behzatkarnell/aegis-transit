import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  ArrowLeftRight,
  BookOpen,
  Menu,
  Network,
  RefreshCw,
  ShieldCheck,
  X,
} from 'lucide-react';
import {
  aegisApi,
  ApiError,
  applyWsEventToState,
  buildWsUrl,
  createDefaultTimeline,
} from './api/client';
import { Tab1TransferStudio } from './components/Tab1TransferStudio';
import { Tab2SwarmTopology } from './components/Tab2SwarmTopology';
import { Tab3LedgerFairSwap } from './components/Tab3LedgerFairSwap';
import { Tab4ZkAuditor } from './components/Tab4ZkAuditor';
import type {
  QuickScenarioKind,
  SimTelemetryEvent,
} from './components/TransitCanvasSim';
import { translations } from './i18n/translations';
import type {
  AegisSystemState,
  AuditVerifyResult,
  Language,
  RelayNodeState,
  StartTransferRequest,
  TabId,
  WsServerEvent,
  ZkDeliveryProof,
} from './types/aegis';
import { truncateHash } from './utils/cryptoFormat';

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
    width="24"
    height="24"
    viewBox="0 0 24 24"
    fill="none"
    aria-hidden="true"
    className="shrink-0"
  >
    <rect
      x="1.5"
      y="1.5"
      width="21"
      height="21"
      rx="6"
      stroke="rgba(255,255,255,0.16)"
      strokeWidth="1.2"
    />
    <path
      d="M12 5.5L17.5 12L12 18.5L6.5 12L12 5.5Z"
      stroke="#FAFAFA"
      strokeWidth="1.4"
      strokeLinejoin="round"
    />
    <circle cx="12" cy="12" r="2" fill="#10B981" />
  </svg>
);

export const App: React.FC = () => {
  const [lang, setLang] = useState<Language>('tr');
  const [activeTab, setActiveTab] = useState<TabId>('studio');
  const [mobileMenuOpen, setMobileMenuOpen] = useState<boolean>(false);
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
      message: 'AegisTransit ready — ML-KEM-768, FairSwap & Groth16 BN254',
    },
  ]);

  const wsRef = useRef<WebSocket | null>(null);
  const reconnectTimerRef = useRef<number | null>(null);
  const reconnectDelayRef = useRef<number>(1500);

  const t = translations[lang];

  const pushEvent = useCallback((level: SimTelemetryEvent['level'], message: string) => {
    setSimEvents((prev) => [
      { id: `${Date.now()}-${Math.random()}`, ts: formatClockNow(), level, message },
      ...prev.slice(0, 15),
    ]);
  }, []);

  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);

  const fetchStatus = useCallback(async () => {
    setIsRefreshing(true);
    try {
      const next = await aegisApi.getStatus();
      setSystemState((prev) => ({ ...prev, ...next, backend_online: true }));
      setApiError(null);
      pushEvent(
        'info',
        `Status synced · Block #${next.ledger_height ?? 0} · ${next.relays.length} relays`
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
          pushEvent('ok', 'WebSocket telemetry stream connected (/api/ws)');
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
      `Starting transfer: ${req.filename} (${req.file_size} B, ${req.routing_mode})`
    );
    try {
      const next = await aegisApi.startTransfer(req, systemState);
      setSystemState(next);
      if (next.session?.completed) {
        pushEvent(
          'ok',
          `Transfer settled · Session ${truncateHash(next.session.session_id, 6, 4)} · ${next.chunks.length} chunks`
        );
      } else if (next.last_fraud_proof) {
        pushEvent(
          'slash',
          `Fraud slashed on chunk #${next.last_fraud_proof.corrupted_chunk_idx} (-${next.last_fraud_proof.slashed_collateral})`
        );
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Transfer start request failed';
      setApiError(msg);
      pushEvent('slash', `Transfer error: ${msg}`);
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
        pushEvent('warn', '4/10 relays simulated offline — reconstructed via RS(6, 4)');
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
        `Relay R${relay.index + 1} switched ${nextOnline ? 'online' : 'offline'}`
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
      pushEvent('purge', 'PurgeToken executed — relay shard memory zeroized');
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
        `FairSwap slash verified on chunk #${result.corrupted_chunk_idx} (-${result.slashed_collateral})`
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
        `ZK verification ${result.valid ? 'passed' : 'failed'} (Groth16=${String(result.groth16_snark_valid)})`
      );
    } catch (err) {
      setApiError(err instanceof Error ? err.message : 'ZK audit verification failed');
    } finally {
      setIsVerifyingAudit(false);
    }
  };

  const handleOpenZkpInAuditor = (cert: ZkDeliveryProof) => {
    setPreloadedZkp(cert);
    setActiveTab('auditor');
  };

  const selectTab = (tabId: TabId) => {
    setActiveTab(tabId);
    setMobileMenuOpen(false);
  };

  const simBusy =
    isSubmittingTransfer || isMutatingRelays || isSimulatingFraud || activeScenario !== null;

  const navItems: Array<{
    id: TabId;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
  }> = [
    { id: 'studio', label: t.tabs.studio, icon: ArrowLeftRight },
    { id: 'swarm', label: t.tabs.swarm, icon: Network },
    { id: 'ledger', label: t.tabs.ledger, icon: BookOpen },
    { id: 'auditor', label: t.tabs.auditor, icon: ShieldCheck },
  ];

  const wsTitle =
    wsStatus === 'connected'
      ? t.wsConnected
      : wsStatus === 'connecting'
        ? t.wsConnecting
        : t.wsOffline;

  const renderStatusFooter = () => (
    <div className="space-y-3 border-t border-white/[0.06] pt-4">
      <div className="flex items-center justify-between gap-2 text-xs">
        <div className="flex items-center gap-2 min-w-0">
          <span
            className={`h-2 w-2 shrink-0 rounded-full ${
              systemState.backend_online ? 'bg-emerald-400' : 'bg-rose-400'
            }`}
          />
          <span className="truncate font-medium text-zinc-200">
            {systemState.backend_online ? t.backendOnline : t.backendOffline}
          </span>
        </div>

        <div className="flex items-center gap-1.5" title={wsTitle}>
          <span
            className={`h-1.5 w-1.5 rounded-full ${
              wsStatus === 'connected'
                ? 'bg-emerald-400'
                : wsStatus === 'connecting'
                  ? 'bg-amber-400'
                  : 'bg-zinc-600'
            }`}
          />
          <span className="text-[11px] text-zinc-500">WS</span>
        </div>
      </div>

      <div className="flex items-center justify-between gap-2">
        <div className="inline-flex rounded-lg bg-zinc-900 p-0.5 text-xs">
          <button
            type="button"
            onClick={() => setLang('tr')}
            className={`rounded-md px-2.5 py-1 font-medium transition ${
              lang === 'tr' ? 'bg-[#18181B] text-zinc-100' : 'text-zinc-500 hover:text-zinc-300'
            }`}
          >
            TR
          </button>
          <button
            type="button"
            onClick={() => setLang('en')}
            className={`rounded-md px-2.5 py-1 font-medium transition ${
              lang === 'en' ? 'bg-[#18181B] text-zinc-100' : 'text-zinc-500 hover:text-zinc-300'
            }`}
          >
            EN
          </button>
        </div>

        <button
          type="button"
          onClick={() => void fetchStatus()}
          disabled={isRefreshing}
          title={t.refreshStatus}
          aria-label={t.refreshStatus}
          className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.08] bg-[#111113] px-2.5 py-1.5 text-xs text-zinc-400 transition hover:text-zinc-100 disabled:opacity-40"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${isRefreshing ? 'animate-spin' : ''}`} />
          <span>{t.refreshStatus}</span>
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-[#09090B] text-zinc-100 flex flex-col lg:flex-row">
      {/* Desktop Left Sidebar */}
      <aside className="hidden lg:flex lg:w-60 lg:shrink-0 lg:flex-col lg:justify-between lg:border-r lg:border-white/[0.08] lg:bg-[#09090B] lg:sticky lg:top-0 lg:h-screen lg:px-4 lg:py-6">
        <div className="space-y-8">
          {/* Brand */}
          <div className="flex items-center gap-3 px-2">
            <BrandMark />
            <div className="min-w-0">
              <div className="text-sm font-semibold tracking-tight text-zinc-100">
                {t.appName}
              </div>
              <div className="text-[11px] text-zinc-500">{t.appTagline}</div>
            </div>
          </div>

          {/* Navigation */}
          <nav className="space-y-1" aria-label="Main navigation">
            {navItems.map((item) => {
              const Icon = item.icon;
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => selectTab(item.id)}
                  className={`flex w-full items-center gap-3 rounded-lg px-3 py-2 text-left text-sm font-medium transition ${
                    isActive
                      ? 'bg-white/[0.07] text-zinc-100'
                      : 'text-zinc-400 hover:bg-white/[0.03] hover:text-zinc-200'
                  }`}
                >
                  <Icon
                    className={`h-4 w-4 shrink-0 ${
                      isActive ? 'text-zinc-100' : 'text-zinc-500'
                    }`}
                  />
                  <span className="truncate">{item.label}</span>
                </button>
              );
            })}
          </nav>
        </div>

        {renderStatusFooter()}
      </aside>

      {/* Mobile Collapsible Top Bar */}
      <header className="sticky top-0 z-40 border-b border-white/[0.08] bg-[#09090B]/95 backdrop-blur lg:hidden">
        <div className="flex items-center justify-between gap-3 px-4 py-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <BrandMark />
            <span className="text-sm font-semibold tracking-tight text-zinc-100">
              {t.appName}
            </span>
            <span
              className={`h-2 w-2 rounded-full ${
                systemState.backend_online ? 'bg-emerald-400' : 'bg-rose-400'
              }`}
              title={systemState.backend_online ? t.backendOnline : t.backendOffline}
            />
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void fetchStatus()}
              disabled={isRefreshing}
              aria-label={t.refreshStatus}
              className="rounded-lg border border-white/[0.08] bg-[#111113] p-2 text-zinc-400 hover:text-zinc-100 disabled:opacity-40"
            >
              <RefreshCw className={`h-4 w-4 ${isRefreshing ? 'animate-spin' : ''}`} />
            </button>
            <button
              type="button"
              onClick={() => setMobileMenuOpen((v) => !v)}
              aria-label="Toggle navigation"
              className="rounded-lg border border-white/[0.08] bg-[#111113] p-2 text-zinc-200"
            >
              {mobileMenuOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
            </button>
          </div>
        </div>

        {mobileMenuOpen && (
          <div className="border-t border-white/[0.06] bg-[#09090B] px-4 py-4 space-y-4">
            <nav className="space-y-1">
              {navItems.map((item) => {
                const Icon = item.icon;
                const isActive = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => selectTab(item.id)}
                    className={`flex w-full items-center gap-3 rounded-lg px-3 py-2 text-left text-sm font-medium transition ${
                      isActive
                        ? 'bg-white/[0.07] text-zinc-100'
                        : 'text-zinc-400 hover:bg-white/[0.03] hover:text-zinc-200'
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>

            {renderStatusFooter()}
          </div>
        )}
      </header>

      {/* Main Scrollable Canvas */}
      <main className="flex-1 min-w-0">
        <div className="mx-auto max-w-5xl space-y-6 px-6 py-8">
          {/* Error Banner */}
          {apiError && (
            <div className="flex items-start justify-between gap-3 rounded-xl border border-rose-500/25 bg-rose-500/[0.06] px-4 py-3 text-xs">
              <div className="flex items-start gap-2.5">
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
                <div>
                  <div className="font-medium text-rose-400">{t.backendErrorTitle}</div>
                  <div className="mt-0.5 font-mono text-zinc-200">{apiError}</div>
                  <div className="mt-1 text-zinc-400">{t.backendHint}</div>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setApiError(null)}
                className="rounded p-1 text-zinc-400 hover:text-zinc-100"
                aria-label="Dismiss error"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
          )}

          {/* Crisp Single-Line Active Session Strip on Operational Tabs */}
          {activeTab !== 'auditor' && systemState.session && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-white/[0.06] bg-[#111113] px-4 py-2.5 text-xs">
              <div className="flex items-center gap-3 min-w-0">
                <span className="h-2 w-2 shrink-0 rounded-full bg-emerald-400" />
                <span className="font-medium text-zinc-200">
                  {systemState.session.routing_mode === 'DirectQuic'
                    ? t.studio.directQuic
                    : t.studio.blindSwarm}
                </span>
                <span className="font-mono text-zinc-500">
                  {truncateHash(systemState.session.session_id, 8, 6)}
                </span>
              </div>

              {systemState.settlement && (
                <span className="rounded-md bg-[#18181B] px-2.5 py-0.5 font-medium text-zinc-300">
                  {t.ledger.settlementLabels[systemState.settlement.status]}
                </span>
              )}
            </div>
          )}

          {/* Tab Views */}
          {activeTab === 'studio' && (
            <Tab1TransferStudio
              t={t}
              systemState={systemState}
              isSubmitting={isSubmittingTransfer}
              onStartTransfer={handleStartTransfer}
              onOpenZkpInAuditor={handleOpenZkpInAuditor}
            />
          )}

          {activeTab === 'swarm' && (
            <Tab2SwarmTopology
              t={t}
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

          {activeTab === 'ledger' && (
            <Tab3LedgerFairSwap
              t={t}
              lang={lang}
              systemState={systemState}
              isSimulatingFraud={isSimulatingFraud}
              onSimulateFraud={handleSimulateFraud}
            />
          )}

          {activeTab === 'auditor' && (
            <Tab4ZkAuditor
              t={t}
              lang={lang}
              recentCertificate={systemState.zkp_certificate ?? null}
              preloadedCertificate={preloadedZkp}
              auditResult={auditResult}
              isVerifying={isVerifyingAudit}
              onVerifyAudit={handleVerifyAudit}
            />
          )}
        </div>
      </main>
    </div>
  );
};

export default App;
