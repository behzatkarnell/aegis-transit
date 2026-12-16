import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  AlertCircle,
  Blocks,
  FileSearch,
  Languages,
  Network,
  RefreshCw,
  Send,
  Shield,
  Wifi,
  WifiOff,
  X,
} from 'lucide-react';
import {
  aegisApi,
  ApiError,
  applyWsEventToState,
  buildWsUrl,
  createDefaultTimeline,
} from './api/client';
import { HashBadge } from './components/HashBadge';
import { Tab1TransferStudio } from './components/Tab1TransferStudio';
import { Tab2SwarmTopology } from './components/Tab2SwarmTopology';
import { Tab3LedgerFairSwap } from './components/Tab3LedgerFairSwap';
import { Tab4ZkAuditor } from './components/Tab4ZkAuditor';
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

export const App: React.FC = () => {
  const [lang, setLang] = useState<Language>('tr');
  const [activeTab, setActiveTab] = useState<TabId>('studio');
  const [systemState, setSystemState] = useState<AegisSystemState>(INITIAL_STATE);
  const [wsStatus, setWsStatus] = useState<'connecting' | 'connected' | 'offline'>('connecting');

  const [isRefreshing, setIsRefreshing] = useState(false);
  const [isSubmittingTransfer, setIsSubmittingTransfer] = useState(false);
  const [isMutatingRelays, setIsMutatingRelays] = useState(false);
  const [isSimulatingFraud, setIsSimulatingFraud] = useState(false);
  const [isVerifyingAudit, setIsVerifyingAudit] = useState(false);

  const [apiError, setApiError] = useState<string | null>(null);
  const [auditResult, setAuditResult] = useState<AuditVerifyResult | null>(null);
  const [preloadedZkp, setPreloadedZkp] = useState<ZkDeliveryProof | null>(null);

  const wsRef = useRef<WebSocket | null>(null);
  const reconnectTimerRef = useRef<number | null>(null);
  const reconnectDelayRef = useRef<number>(1500);

  const t = translations[lang];

  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);

  const fetchStatus = useCallback(async () => {
    setIsRefreshing(true);
    try {
      const next = await aegisApi.getStatus();
      setSystemState((prev) => ({ ...prev, ...next, backend_online: true }));
      setApiError(null);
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
  }, []);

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
  }, []);

  const handleStartTransfer = async (req: StartTransferRequest) => {
    setIsSubmittingTransfer(true);
    setApiError(null);
    try {
      const next = await aegisApi.startTransfer(req, systemState);
      setSystemState(next);
    } catch (err) {
      setApiError(err instanceof Error ? err.message : 'Transfer start request failed');
    } finally {
      setIsSubmittingTransfer(false);
    }
  };

  const handleToggleRelay = async (relay: RelayNodeState) => {
    setIsMutatingRelays(true);
    setApiError(null);
    try {
      const nextRelays = await aegisApi.toggleRelay({
        relay_index: relay.index,
        relay_id: relay.relay_id,
        online: relay.status !== 'ONLINE_STORING',
      });
      setSystemState((prev) => ({ ...prev, relays: nextRelays }));
    } catch (err) {
      setApiError(err instanceof Error ? err.message : 'Failed to toggle relay state');
    } finally {
      setIsMutatingRelays(false);
    }
  };

  const handlePurgeRelays = async () => {
    setIsMutatingRelays(true);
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
    } catch (err) {
      setApiError(err instanceof Error ? err.message : 'Failed to purge relays');
    } finally {
      setIsMutatingRelays(false);
    }
  };

  const handleSimulateFraud = async () => {
    setIsSimulatingFraud(true);
    setApiError(null);
    try {
      const result = await aegisApi.simulateFraud({
        session_id: systemState.session?.session_id ?? systemState.settlement?.session_id,
      });
      setSystemState((prev) => ({
        ...prev,
        last_fraud_proof: result,
        settlement: result.settlement ?? (prev.settlement ? { ...prev.settlement, status: result.status } : prev.settlement),
      }));
    } catch (err) {
      setApiError(err instanceof Error ? err.message : 'Fraud proof simulation failed');
    } finally {
      setIsSimulatingFraud(false);
    }
  };

  const handleVerifyAudit = async (cert: ZkDeliveryProof) => {
    setIsVerifyingAudit(true);
    setApiError(null);
    try {
      const result = await aegisApi.verifyAudit(cert);
      setAuditResult(result);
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

  const navTabs: Array<{ id: TabId; label: string; icon: React.ReactNode }> = [
    { id: 'studio', label: t.tabs.studio, icon: <Send className="h-4 w-4" /> },
    { id: 'swarm', label: t.tabs.swarm, icon: <Network className="h-4 w-4" /> },
    { id: 'ledger', label: t.tabs.ledger, icon: <Blocks className="h-4 w-4" /> },
    { id: 'auditor', label: t.tabs.auditor, icon: <FileSearch className="h-4 w-4" /> },
  ];

  return (
    <div className="min-h-screen flex flex-col">
      {/* Top Cybersecurity Header */}
      <header className="sticky top-0 z-40 border-b border-slate-800/90 bg-slate-950/90 backdrop-blur-md">
        <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-4 px-4 py-3 sm:px-6">
          {/* Brand */}
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-500/40 bg-gradient-to-br from-cyan-500/20 to-emerald-500/20 text-cyan-300 shadow-lg shadow-cyan-950/50">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-lg font-extrabold tracking-tight text-white">{t.appName}</h1>
                <span className="hidden rounded border border-emerald-500/35 bg-emerald-950/40 px-2 py-0.5 font-mono text-[10px] font-bold text-emerald-300 sm:inline-block">
                  ML-KEM-768 • BN254 • FairSwap
                </span>
              </div>
              <p className="text-xs text-slate-400">{t.appTagline}</p>
            </div>
          </div>

          {/* Right Status + Language Switcher */}
          <div className="flex flex-wrap items-center gap-2.5">
            {/* Backend Status Pill */}
            <div
              className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 font-mono text-xs ${
                systemState.backend_online
                  ? 'border-emerald-500/35 bg-emerald-950/30 text-emerald-300'
                  : 'border-rose-500/40 bg-rose-950/30 text-rose-300'
              }`}
            >
              <span
                className={`h-2 w-2 rounded-full ${
                  systemState.backend_online ? 'bg-emerald-400 animate-pulse' : 'bg-rose-400'
                }`}
              />
              <span>{systemState.backend_online ? t.backendOnline : t.backendOffline}</span>
            </div>

            {/* WS Status Pill */}
            <div
              className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 font-mono text-xs ${
                wsStatus === 'connected'
                  ? 'border-cyan-500/35 bg-cyan-950/30 text-cyan-300'
                  : wsStatus === 'connecting'
                    ? 'border-amber-500/35 bg-amber-950/30 text-amber-300'
                    : 'border-slate-700 bg-slate-900 text-slate-400'
              }`}
            >
              {wsStatus === 'connected' ? <Wifi className="h-3.5 w-3.5" /> : <WifiOff className="h-3.5 w-3.5" />}
              <span>
                {wsStatus === 'connected'
                  ? t.wsConnected
                  : wsStatus === 'connecting'
                    ? t.wsConnecting
                    : t.wsOffline}
              </span>
            </div>

            {/* Refresh Button */}
            <button
              type="button"
              onClick={() => void fetchStatus()}
              disabled={isRefreshing}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-cyan-500/50 hover:text-white disabled:opacity-50"
              title={t.refreshStatus}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${isRefreshing ? 'animate-spin text-cyan-400' : ''}`} />
              <span className="hidden md:inline">{t.refreshStatus}</span>
            </button>

            {/* Instant TR | EN Switcher */}
            <div className="inline-flex items-center rounded-lg border border-slate-700 bg-slate-900 p-0.5 font-mono text-xs">
              <Languages className="mx-1.5 h-3.5 w-3.5 text-slate-400" />
              <button
                type="button"
                onClick={() => setLang('tr')}
                className={`rounded-md px-2.5 py-1 font-bold transition ${
                  lang === 'tr' ? 'bg-cyan-500 text-slate-950' : 'text-slate-400 hover:text-white'
                }`}
              >
                TR
              </button>
              <button
                type="button"
                onClick={() => setLang('en')}
                className={`rounded-md px-2.5 py-1 font-bold transition ${
                  lang === 'en' ? 'bg-cyan-500 text-slate-950' : 'text-slate-400 hover:text-white'
                }`}
              >
                EN
              </button>
            </div>
          </div>
        </div>

        {/* Navigation Tabs */}
        <div className="border-t border-slate-800/80 bg-slate-950/60">
          <nav
            className="mx-auto flex max-w-[1440px] gap-1 overflow-x-auto px-4 sm:px-6"
            aria-label="Dashboard Tabs"
          >
            {navTabs.map((tab) => {
              const active = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setActiveTab(tab.id)}
                  className={`inline-flex shrink-0 items-center gap-2 border-b-2 px-4 py-3 text-xs font-semibold transition sm:text-sm ${
                    active
                      ? 'border-cyan-400 bg-cyan-950/20 text-cyan-200'
                      : 'border-transparent text-slate-400 hover:border-slate-700 hover:text-slate-200'
                  }`}
                >
                  <span className={active ? 'text-cyan-400' : 'text-slate-500'}>{tab.icon}</span>
                  <span>{tab.label}</span>
                </button>
              );
            })}
          </nav>
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto w-full max-w-[1440px] flex-1 px-4 py-6 sm:px-6 space-y-5">
        {/* Real API / Connection Error Banner */}
        {apiError && (
          <div className="flex items-start justify-between gap-3 rounded-xl border border-rose-500/45 bg-rose-950/35 px-4 py-3 text-xs text-rose-200 shadow-lg">
            <div className="flex items-start gap-2.5">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
              <div>
                <div className="font-bold text-rose-100">{t.backendErrorTitle}</div>
                <div className="mt-0.5 font-mono text-rose-200">{apiError}</div>
                <div className="mt-1 text-rose-300/80">{t.backendHint}</div>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setApiError(null)}
              className="rounded p-1 text-rose-300 hover:bg-rose-900/50 hover:text-white"
              aria-label="Dismiss error"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        )}

        {/* Active Session Telemetry Strip */}
        {systemState.session && (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/70 px-4 py-2.5">
            <div className="flex flex-wrap items-center gap-2.5">
              <span className="inline-flex items-center gap-1.5 font-mono text-xs font-semibold text-emerald-300">
                <Activity className="h-3.5 w-3.5" />
                {systemState.session.routing_mode}
              </span>
              <HashBadge
                label={t.common.sessionId}
                value={systemState.session.session_id}
                accent="cyan"
                copyLabel={t.copyHash}
                copiedLabel={t.copied}
              />
              {systemState.session.c_transfer && (
                <HashBadge
                  label="C_transfer"
                  value={systemState.session.c_transfer}
                  accent="emerald"
                  copyLabel={t.copyHash}
                  copiedLabel={t.copied}
                />
              )}
            </div>
            {systemState.settlement && (
              <span className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 font-mono text-xs font-semibold text-cyan-300">
                {t.ledger.settlementLabels[systemState.settlement.status]}
              </span>
            )}
          </div>
        )}

        {/* Tab View */}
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
            onToggleRelay={handleToggleRelay}
            onPurgeRelays={handlePurgeRelays}
            isMutatingRelays={isMutatingRelays}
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
      </main>
    </div>
  );
};

export default App;
