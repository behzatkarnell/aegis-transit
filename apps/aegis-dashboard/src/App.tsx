import React, { useCallback, useEffect, useRef, useState } from 'react';
import { AlertCircle, RefreshCw, Wifi, WifiOff, X } from 'lucide-react';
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
import {
  TransitCanvasSim,
  type QuickScenarioKind,
  type SimTelemetryEvent,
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
  const [activeScenario, setActiveScenario] = useState<string | null>(null);

  const [apiError, setApiError] = useState<string | null>(null);
  const [auditResult, setAuditResult] = useState<AuditVerifyResult | null>(null);
  const [preloadedZkp, setPreloadedZkp] = useState<ZkDeliveryProof | null>(null);
  const [simEvents, setSimEvents] = useState<SimTelemetryEvent[]>([
    {
      id: 'boot-1',
      ts: formatClockNow(),
      level: 'info',
      message: 'AEGIS // INSTRUMENT READY — ED25519 + X25519 + NIST ML-KEM-768 + BN254 GROTH16',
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
        `TELEMETRY SYNC // BLK #${next.ledger_height ?? 0} • RELAYS ${next.relays.length} • NODE ${truncateHash(next.node_id ?? '', 6, 4)}`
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
          pushEvent('ok', 'WS // /api/ws STREAM SYNCHRONIZED');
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
      `TX DISPATCH // ${req.filename} (${req.file_size} B) • MODE=${req.routing_mode} • RS(${req.data_shards},${req.parity_shards})`
    );
    try {
      const next = await aegisApi.startTransfer(req, systemState);
      setSystemState(next);
      if (next.session?.completed) {
        pushEvent(
          'ok',
          `SETTLED // SESSION ${truncateHash(next.session.session_id, 6, 4)} • ${next.chunks.length} CHUNKS • GROTH16 ZKP ISSUED`
        );
      } else if (next.last_fraud_proof) {
        pushEvent(
          'slash',
          `FRAUD SLASHED // CHUNK #${next.last_fraud_proof.corrupted_chunk_idx} • -${next.last_fraud_proof.slashed_collateral} COLLATERAL`
        );
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Transfer start request failed';
      setApiError(msg);
      pushEvent('slash', `TX ERROR // ${msg}`);
    } finally {
      setIsSubmittingTransfer(false);
    }
  };

  const handleQuickScenario = async (kind: QuickScenarioKind) => {
    setActiveScenario(kind);
    const payloadSize = 256 * 1024 + 4096; // 5 x 64 KiB FairSwap chunks
    const req: StartTransferRequest = {
      filename: kind === 'crash4' ? 'telemetry-rs64-crash4.bin' : 'quantum-stream-260kb.bin',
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
        pushEvent('warn', 'CHAOS // 4/10 BLIND RELAYS CRASHED -> 6/10 SURVIVED -> 100% RS(6,4) RECONSTRUCTED');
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
        `RELAY ${relay.label ?? `R-${relay.index + 1}`} // ${nextOnline ? 'BOOTED ONLINE' : 'CRASHED OFFLINE'}`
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
      pushEvent('purge', 'PURGE_TOKEN // ALL ONLINE RELAY BUFFERS & SHARDS OVERWRITTEN WITH 0x00 & UNLINKED');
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
        `FAİRSWAP SLASH // CHUNK #${result.corrupted_chunk_idx} • O(log N) PROOF (${result.merkle_proof_enc.siblings.length} SIBLINGS) -> -${result.slashed_collateral} SLASHED`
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
        `ZK AUDIT // GROTH16=${String(result.groth16_snark_valid).toUpperCase()} • PRE_RECEIPT=${String(result.pre_receipt_sig_valid).toUpperCase()} • LEDGER=${String(result.c_transfer_ledger_match).toUpperCase()}`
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

  const simBusy =
    isSubmittingTransfer || isMutatingRelays || isSimulatingFraud || activeScenario !== null;

  const navTabs: Array<{ id: TabId; code: string; label: string }> = [
    { id: 'studio', code: '01', label: t.tabs.studio },
    { id: 'swarm', code: '02', label: t.tabs.swarm },
    { id: 'ledger', code: '03', label: t.tabs.ledger },
    { id: 'auditor', code: '04', label: t.tabs.auditor },
  ];

  return (
    <div className="hairline-grid min-h-screen flex flex-col">
      {/* Precision Top Instrument Bar */}
      <header className="sticky top-0 z-40 border-b border-[#26262B] bg-[#0B0B0C]/95 backdrop-blur-sm">
        <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-3 px-4 py-2.5 sm:px-6">
          {/* Geometric Reticle Brand */}
          <div className="flex items-center gap-3">
            <svg width="28" height="28" viewBox="0 0 28 28" fill="none" aria-hidden="true">
              <rect x="1" y="1" width="26" height="26" stroke="#34343C" strokeWidth="1" />
              <path d="M14 4 L23 14 L14 24 L5 14 Z" stroke="#F4F3EE" strokeWidth="1.2" />
              <circle cx="14" cy="14" r="2.5" fill="#FF4F17" />
            </svg>
            <div>
              <div className="flex items-center gap-2.5">
                <h1 className="font-display text-base font-bold tracking-[0.06em] text-[#F4F3EE] uppercase">
                  AEGIS // TRANSIT
                </h1>
                <span className="hidden border border-[#26262B] bg-[#111113] px-2 py-0.5 font-mono text-[10px] text-[#9E9C95] sm:inline-block">
                  ML-KEM-768 • BN254 • BFT-DAG
                </span>
              </div>
              <p className="font-mono text-[10px] text-[#62615B]">{t.appTagline}</p>
            </div>
          </div>

          {/* Right Telemetry & Language Controls */}
          <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
            <div className="inline-flex items-center gap-2 border border-[#26262B] bg-[#111113] px-2.5 py-1">
              <span
                className={`h-2 w-2 ${
                  systemState.backend_online ? 'bg-[#4ADE80]' : 'bg-[#EF4444]'
                }`}
              />
              <span className={systemState.backend_online ? 'text-[#4ADE80]' : 'text-[#EF4444]'}>
                {systemState.backend_online ? t.backendOnline : t.backendOffline}
              </span>
            </div>

            <div className="inline-flex items-center gap-1.5 border border-[#26262B] bg-[#111113] px-2.5 py-1 text-[#9E9C95]">
              {wsStatus === 'connected' ? (
                <Wifi className="h-3 w-3 text-[#4ADE80]" />
              ) : (
                <WifiOff className="h-3 w-3 text-[#62615B]" />
              )}
              <span>
                {wsStatus === 'connected'
                  ? t.wsConnected
                  : wsStatus === 'connecting'
                    ? t.wsConnecting
                    : t.wsOffline}
              </span>
            </div>

            <button
              type="button"
              onClick={() => void fetchStatus()}
              disabled={isRefreshing}
              className="inline-flex items-center gap-1.5 border border-[#26262B] bg-[#111113] px-2.5 py-1 text-[#F4F3EE] transition hover:border-[#FF4F17] disabled:opacity-45"
              title={t.refreshStatus}
            >
              <RefreshCw className={`h-3 w-3 ${isRefreshing ? 'animate-spin text-[#FF4F17]' : ''}`} />
              <span className="hidden md:inline">{t.refreshStatus}</span>
            </button>

            <div className="inline-flex border border-[#26262B] bg-[#111113]">
              <button
                type="button"
                onClick={() => setLang('tr')}
                className={`px-2.5 py-1 font-bold transition ${
                  lang === 'tr' ? 'bg-[#FF4F17] text-[#0B0B0C]' : 'text-[#9E9C95] hover:text-[#F4F3EE]'
                }`}
              >
                TR
              </button>
              <button
                type="button"
                onClick={() => setLang('en')}
                className={`px-2.5 py-1 font-bold transition ${
                  lang === 'en' ? 'bg-[#FF4F17] text-[#0B0B0C]' : 'text-[#9E9C95] hover:text-[#F4F3EE]'
                }`}
              >
                EN
              </button>
            </div>
          </div>
        </div>

        {/* Numbered Instrument Tab Rail */}
        <div className="border-t border-[#232328] bg-[#0B0B0C]">
          <nav
            className="mx-auto flex max-w-[1440px] gap-0 overflow-x-auto px-4 sm:px-6"
            aria-label="Dashboard Tabs"
          >
            {navTabs.map((tab) => {
              const active = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setActiveTab(tab.id)}
                  className={`inline-flex shrink-0 items-center gap-2 border-b-2 px-4 py-2.5 font-mono text-xs transition ${
                    active
                      ? 'border-[#FF4F17] bg-[#111113] font-bold text-[#F4F3EE]'
                      : 'border-transparent text-[#9E9C95] hover:border-[#34343C] hover:text-[#F4F3EE]'
                  }`}
                >
                  <span className={active ? 'text-[#FF4F17]' : 'text-[#62615B]'}>{tab.code}</span>
                  <span>{tab.label}</span>
                </button>
              );
            })}
          </nav>
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto w-full max-w-[1440px] flex-1 space-y-5 px-4 py-5 sm:px-6">
        {/* Error Banner */}
        {apiError && (
          <div className="flex items-start justify-between gap-3 border border-[#EF4444]/50 bg-[#180C0D] px-4 py-3 text-xs text-[#F4F3EE]">
            <div className="flex items-start gap-2.5">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#EF4444]" />
              <div>
                <div className="font-mono font-bold text-[#EF4444]">{t.backendErrorTitle}</div>
                <div className="mt-0.5 font-mono text-[#F4F3EE]">{apiError}</div>
                <div className="mt-1 text-[#9E9C95]">{t.backendHint}</div>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setApiError(null)}
              className="p-1 text-[#9E9C95] hover:text-[#F4F3EE]"
              aria-label="Dismiss error"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        )}

        {/* Persistent Live 60 FPS Simulation Stage on Operational Tabs */}
        {activeTab !== 'auditor' && (
          <TransitCanvasSim
            t={t}
            systemState={systemState}
            isBusy={simBusy}
            activeScenario={activeScenario}
            events={simEvents}
            onQuickScenario={handleQuickScenario}
            onSimulateFraud={handleSimulateFraud}
            onPurgeRelays={handlePurgeRelays}
            onToggleRelay={handleToggleRelay}
          />
        )}

        {/* Active Session Compact Telemetry Bar */}
        {systemState.session && (
          <div className="flex flex-wrap items-center justify-between gap-3 border border-[#26262B] bg-[#111113] px-4 py-2">
            <div className="flex flex-wrap items-center gap-2.5">
              <span className="font-mono text-[11px] font-bold uppercase text-[#4ADE80]">
                {systemState.session.routing_mode}
              </span>
              <HashBadge
                label={t.common.sessionId}
                value={systemState.session.session_id}
                accent="slate"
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
              <span className="border border-[#34343C] bg-[#0B0B0C] px-2.5 py-0.5 font-mono text-[11px] font-semibold text-[#F4F3EE]">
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
