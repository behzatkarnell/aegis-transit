import React, { useMemo, useState } from 'react';
import {
  Check,
  ChevronDown,
  Flame,
  Loader2,
  Play,
  X,
  Zap,
} from 'lucide-react';
import type {
  AegisSystemState,
  ChunkVerificationItem,
  Language,
  RelayNodeState,
  RelayStatus,
  ThemeMode,
} from '../types/aegis';
import { formatBytes, truncateHash } from '../utils/cryptoFormat';
import { HashBadge } from './HashBadge';
import {
  NetworkCanvas,
  type QuickScenarioKind,
  type SimTelemetryEvent,
} from './NetworkCanvas';

export type { QuickScenarioKind, SimTelemetryEvent };

export interface SimulationViewProps {
  lang: Language;
  theme: ThemeMode;
  systemState: AegisSystemState;
  events: SimTelemetryEvent[];
  isSimBusy: boolean;
  activeScenario: string | null;
  isMutatingRelays: boolean;
  onQuickScenario: (kind: QuickScenarioKind) => Promise<void>;
  onToggleRelay: (relay: RelayNodeState) => Promise<void>;
  onPurgeRelays: () => Promise<void>;
}

const COPY = {
  tr: {
    title: 'Canlı Ağ Simülasyonu',
    subtitle:
      'Kör röle sürüsü üzerinden eşler arası aktarım, kesinti toleransı ve kriptografik bellek imhası.',
    relaysActive: 'Röle Aktif',
    btnTransit: 'Normal Aktarım',
    btnCrash4: '4 Röle Kesintisi',
    btnPurge: 'Belleği İmha Et',
    running: 'Çalışıyor…',
    legendOnline: 'Çevrimiçi',
    legendOffline: 'Çevrimdışı',
    legendPurged: 'İmha Edildi',
    toggleHint: 'Durumu değiştirmek için röleye tıklayın',
    eventsTitle: 'Canlı Olay Akışı',
    noEvents: 'Henüz kaydedilmiş ağ olayı yok.',
    telemetryTitle: 'Teknik Telemetri (Parçalar & Bant Genişliği Kuponları)',
    chunksTitle: 'Parça Doğrulama Matrisi',
    verified: 'Doğrulandı',
    corrupted: 'Bozuk',
    pending: 'Bekliyor',
    rejected: 'Reddedildi',
    bitProgress: 'Doğrulanan Veri',
    noChunks: 'Aktif aktarım parçası bulunmuyor.',
    vouchersTitle: 'Bant Genişliği Kuponları',
    noVouchers: 'Henüz üretilmiş röle bant genişliği kuponu yok.',
    relayId: 'Röle Kimliği',
    nonce: 'Nonce',
    cumulativeBytes: 'Toplam Veri',
    reward: 'Ödül',
    status: 'Durum',
    copy: 'Kopyala',
    copied: 'Kopyalandı',
  },
  en: {
    title: 'Live Network Simulation',
    subtitle:
      'Peer-to-peer blind relay routing, fault tolerance, and cryptographic memory zeroization.',
    relaysActive: 'Relays Active',
    btnTransit: 'Normal Transfer',
    btnCrash4: '4-Relay Crash',
    btnPurge: 'Purge Memory',
    running: 'Running…',
    legendOnline: 'Online',
    legendOffline: 'Offline',
    legendPurged: 'Zeroized',
    toggleHint: 'Click a relay to toggle its state',
    eventsTitle: 'Live Event Stream',
    noEvents: 'No network events recorded yet.',
    telemetryTitle: 'Technical Telemetry (Chunks & Bandwidth Vouchers)',
    chunksTitle: 'Chunk Verification Matrix',
    verified: 'Verified',
    corrupted: 'Corrupted',
    pending: 'Pending',
    rejected: 'Rejected',
    bitProgress: 'Verified Payload',
    noChunks: 'No active transfer chunks yet.',
    vouchersTitle: 'Bandwidth Vouchers',
    noVouchers: 'No relay bandwidth vouchers issued yet.',
    relayId: 'Relay ID',
    nonce: 'Nonce',
    cumulativeBytes: 'Cumulative Bytes',
    reward: 'Reward',
    status: 'Status',
    copy: 'Copy',
    copied: 'Copied',
  },
} as const;

function getRelayDotClass(status: RelayStatus): string {
  if (status === 'ONLINE_STORING') return 'bg-ok';
  if (status === 'OFFLINE_CRASHED') return 'bg-err';
  return 'bg-warn';
}

function getRelayStatusText(status: RelayStatus, lang: Language): string {
  const copy = COPY[lang];
  if (status === 'ONLINE_STORING') return copy.legendOnline;
  if (status === 'OFFLINE_CRASHED') return copy.legendOffline;
  return copy.legendPurged;
}

export const SimulationView: React.FC<SimulationViewProps> = ({
  lang,
  theme,
  systemState,
  events,
  isSimBusy,
  activeScenario,
  isMutatingRelays,
  onQuickScenario,
  onToggleRelay,
  onPurgeRelays,
}) => {
  const copy = COPY[lang];
  const [eventsOpen, setEventsOpen] = useState<boolean>(true);
  const [showTelemetry, setShowTelemetry] = useState<boolean>(false);
  const [selectedChunk, setSelectedChunk] = useState<ChunkVerificationItem | null>(
    null
  );

  const relays = systemState.relays;
  const chunks = systemState.chunks;
  const vouchers = systemState.vouchers;

  const displayRelays = useMemo<RelayNodeState[]>(() => {
    if (relays.length > 0) return relays;
    return Array.from({ length: 10 }, (_, idx) => ({
      index: idx,
      relay_id: `relay-${idx + 1}`,
      label: `R${idx + 1}`,
      status: 'ONLINE_STORING',
      shard_index: idx,
      stored_bytes: 0,
      purge_committed: false,
    }));
  }, [relays]);

  const totalRelays = displayRelays.length;
  const activeRelays = useMemo(
    () =>
      relays.length > 0
        ? relays.filter((r) => r.status !== 'OFFLINE_CRASHED').length
        : 0,
    [relays]
  );

  const quorumThreshold = systemState.session?.data_shards ?? 6;
  const quorumHealthy = activeRelays >= quorumThreshold;

  const chunkStats = useMemo(() => {
    let verified = 0;
    let corrupted = 0;
    let pending = 0;
    let verifiedBytes = 0;
    let totalBytes = 0;

    for (const c of chunks) {
      totalBytes += c.size_bytes;
      if (c.status === 'verified') {
        verified += 1;
        verifiedBytes += c.size_bytes;
      } else if (c.status === 'corrupted') {
        corrupted += 1;
      } else {
        pending += 1;
      }
    }

    const pct =
      totalBytes > 0 ? Math.round((verifiedBytes / totalBytes) * 1000) / 10 : 0;

    return { verified, corrupted, pending, verifiedBytes, totalBytes, pct };
  }, [chunks]);

  const activeChunk = useMemo(() => {
    if (chunks.length === 0) return null;
    if (!selectedChunk) return chunks[0];
    return (
      chunks.find((c) => c.chunk_idx === selectedChunk.chunk_idx) ?? chunks[0]
    );
  }, [chunks, selectedChunk]);

  const latestEvents = useMemo(() => events.slice(0, 5), [events]);

  return (
    <div className="mx-auto max-w-5xl space-y-6">
      {/* Header Row */}
      <header className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-ink">
            {copy.title}
          </h1>
          <p className="mt-1 text-sm text-muted">{copy.subtitle}</p>
        </div>

        <div className="inline-flex shrink-0 items-center gap-2 self-start rounded-full border border-line bg-surface px-3.5 py-1.5 text-xs font-medium sm:self-auto">
          <span
            className={`h-2 w-2 rounded-full ${
              quorumHealthy ? 'bg-ok' : 'bg-warn'
            }`}
          />
          <span
            className={`font-mono tabular-nums ${
              quorumHealthy ? 'text-ok' : 'text-warn'
            }`}
          >
            {activeRelays}/{totalRelays}
          </span>
          <span className="text-ink">{copy.relaysActive}</span>
        </div>
      </header>

      {/* Main Canvas Card */}
      <section className="overflow-hidden rounded-2xl border border-line bg-surface">
        {/* Top Action Bar */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-3.5">
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={isSimBusy}
              onClick={() => void onQuickScenario('transit')}
              className="inline-flex items-center gap-1.5 rounded-lg bg-primary px-3.5 py-1.5 text-xs font-medium text-primary-fg transition hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-45"
            >
              {isSimBusy && activeScenario === 'transit' ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Play className="h-3.5 w-3.5" />
              )}
              <span>
                {isSimBusy && activeScenario === 'transit'
                  ? copy.running
                  : copy.btnTransit}
              </span>
            </button>

            <button
              type="button"
              disabled={isSimBusy}
              onClick={() => void onQuickScenario('crash4')}
              className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-subtle px-3.5 py-1.5 text-xs font-medium text-ink transition hover:opacity-85 disabled:cursor-not-allowed disabled:opacity-45"
            >
              {isSimBusy && activeScenario === 'crash4' ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin text-warn" />
              ) : (
                <Zap className="h-3.5 w-3.5 text-warn" />
              )}
              <span>
                {isSimBusy && activeScenario === 'crash4'
                  ? copy.running
                  : copy.btnCrash4}
              </span>
            </button>

            <button
              type="button"
              disabled={isSimBusy}
              onClick={() => void onPurgeRelays()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-subtle px-3.5 py-1.5 text-xs font-medium text-ink transition hover:opacity-85 disabled:cursor-not-allowed disabled:opacity-45"
            >
              {isSimBusy && activeScenario === 'purge' ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin text-warn" />
              ) : (
                <Flame className="h-3.5 w-3.5 text-muted" />
              )}
              <span>
                {isSimBusy && activeScenario === 'purge'
                  ? copy.running
                  : copy.btnPurge}
              </span>
            </button>
          </div>

          {systemState.session?.mailbox_id && (
            <HashBadge
              label="Mailbox"
              value={systemState.session.mailbox_id}
              accent="neutral"
              copyLabel={copy.copy}
              copiedLabel={copy.copied}
            />
          )}
        </div>

        {/* Interactive 60fps Canvas */}
        <NetworkCanvas
          lang={lang}
          theme={theme}
          systemState={systemState}
          onToggleRelay={onToggleRelay}
        />

        {/* Bottom Legend + Compact 10-Node Interactive Pill Strip */}
        <div className="space-y-3 border-t border-line bg-subtle px-5 py-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex flex-wrap items-center gap-4">
              <span className="inline-flex items-center gap-1.5 text-muted">
                <span className="h-2 w-2 rounded-full bg-ok" />
                <span>{copy.legendOnline}</span>
              </span>
              <span className="inline-flex items-center gap-1.5 text-muted">
                <span className="h-2 w-2 rounded-full bg-err" />
                <span>{copy.legendOffline}</span>
              </span>
              <span className="inline-flex items-center gap-1.5 text-muted">
                <span className="h-2 w-2 rounded-full bg-warn" />
                <span>{copy.legendPurged}</span>
              </span>
            </div>

            <span className="text-muted">{copy.toggleHint}</span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {displayRelays.map((relay) => {
              const dotClass = getRelayDotClass(relay.status);
              const statusLabel = getRelayStatusText(relay.status, lang);
              const isOffline = relay.status === 'OFFLINE_CRASHED';
              const isDisabled = isMutatingRelays || relays.length === 0;

              return (
                <button
                  key={relay.relay_id}
                  type="button"
                  disabled={isDisabled}
                  onClick={() => void onToggleRelay(relay)}
                  title={`R${relay.index + 1} · ${statusLabel} · ${formatBytes(relay.stored_bytes)}`}
                  className={`inline-flex items-center gap-1.5 rounded-full border border-line bg-surface px-3 py-1 font-mono text-xs font-medium tabular-nums transition hover:opacity-85 disabled:cursor-not-allowed disabled:opacity-45 ${
                    isOffline ? 'text-muted' : 'text-ink'
                  }`}
                >
                  <span className={`h-2 w-2 rounded-full ${dotClass}`} />
                  <span>R{relay.index + 1}</span>
                </button>
              );
            })}
          </div>
        </div>
      </section>

      {/* Compact Live Event Stream (Latest 5, Collapsible) */}
      <section className="overflow-hidden rounded-2xl border border-line bg-surface">
        <button
          type="button"
          onClick={() => setEventsOpen((prev) => !prev)}
          className="flex w-full items-center justify-between px-5 py-3.5 text-left transition hover:bg-subtle"
        >
          <div className="flex items-center gap-2.5">
            <span className="text-sm font-medium text-ink">
              {copy.eventsTitle}
            </span>
            <span className="rounded-full border border-line bg-subtle px-2 py-0.5 font-mono text-[11px] tabular-nums text-muted">
              {latestEvents.length}
            </span>
          </div>
          <ChevronDown
            className={`h-4 w-4 text-muted transition-transform ${
              eventsOpen ? 'rotate-180' : ''
            }`}
          />
        </button>

        {eventsOpen && (
          <div className="border-t border-line px-5 py-3">
            {latestEvents.length === 0 ? (
              <p className="text-xs text-muted">{copy.noEvents}</p>
            ) : (
              <div className="space-y-2">
                {latestEvents.map((ev) => {
                  const dotClass =
                    ev.level === 'ok'
                      ? 'bg-ok'
                      : ev.level === 'slash'
                        ? 'bg-err'
                        : ev.level === 'warn' || ev.level === 'purge'
                          ? 'bg-warn'
                          : 'bg-muted';

                  return (
                    <div
                      key={ev.id}
                      className="flex items-center gap-3 text-xs"
                    >
                      <span
                        className={`h-1.5 w-1.5 shrink-0 rounded-full ${dotClass}`}
                      />
                      <span className="shrink-0 font-mono text-[11px] tabular-nums text-muted">
                        {ev.ts}
                      </span>
                      <span className="truncate text-ink">{ev.message}</span>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}
      </section>

      {/* Collapsed-by-default Technical Telemetry Accordion */}
      <section className="overflow-hidden rounded-2xl border border-line bg-surface">
        <button
          type="button"
          onClick={() => setShowTelemetry((prev) => !prev)}
          className="flex w-full items-center justify-between gap-3 px-5 py-3.5 text-left transition hover:bg-subtle"
        >
          <div className="flex flex-wrap items-center gap-2.5">
            <span className="text-sm font-medium text-ink">
              {copy.telemetryTitle}
            </span>
            <span className="rounded-full border border-line bg-subtle px-2 py-0.5 font-mono text-[11px] tabular-nums text-muted">
              {chunkStats.verified}/{chunks.length} · {vouchers.length}
            </span>
          </div>
          <ChevronDown
            className={`h-4 w-4 shrink-0 text-muted transition-transform ${
              showTelemetry ? 'rotate-180' : ''
            }`}
          />
        </button>

        {showTelemetry && (
          <div className="space-y-6 border-t border-line p-5">
            {/* Chunk Verification Section */}
            <div className="space-y-4">
              <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                <h2 className="text-sm font-semibold text-ink">
                  {copy.chunksTitle}
                </h2>
                <div className="flex flex-wrap items-center gap-4 text-xs">
                  <span className="inline-flex items-center gap-1.5 text-muted">
                    <span className="h-2 w-2 rounded-full bg-ok" />
                    <span>{copy.verified}:</span>
                    <strong className="font-mono tabular-nums text-ink">
                      {chunkStats.verified}
                    </strong>
                  </span>
                  <span className="inline-flex items-center gap-1.5 text-muted">
                    <span className="h-2 w-2 rounded-full bg-err" />
                    <span>{copy.corrupted}:</span>
                    <strong className="font-mono tabular-nums text-ink">
                      {chunkStats.corrupted}
                    </strong>
                  </span>
                  <span className="inline-flex items-center gap-1.5 text-muted">
                    <span className="h-2 w-2 rounded-full bg-warn" />
                    <span>{copy.pending}:</span>
                    <strong className="font-mono tabular-nums text-ink">
                      {chunkStats.pending}
                    </strong>
                  </span>
                </div>
              </div>

              {/* Progress Bar */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="text-muted">{copy.bitProgress}</span>
                  <span className="font-mono tabular-nums text-ink">
                    {formatBytes(chunkStats.verifiedBytes)} /{' '}
                    {formatBytes(chunkStats.totalBytes)} ({chunkStats.pct}%)
                  </span>
                </div>
                <div className="h-2 w-full overflow-hidden rounded-full bg-subtle">
                  <div className="flex h-full w-full">
                    {chunks.length > 0 && (
                      <>
                        <div
                          className="h-full bg-ok transition-all duration-300"
                          style={{
                            width: `${(chunkStats.verified / chunks.length) * 100}%`,
                          }}
                        />
                        <div
                          className="h-full bg-err transition-all duration-300"
                          style={{
                            width: `${(chunkStats.corrupted / chunks.length) * 100}%`,
                          }}
                        />
                      </>
                    )}
                  </div>
                </div>
              </div>

              {chunks.length === 0 ? (
                <p className="text-xs text-muted">{copy.noChunks}</p>
              ) : (
                <div className="grid grid-cols-1 gap-5 pt-1 lg:grid-cols-12">
                  {/* Clickable Chunk Pills */}
                  <div className="lg:col-span-7">
                    <div className="flex max-h-52 flex-wrap gap-2 overflow-y-auto">
                      {chunks.map((chunk) => {
                        const isSelected =
                          activeChunk?.chunk_idx === chunk.chunk_idx;
                        const statusTextColor =
                          chunk.status === 'verified'
                            ? 'text-ok'
                            : chunk.status === 'corrupted'
                              ? 'text-err'
                              : chunk.status === 'in_transit'
                                ? 'text-warn'
                                : 'text-muted';
                        const statusDotColor =
                          chunk.status === 'verified'
                            ? 'bg-ok'
                            : chunk.status === 'corrupted'
                              ? 'bg-err'
                              : chunk.status === 'in_transit'
                                ? 'bg-warn'
                                : 'bg-muted';

                        return (
                          <button
                            key={chunk.chunk_idx}
                            type="button"
                            onClick={() => setSelectedChunk(chunk)}
                            className={`inline-flex h-8 min-w-[3.25rem] items-center justify-center gap-1.5 rounded-lg border px-2.5 font-mono text-xs font-medium tabular-nums transition ${statusTextColor} ${
                              isSelected
                                ? 'border-ink bg-surface'
                                : 'border-line bg-subtle hover:opacity-85'
                            }`}
                          >
                            <span
                              className={`h-1.5 w-1.5 rounded-full ${statusDotColor}`}
                            />
                            <span>#{chunk.chunk_idx}</span>
                          </button>
                        );
                      })}
                    </div>
                  </div>

                  {/* Selected Chunk BLAKE3 Detail */}
                  <div className="rounded-xl border border-line bg-subtle p-4 lg:col-span-5">
                    {activeChunk && (
                      <div className="space-y-3">
                        <div className="flex items-center justify-between">
                          <span className="font-mono text-xs font-semibold text-ink">
                            #{activeChunk.chunk_idx} ·{' '}
                            {formatBytes(activeChunk.size_bytes)}
                          </span>
                          <span
                            className={`text-xs font-medium ${
                              activeChunk.status === 'verified'
                                ? 'text-ok'
                                : activeChunk.status === 'corrupted'
                                  ? 'text-err'
                                  : 'text-muted'
                            }`}
                          >
                            {activeChunk.status === 'verified'
                              ? copy.verified
                              : activeChunk.status === 'corrupted'
                                ? copy.rejected
                                : copy.pending}
                          </span>
                        </div>

                        <div className="flex flex-col gap-2">
                          <HashBadge
                            label="BLAKE3"
                            value={activeChunk.blake3_hash}
                            accent={
                              activeChunk.status === 'corrupted'
                                ? 'err'
                                : 'neutral'
                            }
                            copyLabel={copy.copy}
                            copiedLabel={copy.copied}
                          />
                          {activeChunk.keccak_enc_leaf && (
                            <HashBadge
                              label="Keccak_enc"
                              value={activeChunk.keccak_enc_leaf}
                              accent="ok"
                              copyLabel={copy.copy}
                              copiedLabel={copy.copied}
                            />
                          )}
                          {activeChunk.keccak_plain_leaf && (
                            <HashBadge
                              label="Keccak_plain"
                              value={activeChunk.keccak_plain_leaf}
                              accent="neutral"
                              copyLabel={copy.copy}
                              copiedLabel={copy.copied}
                            />
                          )}
                        </div>

                        {activeChunk.reason && (
                          <p className="text-xs text-err">
                            {activeChunk.reason}
                          </p>
                        )}
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>

            {/* Divider */}
            <div className="border-t border-line" />

            {/* Bandwidth Vouchers Table */}
            <div className="space-y-3">
              <h2 className="text-sm font-semibold text-ink">
                {copy.vouchersTitle}
              </h2>

              {vouchers.length === 0 ? (
                <p className="text-xs text-muted">{copy.noVouchers}</p>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-line text-muted">
                        <th className="pb-2.5 pr-4 font-medium">
                          {copy.relayId}
                        </th>
                        <th className="pb-2.5 pr-4 font-medium">
                          {copy.nonce}
                        </th>
                        <th className="pb-2.5 pr-4 font-medium">
                          {copy.cumulativeBytes}
                        </th>
                        <th className="pb-2.5 pr-4 font-medium">
                          {copy.reward}
                        </th>
                        <th className="pb-2.5 font-medium">{copy.status}</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-line">
                      {vouchers.map((v, idx) => {
                        const isValid = v.signature_valid !== false;
                        return (
                          <tr key={`${v.relay_id}-${v.voucher_nonce}-${idx}`}>
                            <td className="py-2.5 pr-4 font-mono text-ink">
                              {truncateHash(v.relay_id, 10, 8)}
                            </td>
                            <td className="py-2.5 pr-4 font-mono tabular-nums text-muted">
                              #{v.voucher_nonce}
                            </td>
                            <td className="py-2.5 pr-4 font-mono tabular-nums text-ink">
                              {formatBytes(v.cumulative_bytes)}
                            </td>
                            <td className="py-2.5 pr-4 font-mono tabular-nums text-warn">
                              {String(v.cumulative_reward)}
                            </td>
                            <td className="py-2.5">
                              <span
                                className={`inline-flex items-center gap-1 font-medium ${
                                  isValid ? 'text-ok' : 'text-err'
                                }`}
                              >
                                {isValid ? (
                                  <Check className="h-3.5 w-3.5" />
                                ) : (
                                  <X className="h-3.5 w-3.5" />
                                )}
                                <span>
                                  {isValid ? copy.verified : copy.rejected}
                                </span>
                              </span>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>
        )}
      </section>
    </div>
  );
};
