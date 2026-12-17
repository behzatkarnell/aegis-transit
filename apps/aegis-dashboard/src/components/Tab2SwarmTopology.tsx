import React, { useMemo, useState } from 'react';
import { Check, Power } from 'lucide-react';
import type { Translations } from '../i18n/translations';
import type {
  AegisSystemState,
  ChunkVerificationItem,
  RelayNodeState,
  RelayStatus,
} from '../types/aegis';
import { formatBytes, truncateHash } from '../utils/cryptoFormat';
import { HashBadge } from './HashBadge';
import {
  TransitCanvasSim,
  type QuickScenarioKind,
  type SimTelemetryEvent,
} from './TransitCanvasSim';

interface Tab2Props {
  t: Translations;
  systemState: AegisSystemState;
  events: SimTelemetryEvent[];
  isSimBusy: boolean;
  activeScenario: string | null;
  isMutatingRelays: boolean;
  onQuickScenario: (kind: QuickScenarioKind) => Promise<void>;
  onToggleRelay: (relay: RelayNodeState) => Promise<void>;
  onPurgeRelays: () => Promise<void>;
}

const RELAY_DOT: Record<RelayStatus, { dot: string; text: string }> = {
  ONLINE_STORING: { dot: 'bg-emerald-400', text: 'text-emerald-400' },
  OFFLINE_CRASHED: { dot: 'bg-rose-400', text: 'text-rose-400' },
  ZEROIZED_PURGED: { dot: 'bg-amber-400', text: 'text-amber-400' },
};

export const Tab2SwarmTopology: React.FC<Tab2Props> = ({
  t,
  systemState,
  events,
  isSimBusy,
  activeScenario,
  isMutatingRelays,
  onQuickScenario,
  onToggleRelay,
  onPurgeRelays,
}) => {
  const [selectedChunk, setSelectedChunk] = useState<ChunkVerificationItem | null>(null);

  const chunks = systemState.chunks;
  const relays = systemState.relays;
  const vouchers = systemState.vouchers;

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

    const pct = totalBytes > 0 ? Math.round((verifiedBytes / totalBytes) * 1000) / 10 : 0;

    return { verified, corrupted, pending, verifiedBytes, totalBytes, pct };
  }, [chunks]);

  const activeChunk = selectedChunk ?? chunks[0] ?? null;

  const relayStatusLabel = (status: RelayStatus): string => {
    if (status === 'ONLINE_STORING') return t.swarm.stateOnline;
    if (status === 'OFFLINE_CRASHED') return t.swarm.stateOffline;
    return t.swarm.statePurged;
  };

  return (
    <div className="space-y-8">
      {/* Page Header */}
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-zinc-100">{t.swarm.title}</h1>
        <p className="mt-1 text-sm text-zinc-400">{t.swarm.subtitle}</p>
      </div>

      {/* Live Network Topology Canvas (ONLY rendered inside Tab 2) */}
      <TransitCanvasSim
        t={t}
        systemState={systemState}
        isBusy={isSimBusy}
        activeScenario={activeScenario}
        events={events}
        onQuickScenario={onQuickScenario}
        onPurgeRelays={onPurgeRelays}
        onToggleRelay={onToggleRelay}
      />

      {/* Chunk Verification Progress Card */}
      <section className="rounded-xl border border-white/[0.08] bg-[#111113] p-6 space-y-5">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-sm font-semibold text-zinc-100">{t.swarm.chunkMatrixTitle}</h2>
            <p className="mt-0.5 text-xs text-zinc-400">{t.swarm.chunkMatrixSubtitle}</p>
          </div>

          <div className="flex flex-wrap items-center gap-4 text-xs">
            <span className="inline-flex items-center gap-1.5 text-zinc-300">
              <span className="h-2 w-2 rounded-full bg-emerald-400" />
              {t.swarm.verifiedCount}:{' '}
              <strong className="font-mono tabular-nums text-zinc-100">
                {chunkStats.verified}
              </strong>
            </span>
            <span className="inline-flex items-center gap-1.5 text-zinc-300">
              <span className="h-2 w-2 rounded-full bg-rose-400" />
              {t.swarm.corruptedCount}:{' '}
              <strong className="font-mono tabular-nums text-zinc-100">
                {chunkStats.corrupted}
              </strong>
            </span>
            <span className="inline-flex items-center gap-1.5 text-zinc-400">
              <span className="h-2 w-2 rounded-full bg-zinc-600" />
              {t.swarm.pendingCount}:{' '}
              <strong className="font-mono tabular-nums text-zinc-200">{chunkStats.pending}</strong>
            </span>
          </div>
        </div>

        {/* Clean Progress Bar */}
        <div className="space-y-2">
          <div className="flex items-center justify-between text-xs">
            <span className="text-zinc-400">{t.swarm.bitProgress}</span>
            <span className="font-mono tabular-nums text-zinc-200">
              {formatBytes(chunkStats.verifiedBytes)} / {formatBytes(chunkStats.totalBytes)} (
              {chunkStats.pct}%)
            </span>
          </div>
          <div className="h-2 w-full overflow-hidden rounded-full bg-zinc-900">
            <div className="flex h-full w-full">
              {chunks.length > 0 && (
                <>
                  <div
                    className="h-full bg-emerald-500 transition-all duration-300"
                    style={{ width: `${(chunkStats.verified / chunks.length) * 100}%` }}
                  />
                  <div
                    className="h-full bg-rose-500 transition-all duration-300"
                    style={{ width: `${(chunkStats.corrupted / chunks.length) * 100}%` }}
                  />
                </>
              )}
            </div>
          </div>
        </div>

        {chunks.length === 0 ? (
          <p className="text-xs text-zinc-500">{t.swarm.noChunksYet}</p>
        ) : (
          <div className="grid grid-cols-1 gap-6 pt-2 lg:grid-cols-12">
            {/* Clickable Chunk Pills */}
            <div className="lg:col-span-7">
              <div className="flex max-h-56 flex-wrap gap-2 overflow-y-auto">
                {chunks.map((chunk) => {
                  const isSelected = activeChunk?.chunk_idx === chunk.chunk_idx;
                  const pillStyle =
                    chunk.status === 'verified'
                      ? 'border-emerald-500/30 bg-emerald-500/[0.08] text-emerald-400'
                      : chunk.status === 'corrupted'
                        ? 'border-rose-500/35 bg-rose-500/[0.1] text-rose-400'
                        : chunk.status === 'in_transit'
                          ? 'border-amber-500/35 bg-amber-500/[0.1] text-amber-400'
                          : 'border-white/[0.08] bg-[#18181B] text-zinc-400';

                  return (
                    <button
                      key={chunk.chunk_idx}
                      type="button"
                      onClick={() => setSelectedChunk(chunk)}
                      className={`inline-flex h-8 min-w-[2.75rem] items-center justify-center rounded-md border px-2 font-mono text-xs font-medium tabular-nums transition ${pillStyle} ${
                        isSelected ? 'ring-1 ring-white/50' : 'hover:border-white/25'
                      }`}
                    >
                      #{chunk.chunk_idx}
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Selected Chunk Details */}
            <div className="rounded-lg border border-white/[0.06] bg-[#18181B] p-4 lg:col-span-5">
              {activeChunk && (
                <div className="space-y-3">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-xs font-semibold text-zinc-100">
                      #{activeChunk.chunk_idx} · {formatBytes(activeChunk.size_bytes)}
                    </span>
                    <span
                      className={`text-xs font-medium ${
                        activeChunk.status === 'verified'
                          ? 'text-emerald-400'
                          : activeChunk.status === 'corrupted'
                            ? 'text-rose-400'
                            : 'text-zinc-400'
                      }`}
                    >
                      {activeChunk.status === 'verified'
                        ? t.common.verified
                        : activeChunk.status === 'corrupted'
                          ? t.common.rejected
                          : t.common.pending}
                    </span>
                  </div>

                  <div className="flex flex-col gap-2">
                    <HashBadge
                      label="BLAKE3"
                      value={activeChunk.blake3_hash}
                      accent={activeChunk.status === 'corrupted' ? 'rose' : 'slate'}
                      copyLabel={t.copyHash}
                      copiedLabel={t.copied}
                    />
                    {activeChunk.keccak_enc_leaf && (
                      <HashBadge
                        label="Keccak_enc"
                        value={activeChunk.keccak_enc_leaf}
                        accent="emerald"
                        copyLabel={t.copyHash}
                        copiedLabel={t.copied}
                      />
                    )}
                    {activeChunk.keccak_plain_leaf && (
                      <HashBadge
                        label="Keccak_plain"
                        value={activeChunk.keccak_plain_leaf}
                        accent="slate"
                        copyLabel={t.copyHash}
                        copiedLabel={t.copied}
                      />
                    )}
                  </div>

                  {activeChunk.reason && (
                    <p className="text-xs text-rose-400">{activeChunk.reason}</p>
                  )}
                </div>
              )}
            </div>
          </div>
        )}
      </section>

      {/* Relay Rack 2x5 Grid */}
      <section className="rounded-xl border border-white/[0.08] bg-[#111113] p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-zinc-100">{t.swarm.topologyTitle}</h2>
            <p className="mt-0.5 text-xs text-zinc-400">{t.swarm.toggleRelayHint}</p>
          </div>

          {systemState.session?.mailbox_id && (
            <HashBadge
              label="MailboxId"
              value={systemState.session.mailbox_id}
              accent="amber"
              copyLabel={t.copyHash}
              copiedLabel={t.copied}
            />
          )}
        </div>

        {relays.length === 0 ? (
          <p className="text-xs text-zinc-500">
            {t.noActiveSession} — {t.backendHint}
          </p>
        ) : (
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
            {relays.map((relay) => {
              const style = RELAY_DOT[relay.status];
              const isOnline = relay.status === 'ONLINE_STORING';
              return (
                <div
                  key={relay.relay_id}
                  className="flex flex-col justify-between gap-3 rounded-lg border border-white/[0.06] bg-[#18181B] p-3.5"
                >
                  <div>
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className={`h-2 w-2 rounded-full ${style.dot}`} />
                        <span className="font-mono text-xs font-semibold text-zinc-100">
                          R{relay.index + 1}
                        </span>
                      </div>
                      <span className={`text-xs font-medium ${style.text}`}>
                        {relayStatusLabel(relay.status)}
                      </span>
                    </div>

                    <div className="mt-2 font-mono text-xs tabular-nums text-zinc-400">
                      {formatBytes(relay.stored_bytes)}
                    </div>
                  </div>

                  <button
                    type="button"
                    disabled={isMutatingRelays}
                    onClick={() => void onToggleRelay(relay)}
                    className={`inline-flex w-full items-center justify-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs font-medium transition disabled:opacity-40 ${
                      isOnline
                        ? 'border-white/[0.08] bg-[#111113] text-zinc-300 hover:border-rose-500/35 hover:text-rose-400'
                        : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-400 hover:bg-emerald-500/20'
                    }`}
                  >
                    <Power className="h-3 w-3" />
                    <span>{isOnline ? t.swarm.stateOffline : t.swarm.stateOnline}</span>
                  </button>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Bandwidth Vouchers */}
      <section className="rounded-xl border border-white/[0.08] bg-[#111113] p-6 space-y-4">
        <div>
          <h2 className="text-sm font-semibold text-zinc-100">{t.swarm.vouchersTitle}</h2>
          <p className="mt-0.5 text-xs text-zinc-400">{t.swarm.vouchersSubtitle}</p>
        </div>

        {vouchers.length === 0 ? (
          <p className="text-xs text-zinc-500">{t.swarm.noVouchersYet}</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-white/[0.06] text-zinc-400">
                  <th className="pb-2.5 pr-4 font-medium">{t.swarm.relayId}</th>
                  <th className="pb-2.5 pr-4 font-medium">{t.swarm.voucherNonce}</th>
                  <th className="pb-2.5 pr-4 font-medium">{t.swarm.cumulativeBytes}</th>
                  <th className="pb-2.5 pr-4 font-medium">{t.swarm.cumulativeReward}</th>
                  <th className="pb-2.5 font-medium">{t.common.status}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06]">
                {vouchers.map((v, idx) => (
                  <tr key={`${v.relay_id}-${v.voucher_nonce}-${idx}`}>
                    <td className="py-2.5 pr-4 font-mono text-zinc-200">
                      {truncateHash(v.relay_id, 10, 8)}
                    </td>
                    <td className="py-2.5 pr-4 font-mono tabular-nums text-zinc-300">
                      #{v.voucher_nonce}
                    </td>
                    <td className="py-2.5 pr-4 font-mono tabular-nums text-zinc-200">
                      {formatBytes(v.cumulative_bytes)}
                    </td>
                    <td className="py-2.5 pr-4 font-mono tabular-nums text-amber-400">
                      {String(v.cumulative_reward)}
                    </td>
                    <td className="py-2.5">
                      <span className="inline-flex items-center gap-1 text-emerald-400">
                        <Check className="h-3.5 w-3.5" />
                        <span>{v.signature_valid !== false ? t.common.verified : t.common.rejected}</span>
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
};
