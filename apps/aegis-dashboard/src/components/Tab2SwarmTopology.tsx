import React, { useMemo, useState } from 'react';
import { Check, Coins, Flame, Loader2, Power, ShieldAlert, Wifi, WifiOff } from 'lucide-react';
import type { Translations } from '../i18n/translations';
import type { AegisSystemState, ChunkVerificationItem, RelayNodeState, RelayStatus } from '../types/aegis';
import { formatBytes, truncateHash } from '../utils/cryptoFormat';
import { HashBadge } from './HashBadge';

interface Tab2Props {
  t: Translations;
  systemState: AegisSystemState;
  onToggleRelay: (relay: RelayNodeState) => Promise<void>;
  onPurgeRelays: () => Promise<void>;
  isMutatingRelays: boolean;
}

const RELAY_BADGE: Record<RelayStatus, { border: string; text: string; dot: string }> = {
  ONLINE_STORING: {
    border: 'border-[#4ADE80]/35 bg-[#0D1410]',
    text: 'text-[#4ADE80]',
    dot: 'bg-[#4ADE80]',
  },
  OFFLINE_CRASHED: {
    border: 'border-[#EF4444]/45 bg-[#180C0D]',
    text: 'text-[#EF4444]',
    dot: 'bg-[#EF4444]',
  },
  ZEROIZED_PURGED: {
    border: 'border-[#FF4F17]/40 bg-[#18100C]',
    text: 'text-[#FF4F17]',
    dot: 'bg-[#FF4F17]',
  },
};

export const Tab2SwarmTopology: React.FC<Tab2Props> = ({
  t,
  systemState,
  onToggleRelay,
  onPurgeRelays,
  isMutatingRelays,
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

    const totalBits = totalBytes * 8;
    const verifiedBits = verifiedBytes * 8;
    const pct = totalBytes > 0 ? Math.round((verifiedBytes / totalBytes) * 1000) / 10 : 0;

    return { verified, corrupted, pending, verifiedBytes, totalBytes, totalBits, verifiedBits, pct };
  }, [chunks]);

  const activeChunk = selectedChunk ?? chunks[0] ?? null;

  const relayStatusLabel = (status: RelayStatus): string => {
    if (status === 'ONLINE_STORING') return t.swarm.stateOnline;
    if (status === 'OFFLINE_CRASHED') return t.swarm.stateOffline;
    return t.swarm.statePurged;
  };

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-col gap-3 border-b border-[#26262B] pb-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <div className="instrument-label text-[#FF4F17]">02 // SWARM & CHUNK TELEMETRY</div>
          <h2 className="mt-1 font-display text-2xl font-bold tracking-tight text-[#F4F3EE]">
            {t.swarm.title}
          </h2>
          <p className="mt-1 text-xs text-[#9E9C95]">{t.swarm.subtitle}</p>
        </div>

        <button
          type="button"
          onClick={() => void onPurgeRelays()}
          disabled={isMutatingRelays || relays.length === 0}
          className="inline-flex items-center gap-2 border border-[#FF4F17]/50 bg-[#18100C] px-4 py-2.5 font-mono text-xs font-bold uppercase tracking-wider text-[#FF4F17] transition hover:bg-[#FF4F17] hover:text-[#0B0B0C] disabled:cursor-not-allowed disabled:opacity-40"
        >
          {isMutatingRelays ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Flame className="h-3.5 w-3.5" />}
          <span>{isMutatingRelays ? t.swarm.purging : t.swarm.purgeAllBtn}</span>
        </button>
      </div>

      {/* Section 1: 64 KiB Chunk BLAKE3 + R_enc Verification Matrix */}
      <div className="instrument-panel p-4 space-y-4">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <div className="instrument-label text-[#F4F3EE]">{t.swarm.chunkMatrixTitle}</div>
            <p className="mt-0.5 text-[11px] text-[#9E9C95]">{t.swarm.chunkMatrixSubtitle}</p>
          </div>

          <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
            <span className="inline-flex items-center gap-1.5 border border-[#4ADE80]/35 bg-[#0D1410] px-2.5 py-1 text-[#4ADE80]">
              <Check className="h-3 w-3" />
              {t.swarm.verifiedCount}: <strong>{chunkStats.verified}</strong>
            </span>
            <span className="inline-flex items-center gap-1.5 border border-[#EF4444]/40 bg-[#180C0D] px-2.5 py-1 text-[#EF4444]">
              <ShieldAlert className="h-3 w-3" />
              {t.swarm.corruptedCount}: <strong>{chunkStats.corrupted}</strong>
            </span>
            <span className="inline-flex items-center gap-1.5 border border-[#26262B] bg-[#0B0B0C] px-2.5 py-1 text-[#9E9C95]">
              {t.swarm.pendingCount}: <strong className="text-[#F4F3EE]">{chunkStats.pending}</strong>
            </span>
          </div>
        </div>

        {/* Bit-level precision meter */}
        <div className="instrument-subpanel p-3">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]">
            <span className="text-[#9E9C95]">{t.swarm.bitProgress}</span>
            <span className="text-[#F4F3EE]">
              {chunkStats.verifiedBits.toLocaleString()} / {chunkStats.totalBits.toLocaleString()} bits ({chunkStats.pct}%)
            </span>
          </div>
          <div className="h-2.5 w-full overflow-hidden border border-[#26262B] bg-[#070708]">
            <div className="flex h-full w-full">
              {chunks.length > 0 && (
                <>
                  <div
                    className="h-full bg-[#4ADE80] transition-all duration-300"
                    style={{ width: `${(chunkStats.verified / chunks.length) * 100}%` }}
                  />
                  <div
                    className="h-full bg-[#EF4444] transition-all duration-300"
                    style={{ width: `${(chunkStats.corrupted / chunks.length) * 100}%` }}
                  />
                </>
              )}
            </div>
          </div>
        </div>

        {chunks.length === 0 ? (
          <div className="border border-dashed border-[#26262B] bg-[#0B0B0C] px-4 py-8 text-center font-mono text-xs text-[#62615B]">
            {t.swarm.noChunksYet}
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
            <div className="lg:col-span-7">
              <div className="flex max-h-64 flex-wrap gap-1.5 overflow-y-auto border border-[#26262B] bg-[#0B0B0C] p-3">
                {chunks.map((chunk) => {
                  const isSelected = activeChunk?.chunk_idx === chunk.chunk_idx;
                  const cellClass =
                    chunk.status === 'verified'
                      ? 'border-[#4ADE80]/45 bg-[#0D1410] text-[#4ADE80] hover:bg-[#132018]'
                      : chunk.status === 'corrupted'
                        ? 'border-[#EF4444] bg-[#1D0D0E] text-[#EF4444]'
                        : chunk.status === 'in_transit'
                          ? 'border-[#FF4F17] bg-[#1B110D] text-[#FF4F17]'
                          : 'border-[#26262B] bg-[#111113] text-[#62615B]';

                  return (
                    <button
                      key={chunk.chunk_idx}
                      type="button"
                      onClick={() => setSelectedChunk(chunk)}
                      title={`#${chunk.chunk_idx} • ${formatBytes(chunk.size_bytes)} • ${chunk.status}`}
                      className={`flex h-7 min-w-[2.4rem] items-center justify-center border px-1.5 font-mono text-[11px] font-semibold transition ${cellClass} ${
                        isSelected ? 'ring-1 ring-[#F4F3EE] ring-offset-1 ring-offset-[#0B0B0C]' : ''
                      }`}
                    >
                      #{chunk.chunk_idx}
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="instrument-subpanel p-3.5 lg:col-span-5">
              <div className="mb-2.5 instrument-label">{t.swarm.chunkDetailTitle}</div>
              {activeChunk && (
                <div className="space-y-2.5 font-mono text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-[#F4F3EE]">CHUNK #{activeChunk.chunk_idx}</span>
                    <span
                      className={`border px-2 py-0.5 text-[10px] font-semibold uppercase ${
                        activeChunk.status === 'verified'
                          ? 'border-[#4ADE80]/40 text-[#4ADE80]'
                          : activeChunk.status === 'corrupted'
                            ? 'border-[#EF4444]/50 text-[#EF4444]'
                            : 'border-[#26262B] text-[#9E9C95]'
                      }`}
                    >
                      {activeChunk.status}
                    </span>
                  </div>
                  <div className="text-[11px] text-[#9E9C95]">
                    {t.common.bytes}: <span className="text-[#F4F3EE]">{activeChunk.size_bytes.toLocaleString()} B</span>
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <HashBadge
                      label="BLAKE3"
                      value={activeChunk.blake3_hash}
                      accent={activeChunk.status === 'corrupted' ? 'rose' : 'cyan'}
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
                    <div className="border border-[#EF4444]/40 bg-[#180C0D] p-2 text-[11px] text-[#EF4444]">
                      {activeChunk.reason}
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Section 2: Hardware Relay Rack (10 Blind Ephemeral Relays) */}
      <div className="instrument-panel p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#26262B] pb-3">
          <div>
            <div className="instrument-label text-[#F4F3EE]">{t.swarm.topologyTitle}</div>
            <p className="mt-0.5 text-[11px] text-[#9E9C95]">{t.swarm.toggleRelayHint}</p>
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
          <div className="border border-dashed border-[#26262B] bg-[#0B0B0C] px-4 py-8 text-center font-mono text-xs text-[#62615B]">
            {t.noActiveSession} — {t.backendHint}
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-5">
            {relays.map((relay) => {
              const style = RELAY_BADGE[relay.status];
              const isOnline = relay.status === 'ONLINE_STORING';
              return (
                <div
                  key={relay.relay_id}
                  className="flex flex-col justify-between gap-3 border border-[#26262B] bg-[#0B0B0C] p-3"
                >
                  <div>
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className={`h-2 w-2 ${style.dot}`} />
                        <span className="font-mono text-xs font-bold text-[#F4F3EE]">
                          {relay.label ?? `R-${String(relay.index + 1).padStart(2, '0')}`}
                        </span>
                      </div>
                      <span className="font-mono text-[10px] text-[#62615B]">
                        #{relay.shard_index ?? relay.index}
                      </span>
                    </div>

                    <div className={`mt-2 inline-block border px-1.5 py-0.5 font-mono text-[9px] font-bold ${style.border} ${style.text}`}>
                      {relayStatusLabel(relay.status)}
                    </div>

                    <div className="mt-2 font-mono text-[11px] text-[#9E9C95]">
                      {t.swarm.storedBytes}: <span className="text-[#F4F3EE]">{formatBytes(relay.stored_bytes)}</span>
                    </div>
                  </div>

                  <button
                    type="button"
                    disabled={isMutatingRelays}
                    onClick={() => void onToggleRelay(relay)}
                    className={`inline-flex w-full items-center justify-center gap-1.5 border px-2 py-1.5 font-mono text-[10px] font-bold uppercase transition ${
                      isOnline
                        ? 'border-[#EF4444]/40 bg-[#180C0D] text-[#EF4444] hover:bg-[#EF4444] hover:text-[#0B0B0C]'
                        : 'border-[#4ADE80]/40 bg-[#0D1410] text-[#4ADE80] hover:bg-[#4ADE80] hover:text-[#0B0B0C]'
                    }`}
                  >
                    {isOnline ? <WifiOff className="h-3 w-3" /> : <Wifi className="h-3 w-3" />}
                    <Power className="h-3 w-3" />
                    <span>{isOnline ? 'CRASH' : 'BOOT'}</span>
                  </button>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Section 3: Cumulative BandwidthVoucher Micro-Check Ledger */}
      <div className="instrument-panel p-4 space-y-3">
        <div className="flex items-center gap-2">
          <Coins className="h-4 w-4 text-[#F59E0B]" />
          <span className="instrument-label text-[#F4F3EE]">{t.swarm.vouchersTitle}</span>
        </div>
        <p className="text-[11px] text-[#9E9C95]">{t.swarm.vouchersSubtitle}</p>

        {vouchers.length === 0 ? (
          <div className="border border-dashed border-[#26262B] bg-[#0B0B0C] px-4 py-6 text-center font-mono text-xs text-[#62615B]">
            {t.swarm.noVouchersYet}
          </div>
        ) : (
          <div className="overflow-x-auto border border-[#26262B] bg-[#0B0B0C]">
            <table className="w-full text-left font-mono text-xs">
              <thead>
                <tr className="border-b border-[#26262B] bg-[#111113] text-[10px] uppercase tracking-wider text-[#9E9C95]">
                  <th className="px-3 py-2">{t.swarm.relayId}</th>
                  <th className="px-3 py-2">{t.swarm.voucherNonce}</th>
                  <th className="px-3 py-2">{t.swarm.cumulativeBytes}</th>
                  <th className="px-3 py-2">{t.swarm.cumulativeReward}</th>
                  <th className="px-3 py-2">{t.common.status}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#232328]">
                {vouchers.map((v, idx) => (
                  <tr key={`${v.relay_id}-${v.voucher_nonce}-${idx}`} className="hover:bg-[#141417]">
                    <td className="px-3 py-2 text-[#F4F3EE]">{truncateHash(v.relay_id, 10, 8)}</td>
                    <td className="px-3 py-2 font-bold text-[#FF4F17]">#{v.voucher_nonce}</td>
                    <td className="px-3 py-2 text-[#4ADE80]">
                      {formatBytes(v.cumulative_bytes)} ({v.cumulative_bytes.toLocaleString()} B)
                    </td>
                    <td className="px-3 py-2 text-[#F59E0B]">{String(v.cumulative_reward)}</td>
                    <td className="px-3 py-2">
                      <span className="inline-flex items-center gap-1 border border-[#4ADE80]/35 bg-[#0D1410] px-2 py-0.5 text-[10px] text-[#4ADE80]">
                        <Check className="h-3 w-3" />
                        {v.signature_valid !== false ? 'Ed25519 + ECDSA OK' : 'INVALID'}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
