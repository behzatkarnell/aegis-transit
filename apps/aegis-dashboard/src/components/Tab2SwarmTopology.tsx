import React, { useMemo, useState } from 'react';
import {
  Activity,
  CheckCircle2,
  Coins,
  Cpu,
  Flame,
  HardDrive,
  Loader2,
  Power,
  ShieldAlert,
  Wifi,
  WifiOff,
} from 'lucide-react';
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

const RELAY_STYLE: Record<
  RelayStatus,
  { stroke: string; fill: string; text: string; badge: string; dot: string }
> = {
  ONLINE_STORING: {
    stroke: '#10b981',
    fill: '#064e3b',
    text: 'text-emerald-300',
    badge: 'border-emerald-500/40 bg-emerald-950/40 text-emerald-300',
    dot: 'bg-emerald-400',
  },
  OFFLINE_CRASHED: {
    stroke: '#f43f5e',
    fill: '#4c0519',
    text: 'text-rose-300',
    badge: 'border-rose-500/40 bg-rose-950/40 text-rose-300',
    dot: 'bg-rose-400',
  },
  ZEROIZED_PURGED: {
    stroke: '#a855f7',
    fill: '#3b0764',
    text: 'text-purple-300',
    badge: 'border-purple-500/40 bg-purple-950/40 text-purple-300',
    dot: 'bg-purple-400',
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

  // SVG Layout geometry for Sender -> Blind Mailbox -> n Relays -> Receiver
  const svgWidth = 960;
  const relayCount = relays.length;
  const svgHeight = Math.max(380, relayCount * 44 + 60);
  const senderX = 78;
  const mailboxX = 250;
  const relayX = 560;
  const receiverX = 870;
  const centerY = svgHeight / 2;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-xl font-bold tracking-tight text-white">{t.swarm.title}</h2>
          <p className="mt-1 text-sm text-slate-400">{t.swarm.subtitle}</p>
        </div>

        <button
          type="button"
          onClick={() => void onPurgeRelays()}
          disabled={isMutatingRelays || relays.length === 0}
          className="inline-flex items-center gap-2 rounded-xl border border-purple-500/50 bg-purple-950/40 px-4 py-2.5 text-xs font-bold text-purple-200 shadow-lg shadow-purple-950/30 transition hover:bg-purple-900/50 disabled:cursor-not-allowed disabled:opacity-45"
        >
          {isMutatingRelays ? <Loader2 className="h-4 w-4 animate-spin" /> : <Flame className="h-4 w-4 text-purple-400" />}
          <span>{isMutatingRelays ? t.swarm.purging : t.swarm.purgeAllBtn}</span>
        </button>
      </div>

      {/* Section 1: 64 KiB Chunk BLAKE3 + R_enc Verification Matrix & Bit-Level Bar */}
      <div className="cyber-card p-5 space-y-4">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <div className="flex items-center gap-2 text-base font-bold text-white">
              <Cpu className="h-4 w-4 text-cyan-400" />
              <span>{t.swarm.chunkMatrixTitle}</span>
            </div>
            <p className="mt-0.5 text-xs text-slate-400">{t.swarm.chunkMatrixSubtitle}</p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/30 bg-emerald-950/30 px-3 py-1 font-mono text-xs text-emerald-300">
              <CheckCircle2 className="h-3.5 w-3.5" />
              {t.swarm.verifiedCount}: <strong>{chunkStats.verified}</strong>
            </span>
            <span className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/30 bg-rose-950/30 px-3 py-1 font-mono text-xs text-rose-300">
              <ShieldAlert className="h-3.5 w-3.5" />
              {t.swarm.corruptedCount}: <strong>{chunkStats.corrupted}</strong>
            </span>
            <span className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1 font-mono text-xs text-slate-300">
              <Activity className="h-3.5 w-3.5" />
              {t.swarm.pendingCount}: <strong>{chunkStats.pending}</strong>
            </span>
          </div>
        </div>

        {/* Bit-level progress bar */}
        <div className="rounded-xl border border-slate-800 bg-slate-950/80 p-3.5">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-semibold text-slate-300">{t.swarm.bitProgress}</span>
            <span className="font-mono text-cyan-300">
              {chunkStats.verifiedBits.toLocaleString()} / {chunkStats.totalBits.toLocaleString()} bits ({chunkStats.pct}%)
            </span>
          </div>
          <div className="h-3 w-full overflow-hidden rounded-full bg-slate-900 border border-slate-800">
            <div className="flex h-full w-full">
              {chunks.length > 0 && (
                <>
                  <div
                    className="h-full bg-gradient-to-r from-emerald-500 to-cyan-400 transition-all duration-300"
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

        {/* Matrix */}
        {chunks.length === 0 ? (
          <div className="rounded-xl border border-dashed border-slate-800 bg-slate-950/50 px-4 py-8 text-center text-xs text-slate-400">
            {t.swarm.noChunksYet}
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
            <div className="lg:col-span-7">
              <div className="flex flex-wrap gap-1.5 rounded-xl border border-slate-800 bg-slate-950/70 p-3 max-h-64 overflow-y-auto">
                {chunks.map((chunk) => {
                  const isSelected = activeChunk?.chunk_idx === chunk.chunk_idx;
                  const cellClass =
                    chunk.status === 'verified'
                      ? 'border-emerald-500/50 bg-emerald-500/20 text-emerald-200 hover:bg-emerald-500/35'
                      : chunk.status === 'corrupted'
                        ? 'border-rose-500/60 bg-rose-500/25 text-rose-200 hover:bg-rose-500/40'
                        : chunk.status === 'in_transit'
                          ? 'border-cyan-400/60 bg-cyan-500/20 text-cyan-200 animate-pulse'
                          : 'border-slate-700 bg-slate-900 text-slate-400 hover:border-slate-600';

                  return (
                    <button
                      key={chunk.chunk_idx}
                      type="button"
                      onClick={() => setSelectedChunk(chunk)}
                      title={`#${chunk.chunk_idx} • ${formatBytes(chunk.size_bytes)} • ${chunk.status}`}
                      className={`flex h-8 min-w-[2.5rem] items-center justify-center rounded-md border px-1.5 font-mono text-[11px] font-semibold transition ${cellClass} ${
                        isSelected ? 'ring-2 ring-cyan-400 ring-offset-1 ring-offset-slate-950' : ''
                      }`}
                    >
                      #{chunk.chunk_idx}
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-950/80 p-4 lg:col-span-5">
              <div className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                {t.swarm.chunkDetailTitle}
              </div>
              {activeChunk ? (
                <div className="space-y-2.5 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-bold text-white">Chunk #{activeChunk.chunk_idx}</span>
                    <span
                      className={`rounded px-2 py-0.5 font-mono text-[11px] font-semibold ${
                        activeChunk.status === 'verified'
                          ? 'bg-emerald-500/20 text-emerald-300'
                          : activeChunk.status === 'corrupted'
                            ? 'bg-rose-500/20 text-rose-300'
                            : 'bg-slate-800 text-slate-300'
                      }`}
                    >
                      {activeChunk.status.toUpperCase()}
                    </span>
                  </div>
                  <div className="font-mono text-slate-400">
                    {t.common.bytes}: <span className="text-slate-200">{activeChunk.size_bytes.toLocaleString()} B</span>
                  </div>
                  <div className="space-y-1.5">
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
                    <div className="rounded-lg border border-rose-500/40 bg-rose-950/30 p-2 text-[11px] text-rose-200">
                      {activeChunk.reason}
                    </div>
                  )}
                </div>
              ) : null}
            </div>
          </div>
        )}
      </div>

      {/* Section 2: Interactive Blind Relay Swarm Topology SVG + Relay Controls */}
      <div className="cyber-card p-5 space-y-4">
        <div className="flex flex-col gap-2 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <div className="flex items-center gap-2 text-base font-bold text-white">
              <HardDrive className="h-4 w-4 text-emerald-400" />
              <span>{t.swarm.topologyTitle}</span>
            </div>
            <p className="mt-0.5 text-xs text-slate-400">
              {t.swarm.topologySubtitle} • {t.swarm.toggleRelayHint}
            </p>
          </div>

          {systemState.session?.mailbox_id && (
            <HashBadge
              label="MailboxId"
              value={systemState.session.mailbox_id}
              accent="cyan"
              copyLabel={t.copyHash}
              copiedLabel={t.copied}
            />
          )}
        </div>

        {relays.length === 0 ? (
          <div className="rounded-xl border border-dashed border-slate-800 bg-slate-950/50 px-4 py-10 text-center text-xs text-slate-400">
            {t.noActiveSession} — {t.backendHint}
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
            {/* SVG Graph */}
            <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-950/90 p-3 xl:col-span-8">
              <svg
                viewBox={`0 0 ${svgWidth} ${svgHeight}`}
                className="h-auto w-full min-w-[680px]"
                role="img"
                aria-label={t.swarm.topologyTitle}
              >
                <defs>
                  <filter id="glow-emerald" x="-20%" y="-20%" width="140%" height="140%">
                    <feGaussianBlur stdDeviation="3" result="blur" />
                    <feComposite in="SourceGraphic" in2="blur" operator="over" />
                  </filter>
                </defs>

                {/* Link Sender -> Blind Mailbox */}
                <line
                  x1={senderX + 46}
                  y1={centerY}
                  x2={mailboxX - 58}
                  y2={centerY}
                  stroke="#06b6d4"
                  strokeWidth={2.5}
                  strokeDasharray="6 4"
                />

                {/* Links Mailbox -> Relay -> Receiver */}
                {relays.map((relay, idx) => {
                  const y = ((idx + 1) * svgHeight) / (relayCount + 1);
                  const style = RELAY_STYLE[relay.status];
                  const isOffline = relay.status === 'OFFLINE_CRASHED';
                  return (
                    <g key={relay.relay_id}>
                      <path
                        d={`M ${mailboxX + 58} ${centerY} C ${(mailboxX + relayX) / 2} ${centerY}, ${(mailboxX + relayX) / 2} ${y}, ${relayX - 88} ${y}`}
                        fill="none"
                        stroke={style.stroke}
                        strokeOpacity={isOffline ? 0.35 : 0.7}
                        strokeWidth={isOffline ? 1.5 : 2}
                        strokeDasharray={isOffline ? '4 4' : undefined}
                      />
                      <path
                        d={`M ${relayX + 88} ${y} C ${(relayX + receiverX) / 2} ${y}, ${(relayX + receiverX) / 2} ${centerY}, ${receiverX - 46} ${centerY}`}
                        fill="none"
                        stroke={style.stroke}
                        strokeOpacity={isOffline ? 0.25 : 0.65}
                        strokeWidth={isOffline ? 1.5 : 2}
                        strokeDasharray={isOffline ? '4 4' : undefined}
                      />
                    </g>
                  );
                })}

                {/* Sender Node */}
                <g transform={`translate(${senderX}, ${centerY})`}>
                  <rect x={-48} y={-28} width={96} height={56} rx={12} fill="#0f172a" stroke="#06b6d4" strokeWidth={2} />
                  <text x={0} y={-4} textAnchor="middle" fill="#67e8f9" fontSize="11" fontWeight="700" fontFamily="monospace">
                    {t.swarm.senderNode}
                  </text>
                  <text x={0} y={14} textAnchor="middle" fill="#94a3b8" fontSize="9" fontFamily="monospace">
                    ML-KEM-768
                  </text>
                </g>

                {/* Blind Mailbox Node */}
                <g transform={`translate(${mailboxX}, ${centerY})`}>
                  <rect x={-60} y={-34} width={120} height={68} rx={12} fill="#082f49" stroke="#22d3ee" strokeWidth={2} />
                  <text x={0} y={-8} textAnchor="middle" fill="#e0f2fe" fontSize="11" fontWeight="700" fontFamily="monospace">
                    {t.swarm.blindMailbox}
                  </text>
                  <text x={0} y={10} textAnchor="middle" fill="#67e8f9" fontSize="9" fontFamily="monospace">
                    {systemState.session?.mailbox_id
                      ? truncateHash(systemState.session.mailbox_id, 6, 4)
                      : 'MailboxId'}
                  </text>
                  <text x={0} y={24} textAnchor="middle" fill="#94a3b8" fontSize="9" fontFamily="monospace">
                    RS({systemState.session?.data_shards ?? 6}, {systemState.session?.parity_shards ?? 4})
                  </text>
                </g>

                {/* Relay Nodes */}
                {relays.map((relay, idx) => {
                  const y = ((idx + 1) * svgHeight) / (relayCount + 1);
                  const style = RELAY_STYLE[relay.status];
                  return (
                    <g
                      key={relay.relay_id}
                      transform={`translate(${relayX}, ${y})`}
                      onClick={() => void onToggleRelay(relay)}
                      className="cursor-pointer"
                    >
                      <rect
                        x={-88}
                        y={-17}
                        width={176}
                        height={34}
                        rx={8}
                        fill={style.fill}
                        stroke={style.stroke}
                        strokeWidth={1.75}
                      />
                      <circle cx={-72} cy={0} r={4.5} fill={style.stroke} />
                      <text x={-60} y={4} fill="#f8fafc" fontSize="11" fontWeight="700" fontFamily="monospace">
                        {relay.label ?? `R-${String(relay.index + 1).padStart(2, '0')}`}
                      </text>
                      <text x={0} y={4} fill="#cbd5e1" fontSize="10" fontFamily="monospace">
                        #{relay.shard_index ?? relay.index} • {formatBytes(relay.stored_bytes)}
                      </text>
                    </g>
                  );
                })}

                {/* Receiver Node */}
                <g transform={`translate(${receiverX}, ${centerY})`}>
                  <rect x={-48} y={-28} width={96} height={56} rx={12} fill="#052e16" stroke="#10b981" strokeWidth={2} />
                  <text x={0} y={-4} textAnchor="middle" fill="#6ee7b7" fontSize="11" fontWeight="700" fontFamily="monospace">
                    {t.swarm.receiverNode}
                  </text>
                  <text x={0} y={14} textAnchor="middle" fill="#94a3b8" fontSize="9" fontFamily="monospace">
                    Ed25519 Sig_R
                  </text>
                </g>
              </svg>
            </div>

            {/* Relay Control List */}
            <div className="space-y-2 max-h-[420px] overflow-y-auto pr-1 xl:col-span-4">
              {relays.map((relay) => {
                const style = RELAY_STYLE[relay.status];
                const isOnline = relay.status === 'ONLINE_STORING';
                return (
                  <div
                    key={relay.relay_id}
                    className="flex items-center justify-between gap-2 rounded-xl border border-slate-800 bg-slate-950/80 px-3 py-2.5"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className={`h-2 w-2 shrink-0 rounded-full ${style.dot}`} />
                        <span className="font-mono text-xs font-bold text-white">
                          {relay.label ?? `R-${String(relay.index + 1).padStart(2, '0')}`}
                        </span>
                        <span className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${style.badge}`}>
                          {relayStatusLabel(relay.status)}
                        </span>
                      </div>
                      <div className="mt-1 flex flex-wrap items-center gap-2 font-mono text-[11px] text-slate-400">
                        <span>{t.swarm.shardLabel} #{relay.shard_index ?? relay.index}</span>
                        <span>•</span>
                        <span>{t.swarm.storedBytes}: {formatBytes(relay.stored_bytes)}</span>
                      </div>
                    </div>

                    <button
                      type="button"
                      disabled={isMutatingRelays}
                      onClick={() => void onToggleRelay(relay)}
                      className={`inline-flex shrink-0 items-center gap-1 rounded-lg border px-2.5 py-1.5 font-mono text-[11px] font-semibold transition ${
                        isOnline
                          ? 'border-rose-500/40 bg-rose-950/30 text-rose-300 hover:bg-rose-900/40'
                          : 'border-emerald-500/40 bg-emerald-950/30 text-emerald-300 hover:bg-emerald-900/40'
                      }`}
                      title={relay.relay_id}
                    >
                      {isOnline ? <WifiOff className="h-3.5 w-3.5" /> : <Wifi className="h-3.5 w-3.5" />}
                      <Power className="h-3 w-3" />
                    </button>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </div>

      {/* Section 3: Live Cumulative BandwidthVoucher Micro-Check Counters */}
      <div className="cyber-card p-5 space-y-4">
        <div>
          <div className="flex items-center gap-2 text-base font-bold text-white">
            <Coins className="h-4 w-4 text-amber-400" />
            <span>{t.swarm.vouchersTitle}</span>
          </div>
          <p className="mt-0.5 text-xs text-slate-400">{t.swarm.vouchersSubtitle}</p>
        </div>

        {vouchers.length === 0 ? (
          <div className="rounded-xl border border-dashed border-slate-800 bg-slate-950/50 px-4 py-6 text-center text-xs text-slate-400">
            {t.swarm.noVouchersYet}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left font-mono text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                  <th className="py-2.5 pr-4">{t.swarm.relayId}</th>
                  <th className="py-2.5 pr-4">{t.swarm.voucherNonce}</th>
                  <th className="py-2.5 pr-4">{t.swarm.cumulativeBytes}</th>
                  <th className="py-2.5 pr-4">{t.swarm.cumulativeReward}</th>
                  <th className="py-2.5">{t.common.status}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {vouchers.map((v, idx) => (
                  <tr key={`${v.relay_id}-${v.voucher_nonce}-${idx}`} className="hover:bg-slate-900/50">
                    <td className="py-2.5 pr-4 text-cyan-300">{truncateHash(v.relay_id, 10, 8)}</td>
                    <td className="py-2.5 pr-4 font-bold text-white">#{v.voucher_nonce}</td>
                    <td className="py-2.5 pr-4 text-emerald-300">
                      {formatBytes(v.cumulative_bytes)} ({v.cumulative_bytes.toLocaleString()} B)
                    </td>
                    <td className="py-2.5 pr-4 text-amber-300">{String(v.cumulative_reward)}</td>
                    <td className="py-2.5">
                      <span className="inline-flex items-center gap-1 rounded border border-emerald-500/35 bg-emerald-950/30 px-2 py-0.5 text-[11px] text-emerald-300">
                        <CheckCircle2 className="h-3 w-3" />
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
