import React from 'react';
import {
  AlertOctagon,
  ArrowRight,
  Blocks,
  CheckCircle2,
  EyeOff,
  Gavel,
  Loader2,
  Scale,
  ShieldCheck,
  Skull,
} from 'lucide-react';
import type { Translations } from '../i18n/translations';
import type { AegisSystemState, Language, MerkleProofView, SettlementStatus } from '../types/aegis';
import { formatTimestamp } from '../utils/cryptoFormat';
import { HashBadge } from './HashBadge';

interface Tab3Props {
  t: Translations;
  lang: Language;
  systemState: AegisSystemState;
  isSimulatingFraud: boolean;
  onSimulateFraud: () => Promise<void>;
}

const ORDERED_STATES: SettlementStatus[] = [
  'Committed',
  'PreReceiptSubmitted',
  'KeyRevealed',
  'Finalized',
];

const MerklePathCard: React.FC<{
  title: string;
  rootLabel: string;
  rootHash: string;
  proof: MerkleProofView;
  accent: 'rose' | 'emerald';
  t: Translations;
}> = ({ title, rootLabel, rootHash, proof, accent, t }) => {
  const borderClass = accent === 'rose' ? 'border-rose-500/35 bg-rose-950/15' : 'border-emerald-500/35 bg-emerald-950/15';
  const titleClass = accent === 'rose' ? 'text-rose-300' : 'text-emerald-300';

  return (
    <div className={`rounded-xl border p-4 space-y-3 ${borderClass}`}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className={`text-xs font-bold uppercase tracking-wider ${titleClass}`}>{title}</span>
        <span className="font-mono text-[11px] text-slate-400">
          O(log₂ {proof.total_leaves}) = {proof.siblings.length} levels
        </span>
      </div>

      <div className="space-y-1.5">
        <HashBadge
          label={rootLabel}
          value={rootHash}
          accent={accent}
          copyLabel={t.copyHash}
          copiedLabel={t.copied}
        />
        <HashBadge
          label={`${t.ledger.leafHash} [#${proof.leaf_index}]`}
          value={proof.leaf_hash}
          accent="slate"
          copyLabel={t.copyHash}
          copiedLabel={t.copied}
        />
      </div>

      <div className="space-y-1.5 pt-1">
        {proof.siblings.length === 0 ? (
          <div className="font-mono text-xs text-slate-400">Single-leaf tree (depth 0)</div>
        ) : (
          proof.siblings.map((sib, idx) => (
            <div key={`${idx}-${sib}`} className="flex items-center gap-2 font-mono text-xs">
              <span className="w-16 shrink-0 text-[11px] text-slate-400">
                {t.ledger.siblingIndex} {idx}:
              </span>
              <HashBadge
                value={sib}
                full
                accent="slate"
                copyLabel={t.copyHash}
                copiedLabel={t.copied}
              />
            </div>
          ))
        )}
      </div>
    </div>
  );
};

export const Tab3LedgerFairSwap: React.FC<Tab3Props> = ({
  t,
  lang,
  systemState,
  isSimulatingFraud,
  onSimulateFraud,
}) => {
  const settlement = systemState.settlement;
  const fraud = systemState.last_fraud_proof;

  const currentStatus: SettlementStatus | null = fraud?.status ?? settlement?.status ?? null;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h2 className="text-xl font-bold tracking-tight text-white">{t.ledger.title}</h2>
        <p className="mt-1 text-sm text-slate-400">{t.ledger.subtitle}</p>
      </div>

      {/* Zero-Knowledge On-Chain Privacy Callout */}
      <div className="flex items-start gap-3 rounded-xl border border-cyan-500/35 bg-cyan-950/20 p-4">
        <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-cyan-500/15 text-cyan-300">
          <EyeOff className="h-5 w-5" />
        </div>
        <div>
          <div className="text-sm font-bold text-cyan-200">{t.ledger.privacyCalloutTitle}</div>
          <p className="mt-1 text-xs leading-relaxed text-slate-300">{t.ledger.privacyCalloutDesc}</p>
        </div>
      </div>

      {/* Settlement State Machine + Commitments + Quorum */}
      {!settlement && !fraud ? (
        <div className="cyber-card p-8 text-center text-sm text-slate-400">
          {t.ledger.noSettlementYet}
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
          {/* Commitments & Escrow State */}
          <div className="cyber-card space-y-5 p-5 xl:col-span-7">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2 text-base font-bold text-white">
                <Blocks className="h-4 w-4 text-emerald-400" />
                <span>{t.ledger.commitmentsTitle}</span>
              </div>
              {settlement && (
                <div className="font-mono text-xs text-slate-400">
                  {t.ledger.blockHeight}:{' '}
                  <span className="font-bold text-cyan-300">#{settlement.block_height}</span>
                </div>
              )}
            </div>

            {/* State Machine Pills */}
            <div className="space-y-2">
              <div className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                {t.ledger.escrowStateTitle}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {ORDERED_STATES.map((st, idx) => {
                  const isCurrent = currentStatus === st;
                  const stateOrderIdx = currentStatus ? ORDERED_STATES.indexOf(currentStatus) : -1;
                  const isPassed = stateOrderIdx >= idx && currentStatus !== 'DisputedSlashed' && currentStatus !== 'ExpiredRefunded';
                  return (
                    <React.Fragment key={st}>
                      <span
                        className={`rounded-lg border px-2.5 py-1 font-mono text-xs font-semibold ${
                          isCurrent
                            ? 'border-emerald-400 bg-emerald-500/20 text-emerald-200 shadow-sm shadow-emerald-500/20'
                            : isPassed
                              ? 'border-emerald-500/35 bg-emerald-950/30 text-emerald-300'
                              : 'border-slate-800 bg-slate-950 text-slate-500'
                        }`}
                      >
                        {t.ledger.settlementLabels[st]}
                      </span>
                      {idx < ORDERED_STATES.length - 1 && <ArrowRight className="h-3.5 w-3.5 text-slate-600" />}
                    </React.Fragment>
                  );
                })}
                {(currentStatus === 'DisputedSlashed' || currentStatus === 'ExpiredRefunded') && (
                  <span className="rounded-lg border border-rose-500 bg-rose-500/20 px-2.5 py-1 font-mono text-xs font-bold text-rose-200">
                    {t.ledger.settlementLabels[currentStatus]}
                  </span>
                )}
              </div>
            </div>

            {settlement && (
              <>
                <div className="flex flex-wrap gap-2">
                  <HashBadge
                    label="SessionId"
                    value={settlement.session_id}
                    accent="slate"
                    copyLabel={t.copyHash}
                    copiedLabel={t.copied}
                  />
                  <HashBadge
                    label="C_transfer (ZK)"
                    value={settlement.c_transfer}
                    accent="emerald"
                    copyLabel={t.copyHash}
                    copiedLabel={t.copied}
                  />
                  <HashBadge
                    label="K_commit"
                    value={settlement.k_commit}
                    accent="cyan"
                    copyLabel={t.copyHash}
                    copiedLabel={t.copied}
                  />
                  <HashBadge
                    label="R_enc"
                    value={settlement.r_enc}
                    accent="slate"
                    copyLabel={t.copyHash}
                    copiedLabel={t.copied}
                  />
                  <HashBadge
                    label="R_plain"
                    value={settlement.r_plain}
                    accent="slate"
                    copyLabel={t.copyHash}
                    copiedLabel={t.copied}
                  />
                  <HashBadge
                    label={t.ledger.lastBlockHash}
                    value={settlement.last_block_hash}
                    accent="slate"
                    copyLabel={t.copyHash}
                    copiedLabel={t.copied}
                  />
                </div>

                <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
                  <div className="rounded-xl border border-slate-800 bg-slate-950/75 p-3">
                    <div className="text-[11px] uppercase tracking-wider text-slate-400">
                      {t.ledger.escrowLocked}
                    </div>
                    <div className="mt-1 font-mono text-sm font-bold text-emerald-300">
                      {String(settlement.escrow_payment)}
                    </div>
                  </div>
                  <div className="rounded-xl border border-slate-800 bg-slate-950/75 p-3">
                    <div className="text-[11px] uppercase tracking-wider text-slate-400">
                      {t.ledger.collateralLocked}
                    </div>
                    <div className="mt-1 font-mono text-sm font-bold text-amber-300">
                      {String(settlement.sender_collateral)}
                    </div>
                  </div>
                  <div className="rounded-xl border border-slate-800 bg-slate-950/75 p-3">
                    <div className="text-[11px] uppercase tracking-wider text-slate-400">
                      {t.ledger.voucherPool}
                    </div>
                    <div className="mt-1 font-mono text-sm font-bold text-cyan-300">
                      {String(settlement.voucher_pool_remaining)}
                    </div>
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-2 rounded-xl border border-slate-800 bg-slate-950/60 p-3 font-mono text-xs sm:grid-cols-3">
                  <div>
                    <span className="text-slate-500">{t.ledger.receiptDeadline}:</span>{' '}
                    <span className="text-slate-200">{formatTimestamp(settlement.t_receipt_deadline, lang)}</span>
                  </div>
                  <div>
                    <span className="text-slate-500">{t.ledger.revealDeadline}:</span>{' '}
                    <span className="text-slate-200">{formatTimestamp(settlement.t_reveal_deadline, lang)}</span>
                  </div>
                  <div>
                    <span className="text-slate-500">{t.ledger.disputeWindow}:</span>{' '}
                    <span className="text-slate-200">{settlement.t_dispute_window_secs}s</span>
                  </div>
                </div>
              </>
            )}
          </div>

          {/* BFT-DAG Notary Quorum Signatures */}
          <div className="cyber-card space-y-4 p-5 xl:col-span-5">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2 text-base font-bold text-white">
                <Scale className="h-4 w-4 text-cyan-400" />
                <span>{t.ledger.quorumTitle}</span>
              </div>
              <span className="rounded-md border border-emerald-500/40 bg-emerald-950/35 px-2.5 py-0.5 font-mono text-xs font-bold text-emerald-300">
                {settlement?.quorum_threshold ?? t.ledger.quorumBadge}
              </span>
            </div>

            <p className="text-xs text-slate-400">{t.ledger.quorumDesc}</p>

            <div className="space-y-2.5">
              {settlement?.notary_quorum && settlement.notary_quorum.length > 0 ? (
                settlement.notary_quorum.map((notary) => (
                  <div
                    key={notary.notary_id}
                    className="rounded-xl border border-slate-800 bg-slate-950/80 p-3 space-y-2"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-xs font-bold text-white">{notary.notary_id}</span>
                      <span
                        className={`inline-flex items-center gap-1 rounded px-2 py-0.5 font-mono text-[11px] font-semibold ${
                          notary.verified
                            ? 'bg-emerald-500/15 text-emerald-300'
                            : 'bg-rose-500/20 text-rose-300'
                        }`}
                      >
                        <CheckCircle2 className="h-3 w-3" />
                        {notary.verified ? 'Ed25519 VALID' : 'INVALID'}
                      </span>
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      <HashBadge
                        label="Pub"
                        value={notary.ed25519_pub}
                        accent="slate"
                        copyLabel={t.copyHash}
                        copiedLabel={t.copied}
                      />
                      <HashBadge
                        label="Sig"
                        value={notary.signature}
                        accent="cyan"
                        copyLabel={t.copyHash}
                        copiedLabel={t.copied}
                      />
                    </div>
                  </div>
                ))
              ) : (
                <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-4 text-xs text-slate-400">
                  <div className="flex items-center gap-2 font-semibold text-emerald-300">
                    <ShieldCheck className="h-4 w-4" />
                    <span>{t.ledger.quorumBadge}</span>
                  </div>
                  <p className="mt-1 text-slate-400">
                    {settlement?.last_block_hash
                      ? `BFT-DAG Block #${settlement.block_height} committed.`
                      : t.ledger.noSettlementYet}
                  </p>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* FairSwap Fraud Proof Slashing Simulation Panel */}
      <div className="cyber-card border-rose-500/30 p-5 space-y-5">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <div className="flex items-center gap-2 text-base font-bold text-rose-200">
              <Gavel className="h-5 w-5 text-rose-400" />
              <span>{t.ledger.fraudSimTitle}</span>
            </div>
            <p className="mt-1 max-w-3xl text-xs leading-relaxed text-slate-300">{t.ledger.fraudSimDesc}</p>
          </div>

          <button
            type="button"
            onClick={() => void onSimulateFraud()}
            disabled={isSimulatingFraud}
            className="inline-flex shrink-0 items-center justify-center gap-2 rounded-xl border border-rose-400/60 bg-gradient-to-r from-rose-600 to-amber-600 px-5 py-3 text-xs font-bold text-white shadow-lg shadow-rose-950/50 transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isSimulatingFraud ? <Loader2 className="h-4 w-4 animate-spin" /> : <Skull className="h-4 w-4" />}
            <span>{isSimulatingFraud ? t.ledger.fraudSimRunning : t.ledger.fraudSimBtn}</span>
          </button>
        </div>

        {fraud && (
          <div className="space-y-4 rounded-xl border border-rose-500/40 bg-slate-950/85 p-4">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div className="rounded-xl border border-rose-500/30 bg-rose-950/25 p-3">
                <div className="text-[11px] uppercase tracking-wider text-rose-300">
                  {t.ledger.corruptedChunkIdx}
                </div>
                <div className="mt-1 flex items-center gap-2 font-mono text-lg font-bold text-white">
                  <AlertOctagon className="h-5 w-5 text-rose-400" />
                  <span>#{fraud.corrupted_chunk_idx}</span>
                </div>
              </div>

              <div className="rounded-xl border border-rose-500/30 bg-rose-950/25 p-3">
                <div className="text-[11px] uppercase tracking-wider text-rose-300">
                  {t.ledger.slashedCollateral}
                </div>
                <div className="mt-1 font-mono text-lg font-bold text-rose-300">
                  -{String(fraud.slashed_collateral)}
                </div>
              </div>

              <div className="rounded-xl border border-emerald-500/30 bg-emerald-950/25 p-3">
                <div className="text-[11px] uppercase tracking-wider text-emerald-300">
                  {t.ledger.refundedEscrow}
                </div>
                <div className="mt-1 font-mono text-lg font-bold text-emerald-300">
                  +{String(fraud.refunded_escrow)}
                </div>
              </div>
            </div>

            {fraud.message && (
              <div className="rounded-lg border border-slate-800 bg-slate-900/80 px-3 py-2 font-mono text-xs text-slate-200">
                {fraud.message}
              </div>
            )}

            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              <MerklePathCard
                title={t.ledger.merkleEncPath}
                rootLabel="R_enc"
                rootHash={fraud.r_enc}
                proof={fraud.merkle_proof_enc}
                accent="rose"
                t={t}
              />
              <MerklePathCard
                title={t.ledger.merklePlainPath}
                rootLabel="R_plain"
                rootHash={fraud.r_plain}
                proof={fraud.merkle_proof_plain}
                accent="emerald"
                t={t}
              />
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
