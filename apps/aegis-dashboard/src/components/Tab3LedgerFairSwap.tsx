import React from 'react';
import { Check, EyeOff, Gavel, Loader2, ShieldCheck } from 'lucide-react';
import type { Translations } from '../i18n/translations';
import type {
  AegisSystemState,
  Language,
  MerkleProofView,
  SettlementStatus,
} from '../types/aegis';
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
  const isRose = accent === 'rose';

  return (
    <div
      className={`rounded-lg border p-4 space-y-3 ${
        isRose
          ? 'border-rose-500/25 bg-rose-500/[0.04]'
          : 'border-emerald-500/25 bg-emerald-500/[0.04]'
      }`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span
          className={`text-xs font-semibold ${isRose ? 'text-rose-400' : 'text-emerald-400'}`}
        >
          {title}
        </span>
        <span className="font-mono text-xs tabular-nums text-zinc-400">
          O(log₂ {proof.total_leaves}) = {proof.siblings.length}
        </span>
      </div>

      <div className="flex flex-wrap gap-2">
        <HashBadge
          label={rootLabel}
          value={rootHash}
          accent={accent}
          copyLabel={t.copyHash}
          copiedLabel={t.copied}
        />
        <HashBadge
          label={`${t.ledger.leafHash} #${proof.leaf_index}`}
          value={proof.leaf_hash}
          accent="slate"
          copyLabel={t.copyHash}
          copiedLabel={t.copied}
        />
      </div>

      <div className="space-y-2 border-t border-white/[0.06] pt-3">
        {proof.siblings.length === 0 ? (
          <p className="text-xs text-zinc-500">Single-leaf tree (depth 0)</p>
        ) : (
          proof.siblings.map((sib, idx) => (
            <div key={`${idx}-${sib}`} className="flex items-center gap-3 text-xs">
              <span className="w-16 shrink-0 font-mono text-zinc-500">
                {t.ledger.siblingIndex} {idx}
              </span>
              <HashBadge
                value={sib}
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
  const currentStatus: SettlementStatus | null = settlement?.status ?? fraud?.status ?? null;
  const isFaulted =
    currentStatus === 'DisputedSlashed' || currentStatus === 'ExpiredRefunded';

  return (
    <div className="space-y-8">
      {/* Header + Subtle Single-Line Privacy Note */}
      <div className="space-y-2">
        <h1 className="text-2xl font-semibold tracking-tight text-zinc-100">{t.ledger.title}</h1>
        <p className="text-sm text-zinc-400">{t.ledger.subtitle}</p>
        <p className="inline-flex items-center gap-2 text-xs text-zinc-500">
          <EyeOff className="h-3.5 w-3.5 text-zinc-400" />
          <span>{t.ledger.privacyCalloutDesc}</span>
        </p>
      </div>

      {/* Horizontal 4-Step State Machine Progress Bar */}
      {(settlement || fraud) && (
        <section className="rounded-xl border border-white/[0.08] bg-[#111113] p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-zinc-100">{t.ledger.escrowStateTitle}</h2>
            {isFaulted && currentStatus && (
              <span className="rounded-md border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-xs font-medium text-rose-400">
                {t.ledger.settlementLabels[currentStatus]}
              </span>
            )}
          </div>

          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            {ORDERED_STATES.map((st, idx) => {
              const orderIdx = currentStatus ? ORDERED_STATES.indexOf(currentStatus) : -1;
              const isCurrent = currentStatus === st;
              const isPassed = !isFaulted && orderIdx >= idx;
              return (
                <div key={st} className="space-y-2">
                  <div
                    className={`h-1.5 w-full rounded-full transition ${
                      isPassed
                        ? 'bg-emerald-500'
                        : isFaulted && idx === 0
                          ? 'bg-rose-500/70'
                          : 'bg-zinc-800'
                    }`}
                  />
                  <div className="flex items-center gap-1.5 text-xs">
                    <span
                      className={`font-mono text-xs ${
                        isCurrent || isPassed ? 'text-emerald-400' : 'text-zinc-500'
                      }`}
                    >
                      {idx + 1}.
                    </span>
                    <span
                      className={
                        isCurrent
                          ? 'font-medium text-zinc-100'
                          : isPassed
                            ? 'text-zinc-300'
                            : 'text-zinc-500'
                      }
                    >
                      {t.ledger.settlementLabels[st]}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      )}

      {!settlement && !fraud ? (
        <section className="rounded-xl border border-white/[0.08] bg-[#111113] p-8 text-center text-sm text-zinc-500">
          {t.ledger.noSettlementYet}
        </section>
      ) : (
        <div className="grid grid-cols-1 items-start gap-6 lg:grid-cols-12">
          {/* Left: Clean Key-Value Settlement Details */}
          <section className="rounded-xl border border-white/[0.08] bg-[#111113] p-6 lg:col-span-7">
            <h2 className="mb-4 text-sm font-semibold text-zinc-100">
              {t.ledger.commitmentsTitle}
            </h2>

            {settlement && (
              <div className="divide-y divide-white/[0.06] text-xs">
                <div className="flex items-center justify-between gap-4 py-3">
                  <span className="text-zinc-400">{t.ledger.blockHeight}</span>
                  <span className="font-mono font-medium tabular-nums text-zinc-100">
                    #{settlement.block_height}
                  </span>
                </div>

                <div className="flex items-center justify-between gap-4 py-3">
                  <span className="text-zinc-400">{t.ledger.escrowLocked}</span>
                  <span className="font-mono font-medium tabular-nums text-emerald-400">
                    {String(settlement.escrow_payment)}
                  </span>
                </div>

                <div className="flex items-center justify-between gap-4 py-3">
                  <span className="text-zinc-400">{t.ledger.collateralLocked}</span>
                  <span className="font-mono font-medium tabular-nums text-amber-400">
                    {String(settlement.sender_collateral)}
                  </span>
                </div>

                <div className="flex items-center justify-between gap-4 py-3">
                  <span className="text-zinc-400">{t.ledger.voucherPool}</span>
                  <span className="font-mono font-medium tabular-nums text-zinc-200">
                    {String(settlement.voucher_pool_remaining)}
                  </span>
                </div>

                <div className="flex items-center justify-between gap-4 py-3">
                  <span className="text-zinc-400">{t.ledger.receiptDeadline}</span>
                  <span className="font-mono tabular-nums text-zinc-300">
                    {formatTimestamp(settlement.t_receipt_deadline, lang)}
                  </span>
                </div>

                <div className="flex items-center justify-between gap-4 py-3">
                  <span className="text-zinc-400">{t.ledger.revealDeadline}</span>
                  <span className="font-mono tabular-nums text-zinc-300">
                    {formatTimestamp(settlement.t_reveal_deadline, lang)}
                  </span>
                </div>

                <div className="flex items-center justify-between gap-4 py-3">
                  <span className="text-zinc-400">{t.ledger.disputeWindow}</span>
                  <span className="font-mono tabular-nums text-zinc-300">
                    {settlement.t_dispute_window_secs}s
                  </span>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-3 py-3">
                  <span className="text-zinc-400">SessionId</span>
                  <HashBadge
                    value={settlement.session_id}
                    accent="slate"
                    copyLabel={t.copyHash}
                    copiedLabel={t.copied}
                  />
                </div>

                <div className="flex flex-wrap items-center justify-between gap-3 py-3">
                  <span className="text-zinc-400">C_transfer</span>
                  <HashBadge
                    value={settlement.c_transfer}
                    accent="emerald"
                    copyLabel={t.copyHash}
                    copiedLabel={t.copied}
                  />
                </div>

                <div className="flex flex-wrap items-center justify-between gap-3 py-3">
                  <span className="text-zinc-400">K_commit</span>
                  <HashBadge
                    value={settlement.k_commit}
                    accent="amber"
                    copyLabel={t.copyHash}
                    copiedLabel={t.copied}
                  />
                </div>

                <div className="flex flex-wrap items-center justify-between gap-3 py-3">
                  <span className="text-zinc-400">R_enc</span>
                  <HashBadge
                    value={settlement.r_enc}
                    accent="slate"
                    copyLabel={t.copyHash}
                    copiedLabel={t.copied}
                  />
                </div>

                <div className="flex flex-wrap items-center justify-between gap-3 py-3">
                  <span className="text-zinc-400">R_plain</span>
                  <HashBadge
                    value={settlement.r_plain}
                    accent="slate"
                    copyLabel={t.copyHash}
                    copiedLabel={t.copied}
                  />
                </div>
              </div>
            )}
          </section>

          {/* Right: BFT-DAG Notary Quorum */}
          <section className="rounded-xl border border-white/[0.08] bg-[#111113] p-6 lg:col-span-5 space-y-4">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-zinc-100">{t.ledger.quorumTitle}</h2>
              <span className="rounded-md border border-emerald-500/20 bg-emerald-500/[0.08] px-2 py-0.5 font-mono text-xs text-emerald-400">
                {settlement?.quorum_threshold ?? t.ledger.quorumBadge}
              </span>
            </div>

            <p className="text-xs text-zinc-400">{t.ledger.quorumDesc}</p>

            {settlement?.notary_quorum && settlement.notary_quorum.length > 0 ? (
              <div className="divide-y divide-white/[0.06]">
                {settlement.notary_quorum.map((notary) => (
                  <div key={notary.notary_id} className="space-y-2 py-3 first:pt-1 last:pb-0">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-mono font-medium text-zinc-200">
                        {notary.notary_id.slice(0, 16)}…
                      </span>
                      <span
                        className={`inline-flex items-center gap-1 ${
                          notary.verified ? 'text-emerald-400' : 'text-rose-400'
                        }`}
                      >
                        <Check className="h-3.5 w-3.5" />
                        <span>{notary.verified ? 'Ed25519' : t.common.rejected}</span>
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
                        accent="slate"
                        copyLabel={t.copyHash}
                        copiedLabel={t.copied}
                      />
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <div className="rounded-lg border border-white/[0.06] bg-[#18181B] p-4 text-xs text-zinc-300">
                <div className="flex items-center gap-2 font-medium text-emerald-400">
                  <ShieldCheck className="h-4 w-4" />
                  <span>{t.ledger.quorumBadge}</span>
                </div>
                <p className="mt-1.5 text-zinc-400">
                  {settlement?.last_block_hash
                    ? `BFT-DAG #${settlement.block_height}`
                    : t.ledger.noSettlementYet}
                </p>
              </div>
            )}
          </section>
        </div>
      )}

      {/* Bottom Card: FairSwap Fraud Proof Simulation */}
      <section className="rounded-xl border border-white/[0.08] bg-[#111113] p-6 space-y-6">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="space-y-1">
            <h2 className="text-sm font-semibold text-zinc-100">{t.ledger.fraudSimTitle}</h2>
            <p className="max-w-2xl text-xs leading-relaxed text-zinc-400">
              {t.ledger.fraudSimDesc}
            </p>
          </div>

          <button
            type="button"
            onClick={() => void onSimulateFraud()}
            disabled={isSimulatingFraud}
            className="inline-flex shrink-0 items-center justify-center gap-2 rounded-lg bg-rose-600 px-4 py-2.5 text-xs font-medium text-white transition hover:bg-rose-500 disabled:cursor-not-allowed disabled:opacity-45"
          >
            {isSimulatingFraud ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Gavel className="h-3.5 w-3.5" />
            )}
            <span>
              {isSimulatingFraud ? t.ledger.fraudSimRunning : t.ledger.fraudSimBtn}
            </span>
          </button>
        </div>

        {fraud && (
          <div className="space-y-5 border-t border-white/[0.06] pt-5">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              <div className="rounded-lg border border-white/[0.06] bg-[#18181B] p-4">
                <div className="text-xs text-zinc-400">{t.ledger.corruptedChunkIdx}</div>
                <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-zinc-100">
                  #{fraud.corrupted_chunk_idx}
                </div>
              </div>

              <div className="rounded-lg border border-white/[0.06] bg-[#18181B] p-4">
                <div className="text-xs text-zinc-400">{t.ledger.slashedCollateral}</div>
                <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-rose-400">
                  -{String(fraud.slashed_collateral)}
                </div>
              </div>

              <div className="rounded-lg border border-white/[0.06] bg-[#18181B] p-4">
                <div className="text-xs text-zinc-400">{t.ledger.refundedEscrow}</div>
                <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-emerald-400">
                  +{String(fraud.refunded_escrow)}
                </div>
              </div>
            </div>

            {fraud.message && <p className="text-xs text-zinc-300">{fraud.message}</p>}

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
      </section>
    </div>
  );
};
