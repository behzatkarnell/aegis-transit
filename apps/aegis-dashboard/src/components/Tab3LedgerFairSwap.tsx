import React from 'react';
import { AlertOctagon, ArrowRight, Check, EyeOff, Gavel, Loader2, ShieldCheck, Skull } from 'lucide-react';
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
  const isRose = accent === 'rose';

  return (
    <div
      className={`border p-4 space-y-3 ${
        isRose ? 'border-[#EF4444]/40 bg-[#140B0C]' : 'border-[#4ADE80]/35 bg-[#0B120D]'
      }`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span
          className={`font-mono text-[11px] font-bold uppercase tracking-wider ${
            isRose ? 'text-[#EF4444]' : 'text-[#4ADE80]'
          }`}
        >
          {title}
        </span>
        <span className="font-mono text-[10px] text-[#9E9C95]">
          O(log₂ {proof.total_leaves}) = {proof.siblings.length} levels
        </span>
      </div>

      <div className="flex flex-col gap-1.5">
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

      <div className="space-y-1.5 border-t border-[#26262B] pt-2.5">
        {proof.siblings.length === 0 ? (
          <div className="font-mono text-xs text-[#9E9C95]">Single-leaf tree (depth 0)</div>
        ) : (
          proof.siblings.map((sib, idx) => (
            <div key={`${idx}-${sib}`} className="flex items-center gap-2 font-mono text-[11px]">
              <span className="w-16 shrink-0 text-[10px] text-[#62615B]">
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
    <div className="space-y-5">
      {/* Header */}
      <div className="border-b border-[#26262B] pb-4">
        <div className="instrument-label text-[#FF4F17]">03 // CHAIN OF CUSTODY & FAIRSWAP ARBITER</div>
        <h2 className="mt-1 font-display text-2xl font-bold tracking-tight text-[#F4F3EE]">
          {t.ledger.title}
        </h2>
        <p className="mt-1 text-xs text-[#9E9C95]">{t.ledger.subtitle}</p>
      </div>

      {/* Zero-Knowledge On-Chain Privacy Split */}
      <div className="flex items-start gap-3 border border-[#34343C] bg-[#111113] p-4">
        <EyeOff className="mt-0.5 h-4 w-4 shrink-0 text-[#F59E0B]" />
        <div>
          <div className="font-mono text-xs font-bold uppercase tracking-wider text-[#F4F3EE]">
            {t.ledger.privacyCalloutTitle}
          </div>
          <p className="mt-1 text-xs leading-relaxed text-[#9E9C95]">{t.ledger.privacyCalloutDesc}</p>
        </div>
      </div>

      {!settlement && !fraud ? (
        <div className="instrument-panel p-8 text-center font-mono text-xs text-[#62615B]">
          {t.ledger.noSettlementYet}
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
          {/* Commitments & Escrow State */}
          <div className="instrument-panel space-y-5 p-4 xl:col-span-7">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#26262B] pb-3">
              <span className="instrument-label text-[#F4F3EE]">{t.ledger.commitmentsTitle}</span>
              {settlement && (
                <span className="font-mono text-xs text-[#9E9C95]">
                  {t.ledger.blockHeight}: <strong className="text-[#FF4F17]">#{settlement.block_height}</strong>
                </span>
              )}
            </div>

            {/* State Machine Rail */}
            <div className="space-y-2">
              <div className="instrument-label">{t.ledger.escrowStateTitle}</div>
              <div className="flex flex-wrap items-center gap-1.5">
                {ORDERED_STATES.map((st, idx) => {
                  const isCurrent = currentStatus === st;
                  const stateOrderIdx = currentStatus ? ORDERED_STATES.indexOf(currentStatus) : -1;
                  const isPassed =
                    stateOrderIdx >= idx &&
                    currentStatus !== 'DisputedSlashed' &&
                    currentStatus !== 'ExpiredRefunded';
                  return (
                    <React.Fragment key={st}>
                      <span
                        className={`border px-2.5 py-1 font-mono text-[11px] font-semibold ${
                          isCurrent
                            ? 'border-[#4ADE80] bg-[#0D1410] text-[#4ADE80]'
                            : isPassed
                              ? 'border-[#4ADE80]/35 bg-[#0B0B0C] text-[#4ADE80]'
                              : 'border-[#26262B] bg-[#0B0B0C] text-[#62615B]'
                        }`}
                      >
                        {t.ledger.settlementLabels[st]}
                      </span>
                      {idx < ORDERED_STATES.length - 1 && (
                        <ArrowRight className="h-3 w-3 text-[#62615B]" />
                      )}
                    </React.Fragment>
                  );
                })}
                {(currentStatus === 'DisputedSlashed' || currentStatus === 'ExpiredRefunded') && (
                  <span className="border border-[#EF4444] bg-[#1B0D0F] px-2.5 py-1 font-mono text-[11px] font-bold text-[#EF4444]">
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
                    accent="amber"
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

                <div className="grid grid-cols-1 gap-px border border-[#26262B] bg-[#26262B] sm:grid-cols-3">
                  <div className="bg-[#0B0B0C] p-3">
                    <div className="instrument-label">{t.ledger.escrowLocked}</div>
                    <div className="mt-1 font-mono text-base font-bold text-[#4ADE80]">
                      {String(settlement.escrow_payment)}
                    </div>
                  </div>
                  <div className="bg-[#0B0B0C] p-3">
                    <div className="instrument-label">{t.ledger.collateralLocked}</div>
                    <div className="mt-1 font-mono text-base font-bold text-[#F59E0B]">
                      {String(settlement.sender_collateral)}
                    </div>
                  </div>
                  <div className="bg-[#0B0B0C] p-3">
                    <div className="instrument-label">{t.ledger.voucherPool}</div>
                    <div className="mt-1 font-mono text-base font-bold text-[#F4F3EE]">
                      {String(settlement.voucher_pool_remaining)}
                    </div>
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-2 border border-[#26262B] bg-[#0B0B0C] p-3 font-mono text-[11px] sm:grid-cols-3">
                  <div>
                    <span className="text-[#62615B]">{t.ledger.receiptDeadline}:</span>{' '}
                    <span className="text-[#F4F3EE]">{formatTimestamp(settlement.t_receipt_deadline, lang)}</span>
                  </div>
                  <div>
                    <span className="text-[#62615B]">{t.ledger.revealDeadline}:</span>{' '}
                    <span className="text-[#F4F3EE]">{formatTimestamp(settlement.t_reveal_deadline, lang)}</span>
                  </div>
                  <div>
                    <span className="text-[#62615B]">{t.ledger.disputeWindow}:</span>{' '}
                    <span className="text-[#F4F3EE]">{settlement.t_dispute_window_secs}s</span>
                  </div>
                </div>
              </>
            )}
          </div>

          {/* BFT-DAG Notary Quorum */}
          <div className="instrument-panel space-y-4 p-4 xl:col-span-5">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#26262B] pb-3">
              <span className="instrument-label text-[#F4F3EE]">{t.ledger.quorumTitle}</span>
              <span className="border border-[#4ADE80]/35 bg-[#0D1410] px-2 py-0.5 font-mono text-[11px] font-bold text-[#4ADE80]">
                {settlement?.quorum_threshold ?? t.ledger.quorumBadge}
              </span>
            </div>

            <p className="text-[11px] text-[#9E9C95]">{t.ledger.quorumDesc}</p>

            <div className="space-y-2">
              {settlement?.notary_quorum && settlement.notary_quorum.length > 0 ? (
                settlement.notary_quorum.map((notary) => (
                  <div
                    key={notary.notary_id}
                    className="border border-[#26262B] bg-[#0B0B0C] p-3 space-y-2"
                  >
                    <div className="flex items-center justify-between font-mono text-[11px]">
                      <span className="font-bold text-[#F4F3EE]">
                        {notary.notary_id.slice(0, 16)}…
                      </span>
                      <span
                        className={`inline-flex items-center gap-1 border px-1.5 py-0.5 text-[10px] font-semibold ${
                          notary.verified
                            ? 'border-[#4ADE80]/35 text-[#4ADE80]'
                            : 'border-[#EF4444]/40 text-[#EF4444]'
                        }`}
                      >
                        <Check className="h-3 w-3" />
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
                        accent="slate"
                        copyLabel={t.copyHash}
                        copiedLabel={t.copied}
                      />
                    </div>
                  </div>
                ))
              ) : (
                <div className="border border-[#26262B] bg-[#0B0B0C] p-4 text-xs text-[#9E9C95]">
                  <div className="flex items-center gap-2 font-mono font-semibold text-[#4ADE80]">
                    <ShieldCheck className="h-4 w-4" />
                    <span>{t.ledger.quorumBadge}</span>
                  </div>
                  <p className="mt-1">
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

      {/* FairSwap Fraud Proof & Slashing Section */}
      <div className="instrument-panel border-[#EF4444]/35 p-4 space-y-4">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <div className="flex items-center gap-2 font-mono text-xs font-bold uppercase tracking-wider text-[#EF4444]">
              <Gavel className="h-4 w-4" />
              <span>{t.ledger.fraudSimTitle}</span>
            </div>
            <p className="mt-1 max-w-3xl text-xs leading-relaxed text-[#9E9C95]">{t.ledger.fraudSimDesc}</p>
          </div>

          <button
            type="button"
            onClick={() => void onSimulateFraud()}
            disabled={isSimulatingFraud}
            className="inline-flex shrink-0 items-center justify-center gap-2 bg-[#EF4444] px-4 py-3 font-mono text-xs font-bold uppercase tracking-wider text-[#0B0B0C] transition hover:bg-[#F87171] disabled:cursor-not-allowed disabled:opacity-45"
          >
            {isSimulatingFraud ? <Loader2 className="h-4 w-4 animate-spin" /> : <Skull className="h-4 w-4" />}
            <span>{isSimulatingFraud ? t.ledger.fraudSimRunning : t.ledger.fraudSimBtn}</span>
          </button>
        </div>

        {fraud && (
          <div className="space-y-4 border border-[#EF4444]/40 bg-[#0B0B0C] p-4">
            <div className="grid grid-cols-1 gap-px border border-[#26262B] bg-[#26262B] sm:grid-cols-3">
              <div className="bg-[#111113] p-3">
                <div className="instrument-label text-[#EF4444]">{t.ledger.corruptedChunkIdx}</div>
                <div className="mt-1 flex items-center gap-2 font-mono text-lg font-bold text-[#F4F3EE]">
                  <AlertOctagon className="h-4 w-4 text-[#EF4444]" />
                  <span>#{fraud.corrupted_chunk_idx}</span>
                </div>
              </div>

              <div className="bg-[#111113] p-3">
                <div className="instrument-label text-[#EF4444]">{t.ledger.slashedCollateral}</div>
                <div className="mt-1 font-mono text-lg font-bold text-[#EF4444]">
                  -{String(fraud.slashed_collateral)}
                </div>
              </div>

              <div className="bg-[#111113] p-3">
                <div className="instrument-label text-[#4ADE80]">{t.ledger.refundedEscrow}</div>
                <div className="mt-1 font-mono text-lg font-bold text-[#4ADE80]">
                  +{String(fraud.refunded_escrow)}
                </div>
              </div>
            </div>

            {fraud.message && (
              <div className="border border-[#26262B] bg-[#111113] px-3 py-2 font-mono text-xs text-[#F4F3EE]">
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
