import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  ChevronDown,
  EyeOff,
  FileCode2,
  FileUp,
  Gavel,
  Loader2,
  ShieldCheck,
  Sparkles,
  X,
} from 'lucide-react';
import type {
  AegisSystemState,
  AuditVerifyResult,
  Language,
  MerkleProofView,
  SettlementStatus,
  ZkDeliveryProof,
} from '../types/aegis';
import {
  byteLikeLength,
  formatTimestamp,
  readFileAsText,
} from '../utils/cryptoFormat';
import { HashBadge } from './HashBadge';

export interface VerifyViewProps {
  lang: Language;
  systemState: AegisSystemState;
  preloadedCertificate: ZkDeliveryProof | null;
  auditResult: AuditVerifyResult | null;
  isVerifying: boolean;
  isSimulatingFraud: boolean;
  onVerifyAudit: (cert: ZkDeliveryProof) => Promise<void>;
  onSimulateFraud: () => Promise<void>;
}

type VerifySubTab = 'zk' | 'fairswap';

const ORDERED_SETTLEMENT_STATES: SettlementStatus[] = [
  'Committed',
  'PreReceiptSubmitted',
  'KeyRevealed',
  'Finalized',
];

const COPY: Record<
  Language,
  {
    title: string;
    subtitle: string;
    tabZk: string;
    tabFairSwap: string;
    dropZkpTitle: string;
    dropZkpHint: string;
    loadRecent: string;
    pasteJson: string;
    pastePlaceholder: string;
    jsonValid: string;
    jsonInvalid: string;
    missingFields: string;
    readFailed: string;
    verifyBtn: string;
    verifyingBtn: string;
    verdictPass: string;
    verdictFail: string;
    checksTitle: string;
    checkGroth16: string;
    checkGroth16Desc: string;
    checkPreReceipt: string;
    checkPreReceiptDesc: string;
    checkLedger: string;
    checkLedgerDesc: string;
    checkKeyCommit: string;
    checkKeyCommitDesc: string;
    verifiedBadge: string;
    rejectedBadge: string;
    privacyTitle: string;
    chipContentHidden: string;
    chipFilenameHidden: string;
    chipKeyHidden: string;
    chipSaltHidden: string;
    digestsDrawer: string;
    settlementTitle: string;
    noSettlementHint: string;
    stageLabels: Record<SettlementStatus, string>;
    metricBlock: string;
    metricEscrow: string;
    metricCollateral: string;
    fraudCardTitle: string;
    fraudCardDesc: string;
    fraudBtn: string;
    fraudRunningBtn: string;
    corruptedChunkLabel: string;
    slashedCollateralLabel: string;
    refundedEscrowLabel: string;
    cryptoDrawer: string;
    commitmentsHeading: string;
    notaryHeading: string;
    merkleHeading: string;
    merkleEncTitle: string;
    merklePlainTitle: string;
    leafLabel: string;
    levelLabel: string;
    singleLeaf: string;
    receiptDeadline: string;
    revealDeadline: string;
    disputeWindow: string;
    voucherPool: string;
    copyLabel: string;
    copiedLabel: string;
  }
> = {
  tr: {
    title: 'Doğrulama & Denetim',
    subtitle: 'Teslimat sertifikalarını gizliliği bozmadan doğrulayın ve adil takas durumunu inceleyin.',
    tabZk: 'Teslimat Sertifikası (ZK)',
    tabFairSwap: 'Adil Takas & Defter',
    dropZkpTitle: '.zkp veya .json sertifikasını bırakın ya da seçin',
    dropZkpHint: 'Sertifika tarayıcıda okunur ve sıfır bilgi doğrulayıcısına gönderilir.',
    loadRecent: 'Son Oturumu Yükle',
    pasteJson: 'JSON Yapıştır',
    pastePlaceholder: '{"version":1,"session_id":[...],"c_transfer":[...],...}',
    jsonValid: 'Sertifika biçimi geçerli',
    jsonInvalid: 'Geçersiz JSON biçimi',
    missingFields: 'Gerekli ZkDeliveryProof alanları eksik.',
    readFailed: 'Sertifika dosyası okunamadı.',
    verifyBtn: 'Sertifikayı Doğrula',
    verifyingBtn: 'Doğrulanıyor...',
    verdictPass: 'Teslimat matematiksel olarak doğrulandı. Kayıt ve gizlilik bütünlüğü tam.',
    verdictFail: 'Doğrulama başarısız. Sertifika verilerinde kriptografik uyuşmazlık tespit edildi.',
    checksTitle: 'Doğrulama Kontrolleri',
    checkGroth16: 'Groth16 Kanıtı',
    checkGroth16Desc: 'SNARK kanıtı BN254 doğrulama anahtarıyla doğrulandı.',
    checkPreReceipt: 'Alıcı İmzası',
    checkPreReceiptDesc: 'Alıcının şifreli teslimatı Ed25519 ile imzaladığı onaylandı.',
    checkLedger: 'Defter Kaydı',
    checkLedgerDesc: 'Taahhüt değeri BFT-DAG defterindeki kayıtla eşleşiyor.',
    checkKeyCommit: 'Anahtar Bağlamı',
    checkKeyCommitDesc: 'Dosya anahtarı bağlamı (K_commit) tutarlı.',
    verifiedBadge: 'Doğrulandı',
    rejectedBadge: 'Reddedildi',
    privacyTitle: 'Gizlilik Garantileri',
    chipContentHidden: 'Dosya içeriği gizli',
    chipFilenameHidden: 'Dosya adı gizli',
    chipKeyHidden: 'Şifre anahtarı gizli',
    chipSaltHidden: 'Rastgele tuz gizli',
    digestsDrawer: 'Kriptografik Özetler',
    settlementTitle: 'Adil Takas Süreci',
    noSettlementHint: 'Henüz aktif bir takas kaydı yok. Önce güvenli aktarım başlatın veya aşağıdan ceza kanıtı testini çalıştırın.',
    stageLabels: {
      Committed: 'Taahhüt',
      PreReceiptSubmitted: 'Ön Makbuz',
      KeyRevealed: 'Anahtar',
      Finalized: 'Tamamlandı',
      DisputedSlashed: 'Ceza Kesildi',
      ExpiredRefunded: 'Süre Doldu / İade',
    },
    metricBlock: 'Blok',
    metricEscrow: 'Emanet',
    metricCollateral: 'Teminat',
    fraudCardTitle: 'Sahte Gönderici Testi (FairSwap Ceza Kanıtı)',
    fraudCardDesc:
      'Bozuk şifreli parça gönderildiğinde O(log N) Merkle kanıtıyla teminat kesintisini ve emanet iadesini simüle edin.',
    fraudBtn: 'Sahte Gönderici Testini Çalıştır',
    fraudRunningBtn: 'Kanıt Hesaplanıyor...',
    corruptedChunkLabel: 'Bozuk Parça #',
    slashedCollateralLabel: 'Kesilen Teminat',
    refundedEscrowLabel: 'İade Edilen Emanet',
    cryptoDrawer: 'Kriptografik Detaylar (Taahhütler, Noterler & Merkle Kanıtı)',
    commitmentsHeading: 'Defter Taahhütleri & Zamanlayıcılar',
    notaryHeading: 'Noter Yeter Sayısı',
    merkleHeading: 'Çift Merkle Sahtekarlık Kanıtı',
    merkleEncTitle: 'Şifreli Ağaç (R_enc)',
    merklePlainTitle: 'Düz Metin Ağacı (R_plain)',
    leafLabel: 'Yaprak',
    levelLabel: 'Seviye',
    singleLeaf: 'Tek yapraklı ağaç (derinlik 0)',
    receiptDeadline: 'Ön-Makbuz Bitiş',
    revealDeadline: 'Anahtar İfşa Bitiş',
    disputeWindow: 'İtiraz Penceresi',
    voucherPool: 'Röle Havuzu',
    copyLabel: 'Kopyala',
    copiedLabel: 'Kopyalandı',
  },
  en: {
    title: 'Verification & Audit',
    subtitle: 'Mathematically verify delivery certificates with zero data exposure and inspect FairSwap settlement.',
    tabZk: 'Delivery Certificate (ZK)',
    tabFairSwap: 'FairSwap & Ledger',
    dropZkpTitle: 'Drop a .zkp or .json certificate here, or click to select',
    dropZkpHint: 'Parsed locally in your browser and checked by the zero-knowledge verifier.',
    loadRecent: 'Load Recent Session',
    pasteJson: 'Paste JSON',
    pastePlaceholder: '{"version":1,"session_id":[...],"c_transfer":[...],...}',
    jsonValid: 'Valid certificate format',
    jsonInvalid: 'Invalid JSON syntax',
    missingFields: 'Missing required ZkDeliveryProof fields.',
    readFailed: 'Failed to read certificate file.',
    verifyBtn: 'Verify Certificate',
    verifyingBtn: 'Verifying...',
    verdictPass: 'Delivery mathematically verified. Ledger anchor and privacy guarantees hold.',
    verdictFail: 'Verification failed. Cryptographic mismatch detected in the certificate.',
    checksTitle: 'Verification Checks',
    checkGroth16: 'Groth16 Proof',
    checkGroth16Desc: 'SNARK proof verified against the BN254 verification key.',
    checkPreReceipt: 'Receiver Signature',
    checkPreReceiptDesc: 'Receiver Ed25519 signature over encrypted root confirmed.',
    checkLedger: 'Ledger Record',
    checkLedgerDesc: 'Certificate commitment matches the BFT-DAG ledger entry.',
    checkKeyCommit: 'Key Binding',
    checkKeyCommitDesc: 'File key commitment (K_commit) binding is valid.',
    verifiedBadge: 'Verified',
    rejectedBadge: 'Rejected',
    privacyTitle: 'Privacy Guarantees',
    chipContentHidden: 'File content hidden',
    chipFilenameHidden: 'Filename hidden',
    chipKeyHidden: 'Encryption key hidden',
    chipSaltHidden: 'Random salt hidden',
    digestsDrawer: 'Cryptographic Digests',
    settlementTitle: 'FairSwap Settlement Stage',
    noSettlementHint: 'No active settlement record yet. Start a transfer first or run the fraud proof test below.',
    stageLabels: {
      Committed: 'Committed',
      PreReceiptSubmitted: 'Pre-Receipt',
      KeyRevealed: 'Key Revealed',
      Finalized: 'Finalized',
      DisputedSlashed: 'Slashed',
      ExpiredRefunded: 'Expired / Refunded',
    },
    metricBlock: 'Block',
    metricEscrow: 'Escrow',
    metricCollateral: 'Collateral',
    fraudCardTitle: 'Malicious Sender Test (FairSwap Fraud Proof)',
    fraudCardDesc:
      'Simulate a corrupted chunk delivery to test O(log N) Merkle slashing and instant escrow refund.',
    fraudBtn: 'Run Malicious Sender Test',
    fraudRunningBtn: 'Verifying Fraud Proof...',
    corruptedChunkLabel: 'Corrupted Chunk #',
    slashedCollateralLabel: 'Slashed Collateral',
    refundedEscrowLabel: 'Refunded Escrow',
    cryptoDrawer: 'Cryptographic Details (Commitments, Notaries & Merkle Proof)',
    commitmentsHeading: 'Ledger Commitments & Timers',
    notaryHeading: 'Notary Quorum',
    merkleHeading: 'Dual Merkle Fraud Proof',
    merkleEncTitle: 'Ciphertext Tree (R_enc)',
    merklePlainTitle: 'Plaintext Tree (R_plain)',
    leafLabel: 'Leaf',
    levelLabel: 'Level',
    singleLeaf: 'Single-leaf tree (depth 0)',
    receiptDeadline: 'Pre-Receipt Deadline',
    revealDeadline: 'Key Reveal Deadline',
    disputeWindow: 'Dispute Window',
    voucherPool: 'Relay Voucher Pool',
    copyLabel: 'Copy',
    copiedLabel: 'Copied',
  },
};

function isLikelyZkCertificate(obj: unknown): obj is ZkDeliveryProof {
  if (!obj || typeof obj !== 'object') return false;
  const o = obj as Record<string, unknown>;
  return (
    'session_id' in o &&
    'c_transfer' in o &&
    'k_commit' in o &&
    'r_plain' in o &&
    'r_enc' in o &&
    'groth16_proof_bytes' in o
  );
}

const MerkleBranchBlock: React.FC<{
  title: string;
  rootLabel: string;
  rootHash: string;
  proof: MerkleProofView;
  accent: 'ok' | 'err';
  leafLabel: string;
  levelLabel: string;
  singleLeaf: string;
  copyLabel: string;
  copiedLabel: string;
}> = ({
  title,
  rootLabel,
  rootHash,
  proof,
  accent,
  leafLabel,
  levelLabel,
  singleLeaf,
  copyLabel,
  copiedLabel,
}) => (
  <div className="rounded-xl border border-line bg-subtle p-4 space-y-3">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <span className={`text-xs font-semibold ${accent === 'err' ? 'text-err' : 'text-ok'}`}>
        {title}
      </span>
      <span className="font-mono text-xs text-muted">
        O(log₂ {proof.total_leaves}) = {proof.siblings.length}
      </span>
    </div>

    <div className="flex flex-wrap gap-2">
      <HashBadge
        label={rootLabel}
        value={rootHash}
        accent={accent}
        copyLabel={copyLabel}
        copiedLabel={copiedLabel}
      />
      <HashBadge
        label={`${leafLabel} #${proof.leaf_index}`}
        value={proof.leaf_hash}
        accent="neutral"
        copyLabel={copyLabel}
        copiedLabel={copiedLabel}
      />
    </div>

    <div className="space-y-2 border-t border-line pt-3">
      {proof.siblings.length === 0 ? (
        <p className="text-xs text-muted">{singleLeaf}</p>
      ) : (
        proof.siblings.map((sib, idx) => (
          <div key={`${idx}-${sib}`} className="flex items-center gap-3 text-xs">
            <span className="w-16 shrink-0 font-mono text-muted">
              {levelLabel} {idx}
            </span>
            <HashBadge
              value={sib}
              accent="neutral"
              copyLabel={copyLabel}
              copiedLabel={copiedLabel}
            />
          </div>
        ))
      )}
    </div>
  </div>
);

export const VerifyView: React.FC<VerifyViewProps> = ({
  lang,
  systemState,
  preloadedCertificate,
  auditResult,
  isVerifying,
  isSimulatingFraud,
  onVerifyAudit,
  onSimulateFraud,
}) => {
  const t = COPY[lang];
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [activeTab, setActiveTab] = useState<VerifySubTab>('zk');
  const [rawJson, setRawJson] = useState<string>('');
  const [showJsonInput, setShowJsonInput] = useState<boolean>(false);
  const [isDragging, setIsDragging] = useState<boolean>(false);
  const [fileName, setFileName] = useState<string | null>(null);
  const [parseError, setParseError] = useState<string | null>(null);

  useEffect(() => {
    if (preloadedCertificate) {
      setActiveTab('zk');
      setRawJson(JSON.stringify(preloadedCertificate, null, 2));
      setFileName('session-certificate.zkp');
      setParseError(null);
    }
  }, [preloadedCertificate]);

  const parsedCertificate = useMemo<{
    cert: ZkDeliveryProof | null;
    error: string | null;
  }>(() => {
    if (!rawJson.trim()) return { cert: null, error: null };
    try {
      const parsed: unknown = JSON.parse(rawJson);
      if (!isLikelyZkCertificate(parsed)) {
        return { cert: null, error: t.missingFields };
      }
      return { cert: parsed, error: null };
    } catch (err) {
      return {
        cert: null,
        error: err instanceof Error ? err.message : t.jsonInvalid,
      };
    }
  }, [rawJson, t.jsonInvalid, t.missingFields]);

  const handleFilePicked = async (file: File | null) => {
    if (!file) return;
    setParseError(null);
    try {
      const text = await readFileAsText(file);
      setRawJson(text);
      setFileName(file.name);
    } catch (err) {
      setParseError(err instanceof Error ? err.message : t.readFailed);
    }
  };

  const handleDrop = async (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer.files?.[0] ?? null;
    await handleFilePicked(file);
  };

  const handleLoadRecent = () => {
    if (!systemState.zkp_certificate) return;
    setRawJson(JSON.stringify(systemState.zkp_certificate, null, 2));
    setFileName('recent-session.zkp');
    setParseError(null);
  };

  const fraud = systemState.last_fraud_proof ?? null;
  const settlement = systemState.settlement ?? fraud?.settlement ?? null;
  const currentStatus: SettlementStatus | null = settlement?.status ?? fraud?.status ?? null;
  const isFaulted =
    currentStatus === 'DisputedSlashed' || currentStatus === 'ExpiredRefunded';

  const checkRows = auditResult
    ? [
        {
          id: 'groth16',
          title: t.checkGroth16,
          desc: t.checkGroth16Desc,
          passed: auditResult.groth16_snark_valid,
        },
        {
          id: 'prereceipt',
          title: t.checkPreReceipt,
          desc: t.checkPreReceiptDesc,
          passed: auditResult.pre_receipt_sig_valid,
        },
        {
          id: 'ledger',
          title: t.checkLedger,
          desc: t.checkLedgerDesc,
          passed: auditResult.c_transfer_ledger_match,
        },
        {
          id: 'kcommit',
          title: t.checkKeyCommit,
          desc: t.checkKeyCommitDesc,
          passed: auditResult.k_commit_binding_valid,
        },
      ]
    : [];

  const privacyChips = auditResult
    ? [
        {
          id: 'content',
          label: t.chipContentHidden,
          ok: auditResult.privacy_guarantees.file_content_hidden,
        },
        {
          id: 'filename',
          label: t.chipFilenameHidden,
          ok: auditResult.privacy_guarantees.filename_hidden,
        },
        {
          id: 'key',
          label: t.chipKeyHidden,
          ok: auditResult.privacy_guarantees.k_file_hidden,
        },
        {
          id: 'salt',
          label: t.chipSaltHidden,
          ok: auditResult.privacy_guarantees.salt_256_hidden,
        },
      ]
    : [];

  return (
    <div className="mx-auto max-w-3xl space-y-6">
      {/* Crisp Header + 2-Tab Pill Switcher */}
      <header className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight text-ink">{t.title}</h1>
          <p className="text-sm text-muted">{t.subtitle}</p>
        </div>

        <div className="inline-flex shrink-0 rounded-xl border border-line bg-subtle p-1">
          {(
            [
              { id: 'zk' as const, label: t.tabZk },
              { id: 'fairswap' as const, label: t.tabFairSwap },
            ] as const
          ).map((tab) => {
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                  active
                    ? 'border border-line bg-surface text-ink shadow-sm'
                    : 'border border-transparent text-muted hover:text-ink'
                }`}
              >
                {tab.label}
              </button>
            );
          })}
        </div>
      </header>

      {/* ZK Certificate Panel */}
      {activeTab === 'zk' && (
        <div className="space-y-6">
          <section className="rounded-2xl border border-line bg-surface p-6 space-y-5 shadow-sm">
            <input
              ref={fileInputRef}
              type="file"
              accept=".zkp,.json,application/json"
              className="hidden"
              onChange={(e) => void handleFilePicked(e.target.files?.[0] ?? null)}
            />

            {/* Certificate Dropzone */}
            <div
              role="button"
              tabIndex={0}
              onClick={() => fileInputRef.current?.click()}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  fileInputRef.current?.click();
                }
              }}
              onDragOver={(e) => {
                e.preventDefault();
                setIsDragging(true);
              }}
              onDragLeave={() => setIsDragging(false)}
              onDrop={(e) => void handleDrop(e)}
              className={`cursor-pointer rounded-xl border border-dashed p-7 text-center transition ${
                isDragging ? 'border-line bg-subtle' : 'border-line bg-canvas hover:bg-subtle'
              }`}
            >
              <div className="mx-auto mb-3 flex h-10 w-10 items-center justify-center rounded-full border border-line bg-surface text-ink">
                <FileUp className="h-4 w-4" />
              </div>
              <p className="text-sm font-medium text-ink">{t.dropZkpTitle}</p>
              <p className="mt-1 text-xs text-muted">{t.dropZkpHint}</p>

              {fileName && (
                <div className="mt-4 inline-flex items-center gap-2 rounded-lg border border-ok/25 bg-ok/10 px-3 py-1 font-mono text-xs text-ok">
                  <span>{fileName}</span>
                </div>
              )}
            </div>

            {/* Quick Pill + Toggle JSON Paste */}
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2">
                {systemState.zkp_certificate && (
                  <button
                    type="button"
                    onClick={handleLoadRecent}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-subtle px-3 py-1.5 text-xs font-medium text-ink transition hover:bg-canvas"
                  >
                    <Sparkles className="h-3.5 w-3.5 text-ok" />
                    <span>{t.loadRecent}</span>
                  </button>
                )}

                <button
                  type="button"
                  onClick={() => setShowJsonInput((v) => !v)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-surface px-3 py-1.5 text-xs font-medium text-muted transition hover:bg-subtle hover:text-ink"
                >
                  <FileCode2 className="h-3.5 w-3.5" />
                  <span>{t.pasteJson}</span>
                </button>
              </div>

              {parsedCertificate.cert && (
                <span className="text-xs font-medium text-ok">{t.jsonValid}</span>
              )}
            </div>

            {/* Hidden-by-default Raw JSON Textarea */}
            {showJsonInput && (
              <div className="space-y-2 border-t border-line pt-4">
                <textarea
                  rows={6}
                  value={rawJson}
                  onChange={(e) => {
                    setRawJson(e.target.value);
                    setFileName(null);
                  }}
                  placeholder={t.pastePlaceholder}
                  className="w-full rounded-xl border border-line bg-subtle p-3 font-mono text-xs text-ink placeholder:text-muted focus:outline-none"
                />
              </div>
            )}

            {(parseError || parsedCertificate.error) && (
              <div className="flex items-start gap-2 rounded-xl border border-err/25 bg-err/10 px-3.5 py-2.5 text-xs text-err">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                <span>{parseError ?? parsedCertificate.error}</span>
              </div>
            )}

            {/* Prominent Verify Button */}
            <button
              type="button"
              disabled={!parsedCertificate.cert || isVerifying}
              onClick={() => {
                if (parsedCertificate.cert) {
                  void onVerifyAudit(parsedCertificate.cert);
                }
              }}
              className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-primary py-3 text-sm font-medium text-primary-fg transition hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-40"
            >
              {isVerifying ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <ShieldCheck className="h-4 w-4" />
              )}
              <span>{isVerifying ? t.verifyingBtn : t.verifyBtn}</span>
            </button>
          </section>

          {/* Audit Verdict Card */}
          {auditResult && (
            <section className="rounded-2xl border border-line bg-surface p-6 space-y-6 shadow-sm">
              {/* Crisp Pass/Fail Verdict Banner */}
              <div
                className={`flex items-start gap-3 rounded-xl border px-4 py-3.5 ${
                  auditResult.valid
                    ? 'border-ok/25 bg-ok/10 text-ok'
                    : 'border-err/25 bg-err/10 text-err'
                }`}
              >
                {auditResult.valid ? (
                  <Check className="mt-0.5 h-5 w-5 shrink-0" />
                ) : (
                  <X className="mt-0.5 h-5 w-5 shrink-0" />
                )}
                <div className="space-y-1">
                  <p className="text-sm font-semibold">
                    {auditResult.valid ? t.verdictPass : t.verdictFail}
                  </p>
                  {auditResult.error_message && (
                    <p className="font-mono text-xs">{auditResult.error_message}</p>
                  )}
                  {auditResult.details && (
                    <p className="text-xs text-ink">{auditResult.details}</p>
                  )}
                </div>
              </div>

              {/* 4 Clean Check Rows */}
              <div className="space-y-2">
                <h2 className="text-sm font-semibold text-ink">{t.checksTitle}</h2>
                <div className="divide-y divide-line">
                  {checkRows.map((row) => (
                    <div key={row.id} className="flex items-start justify-between gap-4 py-3">
                      <div>
                        <div className="text-sm font-medium text-ink">{row.title}</div>
                        <div className="mt-0.5 text-xs text-muted">{row.desc}</div>
                      </div>
                      <span
                        className={`inline-flex shrink-0 items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-medium ${
                          row.passed
                            ? 'border-ok/25 bg-ok/10 text-ok'
                            : 'border-err/25 bg-err/10 text-err'
                        }`}
                      >
                        {row.passed ? (
                          <Check className="h-3.5 w-3.5" />
                        ) : (
                          <X className="h-3.5 w-3.5" />
                        )}
                        <span>{row.passed ? t.verifiedBadge : t.rejectedBadge}</span>
                      </span>
                    </div>
                  ))}
                </div>
              </div>

              {/* 4 Calm Privacy Confirmation Chips */}
              <div className="space-y-2.5 border-t border-line pt-4">
                <span className="block text-xs font-medium text-muted">{t.privacyTitle}</span>
                <div className="flex flex-wrap gap-2">
                  {privacyChips.map((chip) => (
                    <span
                      key={chip.id}
                      className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium ${
                        chip.ok
                          ? 'border-line bg-subtle text-ink'
                          : 'border-err/25 bg-err/10 text-err'
                      }`}
                    >
                      <EyeOff className="h-3.5 w-3.5 text-ok" />
                      <span>{chip.label}</span>
                    </span>
                  ))}
                </div>
              </div>

              {/* Collapsed Cryptographic Digests Drawer */}
              <details className="border-t border-line pt-4 group">
                <summary className="flex cursor-pointer list-none items-center justify-between text-xs font-medium text-muted transition hover:text-ink">
                  <span>{t.digestsDrawer}</span>
                  <ChevronDown className="h-4 w-4 transition-transform group-open:rotate-180" />
                </summary>

                <div className="mt-4 space-y-3">
                  {parsedCertificate.cert && (
                    <div className="flex flex-wrap gap-2 text-xs text-muted">
                      <span className="rounded-md border border-line bg-subtle px-2.5 py-1 font-mono text-ink">
                        v{parsedCertificate.cert.version}
                      </span>
                      <span className="rounded-md border border-line bg-subtle px-2.5 py-1 font-mono">
                        SNARK: {byteLikeLength(parsedCertificate.cert.groth16_proof_bytes)} B
                      </span>
                      <span className="rounded-md border border-line bg-subtle px-2.5 py-1 font-mono">
                        {formatTimestamp(parsedCertificate.cert.generated_at_unix, lang)}
                      </span>
                    </div>
                  )}

                  <div className="flex flex-wrap gap-2">
                    <HashBadge
                      label="SessionId"
                      value={auditResult.session_id}
                      accent="neutral"
                      copyLabel={t.copyLabel}
                      copiedLabel={t.copiedLabel}
                    />
                    <HashBadge
                      label="C_transfer"
                      value={auditResult.c_transfer}
                      accent="ok"
                      copyLabel={t.copyLabel}
                      copiedLabel={t.copiedLabel}
                    />
                    <HashBadge
                      label="K_commit"
                      value={auditResult.k_commit}
                      accent="warn"
                      copyLabel={t.copyLabel}
                      copiedLabel={t.copiedLabel}
                    />
                    <HashBadge
                      label="R_plain"
                      value={auditResult.r_plain}
                      accent="neutral"
                      copyLabel={t.copyLabel}
                      copiedLabel={t.copiedLabel}
                    />
                    <HashBadge
                      label="R_enc"
                      value={auditResult.r_enc}
                      accent="neutral"
                      copyLabel={t.copyLabel}
                      copiedLabel={t.copiedLabel}
                    />
                    {auditResult.sender_pub && (
                      <HashBadge
                        label="Sender"
                        value={auditResult.sender_pub}
                        accent="neutral"
                        copyLabel={t.copyLabel}
                        copiedLabel={t.copiedLabel}
                      />
                    )}
                    {auditResult.receiver_pub && (
                      <HashBadge
                        label="Receiver"
                        value={auditResult.receiver_pub}
                        accent="neutral"
                        copyLabel={t.copyLabel}
                        copiedLabel={t.copiedLabel}
                      />
                    )}
                  </div>
                </div>
              </details>
            </section>
          )}
        </div>
      )}

      {/* FairSwap & Ledger Panel */}
      {activeTab === 'fairswap' && (
        <div className="space-y-6">
          {/* 4-Stage Settlement Progress + 3 Metric Tiles */}
          <section className="rounded-2xl border border-line bg-surface p-6 space-y-5 shadow-sm">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-ink">{t.settlementTitle}</h2>
              {isFaulted && currentStatus && (
                <span className="rounded-full border border-err/25 bg-err/10 px-3 py-0.5 text-xs font-medium text-err">
                  {t.stageLabels[currentStatus]}
                </span>
              )}
            </div>

            {!settlement && !fraud ? (
              <p className="rounded-xl border border-line bg-subtle p-4 text-xs text-muted">
                {t.noSettlementHint}
              </p>
            ) : (
              <>
                {/* 4-Stage Progress Bar */}
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                  {ORDERED_SETTLEMENT_STATES.map((st, idx) => {
                    const orderIdx = currentStatus
                      ? ORDERED_SETTLEMENT_STATES.indexOf(currentStatus)
                      : -1;
                    const isPassed = !isFaulted && orderIdx >= idx;
                    const isCurrent = currentStatus === st;

                    const barClass = isPassed
                      ? 'text-ok bg-current'
                      : isFaulted && idx === 0
                        ? 'text-err bg-current'
                        : 'bg-subtle';

                    return (
                      <div key={st} className="space-y-2">
                        <div className={`h-1.5 w-full rounded-full transition-colors ${barClass}`} />
                        <div className="flex items-center gap-1.5 text-xs">
                          <span
                            className={`font-mono ${isPassed ? 'text-ok' : 'text-muted'}`}
                          >
                            {idx + 1}.
                          </span>
                          <span
                            className={
                              isCurrent ? 'font-semibold text-ink' : isPassed ? 'text-ink' : 'text-muted'
                            }
                          >
                            {t.stageLabels[st]}
                          </span>
                        </div>
                      </div>
                    );
                  })}
                </div>

                {/* 3 Clean Metric Tiles */}
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                  <div className="rounded-xl border border-line bg-subtle p-4">
                    <span className="block text-xs text-muted">{t.metricBlock}</span>
                    <span className="mt-1 block font-mono text-lg font-semibold text-ink">
                      #{settlement?.block_height ?? fraud?.block_height ?? '—'}
                    </span>
                  </div>

                  <div className="rounded-xl border border-line bg-subtle p-4">
                    <span className="block text-xs text-muted">{t.metricEscrow}</span>
                    <span className="mt-1 block font-mono text-lg font-semibold text-ok">
                      {settlement ? String(settlement.escrow_payment) : '—'}
                    </span>
                  </div>

                  <div className="rounded-xl border border-line bg-subtle p-4">
                    <span className="block text-xs text-muted">{t.metricCollateral}</span>
                    <span className="mt-1 block font-mono text-lg font-semibold text-warn">
                      {settlement ? String(settlement.sender_collateral) : '—'}
                    </span>
                  </div>
                </div>
              </>
            )}
          </section>

          {/* Interactive Malicious Sender Test Card */}
          <section className="rounded-2xl border border-line bg-surface p-6 space-y-5 shadow-sm">
            <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
              <div className="space-y-1">
                <h2 className="text-sm font-semibold text-ink">{t.fraudCardTitle}</h2>
                <p className="text-xs text-muted">{t.fraudCardDesc}</p>
              </div>

              <button
                type="button"
                disabled={isSimulatingFraud}
                onClick={() => void onSimulateFraud()}
                className="inline-flex shrink-0 items-center justify-center gap-2 rounded-xl bg-primary px-4 py-2.5 text-xs font-medium text-primary-fg transition hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-40"
              >
                {isSimulatingFraud ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <Gavel className="h-4 w-4" />
                )}
                <span>{isSimulatingFraud ? t.fraudRunningBtn : t.fraudBtn}</span>
              </button>
            </div>

            {fraud && (
              <div className="space-y-3 border-t border-line pt-4">
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                  <div className="rounded-xl border border-line bg-subtle p-4">
                    <span className="block text-xs text-muted">{t.corruptedChunkLabel}</span>
                    <span className="mt-1 block font-mono text-lg font-semibold text-err">
                      #{fraud.corrupted_chunk_idx}
                    </span>
                  </div>

                  <div className="rounded-xl border border-line bg-subtle p-4">
                    <span className="block text-xs text-muted">{t.slashedCollateralLabel}</span>
                    <span className="mt-1 block font-mono text-lg font-semibold text-err">
                      -{String(fraud.slashed_collateral)}
                    </span>
                  </div>

                  <div className="rounded-xl border border-line bg-subtle p-4">
                    <span className="block text-xs text-muted">{t.refundedEscrowLabel}</span>
                    <span className="mt-1 block font-mono text-lg font-semibold text-ok">
                      +{String(fraud.refunded_escrow)}
                    </span>
                  </div>
                </div>

                {fraud.message && <p className="text-xs text-muted">{fraud.message}</p>}
              </div>
            )}
          </section>

          {/* Collapsed-by-default Cryptographic Details Drawer */}
          {(settlement || fraud) && (
            <section className="rounded-2xl border border-line bg-surface p-6 shadow-sm">
              <details className="group">
                <summary className="flex cursor-pointer list-none items-center justify-between text-xs font-medium text-muted transition hover:text-ink">
                  <span>{t.cryptoDrawer}</span>
                  <ChevronDown className="h-4 w-4 transition-transform group-open:rotate-180" />
                </summary>

                <div className="mt-5 space-y-6">
                  {/* Settlement Hashes & Timers */}
                  {settlement && (
                    <div className="space-y-3">
                      <h3 className="text-xs font-semibold text-ink">{t.commitmentsHeading}</h3>
                      <div className="flex flex-wrap gap-2">
                        <HashBadge
                          label="SessionId"
                          value={settlement.session_id}
                          accent="neutral"
                          copyLabel={t.copyLabel}
                          copiedLabel={t.copiedLabel}
                        />
                        <HashBadge
                          label="C_transfer"
                          value={settlement.c_transfer}
                          accent="ok"
                          copyLabel={t.copyLabel}
                          copiedLabel={t.copiedLabel}
                        />
                        <HashBadge
                          label="K_commit"
                          value={settlement.k_commit}
                          accent="warn"
                          copyLabel={t.copyLabel}
                          copiedLabel={t.copiedLabel}
                        />
                        <HashBadge
                          label="R_enc"
                          value={settlement.r_enc}
                          accent="neutral"
                          copyLabel={t.copyLabel}
                          copiedLabel={t.copiedLabel}
                        />
                        <HashBadge
                          label="R_plain"
                          value={settlement.r_plain}
                          accent="neutral"
                          copyLabel={t.copyLabel}
                          copiedLabel={t.copiedLabel}
                        />
                        {settlement.last_block_hash && (
                          <HashBadge
                            label="Block"
                            value={settlement.last_block_hash}
                            accent="neutral"
                            copyLabel={t.copyLabel}
                            copiedLabel={t.copiedLabel}
                          />
                        )}
                      </div>

                      <div className="grid grid-cols-2 gap-3 rounded-xl border border-line bg-subtle p-3 text-xs sm:grid-cols-4">
                        <div>
                          <span className="block text-muted">{t.voucherPool}</span>
                          <span className="font-mono font-medium text-ink">
                            {String(settlement.voucher_pool_remaining)}
                          </span>
                        </div>
                        <div>
                          <span className="block text-muted">{t.receiptDeadline}</span>
                          <span className="font-mono text-ink">
                            {formatTimestamp(settlement.t_receipt_deadline, lang)}
                          </span>
                        </div>
                        <div>
                          <span className="block text-muted">{t.revealDeadline}</span>
                          <span className="font-mono text-ink">
                            {formatTimestamp(settlement.t_reveal_deadline, lang)}
                          </span>
                        </div>
                        <div>
                          <span className="block text-muted">{t.disputeWindow}</span>
                          <span className="font-mono text-ink">
                            {settlement.t_dispute_window_secs}s
                          </span>
                        </div>
                      </div>
                    </div>
                  )}

                  {/* Notary Quorum List */}
                  {settlement?.notary_quorum && settlement.notary_quorum.length > 0 && (
                    <div className="space-y-3 border-t border-line pt-4">
                      <div className="flex items-center justify-between gap-2">
                        <h3 className="text-xs font-semibold text-ink">{t.notaryHeading}</h3>
                        {settlement.quorum_threshold && (
                          <span className="rounded-md border border-ok/25 bg-ok/10 px-2 py-0.5 font-mono text-xs text-ok">
                            {settlement.quorum_threshold}
                          </span>
                        )}
                      </div>
                      <div className="divide-y divide-line rounded-xl border border-line bg-subtle px-4">
                        {settlement.notary_quorum.map((notary) => (
                          <div key={notary.notary_id} className="space-y-2 py-3 text-xs">
                            <div className="flex items-center justify-between">
                              <span className="font-mono font-medium text-ink">
                                {notary.notary_id}
                              </span>
                              <span
                                className={`inline-flex items-center gap-1 ${
                                  notary.verified ? 'text-ok' : 'text-err'
                                }`}
                              >
                                {notary.verified ? (
                                  <Check className="h-3.5 w-3.5" />
                                ) : (
                                  <X className="h-3.5 w-3.5" />
                                )}
                                <span>Ed25519</span>
                              </span>
                            </div>
                            <div className="flex flex-wrap gap-1.5">
                              <HashBadge
                                label="Pub"
                                value={notary.ed25519_pub}
                                accent="neutral"
                                copyLabel={t.copyLabel}
                                copiedLabel={t.copiedLabel}
                              />
                              <HashBadge
                                label="Sig"
                                value={notary.signature}
                                accent="neutral"
                                copyLabel={t.copyLabel}
                                copiedLabel={t.copiedLabel}
                              />
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Dual Merkle Proof Sibling Paths */}
                  {fraud && (
                    <div className="space-y-3 border-t border-line pt-4">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <h3 className="text-xs font-semibold text-ink">{t.merkleHeading}</h3>
                        {fraud.tx_hash && (
                          <HashBadge
                            label="Tx"
                            value={fraud.tx_hash}
                            accent="err"
                            copyLabel={t.copyLabel}
                            copiedLabel={t.copiedLabel}
                          />
                        )}
                      </div>

                      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                        <MerkleBranchBlock
                          title={t.merkleEncTitle}
                          rootLabel="R_enc"
                          rootHash={fraud.r_enc}
                          proof={fraud.merkle_proof_enc}
                          accent="err"
                          leafLabel={t.leafLabel}
                          levelLabel={t.levelLabel}
                          singleLeaf={t.singleLeaf}
                          copyLabel={t.copyLabel}
                          copiedLabel={t.copiedLabel}
                        />
                        <MerkleBranchBlock
                          title={t.merklePlainTitle}
                          rootLabel="R_plain"
                          rootHash={fraud.r_plain}
                          proof={fraud.merkle_proof_plain}
                          accent="ok"
                          leafLabel={t.leafLabel}
                          levelLabel={t.levelLabel}
                          singleLeaf={t.singleLeaf}
                          copyLabel={t.copyLabel}
                          copiedLabel={t.copiedLabel}
                        />
                      </div>
                    </div>
                  )}
                </div>
              </details>
            </section>
          )}
        </div>
      )}
    </div>
  );
};
