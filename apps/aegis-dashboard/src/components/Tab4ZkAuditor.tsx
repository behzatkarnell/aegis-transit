import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  EyeOff,
  FileCode2,
  FileUp,
  Loader2,
  Lock,
  ShieldCheck,
  Sparkles,
  X,
} from 'lucide-react';
import type { Translations } from '../i18n/translations';
import type { AuditVerifyResult, Language, ZkDeliveryProof } from '../types/aegis';
import { byteLikeLength, byteLikeToHex, formatTimestamp, readFileAsText } from '../utils/cryptoFormat';
import { HashBadge } from './HashBadge';

interface Tab4Props {
  t: Translations;
  lang: Language;
  recentCertificate: ZkDeliveryProof | null;
  preloadedCertificate: ZkDeliveryProof | null;
  auditResult: AuditVerifyResult | null;
  isVerifying: boolean;
  onVerifyAudit: (cert: ZkDeliveryProof) => Promise<void>;
}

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

export const Tab4ZkAuditor: React.FC<Tab4Props> = ({
  t,
  lang,
  recentCertificate,
  preloadedCertificate,
  auditResult,
  isVerifying,
  onVerifyAudit,
}) => {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [rawJson, setRawJson] = useState<string>('');
  const [isDragging, setIsDragging] = useState(false);
  const [fileName, setFileName] = useState<string | null>(null);
  const [parseError, setParseError] = useState<string | null>(null);

  useEffect(() => {
    if (preloadedCertificate) {
      setRawJson(JSON.stringify(preloadedCertificate, null, 2));
      setFileName('session-certificate.zkp');
      setParseError(null);
    }
  }, [preloadedCertificate]);

  const parsedCertificate = useMemo<{ cert: ZkDeliveryProof | null; error: string | null }>(() => {
    if (!rawJson.trim()) return { cert: null, error: null };
    try {
      const parsed: unknown = JSON.parse(rawJson);
      if (!isLikelyZkCertificate(parsed)) {
        return {
          cert: null,
          error: 'Missing required ZkDeliveryProof fields (session_id, c_transfer, k_commit, r_plain, r_enc, groth16_proof_bytes).',
        };
      }
      return { cert: parsed, error: null };
    } catch (err) {
      return {
        cert: null,
        error: err instanceof Error ? err.message : t.auditor.jsonInvalid,
      };
    }
  }, [rawJson, t.auditor.jsonInvalid]);

  const handleFilePicked = async (file: File | null) => {
    if (!file) return;
    setParseError(null);
    try {
      const text = await readFileAsText(file);
      setRawJson(text);
      setFileName(file.name);
    } catch (err) {
      setParseError(err instanceof Error ? err.message : 'Failed to read .zkp file');
    }
  };

  const handleDrop = async (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer.files?.[0] ?? null;
    await handleFilePicked(file);
  };

  const handleLoadRecent = () => {
    if (!recentCertificate) return;
    setRawJson(JSON.stringify(recentCertificate, null, 2));
    setFileName('recent-session.zkp');
    setParseError(null);
  };

  const handleVerify = async () => {
    if (!parsedCertificate.cert) return;
    await onVerifyAudit(parsedCertificate.cert);
  };

  const checkItems = auditResult
    ? [
        {
          id: 'groth16',
          title: t.auditor.checkGroth16,
          desc: t.auditor.checkGroth16Desc,
          passed: auditResult.groth16_snark_valid,
        },
        {
          id: 'prereceipt',
          title: t.auditor.checkPreReceipt,
          desc: t.auditor.checkPreReceiptDesc,
          passed: auditResult.pre_receipt_sig_valid,
        },
        {
          id: 'ledger',
          title: t.auditor.checkLedgerAnchor,
          desc: t.auditor.checkLedgerAnchorDesc,
          passed: auditResult.c_transfer_ledger_match,
        },
        {
          id: 'kcommit',
          title: t.auditor.checkKeyCommit,
          desc: t.auditor.checkKeyCommitDesc,
          passed: auditResult.k_commit_binding_valid,
        },
      ]
    : [];

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="border-b border-[#26262B] pb-4">
        <div className="instrument-label text-[#FF4F17]">04 // GROTH16 BN254 ZERO-KNOWLEDGE AUDITOR</div>
        <h2 className="mt-1 font-display text-2xl font-bold tracking-tight text-[#F4F3EE]">
          {t.auditor.title}
        </h2>
        <p className="mt-1 text-xs text-[#9E9C95]">{t.auditor.subtitle}</p>
      </div>

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        {/* Left: .zkp Upload & JSON Inspector */}
        <div className="instrument-panel space-y-4 p-4 xl:col-span-5">
          <input
            ref={fileInputRef}
            type="file"
            accept=".zkp,.json,application/json"
            className="hidden"
            onChange={(e) => void handleFilePicked(e.target.files?.[0] ?? null)}
          />

          <div
            onDragOver={(e) => {
              e.preventDefault();
              setIsDragging(true);
            }}
            onDragLeave={() => setIsDragging(false)}
            onDrop={(e) => void handleDrop(e)}
            onClick={() => fileInputRef.current?.click()}
            className={`flex cursor-pointer flex-col items-center justify-center border border-dashed px-5 py-7 text-center transition ${
              isDragging
                ? 'border-[#4ADE80] bg-[#0D1410]'
                : 'border-[#34343C] bg-[#0B0B0C] hover:border-[#9E9C95]'
            }`}
          >
            <FileUp className="mb-2 h-5 w-5 text-[#FF4F17]" />
            <p className="font-display text-sm font-semibold text-[#F4F3EE]">{t.auditor.dropZkpTitle}</p>
            <p className="mt-1 text-[11px] text-[#9E9C95]">{t.auditor.dropZkpHint}</p>
            {fileName && (
              <span className="mt-2.5 border border-[#4ADE80]/35 bg-[#0D1410] px-2.5 py-0.5 font-mono text-[11px] text-[#4ADE80]">
                {fileName}
              </span>
            )}
          </div>

          {recentCertificate && (
            <button
              type="button"
              onClick={handleLoadRecent}
              className="inline-flex w-full items-center justify-center gap-2 border border-[#34343C] bg-[#17171A] px-4 py-2.5 font-mono text-xs font-semibold text-[#F4F3EE] transition hover:border-[#FF4F17] hover:text-[#FF4F17]"
            >
              <Sparkles className="h-3.5 w-3.5 text-[#FF4F17]" />
              <span>{t.auditor.loadRecentBtn}</span>
            </button>
          )}

          <div>
            <div className="mb-1.5 flex items-center justify-between">
              <label className="flex items-center gap-1.5 font-mono text-[11px] font-semibold text-[#9E9C95]">
                <FileCode2 className="h-3.5 w-3.5 text-[#FF4F17]" />
                <span>{t.auditor.pasteJsonLabel}</span>
              </label>
              {rawJson.trim() && (
                <span
                  className={`font-mono text-[10px] ${
                    parsedCertificate.cert ? 'text-[#4ADE80]' : 'text-[#EF4444]'
                  }`}
                >
                  {parsedCertificate.cert ? t.auditor.jsonValid : t.auditor.jsonInvalid}
                </span>
              )}
            </div>
            <textarea
              rows={9}
              value={rawJson}
              onChange={(e) => setRawJson(e.target.value)}
              placeholder='{"version":1,"session_id":[...],"c_transfer":[...],"k_commit":[...],...}'
              className="w-full border border-[#26262B] bg-[#0B0B0C] p-3 font-mono text-xs text-[#F4F3EE] placeholder:text-[#62615B] focus:border-[#FF4F17] focus:outline-none"
            />
          </div>

          {(parseError || parsedCertificate.error) && (
            <div className="flex items-start gap-2 border border-[#EF4444]/40 bg-[#180C0D] px-3 py-2 font-mono text-xs text-[#EF4444]">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{parseError ?? parsedCertificate.error}</span>
            </div>
          )}

          <button
            type="button"
            disabled={!parsedCertificate.cert || isVerifying}
            onClick={() => void handleVerify()}
            className="inline-flex w-full items-center justify-center gap-2 bg-[#4ADE80] px-5 py-3 font-mono text-xs font-bold uppercase tracking-wider text-[#0B0B0C] transition hover:bg-[#6EE79A] disabled:cursor-not-allowed disabled:opacity-40"
          >
            {isVerifying ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldCheck className="h-4 w-4" />}
            <span>{isVerifying ? t.auditor.verifying : t.auditor.verifyBtn}</span>
          </button>
        </div>

        {/* Right: Verification Checks + Zero-Knowledge Redaction Matrix */}
        <div className="space-y-5 xl:col-span-7">
          <div className="instrument-panel space-y-4 p-4">
            <div className="border-b border-[#26262B] pb-3 instrument-label text-[#F4F3EE]">
              {t.auditor.resultsTitle}
            </div>

            {!auditResult ? (
              <div className="border border-dashed border-[#26262B] bg-[#0B0B0C] px-4 py-8 text-center font-mono text-xs text-[#62615B]">
                {t.auditor.noVerificationYet}
              </div>
            ) : (
              <div className="space-y-4">
                <div
                  className={`flex items-center gap-3 border px-4 py-3 ${
                    auditResult.valid
                      ? 'border-[#4ADE80]/50 bg-[#0D1410] text-[#4ADE80]'
                      : 'border-[#EF4444]/50 bg-[#180C0D] text-[#EF4444]'
                  }`}
                >
                  {auditResult.valid ? (
                    <Check className="h-5 w-5 shrink-0" />
                  ) : (
                    <X className="h-5 w-5 shrink-0" />
                  )}
                  <div>
                    <div className="font-mono text-xs font-bold tracking-wide">
                      {auditResult.valid ? t.auditor.overallValid : t.auditor.overallInvalid}
                    </div>
                    {auditResult.error_message && (
                      <div className="mt-1 font-mono text-xs text-[#EF4444]">{auditResult.error_message}</div>
                    )}
                    {auditResult.details && (
                      <div className="mt-1 text-xs text-[#F4F3EE]/90">{auditResult.details}</div>
                    )}
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  {checkItems.map((item) => (
                    <div
                      key={item.id}
                      className={`border p-3.5 ${
                        item.passed
                          ? 'border-[#4ADE80]/35 bg-[#0B120D]'
                          : 'border-[#EF4444]/45 bg-[#140B0C]'
                      }`}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <span className="font-display text-xs font-bold text-[#F4F3EE]">{item.title}</span>
                        {item.passed ? (
                          <Check className="h-4 w-4 shrink-0 text-[#4ADE80]" />
                        ) : (
                          <X className="h-4 w-4 shrink-0 text-[#EF4444]" />
                        )}
                      </div>
                      <p className="mt-1.5 text-[11px] leading-relaxed text-[#9E9C95]">{item.desc}</p>
                    </div>
                  ))}
                </div>

                <div className="flex flex-wrap gap-2 pt-1">
                  <HashBadge
                    label="SessionId"
                    value={auditResult.session_id}
                    accent="slate"
                    copyLabel={t.copyHash}
                    copiedLabel={t.copied}
                  />
                  <HashBadge
                    label="C_transfer"
                    value={auditResult.c_transfer}
                    accent="emerald"
                    copyLabel={t.copyHash}
                    copiedLabel={t.copied}
                  />
                  <HashBadge
                    label="K_commit"
                    value={auditResult.k_commit}
                    accent="amber"
                    copyLabel={t.copyHash}
                    copiedLabel={t.copied}
                  />
                  <HashBadge
                    label="R_plain"
                    value={auditResult.r_plain}
                    accent="slate"
                    copyLabel={t.copyHash}
                    copiedLabel={t.copied}
                  />
                  <HashBadge
                    label="R_enc"
                    value={auditResult.r_enc}
                    accent="slate"
                    copyLabel={t.copyHash}
                    copiedLabel={t.copied}
                  />
                </div>
              </div>
            )}
          </div>

          {/* Zero-Knowledge Redaction Matrix */}
          <div className="instrument-panel space-y-4 p-4">
            <div className="flex items-center gap-2 font-mono text-xs font-bold uppercase tracking-wider text-[#F4F3EE]">
              <EyeOff className="h-4 w-4 text-[#FF4F17]" />
              <span>{t.auditor.privacyPanelTitle}</span>
            </div>
            <p className="text-xs leading-relaxed text-[#9E9C95]">{t.auditor.privacyPanelDesc}</p>

            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              {[
                {
                  label: t.auditor.hiddenItems.fileContent,
                  hidden: auditResult ? auditResult.privacy_guarantees.file_content_hidden : true,
                },
                {
                  label: t.auditor.hiddenItems.filename,
                  hidden: auditResult ? auditResult.privacy_guarantees.filename_hidden : true,
                },
                {
                  label: t.auditor.hiddenItems.kFile,
                  hidden: auditResult ? auditResult.privacy_guarantees.k_file_hidden : true,
                },
                {
                  label: t.auditor.hiddenItems.salt256,
                  hidden: auditResult ? auditResult.privacy_guarantees.salt_256_hidden : true,
                },
              ].map((row) => (
                <div
                  key={row.label}
                  className="flex items-center justify-between gap-2 border border-[#26262B] bg-[#0B0B0C] px-3 py-2.5"
                >
                  <div className="flex items-center gap-2 text-xs font-medium text-[#F4F3EE]">
                    <Lock className="h-3.5 w-3.5 text-[#4ADE80]" />
                    <span>{row.label}</span>
                  </div>
                  <span
                    className={`border px-2 py-0.5 font-mono text-[10px] font-bold ${
                      row.hidden
                        ? 'border-[#4ADE80]/35 bg-[#0D1410] text-[#4ADE80]'
                        : 'border-[#EF4444]/40 bg-[#180C0D] text-[#EF4444]'
                    }`}
                  >
                    {t.auditor.hiddenBadge}
                  </span>
                </div>
              ))}
            </div>

            {parsedCertificate.cert && (
              <div className="instrument-subpanel space-y-2.5 p-3.5">
                <div className="instrument-label">{t.auditor.certFieldsTitle}</div>
                <div className="flex flex-wrap gap-2 font-mono text-[11px] text-[#9E9C95]">
                  <span className="border border-[#26262B] bg-[#111113] px-2 py-1 text-[#F4F3EE]">
                    v{parsedCertificate.cert.version}
                  </span>
                  <span className="border border-[#26262B] bg-[#111113] px-2 py-1">
                    Groth16 Proof: {byteLikeLength(parsedCertificate.cert.groth16_proof_bytes)} B
                  </span>
                  <span className="border border-[#26262B] bg-[#111113] px-2 py-1">
                    VK: {byteLikeLength(parsedCertificate.cert.groth16_vk_bytes)} B
                  </span>
                  <span className="border border-[#26262B] bg-[#111113] px-2 py-1">
                    Public Inputs: {byteLikeLength(parsedCertificate.cert.public_inputs_bytes)} B
                  </span>
                  <span className="border border-[#26262B] bg-[#111113] px-2 py-1">
                    {formatTimestamp(parsedCertificate.cert.generated_at_unix, lang)}
                  </span>
                </div>
                <div className="flex flex-wrap gap-2">
                  <HashBadge
                    label="SessionId"
                    value={byteLikeToHex(parsedCertificate.cert.session_id)}
                    accent="slate"
                    copyLabel={t.copyHash}
                    copiedLabel={t.copied}
                  />
                  <HashBadge
                    label="C_transfer"
                    value={byteLikeToHex(parsedCertificate.cert.c_transfer)}
                    accent="emerald"
                    copyLabel={t.copyHash}
                    copiedLabel={t.copied}
                  />
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
