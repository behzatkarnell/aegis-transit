import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  EyeOff,
  FileCode2,
  FileUp,
  KeyRound,
  Loader2,
  Lock,
  ShieldCheck,
  Sparkles,
  XCircle,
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
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h2 className="text-xl font-bold tracking-tight text-white">{t.auditor.title}</h2>
        <p className="mt-1 text-sm text-slate-400">{t.auditor.subtitle}</p>
      </div>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        {/* Left: .zkp Upload & JSON Inspector */}
        <div className="cyber-card space-y-4 p-5 xl:col-span-5">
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
            className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed px-5 py-7 text-center transition ${
              isDragging
                ? 'border-emerald-400 bg-emerald-950/25'
                : 'border-slate-700/80 bg-slate-950/60 hover:border-cyan-500/60 hover:bg-slate-900/70'
            }`}
          >
            <div className="mb-2.5 flex h-11 w-11 items-center justify-center rounded-full border border-emerald-500/30 bg-emerald-500/10 text-emerald-400">
              <FileUp className="h-5 w-5" />
            </div>
            <p className="text-sm font-semibold text-slate-200">{t.auditor.dropZkpTitle}</p>
            <p className="mt-1 text-xs text-slate-400">{t.auditor.dropZkpHint}</p>
            {fileName && (
              <span className="mt-2.5 rounded-md border border-cyan-500/30 bg-cyan-950/40 px-2.5 py-0.5 font-mono text-xs text-cyan-300">
                {fileName}
              </span>
            )}
          </div>

          {recentCertificate && (
            <button
              type="button"
              onClick={handleLoadRecent}
              className="inline-flex w-full items-center justify-center gap-2 rounded-xl border border-cyan-500/40 bg-cyan-950/30 px-4 py-2.5 text-xs font-bold text-cyan-200 transition hover:bg-cyan-900/40"
            >
              <Sparkles className="h-4 w-4 text-cyan-400" />
              <span>{t.auditor.loadRecentBtn}</span>
            </button>
          )}

          <div>
            <div className="mb-1.5 flex items-center justify-between">
              <label className="flex items-center gap-1.5 text-xs font-semibold text-slate-300">
                <FileCode2 className="h-3.5 w-3.5 text-cyan-400" />
                <span>{t.auditor.pasteJsonLabel}</span>
              </label>
              {rawJson.trim() && (
                <span
                  className={`font-mono text-[11px] ${
                    parsedCertificate.cert ? 'text-emerald-400' : 'text-rose-400'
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
              className="w-full rounded-xl border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-cyan-400 focus:outline-none"
            />
          </div>

          {(parseError || parsedCertificate.error) && (
            <div className="flex items-start gap-2 rounded-lg border border-rose-500/40 bg-rose-950/30 px-3 py-2 text-xs text-rose-300">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{parseError ?? parsedCertificate.error}</span>
            </div>
          )}

          <button
            type="button"
            disabled={!parsedCertificate.cert || isVerifying}
            onClick={() => void handleVerify()}
            className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-emerald-500 to-cyan-500 px-5 py-3 text-sm font-bold text-slate-950 shadow-lg shadow-emerald-500/20 transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-45"
          >
            {isVerifying ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldCheck className="h-4 w-4" />}
            <span>{isVerifying ? t.auditor.verifying : t.auditor.verifyBtn}</span>
          </button>
        </div>

        {/* Right: Verification Checks + Zero-Knowledge Privacy Audit */}
        <div className="space-y-5 xl:col-span-7">
          {/* Verification Results */}
          <div className="cyber-card space-y-4 p-5">
            <div className="flex items-center gap-2 text-base font-bold text-white border-b border-slate-800 pb-3">
              <KeyRound className="h-4 w-4 text-emerald-400" />
              <span>{t.auditor.resultsTitle}</span>
            </div>

            {!auditResult ? (
              <div className="rounded-xl border border-dashed border-slate-800 bg-slate-950/50 px-4 py-8 text-center text-xs text-slate-400">
                {t.auditor.noVerificationYet}
              </div>
            ) : (
              <div className="space-y-4">
                <div
                  className={`flex items-center gap-3 rounded-xl border px-4 py-3 ${
                    auditResult.valid
                      ? 'border-emerald-500/50 bg-emerald-950/30 text-emerald-200'
                      : 'border-rose-500/50 bg-rose-950/30 text-rose-200'
                  }`}
                >
                  {auditResult.valid ? (
                    <CheckCircle2 className="h-6 w-6 shrink-0 text-emerald-400" />
                  ) : (
                    <XCircle className="h-6 w-6 shrink-0 text-rose-400" />
                  )}
                  <div>
                    <div className="font-mono text-xs font-bold tracking-wide">
                      {auditResult.valid ? t.auditor.overallValid : t.auditor.overallInvalid}
                    </div>
                    {auditResult.error_message && (
                      <div className="mt-1 text-xs text-rose-300">{auditResult.error_message}</div>
                    )}
                    {auditResult.details && (
                      <div className="mt-1 text-xs text-slate-300">{auditResult.details}</div>
                    )}
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  {checkItems.map((item) => (
                    <div
                      key={item.id}
                      className={`rounded-xl border p-3.5 ${
                        item.passed
                          ? 'border-emerald-500/35 bg-emerald-950/15'
                          : 'border-rose-500/45 bg-rose-950/20'
                      }`}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <span className="text-xs font-bold text-white">{item.title}</span>
                        {item.passed ? (
                          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
                        ) : (
                          <XCircle className="h-4 w-4 shrink-0 text-rose-400" />
                        )}
                      </div>
                      <p className="mt-1.5 text-[11px] leading-relaxed text-slate-400">{item.desc}</p>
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
                    accent="cyan"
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

          {/* Zero-Knowledge Privacy Audit Panel */}
          <div className="cyber-card border-cyan-500/30 space-y-4 p-5">
            <div className="flex items-center gap-2 text-base font-bold text-cyan-200">
              <EyeOff className="h-5 w-5 text-cyan-400" />
              <span>{t.auditor.privacyPanelTitle}</span>
            </div>
            <p className="text-xs leading-relaxed text-slate-300">{t.auditor.privacyPanelDesc}</p>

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
                  className="flex items-center justify-between gap-2 rounded-xl border border-slate-800 bg-slate-950/80 px-3.5 py-2.5"
                >
                  <div className="flex items-center gap-2 text-xs font-medium text-slate-200">
                    <Lock className="h-3.5 w-3.5 text-emerald-400" />
                    <span>{row.label}</span>
                  </div>
                  <span
                    className={`rounded px-2 py-0.5 font-mono text-[10px] font-bold ${
                      row.hidden
                        ? 'border border-emerald-500/35 bg-emerald-950/40 text-emerald-300'
                        : 'border border-rose-500/35 bg-rose-950/40 text-rose-300'
                    }`}
                  >
                    {t.auditor.hiddenBadge}
                  </span>
                </div>
              ))}
            </div>

            {parsedCertificate.cert && (
              <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-4 space-y-2.5">
                <div className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                  {t.auditor.certFieldsTitle}
                </div>
                <div className="flex flex-wrap gap-2 font-mono text-xs text-slate-300">
                  <span className="rounded border border-slate-800 bg-slate-900 px-2.5 py-1">
                    v{parsedCertificate.cert.version}
                  </span>
                  <span className="rounded border border-slate-800 bg-slate-900 px-2.5 py-1">
                    Groth16 Proof: {byteLikeLength(parsedCertificate.cert.groth16_proof_bytes)} B
                  </span>
                  <span className="rounded border border-slate-800 bg-slate-900 px-2.5 py-1">
                    VK: {byteLikeLength(parsedCertificate.cert.groth16_vk_bytes)} B
                  </span>
                  <span className="rounded border border-slate-800 bg-slate-900 px-2.5 py-1">
                    Public Inputs: {byteLikeLength(parsedCertificate.cert.public_inputs_bytes)} B
                  </span>
                  <span className="rounded border border-slate-800 bg-slate-900 px-2.5 py-1">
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
