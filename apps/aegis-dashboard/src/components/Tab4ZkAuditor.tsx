import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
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
import {
  byteLikeLength,
  byteLikeToHex,
  formatTimestamp,
  readFileAsText,
} from '../utils/cryptoFormat';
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
  const [showJsonInput, setShowJsonInput] = useState<boolean>(false);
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

  const parsedCertificate = useMemo<{
    cert: ZkDeliveryProof | null;
    error: string | null;
  }>(() => {
    if (!rawJson.trim()) return { cert: null, error: null };
    try {
      const parsed: unknown = JSON.parse(rawJson);
      if (!isLikelyZkCertificate(parsed)) {
        return {
          cert: null,
          error:
            'Missing required ZkDeliveryProof fields (session_id, c_transfer, k_commit, r_plain, r_enc, groth16_proof_bytes).',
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
    <div className="mx-auto max-w-3xl space-y-8">
      {/* Header */}
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-zinc-100">{t.auditor.title}</h1>
        <p className="mt-1 text-sm text-zinc-400">{t.auditor.subtitle}</p>
      </div>

      {/* Certificate Input Card */}
      <section className="rounded-xl border border-white/[0.08] bg-[#111113] p-6 space-y-5">
        <input
          ref={fileInputRef}
          type="file"
          accept=".zkp,.json,application/json"
          className="hidden"
          onChange={(e) => void handleFilePicked(e.target.files?.[0] ?? null)}
        />

        {/* Dropzone */}
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setIsDragging(true);
          }}
          onDragLeave={() => setIsDragging(false)}
          onDrop={(e) => void handleDrop(e)}
          onClick={() => fileInputRef.current?.click()}
          className={`cursor-pointer rounded-xl border border-dashed p-8 text-center transition ${
            isDragging
              ? 'border-emerald-400/60 bg-emerald-500/[0.04]'
              : 'border-white/15 bg-[#111113] hover:border-white/25'
          }`}
        >
          <div className="mx-auto mb-3 flex h-10 w-10 items-center justify-center rounded-full border border-white/[0.08] bg-[#18181B] text-zinc-300">
            <FileUp className="h-4 w-4" />
          </div>
          <p className="text-sm font-medium text-zinc-100">{t.auditor.dropZkpTitle}</p>
          <p className="mt-1 text-xs text-zinc-400">{t.auditor.dropZkpHint}</p>

          {fileName && (
            <div className="mt-4 inline-flex items-center gap-2 rounded-md border border-emerald-500/25 bg-emerald-500/[0.08] px-3 py-1 font-mono text-xs text-emerald-400">
              <span>{fileName}</span>
            </div>
          )}
        </div>

        {/* Helper Actions: Load Recent + Toggle Raw JSON */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            {recentCertificate && (
              <button
                type="button"
                onClick={handleLoadRecent}
                className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.08] bg-[#18181B] px-3 py-1.5 text-xs font-medium text-zinc-200 transition hover:bg-white/[0.06]"
              >
                <Sparkles className="h-3.5 w-3.5 text-emerald-400" />
                <span>{t.auditor.loadRecentBtn}</span>
              </button>
            )}

            <button
              type="button"
              onClick={() => setShowJsonInput((v) => !v)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.08] bg-transparent px-3 py-1.5 text-xs font-medium text-zinc-400 transition hover:bg-white/[0.04] hover:text-zinc-200"
            >
              <FileCode2 className="h-3.5 w-3.5" />
              <span>{t.auditor.togglePasteJson}</span>
            </button>
          </div>

          {parsedCertificate.cert && (
            <span className="text-xs text-emerald-400">{t.auditor.jsonValid}</span>
          )}
        </div>

        {/* Collapsible Raw JSON Input */}
        {showJsonInput && (
          <div className="space-y-2 border-t border-white/[0.06] pt-4">
            <div className="flex items-center justify-between">
              <label className="text-xs font-medium text-zinc-400">
                {t.auditor.pasteJsonLabel}
              </label>
              {rawJson.trim() && (
                <span
                  className={`text-xs ${
                    parsedCertificate.cert ? 'text-emerald-400' : 'text-rose-400'
                  }`}
                >
                  {parsedCertificate.cert ? t.auditor.jsonValid : t.auditor.jsonInvalid}
                </span>
              )}
            </div>
            <textarea
              rows={7}
              value={rawJson}
              onChange={(e) => {
                setRawJson(e.target.value);
                setFileName(null);
              }}
              placeholder='{"version":1,"session_id":[...],"c_transfer":[...],"k_commit":[...],...}'
              className="w-full rounded-lg border border-white/[0.08] bg-[#18181B] p-3 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-white/25 focus:outline-none"
            />
          </div>
        )}

        {(parseError || parsedCertificate.error) && (
          <div className="flex items-start gap-2 rounded-lg border border-rose-500/25 bg-rose-500/[0.06] px-3.5 py-2.5 text-xs text-rose-400">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            <span>{parseError ?? parsedCertificate.error}</span>
          </div>
        )}

        {parsedCertificate.cert && (
          <div className="flex flex-wrap items-center gap-2 text-xs text-zinc-400">
            <span className="rounded-md bg-[#18181B] px-2 py-1 font-mono text-zinc-300">
              v{parsedCertificate.cert.version}
            </span>
            <span className="rounded-md bg-[#18181B] px-2 py-1 font-mono">
              SNARK: {byteLikeLength(parsedCertificate.cert.groth16_proof_bytes)} B
            </span>
            <span className="rounded-md bg-[#18181B] px-2 py-1 font-mono">
              {formatTimestamp(parsedCertificate.cert.generated_at_unix, lang)}
            </span>
            <HashBadge
              label="C_transfer"
              value={byteLikeToHex(parsedCertificate.cert.c_transfer)}
              accent="emerald"
              copyLabel={t.copyHash}
              copiedLabel={t.copied}
            />
          </div>
        )}

        <button
          type="button"
          disabled={!parsedCertificate.cert || isVerifying}
          onClick={() => void handleVerify()}
          className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-[#FAFAFA] px-4 py-2.5 text-sm font-medium text-[#09090B] transition hover:bg-white/90 disabled:cursor-not-allowed disabled:opacity-40"
        >
          {isVerifying ? (
            <Loader2 className="h-4 w-4 animate-spin" />
          ) : (
            <ShieldCheck className="h-4 w-4" />
          )}
          <span>{isVerifying ? t.auditor.verifying : t.auditor.verifyBtn}</span>
        </button>
      </section>

      {/* Verification Results */}
      {auditResult && (
        <section className="rounded-xl border border-white/[0.08] bg-[#111113] p-6 space-y-6">
          {/* Result Banner */}
          <div
            className={`flex items-start gap-3 rounded-lg border px-4 py-3.5 ${
              auditResult.valid
                ? 'border-emerald-500/25 bg-emerald-500/[0.08] text-emerald-400'
                : 'border-rose-500/30 bg-rose-500/[0.08] text-rose-400'
            }`}
          >
            {auditResult.valid ? (
              <Check className="mt-0.5 h-5 w-5 shrink-0" />
            ) : (
              <X className="mt-0.5 h-5 w-5 shrink-0" />
            )}
            <div className="space-y-1">
              <div className="text-sm font-semibold">
                {auditResult.valid ? t.auditor.overallValid : t.auditor.overallInvalid}
              </div>
              {auditResult.error_message && (
                <p className="font-mono text-xs text-rose-300">{auditResult.error_message}</p>
              )}
              {auditResult.details && (
                <p className="text-xs text-zinc-300">{auditResult.details}</p>
              )}
            </div>
          </div>

          {/* 4 Cryptographic Check Rows */}
          <div>
            <h2 className="mb-2 text-sm font-semibold text-zinc-100">{t.auditor.resultsTitle}</h2>
            <div className="divide-y divide-white/[0.06]">
              {checkItems.map((item) => (
                <div key={item.id} className="flex items-start justify-between gap-4 py-3">
                  <div>
                    <div className="text-sm font-medium text-zinc-100">{item.title}</div>
                    <div className="mt-0.5 text-xs text-zinc-400">{item.desc}</div>
                  </div>
                  <span
                    className={`inline-flex shrink-0 items-center gap-1 rounded-full px-2.5 py-0.5 text-xs font-medium ${
                      item.passed
                        ? 'bg-emerald-500/10 text-emerald-400'
                        : 'bg-rose-500/10 text-rose-400'
                    }`}
                  >
                    {item.passed ? <Check className="h-3.5 w-3.5" /> : <X className="h-3.5 w-3.5" />}
                    <span>{item.passed ? t.common.verified : t.common.rejected}</span>
                  </span>
                </div>
              ))}
            </div>
          </div>

          {/* Verified Public Commitments */}
          <div className="flex flex-wrap gap-2 border-t border-white/[0.06] pt-4">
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
        </section>
      )}

      {/* Privacy Guarantee Card (4 Clean Rows) */}
      <section className="rounded-xl border border-white/[0.08] bg-[#111113] p-6 space-y-4">
        <div>
          <h2 className="text-sm font-semibold text-zinc-100">{t.auditor.privacyPanelTitle}</h2>
          <p className="mt-0.5 text-xs text-zinc-400">{t.auditor.privacyPanelDesc}</p>
        </div>

        <div className="divide-y divide-white/[0.06]">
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
            <div key={row.label} className="flex items-center justify-between gap-4 py-3 text-xs">
              <span className="text-sm text-zinc-200">{row.label}</span>
              <span
                className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-medium ${
                  row.hidden
                    ? 'bg-emerald-500/10 text-emerald-400'
                    : 'bg-rose-500/10 text-rose-400'
                }`}
              >
                <Lock className="h-3 w-3" />
                <span>{t.auditor.hiddenBadge}</span>
              </span>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
};
