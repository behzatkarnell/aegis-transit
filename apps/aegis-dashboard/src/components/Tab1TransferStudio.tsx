import React, { useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  ChevronDown,
  Download,
  FileCode2,
  FileSearch,
  Loader2,
  Lock,
  Play,
  Upload,
  X,
} from 'lucide-react';
import type { Translations } from '../i18n/translations';
import type {
  AegisSystemState,
  RoutingMode,
  StartTransferRequest,
  ZkDeliveryProof,
} from '../types/aegis';
import {
  byteLikeToHex,
  CHUNK_SIZE_BYTES,
  formatBytes,
  readFileAsBase64,
} from '../utils/cryptoFormat';
import { HashBadge } from './HashBadge';
import { TooltipInfo } from './TooltipInfo';

interface Tab1Props {
  t: Translations;
  systemState: AegisSystemState;
  isSubmitting: boolean;
  onStartTransfer: (req: StartTransferRequest) => Promise<void>;
  onOpenZkpInAuditor: (cert: ZkDeliveryProof) => void;
}

function previewFirstBytesHex(b64: string, maxBytes = 20): string {
  if (!b64) return '';
  try {
    const bin = window.atob(b64.slice(0, 48));
    const slice = bin.slice(0, maxBytes);
    const bytes: string[] = [];
    for (let i = 0; i < slice.length; i += 1) {
      bytes.push(slice.charCodeAt(i).toString(16).padStart(2, '0'));
    }
    return bytes.join(' ');
  } catch {
    return '';
  }
}

export const Tab1TransferStudio: React.FC<Tab1Props> = ({
  t,
  systemState,
  isSubmitting,
  onStartTransfer,
  onOpenZkpInAuditor,
}) => {
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [fileBase64, setFileBase64] = useState<string>('');
  const [fileError, setFileError] = useState<string | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [showAdvanced, setShowAdvanced] = useState(false);

  const [routingMode, setRoutingMode] = useState<RoutingMode>('BlindRelaySwarm');
  const [dataShards, setDataShards] = useState<number>(6);
  const [parityShards, setParityShards] = useState<number>(4);
  const [escrowAmount, setEscrowAmount] = useState<number>(1000);
  const [collateralAmount, setCollateralAmount] = useState<number>(2500);
  const [simulateCrashes, setSimulateCrashes] = useState<number>(0);
  const [corruptChunkTest, setCorruptChunkTest] = useState<boolean>(false);

  const totalShards = dataShards + parityShards;
  const chunkCount = selectedFile ? Math.ceil(selectedFile.size / CHUNK_SIZE_BYTES) : 0;
  const hexHead = useMemo(() => previewFirstBytesHex(fileBase64, 20), [fileBase64]);

  const handleFilePicked = async (file: File | null) => {
    if (!file) return;
    setFileError(null);
    try {
      const b64 = await readFileAsBase64(file);
      setSelectedFile(file);
      setFileBase64(b64);
    } catch (err) {
      setFileError(err instanceof Error ? err.message : 'Failed to read file bytes');
      setSelectedFile(null);
      setFileBase64('');
    }
  };

  const handleLoadSampleFile = async (e: React.MouseEvent<HTMLButtonElement>) => {
    e.stopPropagation();
    const byteLen = 256 * 1024 + 4096; // 266,240 B -> 5 x 64 KiB chunks
    const bytes = new Uint8Array(byteLen);
    for (let i = 0; i < byteLen; i += 1) {
      bytes[i] = ((i * 73) ^ (i >> 5) ^ 0x5a) & 0xff;
    }
    const sampleFile = new File([bytes], 'sample-payload-260kb.bin', {
      type: 'application/octet-stream',
    });
    await handleFilePicked(sampleFile);
  };

  const handleDrop = async (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer.files?.[0] ?? null;
    await handleFilePicked(file);
  };

  const handleClearFile = () => {
    setSelectedFile(null);
    setFileBase64('');
    setFileError(null);
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  };

  const handleLaunch = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedFile) return;

    await onStartTransfer({
      filename: selectedFile.name,
      mime_type: selectedFile.type || 'application/octet-stream',
      file_size: selectedFile.size,
      data_base64: fileBase64,
      routing_mode: routingMode,
      data_shards: dataShards,
      parity_shards: parityShards,
      escrow_amount: escrowAmount,
      collateral_amount: collateralAmount,
      simulate_crashes: routingMode === 'BlindRelaySwarm' ? simulateCrashes : 0,
      corrupt_chunk_test: corruptChunkTest,
    });
  };

  const handleDownloadZkp = () => {
    const cert = systemState.zkp_certificate;
    if (!cert) return;
    const sidHex = byteLikeToHex(cert.session_id).replace(/^0x/, '').slice(0, 12) || 'session';
    const blob = new Blob([JSON.stringify(cert, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegis-${sidHex}.zkp`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const faultToleranceText = t.studio.faultToleranceBanner
    .replace('{m}', String(parityShards))
    .replace('{n}', String(totalShards))
    .replace('{k}', String(dataShards));

  return (
    <div className="space-y-8">
      {/* Page Header */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-zinc-100">{t.studio.title}</h1>
          <p className="mt-1 text-sm text-zinc-400">{t.studio.subtitle}</p>
        </div>

        <div className="inline-flex items-center gap-2 self-start rounded-full border border-white/[0.08] bg-[#111113] px-3 py-1.5 text-xs text-zinc-300 sm:self-auto">
          <Lock className="h-3.5 w-3.5 text-emerald-400" />
          <span className="font-mono text-xs">{t.studio.pqBadgeDesc}</span>
          <TooltipInfo text={t.studio.pqTooltip} />
        </div>
      </div>

      {/* Main 2-Column Workspace */}
      <div className="grid grid-cols-1 items-start gap-8 lg:grid-cols-12">
        {/* Left Column: File + Routing + Launch */}
        <form onSubmit={handleLaunch} className="space-y-6 lg:col-span-6">
          <input
            ref={fileInputRef}
            type="file"
            className="hidden"
            onChange={(e) => void handleFilePicked(e.target.files?.[0] ?? null)}
          />

          {/* File Dropzone or Selected File */}
          {!selectedFile ? (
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
                  ? 'border-zinc-300 bg-white/[0.04]'
                  : 'border-white/15 bg-[#111113] hover:border-white/25'
              }`}
            >
              <div className="mx-auto mb-3 flex h-10 w-10 items-center justify-center rounded-full border border-white/[0.08] bg-[#18181B] text-zinc-300">
                <Upload className="h-4 w-4" />
              </div>
              <p className="text-sm font-medium text-zinc-100">
                {isDragging ? t.studio.dropzoneActive : t.studio.dropzoneTitle}
              </p>
              <p className="mt-1 text-xs text-zinc-400">{t.studio.dropzoneHint}</p>

              <div className="mt-5">
                <button
                  type="button"
                  onClick={(e) => void handleLoadSampleFile(e)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.1] bg-[#18181B] px-3 py-1.5 text-xs font-medium text-zinc-200 transition hover:bg-white/[0.08]"
                >
                  <FileCode2 className="h-3.5 w-3.5 text-zinc-400" />
                  <span>{t.studio.loadSampleBtn}</span>
                </button>
              </div>
            </div>
          ) : (
            <div className="rounded-xl border border-white/[0.08] bg-[#111113] p-5">
              <div className="flex items-center justify-between gap-4">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
                    <span className="truncate text-sm font-medium text-zinc-100">
                      {selectedFile.name}
                    </span>
                    <span className="font-mono text-xs text-zinc-400 tabular-nums">
                      {formatBytes(selectedFile.size)} · {chunkCount} × 64 KiB
                    </span>
                  </div>
                  {hexHead && (
                    <div className="mt-1.5 truncate font-mono text-xs text-zinc-500">
                      0x {hexHead}
                    </div>
                  )}
                </div>

                <button
                  type="button"
                  onClick={handleClearFile}
                  className="shrink-0 rounded-md px-2.5 py-1 text-xs font-medium text-zinc-400 transition hover:bg-white/[0.06] hover:text-rose-400"
                >
                  {t.studio.clearFile}
                </button>
              </div>
            </div>
          )}

          {fileError && (
            <div className="flex items-center gap-2 rounded-xl border border-rose-500/25 bg-rose-500/[0.06] px-4 py-3 text-xs text-rose-400">
              <AlertTriangle className="h-4 w-4 shrink-0" />
              <span>{fileError}</span>
            </div>
          )}

          {/* Routing & Settings Card */}
          <div className="rounded-xl border border-white/[0.08] bg-[#111113] p-6 space-y-5">
            <div className="space-y-3">
              <label className="block text-xs font-medium text-zinc-400">
                {t.studio.routingTitle}
              </label>

              <div className="grid grid-cols-2 gap-1 rounded-lg bg-zinc-900 p-1">
                <button
                  type="button"
                  onClick={() => setRoutingMode('BlindRelaySwarm')}
                  className={`rounded-md px-3 py-2 text-xs font-medium transition ${
                    routingMode === 'BlindRelaySwarm'
                      ? 'border border-white/[0.08] bg-[#18181B] text-zinc-100 shadow-sm'
                      : 'text-zinc-400 hover:text-zinc-200'
                  }`}
                >
                  {t.studio.blindSwarm}
                </button>
                <button
                  type="button"
                  onClick={() => setRoutingMode('DirectQuic')}
                  className={`rounded-md px-3 py-2 text-xs font-medium transition ${
                    routingMode === 'DirectQuic'
                      ? 'border border-white/[0.08] bg-[#18181B] text-zinc-100 shadow-sm'
                      : 'text-zinc-400 hover:text-zinc-200'
                  }`}
                >
                  {t.studio.directQuic}
                </button>
              </div>

              <p className="text-xs text-zinc-400">
                {routingMode === 'BlindRelaySwarm'
                  ? t.studio.blindSwarmDesc
                  : t.studio.directQuicDesc}
              </p>
            </div>

            {/* Collapsible Advanced Settings */}
            <div className="border-t border-white/[0.06] pt-4">
              <button
                type="button"
                onClick={() => setShowAdvanced((v) => !v)}
                className="flex w-full items-center justify-between py-1 text-left text-xs font-medium text-zinc-400 transition hover:text-zinc-200"
              >
                <span className="flex items-center gap-2">
                  <span>{t.studio.advancedSettings}</span>
                  <span className="font-mono text-xs text-zinc-500">
                    RS({dataShards}, {parityShards})
                  </span>
                  {(simulateCrashes > 0 || corruptChunkTest) && (
                    <span className="rounded bg-amber-500/15 px-1.5 py-0.5 font-mono text-[11px] text-amber-400">
                      Test
                    </span>
                  )}
                </span>
                <ChevronDown
                  className={`h-4 w-4 text-zinc-500 transition-transform ${
                    showAdvanced ? 'rotate-180' : ''
                  }`}
                />
              </button>

              {showAdvanced && (
                <div className="mt-4 space-y-5 border-t border-white/[0.06] pt-4">
                  {/* Reed-Solomon Sliders */}
                  <div className="space-y-3">
                    <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                      <div>
                        <div className="mb-2 flex justify-between text-xs">
                          <span className="text-zinc-400">{t.studio.dataShardsLabel}</span>
                          <span className="font-mono font-medium text-zinc-100">{dataShards}</span>
                        </div>
                        <input
                          type="range"
                          min={2}
                          max={12}
                          value={dataShards}
                          onChange={(e) => setDataShards(Number(e.target.value))}
                          className="clean-slider"
                        />
                      </div>

                      <div>
                        <div className="mb-2 flex justify-between text-xs">
                          <span className="text-zinc-400">{t.studio.parityShardsLabel}</span>
                          <span className="font-mono font-medium text-emerald-400">
                            {parityShards}
                          </span>
                        </div>
                        <input
                          type="range"
                          min={1}
                          max={8}
                          value={parityShards}
                          onChange={(e) => setParityShards(Number(e.target.value))}
                          className="clean-slider"
                        />
                      </div>
                    </div>
                    <p className="text-xs text-zinc-500">
                      {routingMode === 'BlindRelaySwarm'
                        ? faultToleranceText
                        : t.studio.faultToleranceDirectNote}
                    </p>
                  </div>

                  {/* Escrow & Collateral */}
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <label className="block space-y-1.5">
                      <span className="block text-xs text-zinc-400">{t.studio.escrowAmount}</span>
                      <input
                        type="number"
                        min={0}
                        step={50}
                        value={escrowAmount}
                        onChange={(e) => setEscrowAmount(Math.max(0, Number(e.target.value)))}
                        className="w-full rounded-lg border border-white/[0.08] bg-[#18181B] px-3 py-2 font-mono text-sm text-zinc-100 focus:border-white/25 focus:outline-none"
                      />
                    </label>

                    <label className="block space-y-1.5">
                      <span className="block text-xs text-zinc-400">
                        {t.studio.collateralAmount}
                      </span>
                      <input
                        type="number"
                        min={0}
                        step={50}
                        value={collateralAmount}
                        onChange={(e) => setCollateralAmount(Math.max(0, Number(e.target.value)))}
                        className="w-full rounded-lg border border-white/[0.08] bg-[#18181B] px-3 py-2 font-mono text-sm text-zinc-100 focus:border-white/25 focus:outline-none"
                      />
                    </label>
                  </div>

                  {/* Chaos Fault Injection */}
                  <div className="space-y-3 border-t border-white/[0.06] pt-4">
                    <div>
                      <div className="mb-2 flex items-center justify-between text-xs">
                        <span className="text-zinc-400">{t.studio.simulateCrashes}</span>
                        <span
                          className={`font-mono font-medium ${
                            simulateCrashes > parityShards ? 'text-rose-400' : 'text-amber-400'
                          }`}
                        >
                          {simulateCrashes} / 4
                        </span>
                      </div>
                      <input
                        type="range"
                        min={0}
                        max={4}
                        step={1}
                        disabled={routingMode !== 'BlindRelaySwarm'}
                        value={simulateCrashes}
                        onChange={(e) => setSimulateCrashes(Number(e.target.value))}
                        className="clean-slider"
                      />
                    </div>

                    <label className="flex cursor-pointer items-start gap-2.5 rounded-lg border border-white/[0.06] bg-[#18181B] p-3">
                      <input
                        type="checkbox"
                        checked={corruptChunkTest}
                        onChange={(e) => setCorruptChunkTest(e.target.checked)}
                        className="mt-0.5 h-3.5 w-3.5 rounded accent-rose-500"
                      />
                      <div>
                        <div className="text-xs font-medium text-zinc-200">
                          {t.studio.corruptChunkTest}
                        </div>
                        <div className="mt-0.5 text-xs text-zinc-400">
                          {t.studio.corruptChunkDesc}
                        </div>
                      </div>
                    </label>
                  </div>
                </div>
              )}
            </div>

            {/* Primary CTA */}
            <div className="space-y-3 pt-1">
              <button
                type="submit"
                disabled={!selectedFile || isSubmitting}
                className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-[#FAFAFA] px-4 py-2.5 text-sm font-medium text-[#09090B] transition hover:bg-white/90 disabled:cursor-not-allowed disabled:opacity-40"
              >
                {isSubmitting ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <Play className="h-4 w-4" />
                )}
                <span>{isSubmitting ? t.studio.startingTransfer : t.studio.startTransferBtn}</span>
              </button>

              {systemState.zkp_certificate && (
                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                  <button
                    type="button"
                    onClick={handleDownloadZkp}
                    className="inline-flex items-center justify-center gap-2 rounded-lg border border-white/[0.08] bg-[#18181B] px-3.5 py-2 text-xs font-medium text-zinc-200 transition hover:bg-white/[0.06]"
                  >
                    <Download className="h-3.5 w-3.5 text-emerald-400" />
                    <span>{t.studio.downloadZkpBtn}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => onOpenZkpInAuditor(systemState.zkp_certificate!)}
                    className="inline-flex items-center justify-center gap-2 rounded-lg border border-white/[0.08] bg-[#18181B] px-3.5 py-2 text-xs font-medium text-zinc-200 transition hover:bg-white/[0.06]"
                  >
                    <FileSearch className="h-3.5 w-3.5 text-zinc-400" />
                    <span>{t.studio.inspectZkpBtn}</span>
                  </button>
                </div>
              )}
            </div>
          </div>
        </form>

        {/* Right Column: Calm 8-Step Vertical Stepper */}
        <div className="rounded-xl border border-white/[0.08] bg-[#111113] p-6 lg:col-span-6">
          <div className="mb-6 flex flex-wrap items-start justify-between gap-3 border-b border-white/[0.06] pb-4">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">{t.studio.timelineTitle}</h2>
              <p className="mt-0.5 text-xs text-zinc-400">{t.studio.timelineSubtitle}</p>
            </div>
            {systemState.session?.c_transfer && (
              <HashBadge
                label="C_transfer"
                value={systemState.session.c_transfer}
                accent="emerald"
                copyLabel={t.copyHash}
                copiedLabel={t.copied}
              />
            )}
          </div>

          <div>
            {systemState.timeline.map((stepItem, idx) => {
              const stepMeta = t.studio.steps[idx] ?? {
                title: `Step ${stepItem.step}`,
                subtitle: stepItem.code,
                tooltip: '',
              };

              const isDone = stepItem.status === 'completed';
              const isActive = stepItem.status === 'in_progress';
              const isFailed = stepItem.status === 'failed';
              const isLast = idx === systemState.timeline.length - 1;

              return (
                <div key={stepItem.step} className="relative flex gap-4 pb-6 last:pb-0">
                  {!isLast && (
                    <span
                      aria-hidden="true"
                      className={`absolute left-[13px] top-7 bottom-0 w-px ${
                        isDone ? 'bg-emerald-500/30' : 'bg-white/[0.08]'
                      }`}
                    />
                  )}

                  {/* Step Indicator Circle */}
                  <div
                    className={`relative z-10 flex h-7 w-7 shrink-0 items-center justify-center rounded-full border text-xs font-medium ${
                      isDone
                        ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-400'
                        : isActive
                          ? 'border-zinc-400 bg-white/[0.06] text-zinc-100'
                          : isFailed
                            ? 'border-rose-500/40 bg-rose-500/15 text-rose-400'
                            : 'border-white/[0.08] bg-[#18181B] font-mono text-zinc-500'
                    }`}
                  >
                    {isDone ? (
                      <Check className="h-3.5 w-3.5" />
                    ) : isActive ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : isFailed ? (
                      <X className="h-3.5 w-3.5" />
                    ) : (
                      stepItem.step
                    )}
                  </div>

                  {/* Step Content */}
                  <div className="min-w-0 flex-1 pt-0.5">
                    <div className="flex items-baseline justify-between gap-3">
                      <span
                        className={`text-sm font-medium ${
                          isFailed
                            ? 'text-rose-400'
                            : isDone || isActive
                              ? 'text-zinc-100'
                              : 'text-zinc-300'
                        }`}
                      >
                        {stepMeta.title}
                      </span>

                      {typeof stepItem.duration_ms === 'number' && (
                        <span className="shrink-0 font-mono text-xs tabular-nums text-zinc-500">
                          {stepItem.duration_ms} ms
                        </span>
                      )}
                    </div>

                    <p className="mt-0.5 text-xs leading-relaxed text-zinc-400">
                      {stepItem.detail || stepMeta.subtitle}
                    </p>

                    {stepItem.artifact_value && (
                      <div className="mt-2">
                        <HashBadge
                          label={stepItem.artifact_label ?? 'Digest'}
                          value={stepItem.artifact_value}
                          accent={isFailed ? 'rose' : 'slate'}
                          copyLabel={t.copyHash}
                          copiedLabel={t.copied}
                        />
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
};
