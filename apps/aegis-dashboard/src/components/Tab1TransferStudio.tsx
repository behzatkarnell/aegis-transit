import React, { useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Download,
  FileCheck2,
  FileSearch,
  Layers,
  Loader2,
  Lock,
  Network,
  Play,
  Radio,
  ShieldCheck,
  Trash2,
  UploadCloud,
  XCircle,
} from 'lucide-react';
import type { Translations } from '../i18n/translations';
import type { AegisSystemState, RoutingMode, StartTransferRequest, ZkDeliveryProof } from '../types/aegis';
import { byteLikeToHex, CHUNK_SIZE_BYTES, formatBytes, readFileAsBase64 } from '../utils/cryptoFormat';
import { HashBadge } from './HashBadge';
import { TooltipInfo } from './TooltipInfo';

interface Tab1Props {
  t: Translations;
  systemState: AegisSystemState;
  isSubmitting: boolean;
  onStartTransfer: (req: StartTransferRequest) => Promise<void>;
  onOpenZkpInAuditor: (cert: ZkDeliveryProof) => void;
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

  const [routingMode, setRoutingMode] = useState<RoutingMode>('BlindRelaySwarm');
  const [dataShards, setDataShards] = useState<number>(6);
  const [parityShards, setParityShards] = useState<number>(4);
  const [escrowAmount, setEscrowAmount] = useState<number>(1000);
  const [collateralAmount, setCollateralAmount] = useState<number>(2500);
  const [simulateCrashes, setSimulateCrashes] = useState<number>(0);
  const [corruptChunkTest, setCorruptChunkTest] = useState<boolean>(false);

  const totalShards = dataShards + parityShards;
  const chunkCount = selectedFile ? Math.ceil(selectedFile.size / CHUNK_SIZE_BYTES) : 0;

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
    <div className="space-y-6">
      {/* Header + Hybrid Post-Quantum Lock Badge */}
      <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <h2 className="text-xl font-bold tracking-tight text-white">{t.studio.title}</h2>
          <p className="mt-1 text-sm text-slate-400">{t.studio.subtitle}</p>
        </div>

        <div className="flex items-center gap-3 rounded-xl border border-emerald-500/35 bg-emerald-950/25 px-4 py-2.5 shadow-lg shadow-emerald-950/30">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-emerald-500/15 text-emerald-400">
            <Lock className="h-5 w-5" />
          </div>
          <div>
            <div className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-emerald-300">
              <span>{t.studio.pqBadgeTitle}</span>
              <TooltipInfo text={t.studio.pqTooltip} />
            </div>
            <div className="font-mono text-xs text-slate-200">{t.studio.pqBadgeDesc}</div>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        {/* Left Column: File Selector + Routing + RS + Escrow */}
        <form onSubmit={handleLaunch} className="space-y-5 xl:col-span-6">
          {/* Drag and drop file selector */}
          <div className="cyber-card p-5">
            <input
              ref={fileInputRef}
              type="file"
              className="hidden"
              onChange={(e) => void handleFilePicked(e.target.files?.[0] ?? null)}
            />

            {!selectedFile ? (
              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setIsDragging(true);
                }}
                onDragLeave={() => setIsDragging(false)}
                onDrop={(e) => void handleDrop(e)}
                onClick={() => fileInputRef.current?.click()}
                className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed px-6 py-9 text-center transition ${
                  isDragging
                    ? 'border-cyan-400 bg-cyan-950/25'
                    : 'border-slate-700/80 bg-slate-950/60 hover:border-cyan-500/60 hover:bg-slate-900/70'
                }`}
              >
                <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-full border border-cyan-500/30 bg-cyan-500/10 text-cyan-400">
                  <UploadCloud className="h-6 w-6" />
                </div>
                <p className="text-sm font-medium text-slate-200">
                  {isDragging ? t.studio.dropzoneActive : t.studio.dropzoneTitle}
                </p>
                <p className="mt-1.5 max-w-md text-xs text-slate-400">{t.studio.dropzoneHint}</p>
              </div>
            ) : (
              <div className="rounded-xl border border-cyan-500/30 bg-slate-950/80 p-4">
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-start gap-3">
                    <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-cyan-500/15 text-cyan-300">
                      <FileCheck2 className="h-5 w-5" />
                    </div>
                    <div>
                      <div className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                        {t.studio.selectedFile}
                      </div>
                      <div className="mt-0.5 break-all font-mono text-sm font-semibold text-white">
                        {selectedFile.name}
                      </div>
                      <div className="mt-1 font-mono text-xs text-slate-400">
                        {selectedFile.type || 'application/octet-stream'}
                      </div>
                    </div>
                  </div>

                  <button
                    type="button"
                    onClick={handleClearFile}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-300 transition hover:border-rose-500/50 hover:text-rose-300"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    <span>{t.studio.clearFile}</span>
                  </button>
                </div>

                <div className="mt-4 grid grid-cols-2 gap-3">
                  <div className="rounded-lg border border-slate-800 bg-slate-900/70 px-3 py-2">
                    <div className="text-[11px] uppercase tracking-wider text-slate-400">{t.studio.fileSize}</div>
                    <div className="mt-0.5 font-mono text-sm font-bold text-emerald-300">
                      {formatBytes(selectedFile.size)}
                      <span className="ml-2 text-xs font-normal text-slate-400">
                        ({selectedFile.size.toLocaleString()} B)
                      </span>
                    </div>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-slate-900/70 px-3 py-2">
                    <div className="flex items-center justify-between text-[11px] uppercase tracking-wider text-slate-400">
                      <span>{t.studio.chunkCountLabel}</span>
                      <span className="font-mono text-[10px] text-cyan-400">{t.studio.chunkFormula}</span>
                    </div>
                    <div className="mt-0.5 font-mono text-sm font-bold text-cyan-300">
                      {chunkCount} <span className="text-xs font-normal text-slate-400">× 64 KiB</span>
                    </div>
                  </div>
                </div>
              </div>
            )}

            {fileError && (
              <div className="mt-3 flex items-center gap-2 rounded-lg border border-rose-500/40 bg-rose-950/30 px-3 py-2 text-xs text-rose-300">
                <AlertTriangle className="h-4 w-4 shrink-0" />
                <span>{fileError}</span>
              </div>
            )}
          </div>

          {/* Routing Mode & Reed-Solomon (k, m) Sliders */}
          <div className="cyber-card space-y-5 p-5">
            <div className="flex items-center gap-2 text-sm font-semibold text-white">
              <Network className="h-4 w-4 text-cyan-400" />
              <span>{t.studio.routingTitle}</span>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <button
                type="button"
                onClick={() => setRoutingMode('DirectQuic')}
                className={`rounded-xl border p-3.5 text-left transition ${
                  routingMode === 'DirectQuic'
                    ? 'border-cyan-400/70 bg-cyan-950/30 shadow-md shadow-cyan-950/30'
                    : 'border-slate-800 bg-slate-950/60 hover:border-slate-700'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs font-bold text-white">{t.studio.directQuic}</span>
                  <Radio className={`h-4 w-4 ${routingMode === 'DirectQuic' ? 'text-cyan-400' : 'text-slate-600'}`} />
                </div>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-400">{t.studio.directQuicDesc}</p>
              </button>

              <button
                type="button"
                onClick={() => setRoutingMode('BlindRelaySwarm')}
                className={`rounded-xl border p-3.5 text-left transition ${
                  routingMode === 'BlindRelaySwarm'
                    ? 'border-emerald-400/70 bg-emerald-950/25 shadow-md shadow-emerald-950/30'
                    : 'border-slate-800 bg-slate-950/60 hover:border-slate-700'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs font-bold text-white">{t.studio.blindSwarm}</span>
                  <Layers className={`h-4 w-4 ${routingMode === 'BlindRelaySwarm' ? 'text-emerald-400' : 'text-slate-600'}`} />
                </div>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-400">{t.studio.blindSwarmDesc}</p>
              </button>
            </div>

            {/* Reed-Solomon sliders */}
            <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-4">
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                  {t.studio.erasureTitle}
                </span>
                <span className="rounded-md border border-cyan-500/30 bg-cyan-950/40 px-2.5 py-0.5 font-mono text-xs font-bold text-cyan-300">
                  RS({dataShards}, {parityShards}) → n = {totalShards}
                </span>
              </div>

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div>
                  <div className="mb-1 flex justify-between text-xs">
                    <span className="text-slate-400">{t.studio.dataShardsLabel}</span>
                    <span className="font-mono font-bold text-cyan-300">{dataShards}</span>
                  </div>
                  <input
                    type="range"
                    min={2}
                    max={12}
                    value={dataShards}
                    onChange={(e) => setDataShards(Number(e.target.value))}
                    className="w-full accent-cyan-400"
                  />
                </div>

                <div>
                  <div className="mb-1 flex justify-between text-xs">
                    <span className="text-slate-400">{t.studio.parityShardsLabel}</span>
                    <span className="font-mono font-bold text-emerald-300">{parityShards}</span>
                  </div>
                  <input
                    type="range"
                    min={1}
                    max={8}
                    value={parityShards}
                    onChange={(e) => {
                      const nextM = Number(e.target.value);
                      setParityShards(nextM);
                    }}
                    className="w-full accent-emerald-400"
                  />
                </div>
              </div>

              <div
                className={`mt-3 rounded-lg border px-3 py-2 text-xs ${
                  routingMode === 'BlindRelaySwarm'
                    ? 'border-emerald-500/30 bg-emerald-950/20 text-emerald-200'
                    : 'border-slate-800 bg-slate-900/60 text-slate-400'
                }`}
              >
                {routingMode === 'BlindRelaySwarm' ? faultToleranceText : t.studio.faultToleranceDirectNote}
              </div>
            </div>
          </div>

          {/* Escrow, Collateral & Fault Injection */}
          <div className="cyber-card space-y-4 p-5">
            <div className="flex items-center gap-2 text-sm font-semibold text-white">
              <ShieldCheck className="h-4 w-4 text-emerald-400" />
              <span>{t.studio.escrowTitle}</span>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <label className="block">
                <span className="mb-1.5 block text-xs font-medium text-slate-400">{t.studio.escrowAmount}</span>
                <input
                  type="number"
                  min={0}
                  step={50}
                  value={escrowAmount}
                  onChange={(e) => setEscrowAmount(Math.max(0, Number(e.target.value)))}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-white focus:border-cyan-400 focus:outline-none"
                />
              </label>

              <label className="block">
                <span className="mb-1.5 block text-xs font-medium text-slate-400">{t.studio.collateralAmount}</span>
                <input
                  type="number"
                  min={0}
                  step={50}
                  value={collateralAmount}
                  onChange={(e) => setCollateralAmount(Math.max(0, Number(e.target.value)))}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-white focus:border-cyan-400 focus:outline-none"
                />
              </label>
            </div>

            <div className="rounded-xl border border-amber-500/25 bg-amber-950/15 p-4 space-y-3">
              <div className="text-xs font-semibold uppercase tracking-wider text-amber-300">
                {t.studio.faultInjectionTitle}
              </div>

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div>
                  <div className="mb-1 flex items-center justify-between text-xs">
                    <span className="text-slate-300">{t.studio.simulateCrashes}</span>
                    <span
                      className={`font-mono font-bold ${
                        simulateCrashes > parityShards ? 'text-rose-400' : 'text-amber-300'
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
                    className="w-full accent-amber-400 disabled:opacity-40"
                  />
                </div>

                <label className="flex cursor-pointer items-start gap-2.5 rounded-lg border border-slate-800 bg-slate-950/70 p-2.5">
                  <input
                    type="checkbox"
                    checked={corruptChunkTest}
                    onChange={(e) => setCorruptChunkTest(e.target.checked)}
                    className="mt-0.5 h-4 w-4 rounded border-slate-600 bg-slate-900 text-rose-500 focus:ring-rose-500"
                  />
                  <div>
                    <div className="text-xs font-semibold text-rose-300">{t.studio.corruptChunkTest}</div>
                    <div className="text-[11px] leading-snug text-slate-400">{t.studio.corruptChunkDesc}</div>
                  </div>
                </label>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-3 pt-1">
              <button
                type="submit"
                disabled={!selectedFile || isSubmitting}
                className="inline-flex flex-1 items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-emerald-500 px-5 py-3 text-sm font-bold text-slate-950 shadow-lg shadow-cyan-500/20 transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-45"
              >
                {isSubmitting ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
                <span>{isSubmitting ? t.studio.startingTransfer : t.studio.startTransferBtn}</span>
              </button>

              {systemState.zkp_certificate && (
                <>
                  <button
                    type="button"
                    onClick={handleDownloadZkp}
                    className="inline-flex items-center gap-2 rounded-xl border border-emerald-500/50 bg-emerald-950/40 px-4 py-3 text-xs font-bold text-emerald-300 transition hover:bg-emerald-900/50"
                  >
                    <Download className="h-4 w-4" />
                    <span>{t.studio.downloadZkpBtn}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => onOpenZkpInAuditor(systemState.zkp_certificate!)}
                    className="inline-flex items-center gap-2 rounded-xl border border-cyan-500/40 bg-cyan-950/30 px-4 py-3 text-xs font-bold text-cyan-300 transition hover:bg-cyan-900/40"
                  >
                    <FileSearch className="h-4 w-4" />
                    <span>{t.studio.inspectZkpBtn}</span>
                  </button>
                </>
              )}
            </div>
          </div>
        </form>

        {/* Right Column: 8-Step Atomic Delivery Timeline */}
        <div className="cyber-card flex flex-col p-5 xl:col-span-6">
          <div className="mb-4 flex flex-wrap items-start justify-between gap-2 border-b border-slate-800 pb-4">
            <div>
              <div className="flex items-center gap-2 text-base font-bold text-white">
                <Cpu className="h-4 w-4 text-cyan-400" />
                <span>{t.studio.timelineTitle}</span>
              </div>
              <p className="mt-0.5 text-xs text-slate-400">{t.studio.timelineSubtitle}</p>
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

          <div className="relative space-y-3">
            {systemState.timeline.map((stepItem, idx) => {
              const stepMeta = t.studio.steps[idx] ?? {
                title: `Step ${stepItem.step}`,
                subtitle: stepItem.code,
                tooltip: '',
              };

              const isDone = stepItem.status === 'completed';
              const isActive = stepItem.status === 'in_progress';
              const isFailed = stepItem.status === 'failed';

              return (
                <div
                  key={stepItem.step}
                  className={`relative rounded-xl border p-3.5 transition ${
                    isDone
                      ? 'border-emerald-500/35 bg-emerald-950/15'
                      : isActive
                        ? 'border-cyan-400/60 bg-cyan-950/25 shadow-md shadow-cyan-950/30'
                        : isFailed
                          ? 'border-rose-500/50 bg-rose-950/25'
                          : 'border-slate-800/90 bg-slate-950/60'
                  }`}
                >
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex items-start gap-3">
                      <div className="mt-0.5 shrink-0">
                        {isDone ? (
                          <CheckCircle2 className="h-5 w-5 text-emerald-400" />
                        ) : isActive ? (
                          <Loader2 className="h-5 w-5 animate-spin text-cyan-400" />
                        ) : isFailed ? (
                          <XCircle className="h-5 w-5 text-rose-400" />
                        ) : (
                          <div className="flex h-5 w-5 items-center justify-center rounded-full border border-slate-700 font-mono text-[10px] text-slate-500">
                            {stepItem.step}
                          </div>
                        )}
                      </div>

                      <div>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="text-sm font-semibold text-white">{stepMeta.title}</span>
                          <TooltipInfo text={stepMeta.tooltip} />
                        </div>
                        <div className="mt-0.5 font-mono text-xs text-cyan-300/90">{stepMeta.subtitle}</div>
                        {stepItem.detail && (
                          <p className="mt-1 text-xs text-slate-300">{stepItem.detail}</p>
                        )}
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

                    <div className="flex shrink-0 flex-col items-end gap-1">
                      <span
                        className={`rounded-md px-2 py-0.5 font-mono text-[11px] font-semibold ${
                          isDone
                            ? 'bg-emerald-500/15 text-emerald-300'
                            : isActive
                              ? 'bg-cyan-500/20 text-cyan-300'
                              : isFailed
                                ? 'bg-rose-500/20 text-rose-300'
                                : 'bg-slate-800/80 text-slate-400'
                        }`}
                      >
                        {isDone
                          ? t.common.completed
                          : isActive
                            ? t.common.inProgress
                            : isFailed
                              ? t.common.failed
                              : t.common.pending}
                      </span>
                      {typeof stepItem.duration_ms === 'number' && (
                        <span className="font-mono text-[10px] text-slate-500">{stepItem.duration_ms} ms</span>
                      )}
                    </div>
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
