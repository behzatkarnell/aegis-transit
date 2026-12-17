import React, { useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Download,
  FileSearch,
  Layers,
  Loader2,
  Lock,
  Play,
  Radio,
  Trash2,
  Upload,
  X,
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

function previewFirstBytesHex(b64: string, maxBytes = 32): string {
  if (!b64) return '';
  try {
    const bin = window.atob(b64.slice(0, 64));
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

  const [routingMode, setRoutingMode] = useState<RoutingMode>('BlindRelaySwarm');
  const [dataShards, setDataShards] = useState<number>(6);
  const [parityShards, setParityShards] = useState<number>(4);
  const [escrowAmount, setEscrowAmount] = useState<number>(1000);
  const [collateralAmount, setCollateralAmount] = useState<number>(2500);
  const [simulateCrashes, setSimulateCrashes] = useState<number>(0);
  const [corruptChunkTest, setCorruptChunkTest] = useState<boolean>(false);

  const totalShards = dataShards + parityShards;
  const chunkCount = selectedFile ? Math.ceil(selectedFile.size / CHUNK_SIZE_BYTES) : 0;
  const hexHead = useMemo(() => previewFirstBytesHex(fileBase64, 24), [fileBase64]);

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
    <div className="space-y-5">
      {/* Section Header */}
      <div className="flex flex-col gap-3 border-b border-[#26262B] pb-4 lg:flex-row lg:items-end lg:justify-between">
        <div>
          <div className="instrument-label text-[#FF4F17]">01 // TRANSIT STUDIO</div>
          <h2 className="mt-1 font-display text-2xl font-bold tracking-tight text-[#F4F3EE]">
            {t.studio.title}
          </h2>
          <p className="mt-1 text-xs text-[#9E9C95]">{t.studio.subtitle}</p>
        </div>

        <div className="flex items-center gap-3 border border-[#26262B] bg-[#111113] px-3.5 py-2">
          <Lock className="h-4 w-4 shrink-0 text-[#4ADE80]" />
          <div>
            <div className="flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-[#4ADE80]">
              <span>{t.studio.pqBadgeTitle}</span>
              <TooltipInfo text={t.studio.pqTooltip} />
            </div>
            <div className="font-mono text-[11px] text-[#F4F3EE]">{t.studio.pqBadgeDesc}</div>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        {/* Left Instrument Column: File Payload + Routing + Hardware Faders + Escrow */}
        <form onSubmit={handleLaunch} className="space-y-4 xl:col-span-6">
          {/* Payload Dropzone */}
          <div className="instrument-panel p-4">
            <div className="mb-3 flex items-center justify-between">
              <span className="instrument-label">PAYLOAD INPUT // 64 KiB CHUNKING</span>
              <span className="font-mono text-[10px] text-[#62615B]">CLIENT-SIDE FILEREADER</span>
            </div>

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
                className={`flex cursor-pointer flex-col items-center justify-center border border-dashed px-6 py-8 text-center transition ${
                  isDragging
                    ? 'border-[#FF4F17] bg-[#1B120F]'
                    : 'border-[#34343C] bg-[#0B0B0C] hover:border-[#9E9C95]'
                }`}
              >
                <Upload className="mb-2.5 h-5 w-5 text-[#FF4F17]" />
                <p className="font-display text-sm font-semibold text-[#F4F3EE]">
                  {isDragging ? t.studio.dropzoneActive : t.studio.dropzoneTitle}
                </p>
                <p className="mt-1 max-w-md text-[11px] text-[#9E9C95]">{t.studio.dropzoneHint}</p>
              </div>
            ) : (
              <div className="instrument-subpanel p-3.5 space-y-3">
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <div className="instrument-label">{t.studio.selectedFile}</div>
                    <div className="mt-0.5 break-all font-mono text-sm font-semibold text-[#F4F3EE]">
                      {selectedFile.name}
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] text-[#62615B]">
                      {selectedFile.type || 'application/octet-stream'}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={handleClearFile}
                    className="inline-flex items-center gap-1 border border-[#26262B] bg-[#111113] px-2.5 py-1 font-mono text-[11px] text-[#9E9C95] transition hover:border-[#EF4444] hover:text-[#EF4444]"
                  >
                    <Trash2 className="h-3 w-3" />
                    <span>{t.studio.clearFile}</span>
                  </button>
                </div>

                <div className="grid grid-cols-2 gap-px bg-[#26262B] border border-[#26262B]">
                  <div className="bg-[#0B0B0C] px-3 py-2">
                    <div className="instrument-label">{t.studio.fileSize}</div>
                    <div className="mt-0.5 font-mono text-sm font-bold text-[#4ADE80]">
                      {formatBytes(selectedFile.size)}
                      <span className="ml-2 text-[11px] font-normal text-[#62615B]">
                        ({selectedFile.size.toLocaleString()} B)
                      </span>
                    </div>
                  </div>
                  <div className="bg-[#0B0B0C] px-3 py-2">
                    <div className="flex items-center justify-between">
                      <span className="instrument-label">{t.studio.chunkCountLabel}</span>
                      <span className="font-mono text-[10px] text-[#62615B]">{t.studio.chunkFormula}</span>
                    </div>
                    <div className="mt-0.5 font-mono text-sm font-bold text-[#F4F3EE]">
                      {chunkCount} <span className="text-[11px] font-normal text-[#9E9C95]">× 64 KiB</span>
                    </div>
                  </div>
                </div>

                {hexHead && (
                  <div className="border border-[#26262B] bg-[#070708] px-2.5 py-1.5 font-mono text-[10px] text-[#9E9C95]">
                    <span className="mr-2 text-[#62615B]">HEX[0..24]:</span>
                    <span className="text-[#F4F3EE]">{hexHead}</span>
                  </div>
                )}
              </div>
            )}

            {fileError && (
              <div className="mt-3 flex items-center gap-2 border border-[#EF4444]/40 bg-[#180C0D] px-3 py-2 font-mono text-xs text-[#EF4444]">
                <AlertTriangle className="h-4 w-4 shrink-0" />
                <span>{fileError}</span>
              </div>
            )}
          </div>

          {/* Routing & Hardware Reed-Solomon Faders */}
          <div className="instrument-panel p-4 space-y-4">
            <div className="flex items-center justify-between">
              <span className="instrument-label">{t.studio.routingTitle}</span>
              <span className="font-mono text-[11px] text-[#F4F3EE]">
                RS({dataShards}, {parityShards}) → N={totalShards}
              </span>
            </div>

            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <button
                type="button"
                onClick={() => setRoutingMode('DirectQuic')}
                className={`border p-3 text-left transition ${
                  routingMode === 'DirectQuic'
                    ? 'border-[#FF4F17] bg-[#181210]'
                    : 'border-[#26262B] bg-[#0B0B0C] hover:border-[#3A3A44]'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs font-bold text-[#F4F3EE]">{t.studio.directQuic}</span>
                  <Radio
                    className={`h-3.5 w-3.5 ${
                      routingMode === 'DirectQuic' ? 'text-[#FF4F17]' : 'text-[#62615B]'
                    }`}
                  />
                </div>
                <p className="mt-1 text-[11px] leading-relaxed text-[#9E9C95]">{t.studio.directQuicDesc}</p>
              </button>

              <button
                type="button"
                onClick={() => setRoutingMode('BlindRelaySwarm')}
                className={`border p-3 text-left transition ${
                  routingMode === 'BlindRelaySwarm'
                    ? 'border-[#4ADE80] bg-[#0E1510]'
                    : 'border-[#26262B] bg-[#0B0B0C] hover:border-[#3A3A44]'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs font-bold text-[#F4F3EE]">{t.studio.blindSwarm}</span>
                  <Layers
                    className={`h-3.5 w-3.5 ${
                      routingMode === 'BlindRelaySwarm' ? 'text-[#4ADE80]' : 'text-[#62615B]'
                    }`}
                  />
                </div>
                <p className="mt-1 text-[11px] leading-relaxed text-[#9E9C95]">{t.studio.blindSwarmDesc}</p>
              </button>
            </div>

            <div className="instrument-subpanel p-3.5 space-y-3">
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div>
                  <div className="mb-2 flex justify-between font-mono text-[11px]">
                    <span className="text-[#9E9C95]">{t.studio.dataShardsLabel}</span>
                    <span className="font-bold text-[#F4F3EE]">{dataShards}</span>
                  </div>
                  <input
                    type="range"
                    min={2}
                    max={12}
                    value={dataShards}
                    onChange={(e) => setDataShards(Number(e.target.value))}
                    className="hardware-slider"
                  />
                </div>

                <div>
                  <div className="mb-2 flex justify-between font-mono text-[11px]">
                    <span className="text-[#9E9C95]">{t.studio.parityShardsLabel}</span>
                    <span className="font-bold text-[#4ADE80]">{parityShards}</span>
                  </div>
                  <input
                    type="range"
                    min={1}
                    max={8}
                    value={parityShards}
                    onChange={(e) => setParityShards(Number(e.target.value))}
                    className="hardware-slider"
                  />
                </div>
              </div>

              <div className="border-t border-[#26262B] pt-2.5 font-mono text-[11px] text-[#9E9C95]">
                {routingMode === 'BlindRelaySwarm' ? faultToleranceText : t.studio.faultToleranceDirectNote}
              </div>
            </div>
          </div>

          {/* Escrow, Collateral & Fault Injection */}
          <div className="instrument-panel p-4 space-y-4">
            <span className="instrument-label block">{t.studio.escrowTitle}</span>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <label className="block">
                <span className="mb-1 block font-mono text-[10px] uppercase tracking-wider text-[#9E9C95]">
                  {t.studio.escrowAmount}
                </span>
                <input
                  type="number"
                  min={0}
                  step={50}
                  value={escrowAmount}
                  onChange={(e) => setEscrowAmount(Math.max(0, Number(e.target.value)))}
                  className="w-full border border-[#26262B] bg-[#0B0B0C] px-3 py-2 font-mono text-sm text-[#F4F3EE] focus:border-[#FF4F17] focus:outline-none"
                />
              </label>

              <label className="block">
                <span className="mb-1 block font-mono text-[10px] uppercase tracking-wider text-[#9E9C95]">
                  {t.studio.collateralAmount}
                </span>
                <input
                  type="number"
                  min={0}
                  step={50}
                  value={collateralAmount}
                  onChange={(e) => setCollateralAmount(Math.max(0, Number(e.target.value)))}
                  className="w-full border border-[#26262B] bg-[#0B0B0C] px-3 py-2 font-mono text-sm text-[#F4F3EE] focus:border-[#FF4F17] focus:outline-none"
                />
              </label>
            </div>

            <div className="instrument-subpanel p-3 space-y-3">
              <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-[#F59E0B]">
                {t.studio.faultInjectionTitle}
              </div>

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div>
                  <div className="mb-2 flex items-center justify-between font-mono text-[11px]">
                    <span className="text-[#9E9C95]">{t.studio.simulateCrashes}</span>
                    <span className={simulateCrashes > parityShards ? 'font-bold text-[#EF4444]' : 'font-bold text-[#F59E0B]'}>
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
                    className="hardware-slider"
                  />
                </div>

                <label className="flex cursor-pointer items-start gap-2.5 border border-[#26262B] bg-[#0B0B0C] p-2.5">
                  <input
                    type="checkbox"
                    checked={corruptChunkTest}
                    onChange={(e) => setCorruptChunkTest(e.target.checked)}
                    className="mt-0.5 h-3.5 w-3.5 accent-[#EF4444]"
                  />
                  <div>
                    <div className="font-mono text-[11px] font-semibold text-[#EF4444]">
                      {t.studio.corruptChunkTest}
                    </div>
                    <div className="text-[10px] leading-snug text-[#9E9C95]">{t.studio.corruptChunkDesc}</div>
                  </div>
                </label>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2.5 pt-1">
              <button
                type="submit"
                disabled={!selectedFile || isSubmitting}
                className="inline-flex flex-1 items-center justify-center gap-2 bg-[#FF4F17] px-5 py-3 font-mono text-xs font-bold uppercase tracking-wider text-[#0B0B0C] transition hover:bg-[#FF6333] disabled:cursor-not-allowed disabled:opacity-40"
              >
                {isSubmitting ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
                <span>{isSubmitting ? t.studio.startingTransfer : t.studio.startTransferBtn}</span>
              </button>

              {systemState.zkp_certificate && (
                <>
                  <button
                    type="button"
                    onClick={handleDownloadZkp}
                    className="inline-flex items-center gap-1.5 border border-[#4ADE80]/50 bg-[#0D1410] px-3.5 py-3 font-mono text-[11px] font-semibold text-[#4ADE80] transition hover:bg-[#132018]"
                  >
                    <Download className="h-3.5 w-3.5" />
                    <span>{t.studio.downloadZkpBtn}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => onOpenZkpInAuditor(systemState.zkp_certificate!)}
                    className="inline-flex items-center gap-1.5 border border-[#34343C] bg-[#17171A] px-3.5 py-3 font-mono text-[11px] font-semibold text-[#F4F3EE] transition hover:border-[#FF4F17]"
                  >
                    <FileSearch className="h-3.5 w-3.5" />
                    <span>{t.studio.inspectZkpBtn}</span>
                  </button>
                </>
              )}
            </div>
          </div>
        </form>

        {/* Right Column: 8-Step Atomic Delivery Pipeline */}
        <div className="instrument-panel flex flex-col p-4 xl:col-span-6">
          <div className="mb-4 flex flex-wrap items-start justify-between gap-2 border-b border-[#26262B] pb-3">
            <div>
              <div className="instrument-label text-[#F4F3EE]">{t.studio.timelineTitle}</div>
              <p className="mt-0.5 text-[11px] text-[#9E9C95]">{t.studio.timelineSubtitle}</p>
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

          <div className="divide-y divide-[#232328] border border-[#232328] bg-[#0B0B0C]">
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
                  className={`relative px-3.5 py-3 transition ${
                    isDone
                      ? 'bg-[#0D110E]'
                      : isActive
                        ? 'bg-[#171210]'
                        : isFailed
                          ? 'bg-[#160C0D]'
                          : 'bg-[#0B0B0C]'
                  }`}
                >
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex items-start gap-3">
                      <div
                        className={`mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center border font-mono text-[10px] font-bold ${
                          isDone
                            ? 'border-[#4ADE80]/50 bg-[#0D1410] text-[#4ADE80]'
                            : isActive
                              ? 'border-[#FF4F17] bg-[#1D120E] text-[#FF4F17]'
                              : isFailed
                                ? 'border-[#EF4444] bg-[#1B0D0F] text-[#EF4444]'
                                : 'border-[#26262B] bg-[#111113] text-[#62615B]'
                        }`}
                      >
                        {isDone ? (
                          <Check className="h-3 w-3" />
                        ) : isActive ? (
                          <Loader2 className="h-3 w-3 animate-spin" />
                        ) : isFailed ? (
                          <X className="h-3 w-3" />
                        ) : (
                          String(stepItem.step).padStart(2, '0')
                        )}
                      </div>

                      <div>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-display text-xs font-semibold text-[#F4F3EE]">
                            {stepMeta.title}
                          </span>
                          <TooltipInfo text={stepMeta.tooltip} />
                        </div>
                        <div className="mt-0.5 font-mono text-[11px] text-[#9E9C95]">{stepMeta.subtitle}</div>
                        {stepItem.detail && (
                          <p className="mt-1 text-[11px] text-[#F4F3EE]/85">{stepItem.detail}</p>
                        )}
                        {stepItem.artifact_value && (
                          <div className="mt-1.5">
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

                    <div className="flex shrink-0 flex-col items-end gap-1 font-mono">
                      <span
                        className={`border px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                          isDone
                            ? 'border-[#4ADE80]/30 text-[#4ADE80]'
                            : isActive
                              ? 'border-[#FF4F17]/50 text-[#FF4F17]'
                              : isFailed
                                ? 'border-[#EF4444]/50 text-[#EF4444]'
                                : 'border-[#26262B] text-[#62615B]'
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
                        <span className="text-[10px] text-[#62615B]">{stepItem.duration_ms} ms</span>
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
