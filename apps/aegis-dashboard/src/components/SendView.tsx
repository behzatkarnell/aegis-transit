import React, { useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Check,
  ChevronDown,
  Download,
  File as FileIcon,
  Loader2,
  Lock,
  ShieldCheck,
  Upload,
  X,
} from 'lucide-react';
import type {
  AegisSystemState,
  Language,
  RoutingMode,
  StartTransferRequest,
  StepStatus,
  TimelineStep,
  ZkDeliveryProof,
} from '../types/aegis';
import {
  byteLikeToHex,
  CHUNK_SIZE_BYTES,
  formatBytes,
  readFileAsBase64,
} from '../utils/cryptoFormat';
import { HashBadge } from './HashBadge';

export interface SendViewProps {
  lang: Language;
  systemState: AegisSystemState;
  isSubmitting: boolean;
  onStartTransfer: (req: StartTransferRequest) => Promise<void>;
  onOpenZkpInVerify: (cert: ZkDeliveryProof) => void;
}

interface MilestoneDef {
  id: string;
  label: string;
  steps: number[];
}

const COPY: Record<
  Language,
  {
    title: string;
    subtitle: string;
    dropTitle: string;
    dropHint: string;
    loadSample: string;
    chunksLabel: string;
    clearFile: string;
    readError: string;
    modeLabel: string;
    blindRelayTitle: string;
    blindRelayDesc: string;
    directQuicTitle: string;
    directQuicDesc: string;
    advancedToggle: string;
    dataShards: string;
    parityShards: string;
    toleranceNote: string;
    directToleranceNote: string;
    escrowLabel: string;
    collateralLabel: string;
    simulateCrashesLabel: string;
    corruptChunkLabel: string;
    corruptChunkHint: string;
    submitBtn: string;
    submittingBtn: string;
    progressTitle: string;
    milestones: MilestoneDef[];
    statusLabels: Record<StepStatus, string>;
    successTitle: string;
    successDesc: string;
    downloadZkp: string;
    goToVerify: string;
    techDetailsToggle: string;
    sessionIdLabel: string;
    copyLabel: string;
    copiedLabel: string;
    stepLabels: Record<number, string>;
  }
> = {
  tr: {
    title: 'Güvenli Dosya Gönder',
    subtitle: 'Kuantum sonrası şifrelemeyle kalıcı iz bırakmadan doğrudan aktar.',
    dropTitle: 'Dosyayı buraya bırakın veya seçin',
    dropHint: 'Dosya tarayıcıda 64 KiB parçalara ayrılarak şifrelenir.',
    loadSample: 'Örnek Dosya Yükle (260 KB)',
    chunksLabel: 'parça',
    clearFile: 'Dosyayı kaldır',
    readError: 'Dosya okunamadı.',
    modeLabel: 'Aktarım Yöntemi',
    blindRelayTitle: 'Kör Röle Ağı',
    blindRelayDesc: 'Parçalara bölünür, teslim sonrası bellekten silinir.',
    directQuicTitle: 'Doğrudan P2P',
    directQuicDesc: 'İki cihaz arasında doğrudan QUIC bağlantısı.',
    advancedToggle: 'Gelişmiş Ayarlar',
    dataShards: 'Veri parçası (k)',
    parityShards: 'Eşlik parçası (m)',
    toleranceNote: 'Toplam {n} röleden en fazla {m} tanesi kapansa bile dosya kurtarılır.',
    directToleranceNote: 'Doğrudan P2P modunda Reed-Solomon parçalama kullanılmaz.',
    escrowLabel: 'Emanet Tutarı',
    collateralLabel: 'Gönderici Teminatı',
    simulateCrashesLabel: 'Simüle Röle Kesintisi',
    corruptChunkLabel: 'Bozuk Parça Testi',
    corruptChunkHint: 'Adil takas itiraz ve ceza mekanizmasını test eder.',
    submitBtn: 'Güvenli Aktarımı Başlat',
    submittingBtn: 'Aktarım Yürütülüyor...',
    progressTitle: 'Teslimat Durumu',
    milestones: [
      { id: 'encrypt', label: 'Şifreleme', steps: [1, 2] },
      { id: 'deliver', label: 'Dağıtım', steps: [3, 4, 5] },
      { id: 'keys', label: 'Teslim & Anahtar', steps: [6, 7] },
      { id: 'proof', label: 'Kanıt & Temizlik', steps: [8] },
    ],
    statusLabels: {
      pending: 'Bekliyor',
      in_progress: 'İşleniyor',
      completed: 'Tamamlandı',
      failed: 'Başarısız',
    },
    successTitle: 'Aktarım güvenle tamamlandı',
    successDesc:
      'Dosya teslim edildi, röle belleği sıfırlandı ve doğrulanabilir teslimat sertifikası üretildi.',
    downloadZkp: 'Sertifikayı İndir (.zkp)',
    goToVerify: 'Doğrulamaya Git',
    techDetailsToggle: 'Teknik Detaylar (8 Adım & Özetler)',
    sessionIdLabel: 'Oturum',
    copyLabel: 'Kopyala',
    copiedLabel: 'Kopyalandı',
    stepLabels: {
      1: 'Hibrit PQ Anahtar Anlaşması (X25519 + ML-KEM-768)',
      2: 'Çift Merkle & 64 KiB Parça Şifreleme',
      3: 'Defterde ZK Taahhüdü (C_transfer, K_commit)',
      4: 'Kör Posta Kutusu / QUIC Yüklemesi',
      5: 'Anti-Zehirleme & Reed-Solomon Onarımı',
      6: 'Alıcı Ed25519 Ön-Makbuzu',
      7: 'Anahtar İfşası & FairSwap Kontrolü',
      8: 'Bellek Sıfırlama & Groth16 .zkp Üretimi',
    },
  },
  en: {
    title: 'Send File Securely',
    subtitle: 'Transfer with post-quantum encryption and zero permanent cloud footprint.',
    dropTitle: 'Drop a file here or click to browse',
    dropHint: 'Encrypted locally in 64 KiB chunks before leaving your device.',
    loadSample: 'Load Sample (260 KB)',
    chunksLabel: 'chunks',
    clearFile: 'Remove file',
    readError: 'Failed to read selected file.',
    modeLabel: 'Delivery Mode',
    blindRelayTitle: 'Blind Relay Network',
    blindRelayDesc: 'Split into shards and wiped from relay memory after delivery.',
    directQuicTitle: 'Direct P2P',
    directQuicDesc: 'Direct QUIC stream between sender and receiver.',
    advancedToggle: 'Advanced Settings',
    dataShards: 'Data shards (k)',
    parityShards: 'Parity shards (m)',
    toleranceNote: 'Recovers without loss even if up to {m} of {n} relays go offline.',
    directToleranceNote: 'Reed-Solomon sharding is bypassed in Direct P2P mode.',
    escrowLabel: 'Escrow Amount',
    collateralLabel: 'Sender Collateral',
    simulateCrashesLabel: 'Simulated Relay Crashes',
    corruptChunkLabel: 'Corrupt Chunk Test',
    corruptChunkHint: 'Triggers FairSwap anti-poisoning and fraud slashing test.',
    submitBtn: 'Start Secure Transfer',
    submittingBtn: 'Transferring...',
    progressTitle: 'Delivery Progress',
    milestones: [
      { id: 'encrypt', label: 'Encryption', steps: [1, 2] },
      { id: 'deliver', label: 'Delivery', steps: [3, 4, 5] },
      { id: 'keys', label: 'Key Exchange', steps: [6, 7] },
      { id: 'proof', label: 'Proof & Wipe', steps: [8] },
    ],
    statusLabels: {
      pending: 'Pending',
      in_progress: 'In progress',
      completed: 'Completed',
      failed: 'Failed',
    },
    successTitle: 'Transfer completed securely',
    successDesc:
      'Payload delivered, relay memory zeroized, and a verifiable delivery certificate is ready.',
    downloadZkp: 'Download Certificate (.zkp)',
    goToVerify: 'Go to Verification',
    techDetailsToggle: 'Technical Details (8 Steps & Digests)',
    sessionIdLabel: 'Session',
    copyLabel: 'Copy',
    copiedLabel: 'Copied',
    stepLabels: {
      1: 'Hybrid PQ Key Agreement (X25519 + ML-KEM-768)',
      2: 'Dual Merkle & 64 KiB Chunk Encryption',
      3: 'Ledger ZK Commitment (C_transfer, K_commit)',
      4: 'Blind Mailbox / QUIC Upload',
      5: 'Anti-Poisoning & Reed-Solomon Recovery',
      6: 'Receiver Ed25519 Pre-Receipt',
      7: 'Key Reveal & FairSwap Verification',
      8: 'Memory Zeroization & Groth16 .zkp Generation',
    },
  },
};

function computeMilestoneStatus(steps: TimelineStep[], targetNums: number[]): StepStatus {
  const matched = targetNums
    .map((num) => steps.find((s) => s.step === num))
    .filter((s): s is TimelineStep => Boolean(s));

  if (matched.length === 0) return 'pending';
  if (matched.some((s) => s.status === 'failed')) return 'failed';
  if (matched.every((s) => s.status === 'completed')) return 'completed';
  if (matched.some((s) => s.status === 'in_progress' || s.status === 'completed')) {
    return 'in_progress';
  }
  return 'pending';
}

export const SendView: React.FC<SendViewProps> = ({
  lang,
  systemState,
  isSubmitting,
  onStartTransfer,
  onOpenZkpInVerify,
}) => {
  const t = COPY[lang];
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [fileBase64, setFileBase64] = useState<string>('');
  const [fileError, setFileError] = useState<string | null>(null);
  const [isDragging, setIsDragging] = useState(false);

  const [routingMode, setRoutingMode] = useState<RoutingMode>('BlindRelaySwarm');
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [dataShards, setDataShards] = useState<number>(6);
  const [parityShards, setParityShards] = useState<number>(4);
  const [escrowAmount, setEscrowAmount] = useState<number>(1000);
  const [collateralAmount, setCollateralAmount] = useState<number>(2500);
  const [simulateCrashes, setSimulateCrashes] = useState<number>(0);
  const [corruptChunkTest, setCorruptChunkTest] = useState<boolean>(false);

  const totalShards = dataShards + parityShards;
  const chunkCount = selectedFile
    ? selectedFile.size === 0
      ? 0
      : Math.ceil(selectedFile.size / CHUNK_SIZE_BYTES)
    : 0;

  const hasTransferActivity =
    Boolean(systemState.session) || systemState.timeline.some((s) => s.status !== 'pending');
  const isCompleted = Boolean(systemState.session?.completed && systemState.zkp_certificate);

  const handleFilePicked = async (file: File | null) => {
    if (!file) return;
    setFileError(null);
    try {
      const b64 = await readFileAsBase64(file);
      setSelectedFile(file);
      setFileBase64(b64);
    } catch (err) {
      setFileError(err instanceof Error ? err.message : t.readError);
      setSelectedFile(null);
      setFileBase64('');
    }
  };

  const handleLoadSample = async (e: React.MouseEvent<HTMLButtonElement>) => {
    e.stopPropagation();
    const byteLen = 256 * 1024 + 4096; // Deterministic 266,240 B payload
    const bytes = new Uint8Array(byteLen);
    for (let i = 0; i < byteLen; i += 1) {
      bytes[i] = ((i * 73) ^ (i >> 5) ^ 0x5a) & 0xff;
    }
    const sample = new File([bytes], 'sample-payload-260kb.bin', {
      type: 'application/octet-stream',
    });
    await handleFilePicked(sample);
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

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedFile || isSubmitting) return;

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

  const toleranceNote = t.toleranceNote
    .replace('{m}', String(parityShards))
    .replace('{n}', String(totalShards));

  return (
    <div className="mx-auto max-w-2xl space-y-6">
      {/* Crisp Header */}
      <header className="space-y-1.5">
        <h1 className="text-2xl font-semibold tracking-tight text-ink">{t.title}</h1>
        <p className="text-sm text-muted">{t.subtitle}</p>
      </header>

      {/* Main Studio Card */}
      <form
        onSubmit={(e) => void handleSubmit(e)}
        className="rounded-2xl border border-line bg-surface p-6 space-y-5 shadow-sm"
      >
        <input
          ref={fileInputRef}
          type="file"
          className="hidden"
          onChange={(e) => void handleFilePicked(e.target.files?.[0] ?? null)}
        />

        {/* Dropzone or Selected File Pill */}
        {!selectedFile ? (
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
              isDragging
                ? 'border-line bg-subtle'
                : 'border-line bg-canvas hover:bg-subtle'
            }`}
          >
            <div className="mx-auto mb-3 flex h-10 w-10 items-center justify-center rounded-full border border-line bg-surface text-ink">
              <Upload className="h-4 w-4" />
            </div>
            <p className="text-sm font-medium text-ink">{t.dropTitle}</p>
            <p className="mt-1 text-xs text-muted">{t.dropHint}</p>

            <div className="mt-4">
              <button
                type="button"
                onClick={(e) => void handleLoadSample(e)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-surface px-3 py-1.5 text-xs font-medium text-ink shadow-sm transition hover:bg-subtle"
              >
                {t.loadSample}
              </button>
            </div>
          </div>
        ) : (
          <div className="flex items-center justify-between gap-4 rounded-xl border border-line bg-subtle px-4 py-3.5">
            <div className="flex min-w-0 items-center gap-3">
              <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-line bg-surface text-ink">
                <FileIcon className="h-4 w-4" />
              </div>
              <div className="min-w-0">
                <p className="truncate text-sm font-medium text-ink">{selectedFile.name}</p>
                <p className="text-xs text-muted">
                  {formatBytes(selectedFile.size)} · {chunkCount} {t.chunksLabel}
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={handleClearFile}
              aria-label={t.clearFile}
              title={t.clearFile}
              className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg text-muted transition hover:bg-surface hover:text-ink"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        )}

        {fileError && (
          <div className="flex items-center gap-2 rounded-xl border border-err/25 bg-err/10 px-3.5 py-2.5 text-xs text-err">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>{fileError}</span>
          </div>
        )}

        {/* 2-Way Segmented Delivery Mode */}
        <div className="space-y-2">
          <span className="block text-xs font-medium text-muted">{t.modeLabel}</span>
          <div className="grid grid-cols-1 gap-2 rounded-xl border border-line bg-subtle p-1.5 sm:grid-cols-2">
            {(
              [
                {
                  id: 'BlindRelaySwarm' as const,
                  title: t.blindRelayTitle,
                  desc: t.blindRelayDesc,
                },
                {
                  id: 'DirectQuic' as const,
                  title: t.directQuicTitle,
                  desc: t.directQuicDesc,
                },
              ] as const
            ).map((option) => {
              const active = routingMode === option.id;
              return (
                <button
                  key={option.id}
                  type="button"
                  onClick={() => setRoutingMode(option.id)}
                  className={`rounded-lg px-3.5 py-2.5 text-left transition ${
                    active
                      ? 'border border-line bg-surface text-ink shadow-sm'
                      : 'border border-transparent text-muted hover:text-ink'
                  }`}
                >
                  <div className="text-sm font-medium">{option.title}</div>
                  <div className="mt-0.5 text-xs text-muted">{option.desc}</div>
                </button>
              );
            })}
          </div>
        </div>

        {/* Collapsible Advanced Settings */}
        <div className="border-t border-line pt-4">
          <button
            type="button"
            onClick={() => setShowAdvanced((v) => !v)}
            className="flex w-full items-center justify-between text-xs font-medium text-muted transition hover:text-ink"
          >
            <span>{t.advancedToggle}</span>
            <ChevronDown
              className={`h-4 w-4 transition-transform ${showAdvanced ? 'rotate-180' : ''}`}
            />
          </button>

          {showAdvanced && (
            <div className="mt-4 space-y-5 rounded-xl border border-line bg-subtle p-4">
              {/* Reed-Solomon Sliders */}
              <div className="space-y-3">
                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                  <div>
                    <div className="mb-1.5 flex items-center justify-between text-xs">
                      <span className="text-muted">{t.dataShards}</span>
                      <span className="font-mono font-medium text-ink">{dataShards}</span>
                    </div>
                    <input
                      type="range"
                      min={2}
                      max={12}
                      step={1}
                      value={dataShards}
                      onChange={(e) => setDataShards(Number(e.target.value))}
                      className="clean-slider"
                    />
                  </div>

                  <div>
                    <div className="mb-1.5 flex items-center justify-between text-xs">
                      <span className="text-muted">{t.parityShards}</span>
                      <span className="font-mono font-medium text-ink">{parityShards}</span>
                    </div>
                    <input
                      type="range"
                      min={1}
                      max={8}
                      step={1}
                      value={parityShards}
                      onChange={(e) => setParityShards(Number(e.target.value))}
                      className="clean-slider"
                    />
                  </div>
                </div>
                <p className="text-xs text-muted">
                  {routingMode === 'BlindRelaySwarm' ? toleranceNote : t.directToleranceNote}
                </p>
              </div>

              {/* Escrow & Collateral */}
              <div className="grid grid-cols-1 gap-3 border-t border-line pt-4 sm:grid-cols-2">
                <label className="block space-y-1.5">
                  <span className="block text-xs text-muted">{t.escrowLabel}</span>
                  <input
                    type="number"
                    min={0}
                    step={50}
                    value={escrowAmount}
                    onChange={(e) => setEscrowAmount(Math.max(0, Number(e.target.value)))}
                    className="w-full rounded-lg border border-line bg-surface px-3 py-2 font-mono text-sm text-ink focus:outline-none"
                  />
                </label>

                <label className="block space-y-1.5">
                  <span className="block text-xs text-muted">{t.collateralLabel}</span>
                  <input
                    type="number"
                    min={0}
                    step={50}
                    value={collateralAmount}
                    onChange={(e) => setCollateralAmount(Math.max(0, Number(e.target.value)))}
                    className="w-full rounded-lg border border-line bg-surface px-3 py-2 font-mono text-sm text-ink focus:outline-none"
                  />
                </label>
              </div>

              {/* Fault Injection */}
              <div className="space-y-3 border-t border-line pt-4">
                <div>
                  <div className="mb-1.5 flex items-center justify-between text-xs">
                    <span className="text-muted">{t.simulateCrashesLabel}</span>
                    <span
                      className={`font-mono font-medium ${
                        simulateCrashes > parityShards ? 'text-err' : 'text-ink'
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

                <label className="flex cursor-pointer items-start gap-2.5 text-xs">
                  <input
                    type="checkbox"
                    checked={corruptChunkTest}
                    onChange={(e) => setCorruptChunkTest(e.target.checked)}
                    className="mt-0.5 h-4 w-4 rounded border-line bg-surface accent-current"
                  />
                  <span>
                    <span className="block font-medium text-ink">{t.corruptChunkLabel}</span>
                    <span className="block text-muted">{t.corruptChunkHint}</span>
                  </span>
                </label>
              </div>
            </div>
          )}
        </div>

        {/* Single Prominent Primary Action */}
        <button
          type="submit"
          disabled={!selectedFile || isSubmitting}
          className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-primary py-3 text-sm font-medium text-primary-fg transition hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-40"
        >
          {isSubmitting ? (
            <Loader2 className="h-4 w-4 animate-spin" />
          ) : (
            <Lock className="h-4 w-4" />
          )}
          <span>{isSubmitting ? t.submittingBtn : t.submitBtn}</span>
        </button>

        {systemState.session?.error && (
          <div className="flex items-start gap-2 rounded-xl border border-err/25 bg-err/10 px-3.5 py-2.5 text-xs text-err">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            <span>{systemState.session.error}</span>
          </div>
        )}
      </form>

      {/* Delivery Milestones + Completion Banner + Collapsed Technical Details */}
      {hasTransferActivity && (
        <section className="rounded-2xl border border-line bg-surface p-6 space-y-5 shadow-sm">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-ink">{t.progressTitle}</h2>
            {systemState.session && (
              <span className="text-xs text-muted">
                {formatBytes(systemState.session.file_size)}
              </span>
            )}
          </div>

          {/* 4-Column Human Milestone Strip */}
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            {t.milestones.map((m, idx) => {
              const status = computeMilestoneStatus(systemState.timeline, m.steps);
              const barColor =
                status === 'completed'
                  ? 'text-ok bg-current'
                  : status === 'failed'
                    ? 'text-err bg-current'
                    : status === 'in_progress'
                      ? 'text-warn bg-current'
                      : 'bg-subtle';
              const textColor =
                status === 'completed'
                  ? 'text-ok'
                  : status === 'failed'
                    ? 'text-err'
                    : status === 'in_progress'
                      ? 'text-warn'
                      : 'text-muted';

              return (
                <div key={m.id} className="space-y-2">
                  <div className={`h-1.5 w-full rounded-full transition-colors ${barColor}`} />
                  <div className="flex items-center gap-1.5 text-xs">
                    {status === 'completed' ? (
                      <Check className="h-3.5 w-3.5 shrink-0 text-ok" />
                    ) : status === 'in_progress' ? (
                      <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin text-warn" />
                    ) : status === 'failed' ? (
                      <X className="h-3.5 w-3.5 shrink-0 text-err" />
                    ) : (
                      <span className="font-mono text-muted">{idx + 1}.</span>
                    )}
                    <span
                      className={`truncate font-medium ${
                        status === 'pending' ? 'text-muted' : 'text-ink'
                      }`}
                    >
                      {m.label}
                    </span>
                  </div>
                  <div className={`text-[11px] ${textColor}`}>{t.statusLabels[status]}</div>
                </div>
              );
            })}
          </div>

          {/* Calm Completion Banner */}
          {isCompleted && systemState.zkp_certificate && (
            <div className="rounded-xl border border-ok/25 bg-ok/10 p-4 space-y-3">
              <div className="flex items-start gap-3">
                <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-ok" />
                <div className="space-y-0.5">
                  <p className="text-sm font-semibold text-ok">{t.successTitle}</p>
                  <p className="text-xs text-ink">{t.successDesc}</p>
                </div>
              </div>

              <div className="flex flex-wrap gap-2 pt-1">
                <button
                  type="button"
                  onClick={handleDownloadZkp}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-surface px-3.5 py-2 text-xs font-medium text-ink shadow-sm transition hover:bg-subtle"
                >
                  <Download className="h-3.5 w-3.5" />
                  <span>{t.downloadZkp}</span>
                </button>
                <button
                  type="button"
                  onClick={() => onOpenZkpInVerify(systemState.zkp_certificate!)}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-primary px-3.5 py-2 text-xs font-medium text-primary-fg transition hover:opacity-90"
                >
                  <span>{t.goToVerify}</span>
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          )}

          {/* Collapsed-by-default Technical Details (8 Steps & Digests) */}
          <details className="border-t border-line pt-4 group">
            <summary className="flex cursor-pointer list-none items-center justify-between text-xs font-medium text-muted transition hover:text-ink">
              <span>{t.techDetailsToggle}</span>
              <ChevronDown className="h-4 w-4 transition-transform group-open:rotate-180" />
            </summary>

            <div className="mt-4 space-y-4">
              {(systemState.session?.session_id || systemState.session?.c_transfer) && (
                <div className="flex flex-wrap gap-2">
                  {systemState.session?.session_id && (
                    <HashBadge
                      label={t.sessionIdLabel}
                      value={systemState.session.session_id}
                      accent="neutral"
                      copyLabel={t.copyLabel}
                      copiedLabel={t.copiedLabel}
                    />
                  )}
                  {systemState.session?.c_transfer && (
                    <HashBadge
                      label="C_transfer"
                      value={systemState.session.c_transfer}
                      accent="ok"
                      copyLabel={t.copyLabel}
                      copiedLabel={t.copiedLabel}
                    />
                  )}
                </div>
              )}

              <div className="divide-y divide-line rounded-xl border border-line bg-subtle px-4">
                {systemState.timeline.map((step) => {
                  const statusTone =
                    step.status === 'completed'
                      ? 'text-ok'
                      : step.status === 'failed'
                        ? 'text-err'
                        : step.status === 'in_progress'
                          ? 'text-warn'
                          : 'text-muted';

                  return (
                    <div key={step.step} className="space-y-1.5 py-3 text-xs">
                      <div className="flex items-center justify-between gap-3">
                        <div className="flex items-center gap-2 font-medium text-ink">
                          <span className="font-mono text-muted">0{step.step}</span>
                          <span>{t.stepLabels[step.step] ?? step.code}</span>
                        </div>
                        <div className="flex shrink-0 items-center gap-2 font-mono">
                          {typeof step.duration_ms === 'number' && (
                            <span className="text-muted">{step.duration_ms} ms</span>
                          )}
                          <span className={statusTone}>{t.statusLabels[step.status]}</span>
                        </div>
                      </div>

                      {step.detail && <p className="text-muted">{step.detail}</p>}

                      {step.artifact_value && (
                        <div>
                          <HashBadge
                            label={step.artifact_label ?? 'Hash'}
                            value={step.artifact_value}
                            accent={step.status === 'failed' ? 'err' : 'neutral'}
                            copyLabel={t.copyLabel}
                            copiedLabel={t.copiedLabel}
                          />
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          </details>
        </section>
      )}
    </div>
  );
};
