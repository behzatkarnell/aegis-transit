import type {
  AegisSystemState,
  AuditVerifyResult,
  BandwidthVoucherItem,
  ChunkVerificationItem,
  FraudSimulationResult,
  PurgeRelaysRequest,
  RelayNodeState,
  RelayStatus,
  SettlementRecordView,
  SimulateFraudRequest,
  StartTransferRequest,
  StepStatus,
  TimelineStep,
  ToggleRelayRequest,
  WsServerEvent,
  ZkDeliveryProof,
} from '../types/aegis';
import { byteLikeToHex } from '../utils/cryptoFormat';

const DEFAULT_STEP_CODES = [
  'HYBRID_PQ_KEM',
  'FAIRS_MERKLE_ENC',
  'ZK_LEDGER_COMMIT',
  'BLIND_MAILBOX_UPLOAD',
  'ANTI_POISON_RECONSTRUCT',
  'PRE_RECEIPT_SIG',
  'KEY_REVEAL_DISPUTE',
  'PURGE_ZKP_ISSUANCE',
] as const;

export function createDefaultTimeline(): TimelineStep[] {
  return DEFAULT_STEP_CODES.map((code, idx) => ({
    step: idx + 1,
    code,
    status: 'pending',
  }));
}

function getApiBase(): string {
  const configured = import.meta.env.VITE_AEGIS_API_URL as string | undefined;
  if (configured && configured.trim().length > 0) {
    return configured.trim().replace(/\/+$/, '');
  }
  return '';
}

export function buildApiUrl(path: string): string {
  const base = getApiBase();
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  return `${base}${normalizedPath}`;
}

export function buildWsUrl(): string {
  const base = getApiBase();
  if (base) {
    const wsBase = base.replace(/^http:/i, 'ws:').replace(/^https:/i, 'wss:');
    return `${wsBase}/api/ws`;
  }
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${proto}//${window.location.host}/api/ws`;
}

export class ApiError extends Error {
  public readonly statusCode: number;
  public readonly endpoint: string;

  constructor(message: string, statusCode: number, endpoint: string) {
    super(message);
    this.name = 'ApiError';
    this.statusCode = statusCode;
    this.endpoint = endpoint;
  }
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const url = buildApiUrl(path);
  const response = await fetch(url, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  });

  const rawText = await response.text();
  let parsed: unknown = null;
  if (rawText) {
    try {
      parsed = JSON.parse(rawText);
    } catch {
      if (!response.ok) {
        throw new ApiError(rawText || `HTTP ${response.status}`, response.status, path);
      }
      throw new ApiError(`Invalid JSON response from ${path}`, response.status, path);
    }
  }

  if (!response.ok) {
    const errObj = (parsed && typeof parsed === 'object' ? parsed : {}) as Record<string, unknown>;
    const msg =
      (typeof errObj.error === 'string' && errObj.error) ||
      (typeof errObj.message === 'string' && errObj.message) ||
      `HTTP ${response.status} ${response.statusText}`;
    throw new ApiError(msg, response.status, path);
  }

  return parsed as T;
}

function asHex(val: unknown): string {
  if (typeof val === 'string') return val;
  if (Array.isArray(val)) return byteLikeToHex(val as number[]);
  return '';
}

function normalizeStepStatus(raw: unknown): StepStatus {
  const s = String(raw ?? 'pending').toLowerCase();
  if (s === 'completed' || s === 'done' || s === 'success') return 'completed';
  if (s === 'in_progress' || s === 'running' || s === 'active') return 'in_progress';
  if (s === 'failed' || s === 'error' || s === 'slashed') return 'failed';
  return 'pending';
}

function normalizeRelayStatus(raw: unknown): RelayStatus {
  const s = String(raw ?? '').toUpperCase();
  if (s.includes('PURGE') || s.includes('ZEROIZE')) return 'ZEROIZED_PURGED';
  if (s.includes('OFFLINE') || s.includes('CRASH') || s.includes('DOWN')) return 'OFFLINE_CRASHED';
  return 'ONLINE_STORING';
}

export function normalizeTimeline(rawSteps: unknown): TimelineStep[] {
  const base = createDefaultTimeline();
  if (!Array.isArray(rawSteps)) return base;

  for (const item of rawSteps) {
    if (!item || typeof item !== 'object') continue;
    const obj = item as Record<string, unknown>;
    const stepNum = Number(obj.step ?? obj.index ?? 0);
    if (stepNum >= 1 && stepNum <= 8) {
      base[stepNum - 1] = {
        step: stepNum,
        code: typeof obj.code === 'string' ? obj.code : base[stepNum - 1].code,
        status: normalizeStepStatus(obj.status),
        detail: typeof obj.detail === 'string' ? obj.detail : typeof obj.message === 'string' ? obj.message : undefined,
        artifact_label: typeof obj.artifact_label === 'string' ? obj.artifact_label : undefined,
        artifact_value: typeof obj.artifact_value === 'string' ? obj.artifact_value : undefined,
        duration_ms: typeof obj.duration_ms === 'number' ? obj.duration_ms : undefined,
        updated_at_unix: typeof obj.updated_at_unix === 'number' ? obj.updated_at_unix : undefined,
      };
    }
  }
  return base;
}

export function normalizeRelays(rawRelays: unknown): RelayNodeState[] {
  if (!Array.isArray(rawRelays)) return [];
  return rawRelays.map((item, idx) => {
    const obj = (item && typeof item === 'object' ? item : {}) as Record<string, unknown>;
    return {
      index: typeof obj.index === 'number' ? obj.index : idx,
      relay_id: asHex(obj.relay_id) || `relay-${idx + 1}`,
      relay_evm_addr: asHex(obj.relay_evm_addr) || undefined,
      label: typeof obj.label === 'string' ? obj.label : `R-${String(idx + 1).padStart(2, '0')}`,
      status: normalizeRelayStatus(obj.status ?? (obj.online === false ? 'OFFLINE_CRASHED' : 'ONLINE_STORING')),
      shard_index: typeof obj.shard_index === 'number' ? obj.shard_index : idx,
      stored_bytes: Number(obj.stored_bytes ?? 0),
      purge_committed: Boolean(obj.purge_committed ?? false),
      last_heartbeat_unix: typeof obj.last_heartbeat_unix === 'number' ? obj.last_heartbeat_unix : undefined,
    };
  });
}

export function normalizeChunks(rawChunks: unknown): ChunkVerificationItem[] {
  if (!Array.isArray(rawChunks)) return [];
  return rawChunks.map((item, idx) => {
    const obj = (item && typeof item === 'object' ? item : {}) as Record<string, unknown>;
    const rawStatus = String(obj.status ?? 'pending').toLowerCase();
    const status =
      rawStatus === 'verified'
        ? 'verified'
        : rawStatus === 'corrupted' || rawStatus === 'rejected' || rawStatus === 'failed'
          ? 'corrupted'
          : rawStatus === 'in_transit' || rawStatus === 'active'
            ? 'in_transit'
            : 'pending';
    return {
      chunk_idx: typeof obj.chunk_idx === 'number' ? obj.chunk_idx : idx,
      size_bytes: Number(obj.size_bytes ?? 65536),
      blake3_hash: asHex(obj.blake3_hash),
      keccak_enc_leaf: asHex(obj.keccak_enc_leaf) || undefined,
      keccak_plain_leaf: asHex(obj.keccak_plain_leaf) || undefined,
      status,
      reason: typeof obj.reason === 'string' ? obj.reason : undefined,
    };
  });
}

export function normalizeVouchers(rawVouchers: unknown): BandwidthVoucherItem[] {
  if (!Array.isArray(rawVouchers)) return [];
  return rawVouchers.map((item) => {
    const obj = (item && typeof item === 'object' ? item : {}) as Record<string, unknown>;
    return {
      session_id: asHex(obj.session_id),
      relay_id: asHex(obj.relay_id),
      relay_evm_addr: asHex(obj.relay_evm_addr) || undefined,
      cumulative_bytes: Number(obj.cumulative_bytes ?? 0),
      cumulative_reward: (obj.cumulative_reward as string | number) ?? 0,
      voucher_nonce: Number(obj.voucher_nonce ?? 0),
      expiry: Number(obj.expiry ?? 0),
      signature_valid: typeof obj.signature_valid === 'boolean' ? obj.signature_valid : true,
    };
  });
}

export function normalizeSettlement(raw: unknown): SettlementRecordView | null {
  if (!raw || typeof raw !== 'object') return null;
  const obj = raw as Record<string, unknown>;
  const validStatuses = [
    'Committed',
    'PreReceiptSubmitted',
    'KeyRevealed',
    'Finalized',
    'DisputedSlashed',
    'ExpiredRefunded',
  ] as const;
  const rawStatus = String(obj.status ?? 'Committed');
  const status = (validStatuses.includes(rawStatus as (typeof validStatuses)[number])
    ? rawStatus
    : 'Committed') as SettlementRecordView['status'];

  return {
    session_id: asHex(obj.session_id),
    status,
    c_transfer: asHex(obj.c_transfer),
    r_enc: asHex(obj.r_enc),
    r_plain: asHex(obj.r_plain),
    k_commit: asHex(obj.k_commit),
    total_chunks: Number(obj.total_chunks ?? 0),
    sender_pub: asHex(obj.sender_pub),
    receiver_pub: asHex(obj.receiver_pub),
    escrow_payment: (obj.escrow_payment as string | number) ?? 0,
    sender_collateral: (obj.sender_collateral as string | number) ?? 0,
    voucher_pool_remaining: (obj.voucher_pool_remaining as string | number) ?? 0,
    t_receipt_deadline: Number(obj.t_receipt_deadline ?? 0),
    t_reveal_deadline: Number(obj.t_reveal_deadline ?? 0),
    t_dispute_window_secs: Number(obj.t_dispute_window_secs ?? 0),
    key_revealed_at: typeof obj.key_revealed_at === 'number' ? obj.key_revealed_at : null,
    revealed_k_file: obj.revealed_k_file ? asHex(obj.revealed_k_file) : null,
    pre_receipt_sig: obj.pre_receipt_sig ? asHex(obj.pre_receipt_sig) : null,
    dispute_fraud_chunk: typeof obj.dispute_fraud_chunk === 'number' ? obj.dispute_fraud_chunk : null,
    last_block_hash: asHex(obj.last_block_hash),
    block_height: Number(obj.block_height ?? 0),
    notary_quorum: Array.isArray(obj.notary_quorum)
      ? obj.notary_quorum.map((n, i) => {
          const no = (n && typeof n === 'object' ? n : {}) as Record<string, unknown>;
          return {
            notary_id: typeof no.notary_id === 'string' ? no.notary_id : `notary-${i + 1}`,
            ed25519_pub: asHex(no.ed25519_pub),
            signature: asHex(no.signature),
            verified: Boolean(no.verified ?? true),
            signed_at_unix: typeof no.signed_at_unix === 'number' ? no.signed_at_unix : undefined,
          };
        })
      : undefined,
    quorum_threshold: typeof obj.quorum_threshold === 'string' ? obj.quorum_threshold : undefined,
  };
}

export function normalizeSystemState(raw: unknown, prev?: AegisSystemState): AegisSystemState {
  const obj = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
  const rawSession = obj.session && typeof obj.session === 'object' ? (obj.session as Record<string, unknown>) : null;

  return {
    backend_online: true,
    node_id: typeof obj.node_id === 'string' ? obj.node_id : asHex(obj.node_id) || prev?.node_id,
    protocol_version: typeof obj.protocol_version === 'number' ? obj.protocol_version : prev?.protocol_version ?? 1,
    pq_suite: typeof obj.pq_suite === 'string' ? obj.pq_suite : prev?.pq_suite ?? 'Ed25519 + X25519 + ML-KEM-768 (FIPS 203)',
    ledger_height: typeof obj.ledger_height === 'number' ? obj.ledger_height : prev?.ledger_height,
    session: rawSession
      ? {
          session_id: asHex(rawSession.session_id),
          routing_mode: rawSession.routing_mode === 'DirectQuic' ? 'DirectQuic' : 'BlindRelaySwarm',
          data_shards: Number(rawSession.data_shards ?? 6),
          parity_shards: Number(rawSession.parity_shards ?? 4),
          file_size: Number(rawSession.file_size ?? 0),
          chunk_size: Number(rawSession.chunk_size ?? 65536),
          total_chunks: Number(rawSession.total_chunks ?? 0),
          mailbox_id: rawSession.mailbox_id ? asHex(rawSession.mailbox_id) : undefined,
          c_transfer: rawSession.c_transfer ? asHex(rawSession.c_transfer) : undefined,
          k_commit: rawSession.k_commit ? asHex(rawSession.k_commit) : undefined,
          r_plain: rawSession.r_plain ? asHex(rawSession.r_plain) : undefined,
          r_enc: rawSession.r_enc ? asHex(rawSession.r_enc) : undefined,
          r_blake3_enc: rawSession.r_blake3_enc ? asHex(rawSession.r_blake3_enc) : undefined,
          purge_commit: rawSession.purge_commit ? asHex(rawSession.purge_commit) : undefined,
          purge_executed: Boolean(rawSession.purge_executed ?? false),
          active: Boolean(rawSession.active ?? false),
          completed: Boolean(rawSession.completed ?? false),
          error: typeof rawSession.error === 'string' ? rawSession.error : null,
        }
      : prev?.session ?? null,
    timeline: obj.timeline ? normalizeTimeline(obj.timeline) : prev?.timeline ?? createDefaultTimeline(),
    chunks: obj.chunks ? normalizeChunks(obj.chunks) : prev?.chunks ?? [],
    relays: obj.relays ? normalizeRelays(obj.relays) : prev?.relays ?? [],
    vouchers: obj.vouchers ? normalizeVouchers(obj.vouchers) : prev?.vouchers ?? [],
    settlement: obj.settlement ? normalizeSettlement(obj.settlement) : prev?.settlement ?? null,
    last_fraud_proof: obj.last_fraud_proof
      ? normalizeFraudResult(obj.last_fraud_proof)
      : prev?.last_fraud_proof ?? null,
    zkp_certificate: obj.zkp_certificate
      ? (obj.zkp_certificate as ZkDeliveryProof)
      : prev?.zkp_certificate ?? null,
  };
}

export function normalizeFraudResult(raw: unknown): FraudSimulationResult {
  const obj = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
  const encRaw = (obj.merkle_proof_enc && typeof obj.merkle_proof_enc === 'object'
    ? obj.merkle_proof_enc
    : {}) as Record<string, unknown>;
  const plainRaw = (obj.merkle_proof_plain && typeof obj.merkle_proof_plain === 'object'
    ? obj.merkle_proof_plain
    : {}) as Record<string, unknown>;

  return {
    session_id: asHex(obj.session_id),
    status: (typeof obj.status === 'string' ? obj.status : 'DisputedSlashed') as FraudSimulationResult['status'],
    corrupted_chunk_idx: Number(obj.corrupted_chunk_idx ?? obj.chunk_idx ?? 0),
    merkle_proof_enc: {
      leaf_index: Number(encRaw.leaf_index ?? 0),
      total_leaves: Number(encRaw.total_leaves ?? 1),
      leaf_hash: asHex(encRaw.leaf_hash),
      siblings: Array.isArray(encRaw.siblings) ? encRaw.siblings.map(asHex) : [],
    },
    merkle_proof_plain: {
      leaf_index: Number(plainRaw.leaf_index ?? 0),
      total_leaves: Number(plainRaw.total_leaves ?? 1),
      leaf_hash: asHex(plainRaw.leaf_hash),
      siblings: Array.isArray(plainRaw.siblings) ? plainRaw.siblings.map(asHex) : [],
    },
    r_enc: asHex(obj.r_enc),
    r_plain: asHex(obj.r_plain),
    expected_plain_leaf_hash: obj.expected_plain_leaf_hash ? asHex(obj.expected_plain_leaf_hash) : undefined,
    slashed_collateral: (obj.slashed_collateral as string | number) ?? 0,
    refunded_escrow: (obj.refunded_escrow as string | number) ?? 0,
    block_height: typeof obj.block_height === 'number' ? obj.block_height : undefined,
    tx_hash: obj.tx_hash ? asHex(obj.tx_hash) : undefined,
    message: typeof obj.message === 'string' ? obj.message : undefined,
    settlement: obj.settlement ? normalizeSettlement(obj.settlement) ?? undefined : undefined,
  };
}

export function normalizeAuditResult(raw: unknown): AuditVerifyResult {
  const obj = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
  const privRaw = (obj.privacy_guarantees && typeof obj.privacy_guarantees === 'object'
    ? obj.privacy_guarantees
    : {}) as Record<string, unknown>;

  const valid = Boolean(obj.valid ?? false);
  return {
    valid,
    groth16_snark_valid: Boolean(obj.groth16_snark_valid ?? valid),
    pre_receipt_sig_valid: Boolean(obj.pre_receipt_sig_valid ?? valid),
    c_transfer_ledger_match: Boolean(obj.c_transfer_ledger_match ?? valid),
    k_commit_binding_valid: Boolean(obj.k_commit_binding_valid ?? valid),
    privacy_guarantees: {
      file_content_hidden: Boolean(privRaw.file_content_hidden ?? true),
      filename_hidden: Boolean(privRaw.filename_hidden ?? true),
      k_file_hidden: Boolean(privRaw.k_file_hidden ?? true),
      salt_256_hidden: Boolean(privRaw.salt_256_hidden ?? true),
    },
    session_id: asHex(obj.session_id),
    c_transfer: asHex(obj.c_transfer),
    k_commit: asHex(obj.k_commit),
    r_plain: asHex(obj.r_plain),
    r_enc: asHex(obj.r_enc),
    sender_pub: obj.sender_pub ? asHex(obj.sender_pub) : undefined,
    receiver_pub: obj.receiver_pub ? asHex(obj.receiver_pub) : undefined,
    generated_at_unix: typeof obj.generated_at_unix === 'number' ? obj.generated_at_unix : undefined,
    verified_at_unix: typeof obj.verified_at_unix === 'number' ? obj.verified_at_unix : undefined,
    details: typeof obj.details === 'string' ? obj.details : undefined,
    error_message: typeof obj.error_message === 'string' ? obj.error_message : undefined,
  };
}

export const aegisApi = {
  async getStatus(prev?: AegisSystemState): Promise<AegisSystemState> {
    const raw = await requestJson<unknown>('/api/status', { method: 'GET' });
    return normalizeSystemState(raw, prev);
  },

  async startTransfer(req: StartTransferRequest, prev?: AegisSystemState): Promise<AegisSystemState> {
    const raw = await requestJson<unknown>('/api/transfer/start', {
      method: 'POST',
      body: JSON.stringify(req),
    });
    return normalizeSystemState(raw, prev);
  },

  async simulateFraud(req: SimulateFraudRequest): Promise<FraudSimulationResult> {
    const raw = await requestJson<unknown>('/api/transfer/simulate-fraud', {
      method: 'POST',
      body: JSON.stringify(req),
    });
    return normalizeFraudResult(raw);
  },

  async toggleRelay(req: ToggleRelayRequest): Promise<RelayNodeState[]> {
    const raw = await requestJson<Record<string, unknown>>('/api/relays/toggle', {
      method: 'POST',
      body: JSON.stringify(req),
    });
    return normalizeRelays(raw.relays ?? raw);
  },

  async purgeRelays(req: PurgeRelaysRequest): Promise<{ relays: RelayNodeState[]; message?: string }> {
    const raw = await requestJson<Record<string, unknown>>('/api/relays/purge', {
      method: 'POST',
      body: JSON.stringify(req),
    });
    return {
      relays: normalizeRelays(raw.relays ?? []),
      message: typeof raw.message === 'string' ? raw.message : undefined,
    };
  },

  async verifyAudit(certificate: ZkDeliveryProof): Promise<AuditVerifyResult> {
    const raw = await requestJson<unknown>('/api/audit/verify', {
      method: 'POST',
      body: JSON.stringify(certificate),
    });
    return normalizeAuditResult(raw);
  },
};

export function applyWsEventToState(prev: AegisSystemState, event: WsServerEvent): AegisSystemState {
  // Full state snapshot push
  if (event.state) {
    return normalizeSystemState(event.state, prev);
  }
  const payloadObj =
    event.payload && typeof event.payload === 'object'
      ? (event.payload as Record<string, unknown>)
      : event.data && typeof event.data === 'object'
        ? (event.data as Record<string, unknown>)
        : null;

  if (payloadObj && (payloadObj.timeline || payloadObj.relays || payloadObj.session || payloadObj.settlement)) {
    return normalizeSystemState(payloadObj, prev);
  }

  let next: AegisSystemState = { ...prev, backend_online: true };

  if (event.timeline) {
    next = { ...next, timeline: normalizeTimeline(event.timeline) };
  }
  if (event.chunks) {
    next = { ...next, chunks: normalizeChunks(event.chunks) };
  }
  if (event.relays) {
    next = { ...next, relays: normalizeRelays(event.relays) };
  }
  if (event.vouchers) {
    next = { ...next, vouchers: normalizeVouchers(event.vouchers) };
  }
  if (event.settlement) {
    next = { ...next, settlement: normalizeSettlement(event.settlement) };
  }
  if (event.zkp_certificate) {
    next = { ...next, zkp_certificate: event.zkp_certificate };
  }
  if (event.fraud_proof) {
    next = { ...next, last_fraud_proof: normalizeFraudResult(event.fraud_proof) };
  }

  // Incremental step update event
  const stepNum = event.step ?? (payloadObj ? Number(payloadObj.step ?? 0) : 0);
  const stepStatusRaw = event.status ?? (payloadObj ? payloadObj.status : undefined);
  if (stepNum >= 1 && stepNum <= 8 && stepStatusRaw !== undefined) {
    const updatedTimeline = next.timeline.map((s) =>
      s.step === stepNum
        ? {
            ...s,
            status: normalizeStepStatus(stepStatusRaw),
            detail:
              typeof event.message === 'string'
                ? event.message
                : payloadObj && typeof payloadObj.detail === 'string'
                  ? payloadObj.detail
                  : s.detail,
            artifact_label:
              payloadObj && typeof payloadObj.artifact_label === 'string'
                ? payloadObj.artifact_label
                : s.artifact_label,
            artifact_value:
              payloadObj && typeof payloadObj.artifact_value === 'string'
                ? payloadObj.artifact_value
                : s.artifact_value,
          }
        : s
    );
    next = { ...next, timeline: updatedTimeline };
  }

  return next;
}
