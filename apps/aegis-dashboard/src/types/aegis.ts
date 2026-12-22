export type Language = 'tr' | 'en';

export type ThemeMode = 'dark' | 'light';

export type TabId = 'send' | 'simulate' | 'verify';

export type RoutingMode = 'DirectQuic' | 'BlindRelaySwarm';

export type SettlementStatus =
  | 'Committed'
  | 'PreReceiptSubmitted'
  | 'KeyRevealed'
  | 'Finalized'
  | 'DisputedSlashed'
  | 'ExpiredRefunded';

export type RelayStatus = 'ONLINE_STORING' | 'OFFLINE_CRASHED' | 'ZEROIZED_PURGED';

export type StepStatus = 'pending' | 'in_progress' | 'completed' | 'failed';

export type ChunkStatus = 'verified' | 'corrupted' | 'in_transit' | 'pending';

export type ByteLike = string | number[];

export interface TimelineStep {
  step: number;
  code: string;
  status: StepStatus;
  detail?: string;
  artifact_label?: string;
  artifact_value?: string;
  duration_ms?: number;
  updated_at_unix?: number;
}

export interface ChunkVerificationItem {
  chunk_idx: number;
  size_bytes: number;
  blake3_hash: string;
  keccak_enc_leaf?: string;
  keccak_plain_leaf?: string;
  status: ChunkStatus;
  reason?: string;
}

export interface RelayNodeState {
  index: number;
  relay_id: string;
  relay_evm_addr?: string;
  label?: string;
  status: RelayStatus;
  shard_index?: number;
  stored_bytes: number;
  purge_committed: boolean;
  last_heartbeat_unix?: number;
}

export interface BandwidthVoucherItem {
  session_id: string;
  relay_id: string;
  relay_evm_addr?: string;
  cumulative_bytes: number;
  cumulative_reward: string | number;
  voucher_nonce: number;
  expiry: number;
  signature_valid?: boolean;
}

export interface NotaryQuorumSig {
  notary_id: string;
  ed25519_pub: string;
  signature: string;
  verified: boolean;
  signed_at_unix?: number;
}

export interface SettlementRecordView {
  session_id: string;
  status: SettlementStatus;
  c_transfer: string;
  r_enc: string;
  r_plain: string;
  k_commit: string;
  total_chunks: number;
  sender_pub: string;
  receiver_pub: string;
  escrow_payment: string | number;
  sender_collateral: string | number;
  voucher_pool_remaining: string | number;
  t_receipt_deadline: number;
  t_reveal_deadline: number;
  t_dispute_window_secs: number;
  key_revealed_at?: number | null;
  revealed_k_file?: string | null;
  pre_receipt_sig?: string | null;
  dispute_fraud_chunk?: number | null;
  last_block_hash: string;
  block_height: number;
  notary_quorum?: NotaryQuorumSig[];
  quorum_threshold?: string;
}

export interface MerkleProofView {
  leaf_index: number;
  total_leaves: number;
  leaf_hash: string;
  siblings: string[];
}

export interface FraudSimulationResult {
  session_id: string;
  status: SettlementStatus;
  corrupted_chunk_idx: number;
  merkle_proof_enc: MerkleProofView;
  merkle_proof_plain: MerkleProofView;
  r_enc: string;
  r_plain: string;
  expected_plain_leaf_hash?: string;
  slashed_collateral: string | number;
  refunded_escrow: string | number;
  block_height?: number;
  tx_hash?: string;
  message?: string;
  settlement?: SettlementRecordView;
}

export interface ZkDeliveryProof {
  version: number;
  session_id: ByteLike;
  c_transfer: ByteLike;
  k_commit: ByteLike;
  r_plain: ByteLike;
  r_enc: ByteLike;
  sender_pub: ByteLike;
  receiver_pub: ByteLike;
  pre_receipt_sig: ByteLike;
  groth16_proof_bytes: ByteLike;
  groth16_vk_bytes: ByteLike;
  public_inputs_bytes: ByteLike;
  generated_at_unix: number;
}

export interface AuditPrivacyCheck {
  file_content_hidden: boolean;
  filename_hidden: boolean;
  k_file_hidden: boolean;
  salt_256_hidden: boolean;
}

export interface AuditVerifyResult {
  valid: boolean;
  groth16_snark_valid: boolean;
  pre_receipt_sig_valid: boolean;
  c_transfer_ledger_match: boolean;
  k_commit_binding_valid: boolean;
  privacy_guarantees: AuditPrivacyCheck;
  session_id: string;
  c_transfer: string;
  k_commit: string;
  r_plain: string;
  r_enc: string;
  sender_pub?: string;
  receiver_pub?: string;
  generated_at_unix?: number;
  verified_at_unix?: number;
  details?: string;
  error_message?: string;
}

export interface TransferSessionSummary {
  session_id: string;
  routing_mode: RoutingMode;
  data_shards: number;
  parity_shards: number;
  file_size: number;
  chunk_size: number;
  total_chunks: number;
  mailbox_id?: string;
  c_transfer?: string;
  k_commit?: string;
  r_plain?: string;
  r_enc?: string;
  r_blake3_enc?: string;
  purge_commit?: string;
  purge_executed?: boolean;
  active: boolean;
  completed: boolean;
  error?: string | null;
}

export interface AegisSystemState {
  backend_online: boolean;
  node_id?: string;
  protocol_version?: number;
  pq_suite?: string;
  ledger_height?: number;
  session?: TransferSessionSummary | null;
  timeline: TimelineStep[];
  chunks: ChunkVerificationItem[];
  relays: RelayNodeState[];
  vouchers: BandwidthVoucherItem[];
  settlement?: SettlementRecordView | null;
  last_fraud_proof?: FraudSimulationResult | null;
  zkp_certificate?: ZkDeliveryProof | null;
}

export interface StartTransferRequest {
  filename: string;
  mime_type: string;
  file_size: number;
  data_base64: string;
  routing_mode: RoutingMode;
  data_shards: number;
  parity_shards: number;
  escrow_amount: number;
  collateral_amount: number;
  simulate_crashes: number;
  corrupt_chunk_test: boolean;
}

export interface ToggleRelayRequest {
  relay_index: number;
  relay_id?: string;
  online?: boolean;
}

export interface PurgeRelaysRequest {
  session_id?: string;
  mailbox_id?: string;
  relay_id?: string;
}

export interface SimulateFraudRequest {
  session_id?: string;
  corrupt_chunk_idx?: number;
}

export interface WsServerEvent {
  type?: string;
  event?: string;
  payload?: unknown;
  data?: unknown;
  step?: number;
  status?: string;
  state?: unknown;
  timeline?: TimelineStep[];
  chunks?: ChunkVerificationItem[];
  relays?: RelayNodeState[];
  vouchers?: BandwidthVoucherItem[];
  settlement?: SettlementRecordView;
  zkp_certificate?: ZkDeliveryProof;
  fraud_proof?: FraudSimulationResult;
  message?: string;
}
