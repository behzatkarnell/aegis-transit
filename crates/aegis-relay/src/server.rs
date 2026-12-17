//! Axum HTTP server, routes, and background TTL zeroize reaper for `aegis-relay`.

use crate::circuit::{
    CircuitCloseRequest, CircuitCloseResponse, CircuitRecvResponse, CircuitRelayHub,
    CircuitReservation, CircuitReserveRequest, CircuitRole, CircuitSendRequest,
    CircuitSendResponse, DEFAULT_MAX_CIRCUIT_BYTES, DEFAULT_MAX_CIRCUIT_FRAMES,
};
use crate::storage::{PurgeOutcome, RelayStorage};
use crate::vouchers::VoucherBook;
use aegis_types::{
    AegisError, AegisResult, BandwidthVoucher, EncryptedShard, MailboxId, NodeId, PurgeToken,
    SecretKeyProfile, TransferManifest,
};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tower_http::cors::CorsLayer;

const MAX_HTTP_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Configuration for `BlindRelayServer`.
#[derive(Clone, Debug)]
pub struct RelayConfig {
    pub listen_addr: SocketAddr,
    pub storage_dir: PathBuf,
    pub max_storage_bytes: u64,
    pub default_ttl_secs: u64,
    pub reaper_interval: Duration,
    pub relay_profile: SecretKeyProfile,
}

/// Response returned by `GET /health`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayHealthResponse {
    pub relay_id: NodeId,
    pub relay_evm_addr: [u8; 20],
    pub stored_shards: usize,
    pub stored_manifests: usize,
    pub used_bytes: u64,
    pub max_bytes: u64,
    pub total_zeroized_bytes: u64,
    pub purged_mailboxes_count: usize,
}

/// Payload accepted by `POST /v1/mailbox/:mailbox_hex/shard`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ShardUploadRequest {
    pub shard: EncryptedShard,
    pub voucher: BandwidthVoucher,
}

/// Response returned by `POST /v1/mailbox/:mailbox_hex/shard`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardUploadResponse {
    pub mailbox_id: MailboxId,
    pub shard_index: usize,
    pub stored_bytes: u64,
    pub voucher_nonce: u64,
}

/// Response returned by `POST /v1/mailbox/:mailbox_hex/manifest`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestUploadResponse {
    pub stored: bool,
    pub mailbox_id: MailboxId,
    pub size_bytes: u64,
}

/// Response returned by `POST /v1/voucher`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoucherAckResponse {
    pub accepted: bool,
    pub voucher_nonce: u64,
    pub cumulative_reward: u128,
}

/// Shared application state for `BlindRelayServer`.
pub struct RelayAppState {
    pub relay_id: NodeId,
    pub relay_evm_addr: [u8; 20],
    pub storage: Arc<RelayStorage>,
    pub vouchers: Arc<VoucherBook>,
    pub circuits: Arc<CircuitRelayHub>,
    pub in_memory_only: bool,
    pub require_vouchers: bool,
}

impl RelayAppState {
    pub fn is_ephemeral(&self) -> bool {
        self.in_memory_only && !self.require_vouchers
    }

    pub fn drain_settleable_vouchers(&self) -> Vec<BandwidthVoucher> {
        self.vouchers.drain_settleable_vouchers()
    }

    pub fn health(&self) -> RelayHealthResponse {
        RelayHealthResponse {
            relay_id: self.relay_id,
            relay_evm_addr: self.relay_evm_addr,
            stored_shards: self.storage.stored_shards_count(),
            stored_manifests: self.storage.stored_manifests_count(),
            used_bytes: self.storage.used_bytes(),
            max_bytes: self.storage.max_storage_bytes(),
            total_zeroized_bytes: self.storage.total_zeroized_bytes(),
            purged_mailboxes_count: self.storage.purged_mailboxes().len(),
        }
    }
}

/// Handle to a running `BlindRelayServer` bound on a live TCP socket.
pub struct RelayHandle {
    addr: SocketAddr,
    state: Arc<RelayAppState>,
    server_shutdown: Option<oneshot::Sender<()>>,
    reaper_shutdown: Option<oneshot::Sender<()>>,
    server_task: JoinHandle<()>,
    reaper_task: JoinHandle<()>,
}

impl RelayHandle {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn relay_id(&self) -> NodeId {
        self.state.relay_id
    }

    pub fn state(&self) -> &Arc<RelayAppState> {
        &self.state
    }

    /// Waits up to `timeout` for `mailbox_id` to be purged via `PurgeToken` (or TTL reaper).
    pub async fn wait_for_mailbox_purge(&self, mailbox_id: &MailboxId, timeout: Duration) -> bool {
        self.state
            .storage
            .wait_for_mailbox_purge(mailbox_id, timeout)
            .await
    }

    pub async fn shutdown(mut self) -> AegisResult<()> {
        if let Some(tx) = self.reaper_shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(tx) = self.server_shutdown.take() {
            let _ = tx.send(());
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), self.reaper_task).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), self.server_task).await;
        Ok(())
    }
}

/// Blind Ephemeral Relay HTTP server with TTL reaper, PurgeToken zeroization, and bandwidth vouchers.
pub struct BlindRelayServer;

impl BlindRelayServer {
    pub async fn start(config: RelayConfig) -> AegisResult<RelayHandle> {
        Self::start_with_mode(config, false, true).await
    }

    /// Starts a `BlindRelayServer` with explicit RAM-only and voucher-requirement controls.
    pub async fn start_with_mode(
        config: RelayConfig,
        in_memory_only: bool,
        require_vouchers: bool,
    ) -> AegisResult<RelayHandle> {
        let storage = if in_memory_only {
            Arc::new(RelayStorage::new_ephemeral(
                config.max_storage_bytes,
                config.default_ttl_secs,
            ))
        } else {
            Arc::new(RelayStorage::new(
                config.storage_dir.clone(),
                config.max_storage_bytes,
                config.default_ttl_secs,
            )?)
        };
        Self::start_with_storage(
            config.listen_addr,
            config.default_ttl_secs,
            config.reaper_interval,
            config.relay_profile,
            storage,
            in_memory_only,
            require_vouchers,
        )
        .await
    }

    /// Starts a RAM-only, zero-voucher ephemeral relay for Lite Mode (`--mode ephemeral`).
    pub async fn start_ephemeral(
        listen_addr: SocketAddr,
        max_storage_bytes: u64,
        default_ttl_secs: u64,
        reaper_interval: Duration,
        relay_profile: SecretKeyProfile,
    ) -> AegisResult<RelayHandle> {
        let storage = Arc::new(RelayStorage::new_ephemeral(
            max_storage_bytes,
            default_ttl_secs,
        ));
        Self::start_with_storage(
            listen_addr,
            default_ttl_secs,
            reaper_interval,
            relay_profile,
            storage,
            true,
            false,
        )
        .await
    }

    async fn start_with_storage(
        listen_addr: SocketAddr,
        default_ttl_secs: u64,
        reaper_interval: Duration,
        relay_profile: SecretKeyProfile,
        storage: Arc<RelayStorage>,
        in_memory_only: bool,
        require_vouchers: bool,
    ) -> AegisResult<RelayHandle> {
        let relay_id = relay_profile.public_bundle.node_id();
        let relay_evm_addr = relay_profile.public_bundle.evm_address;
        let vouchers = Arc::new(VoucherBook::new(relay_id, relay_evm_addr));
        let circuits = Arc::new(CircuitRelayHub::new(
            relay_id,
            default_ttl_secs,
            DEFAULT_MAX_CIRCUIT_BYTES,
            DEFAULT_MAX_CIRCUIT_FRAMES,
        ));
        let state = Arc::new(RelayAppState {
            relay_id,
            relay_evm_addr,
            storage: Arc::clone(&storage),
            vouchers,
            circuits: Arc::clone(&circuits),
            in_memory_only,
            require_vouchers,
        });

        let listener = tokio::net::TcpListener::bind(listen_addr)
            .await
            .map_err(|e| AegisError::Relay(format!("relay bind {listen_addr} failed: {e}")))?;
        let addr = listener
            .local_addr()
            .map_err(|e| AegisError::Relay(format!("relay local_addr failed: {e}")))?;

        let router = Self::build_router(Arc::clone(&state));
        let (server_shutdown_tx, server_shutdown_rx) = oneshot::channel::<()>();
        let (reaper_shutdown_tx, mut reaper_shutdown_rx) = oneshot::channel::<()>();

        let reaper_storage = Arc::clone(&storage);
        let reaper_circuits = Arc::clone(&circuits);
        let interval_dur = reaper_interval.max(Duration::from_millis(25));
        let reaper_task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval_dur);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = &mut reaper_shutdown_rx => {
                        break;
                    }
                    _ = ticker.tick() => {
                        let _ = reaper_storage.sweep_expired();
                        let _ = reaper_circuits.sweep_expired();
                    }
                }
            }
        });

        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    let _ = server_shutdown_rx.await;
                })
                .await;
        });

        Ok(RelayHandle {
            addr,
            state,
            server_shutdown: Some(server_shutdown_tx),
            reaper_shutdown: Some(reaper_shutdown_tx),
            server_task,
            reaper_task,
        })
    }

    pub fn build_router(state: Arc<RelayAppState>) -> Router {
        Router::new()
            .route("/health", get(handle_health))
            .route(
                "/v1/mailbox/:mailbox_hex/manifest",
                post(handle_upload_manifest).get(handle_get_manifest),
            )
            .route("/v1/mailbox/:mailbox_hex/shard", post(handle_upload_shard))
            .route("/v1/mailbox/:mailbox_hex/shards", get(handle_get_shards))
            .route("/v1/mailbox/:mailbox_hex/purge", post(handle_purge_mailbox))
            .route("/v1/voucher", post(handle_submit_voucher))
            .route("/v1/vouchers/highest", get(handle_get_highest_vouchers))
            .route("/v1/circuit/reserve", post(handle_circuit_reserve))
            .route("/v1/circuit/:circuit_id/send", post(handle_circuit_send))
            .route("/v1/circuit/:circuit_id/recv", get(handle_circuit_recv))
            .route("/v1/circuit/:circuit_id/close", post(handle_circuit_close))
            .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
            .layer(CorsLayer::permissive())
            .with_state(state)
    }
}

struct RelayHttpError(AegisError);

impl From<AegisError> for RelayHttpError {
    fn from(value: AegisError) -> Self {
        Self(value)
    }
}

impl IntoResponse for RelayHttpError {
    fn into_response(self) -> Response {
        let status = match &self.0 {
            AegisError::Crypto(_) => StatusCode::FORBIDDEN,
            AegisError::IntegrityFailure { .. } => StatusCode::BAD_REQUEST,
            AegisError::Timeout(_) => StatusCode::BAD_REQUEST,
            AegisError::Serialization(_) => StatusCode::BAD_REQUEST,
            AegisError::Relay(msg) => {
                let lower = msg.to_ascii_lowercase();
                if lower.contains("not found") {
                    StatusCode::NOT_FOUND
                } else if lower.contains("capacity") || lower.contains("max_storage_bytes") {
                    StatusCode::INSUFFICIENT_STORAGE
                } else if lower.contains("conflict") || lower.contains("replay") {
                    StatusCode::CONFLICT
                } else {
                    StatusCode::BAD_REQUEST
                }
            }
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        let body = serde_json::json!({ "error": self.0.to_string() });
        (status, Json(body)).into_response()
    }
}

fn decode_body<T: serde::de::DeserializeOwned>(
    headers: &HeaderMap,
    bytes: &Bytes,
) -> AegisResult<T> {
    let is_bincode = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.starts_with("application/octet-stream"))
        .unwrap_or(false);
    if is_bincode {
        bincode::deserialize(bytes)
            .map_err(|e| AegisError::Serialization(format!("bincode decode error: {e}")))
    } else {
        serde_json::from_slice(bytes)
            .map_err(|e| AegisError::Serialization(format!("json decode error: {e}")))
    }
}

async fn handle_health(State(state): State<Arc<RelayAppState>>) -> Json<RelayHealthResponse> {
    Json(state.health())
}

async fn handle_upload_manifest(
    State(state): State<Arc<RelayAppState>>,
    AxumPath(mailbox_hex): AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<ManifestUploadResponse>, RelayHttpError> {
    let mailbox_id = MailboxId::from_hex(&mailbox_hex)?;
    let manifest: TransferManifest = decode_body(&headers, &body)?;
    let size_bytes = state.storage.store_manifest(mailbox_id, &manifest)?;
    Ok(Json(ManifestUploadResponse {
        stored: true,
        mailbox_id,
        size_bytes,
    }))
}

async fn handle_get_manifest(
    State(state): State<Arc<RelayAppState>>,
    AxumPath(mailbox_hex): AxumPath<String>,
) -> Result<Json<TransferManifest>, RelayHttpError> {
    let mailbox_id = MailboxId::from_hex(&mailbox_hex)?;
    match state.storage.fetch_manifest(&mailbox_id)? {
        Some(m) => Ok(Json(m)),
        None => Err(AegisError::Relay("manifest not found or expired".into()).into()),
    }
}

async fn handle_upload_shard(
    State(state): State<Arc<RelayAppState>>,
    AxumPath(mailbox_hex): AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<ShardUploadResponse>, RelayHttpError> {
    let mailbox_id = MailboxId::from_hex(&mailbox_hex)?;
    if state.require_vouchers {
        let req: ShardUploadRequest = decode_body(&headers, &body)?;

        // Validate shard integrity, expiry, purge state, and storage capacity BEFORE recording voucher
        state
            .storage
            .precheck_shard_upload(mailbox_id, &req.shard)?;

        // Verify and record cumulative BandwidthVoucher (rejects expired, invalid sig, or lower/replayed nonce)
        let accepted_voucher = state.vouchers.submit_voucher(req.voucher)?;
        let stored_bytes = state.storage.store_shard(mailbox_id, &req.shard)?;

        Ok(Json(ShardUploadResponse {
            mailbox_id,
            shard_index: req.shard.shard_index,
            stored_bytes,
            voucher_nonce: accepted_voucher.voucher_nonce,
        }))
    } else {
        // Ephemeral Lite Mode: accept either ShardUploadRequest (with optional dummy voucher)
        // or bare EncryptedShard without enforcing cumulative voucher validation, while STILL
        // enforcing BLAKE3 digest, ephemeral Ed25519 signature, TTL, capacity, and PurgeToken.
        let (shard, voucher_nonce) = match decode_body::<ShardUploadRequest>(&headers, &body) {
            Ok(req) => (req.shard, req.voucher.voucher_nonce),
            Err(_) => (decode_body::<EncryptedShard>(&headers, &body)?, 0),
        };
        state.storage.precheck_shard_upload(mailbox_id, &shard)?;
        let stored_bytes = state.storage.store_shard(mailbox_id, &shard)?;
        Ok(Json(ShardUploadResponse {
            mailbox_id,
            shard_index: shard.shard_index,
            stored_bytes,
            voucher_nonce,
        }))
    }
}

async fn handle_get_shards(
    State(state): State<Arc<RelayAppState>>,
    AxumPath(mailbox_hex): AxumPath<String>,
) -> Result<Json<Vec<EncryptedShard>>, RelayHttpError> {
    let mailbox_id = MailboxId::from_hex(&mailbox_hex)?;
    let shards = state.storage.fetch_shards(&mailbox_id)?;
    Ok(Json(shards))
}

async fn handle_purge_mailbox(
    State(state): State<Arc<RelayAppState>>,
    AxumPath(mailbox_hex): AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<PurgeOutcome>, RelayHttpError> {
    let mailbox_id = MailboxId::from_hex(&mailbox_hex)?;
    let token: PurgeToken = decode_body(&headers, &body)?;
    let outcome = state.storage.purge_mailbox(&mailbox_id, &token)?;
    Ok(Json(outcome))
}

async fn handle_submit_voucher(
    State(state): State<Arc<RelayAppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<VoucherAckResponse>, RelayHttpError> {
    let voucher: BandwidthVoucher = decode_body(&headers, &body)?;
    let accepted = state.vouchers.submit_voucher(voucher)?;
    Ok(Json(VoucherAckResponse {
        accepted: true,
        voucher_nonce: accepted.voucher_nonce,
        cumulative_reward: accepted.cumulative_reward,
    }))
}

async fn handle_get_highest_vouchers(
    State(state): State<Arc<RelayAppState>>,
) -> Json<Vec<BandwidthVoucher>> {
    Json(state.vouchers.highest_vouchers())
}

#[derive(Debug, Deserialize)]
struct CircuitRecvQuery {
    role: CircuitRole,
    #[serde(default)]
    wait_ms: Option<u64>,
}

async fn handle_circuit_reserve(
    State(state): State<Arc<RelayAppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<CircuitReservation>, RelayHttpError> {
    let req: CircuitReserveRequest = decode_body(&headers, &body)?;
    Ok(Json(state.circuits.reserve(req)?))
}

async fn handle_circuit_send(
    State(state): State<Arc<RelayAppState>>,
    AxumPath(circuit_id): AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<CircuitSendResponse>, RelayHttpError> {
    let req: CircuitSendRequest = decode_body(&headers, &body)?;
    Ok(Json(state.circuits.send_frame(&circuit_id, req)?))
}

async fn handle_circuit_recv(
    State(state): State<Arc<RelayAppState>>,
    AxumPath(circuit_id): AxumPath<String>,
    Query(query): Query<CircuitRecvQuery>,
) -> Result<Json<CircuitRecvResponse>, RelayHttpError> {
    let res = state
        .circuits
        .recv_frames(&circuit_id, query.role, query.wait_ms.unwrap_or(0))
        .await?;
    Ok(Json(res))
}

async fn handle_circuit_close(
    State(state): State<Arc<RelayAppState>>,
    AxumPath(circuit_id): AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<CircuitCloseResponse>, RelayHttpError> {
    let req: CircuitCloseRequest = decode_body(&headers, &body)?;
    Ok(Json(state.circuits.close_circuit(&circuit_id, req)?))
}
