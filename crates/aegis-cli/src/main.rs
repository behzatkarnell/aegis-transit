//! `aegis` — Bilingual (TR/EN) CLI & Local Daemon Bridge for AegisTransit.

use aegis_cli::bench::{run_bench_cli, BenchOptions};
use aegis_cli::bundle::{
    default_session_dir, load_offer_bundle, load_sender_vault, prepare_zk_bound_transfer,
    save_offer_bundle, save_sender_vault, SenderSessionSecretVault, TransitOfferBundle,
};
use aegis_cli::dashboard::run_dashboard_server;
use aegis_cli::demo::run_demo_chaos;
use aegis_cli::lite::{
    run_lite_receive, run_lite_send, LiteReceiveOptions, LiteSendOptions, LiteTransport,
};
use aegis_cli::nat_cli::{
    prepare_receive_nat, prepare_relay_nat, prepare_send_nat, NatTraversalArg,
};
use aegis_crypto::{
    decrypt_and_verify_chunks, decrypt_metadata, generate_key_profile, hybrid_decapsulate,
    sign_pre_receipt, sign_pre_receipt_evm, verify_manifest, KeccakMerkleTree,
};
use aegis_erasure::{
    derive_blind_mailbox_id, encode_encrypted_shards, reconstruct_encrypted_stream,
};
use aegis_ledger::{
    BftDagLedger, BftLedgerHttpClient, BftLedgerHttpServer, EvmLedgerClient, SettlementLedger,
};
use aegis_net::{HostedSession, QuicTransferNode};
use aegis_relay::{BlindRelayServer, RelayConfig, RelaySwarmClient};
use aegis_types::{
    AegisError, AegisResult, ErasureCodingConfig, FileMetadataPlain, PublicKeyBundle, PurgeToken,
    SecretKeyProfile, TransferCommitmentInput, TransferSettlementStatus, ZkDeliveryProof,
};
use aegis_zk::{generate_zk_delivery_proof, verify_zk_delivery_proof};
use clap::{Parser, Subcommand, ValueEnum};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Parser, Debug)]
#[command(
    name = "aegis",
    version,
    about = "AegisTransit — Sıfır-Güven Ağlarda Kanıtlanabilir, Geçici ve Atomik P2P Dosya Aktarımı / Verifiable Ephemeral P2P File Transit & Atomic FairSwap",
    long_about = "AegisTransit CLI (TR / EN):\n  Hibrit Post-Kuantum (Ed25519 + X25519 + NIST ML-KEM-768) şifreleme, FairSwap çift Merkle ağacı,\n  Reed-Solomon (k, m) Kör Geçici Röle sürüsü, BFT-DAG / EVM L2 atomik hakem katmanı ve Groth16 ZK teslimat sertifikası."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Ed25519 + X25519 + ML-KEM-768 hibrit anahtar demeti oluşturur / Generate hybrid PQ key profile
    Keygen {
        /// Gizli + açık profil çıktı dosyası / Output path for full secret profile JSON
        #[arg(long)]
        out: PathBuf,
        /// Yalnızca paylaşılabilir açık anahtar demeti çıktısı / Optional separate public bundle JSON path
        #[arg(long)]
        pub_out: Option<PathBuf>,
    },

    /// Kör Geçici Röle (Blind Ephemeral Relay) sunucusu yönetimi / Manage Blind Ephemeral Relay server
    Relay {
        #[command(subcommand)]
        action: RelayCommands,
    },

    /// Yerel BFT-DAG noter kümesi veya EVM köprüsü yönetimi / Manage BFT-DAG or EVM settlement ledger
    Ledger {
        #[command(subcommand)]
        action: LedgerCommands,
    },

    /// Dosyayı şifreler, ZK taahhüdünü zincire yazar ve atomik P2P/kör röle aktarımı yapar / Verifiable FairSwap or Lite Mode send
    Send {
        /// Gönderilecek dosya yolu / Input file path
        file_path: PathBuf,
        /// Alıcının açık anahtar demeti JSON dosyası / Receiver public key bundle JSON path
        #[arg(long)]
        to: Option<PathBuf>,
        /// Gönderici gizli profil JSON dosyası (verilmezse geçici üretilir) / Optional sender profile JSON
        #[arg(long)]
        from: Option<PathBuf>,
        /// Aktarım modu: ephemeral | fairswap | direct | relay-swarm | auto / Transit mode
        #[arg(long, value_enum, default_value_t = SendModeArg::Auto)]
        mode: SendModeArg,
        /// Taşıma katmanı seçimi: auto | direct | relay-swarm / Transport routing override
        #[arg(long, value_enum, default_value_t = TransportArg::Auto)]
        transport: TransportArg,
        /// Geçici modda gömülü RAM-only yerel röle başlatır / Spawn embedded RAM-only local relay
        #[arg(long, default_value_t = false)]
        local_relay: bool,
        /// Reed-Solomon (k,m) şerit yapılandırması, ör. 6,4 / Reed-Solomon k,m shards
        #[arg(long, default_value = "6,4")]
        rs: String,
        /// Hakem defteri modu: bft-dag | evm / Settlement ledger backend
        #[arg(long, value_enum, default_value_t = LedgerModeArg::BftDag)]
        ledger: LedgerModeArg,
        /// Emanet teslimat bedeli / Escrow transfer price
        #[arg(long, default_value_t = 50)]
        price: u128,
        /// Gönderici dürüstlük teminatı / Sender slashing collateral
        #[arg(long, default_value_t = 50)]
        collateral: u128,
        /// Uzak BFT defter veya EVM RPC adresi / Optional BFT HTTP URL or EVM JSON-RPC URL
        #[arg(long)]
        ledger_url: Option<String>,
        /// Mod B EVM kontrat adresi (0x...) veya dağıtılacak Foundry artifact yolu / EVM contract address
        #[arg(long)]
        evm_contract: Option<String>,
        /// Virgülle ayrılmış kör röle URL listesi / Comma-separated blind relay URLs
        #[arg(long)]
        relays: Option<String>,
        /// Doğrudan QUIC dinleme adresi veya multiaddr / Direct QUIC listen socket address or multiaddr
        #[arg(long, default_value = "127.0.0.1:0")]
        listen: String,
        /// NAT geçiş politikası: auto | direct | relay-only / NAT traversal policy
        #[arg(long, value_enum, default_value_t = NatTraversalArg::Auto)]
        nat_traversal: NatTraversalArg,
        /// Bootstrap düğüm / röle multiaddr adresi / Optional bootstrap multiaddr (repeatable)
        #[arg(long)]
        bootstrap: Vec<String>,
        /// Oturum teklif paketi veya bilet çıktı yolu / Optional session offer bundle or ticket output path
        #[arg(long)]
        session_out: Option<PathBuf>,
        /// Alıcı / PurgeToken bekleme süresi (saniye) / Seconds to wait for receiver or PurgeToken
        #[arg(long)]
        wait_secs: Option<u64>,
    },

    /// Parçaları doğrulanabilir akışla indirir ve çözer / Receive via FairSwap session or Lite Mode ticket
    Receive {
        /// Oturum kimliği (hex) veya teklif dosyası yolu / Session ID hex or offer bundle JSON path
        #[arg(long)]
        session: Option<String>,
        /// Lite Mode aktarım bileti (`aegis1...`) / Lite Mode AegisTransferTicket string
        #[arg(long)]
        ticket: Option<String>,
        /// Kör posta kutusu kimliği (hex) / Blind mailbox ID hex
        #[arg(long)]
        mailbox: Option<String>,
        /// Virgülle ayrılmış kör röle URL listesi / Comma-separated blind relay URLs
        #[arg(long)]
        relays: Option<String>,
        /// Aktarım modu: ephemeral | fairswap / Receive mode
        #[arg(long, value_enum)]
        mode: Option<ReceiveModeArg>,
        /// Çıktı klasörü veya dosya yolu / Target output directory or file path
        #[arg(long, alias = "output")]
        out: PathBuf,
        /// Alıcı gizli profil JSON dosyası / Receiver secret profile JSON path
        #[arg(long)]
        profile: Option<PathBuf>,
        /// Uzak defter URL'si / Optional BFT or EVM ledger URL override
        #[arg(long)]
        ledger_url: Option<String>,
        /// NAT geçiş politikası: auto | direct | relay-only / NAT traversal policy
        #[arg(long, value_enum, default_value_t = NatTraversalArg::Auto)]
        nat_traversal: NatTraversalArg,
        /// Bootstrap düğüm / röle multiaddr adresi / Optional bootstrap multiaddr (repeatable)
        #[arg(long)]
        bootstrap: Vec<String>,
    },

    /// Sıfır-Bilgi Teslimat Sertifikası (.zkp) üretir ve doğrular / Zero-Knowledge Proof-of-Delivery auditor tools
    Audit {
        #[command(subcommand)]
        action: AuditCommands,
    },

    /// Tek komutla çok düğümlü 6 kaos ve güvenlik senaryosunu canlı çalıştırır / Run all 6 multi-node chaos scenarios
    DemoChaos,

    /// Siber Güvenlik Web Kontrol Paneli API/WebSocket sunucusunu başlatır / Start Dashboard Axum + WS server
    Dashboard {
        /// Dinleme adresi / HTTP + WebSocket listen address
        #[arg(long, default_value = "127.0.0.1:7070")]
        listen: SocketAddr,
        /// Statik derlenmiş frontend klasörü / Optional static frontend dist directory
        #[arg(long)]
        static_dir: Option<PathBuf>,
    },

    /// Kriptografik ve uçtan uca aktarım performans kıyaslamalarını çalıştırır / Run throughput & crypto benchmarks
    Bench {
        /// Kıyaslanacak dosya boyutları (virgülle ayrılmış) / Comma-separated payload sizes
        #[arg(long, default_value = "10MB,100MB,1GB")]
        sizes: String,
        /// Modlar: ephemeral,fairswap / Comma-separated transit modes
        #[arg(long, default_value = "ephemeral,fairswap")]
        mode: String,
        /// JSON rapor çıktı yolu / Optional JSON report output path
        #[arg(long)]
        output_json: Option<PathBuf>,
        /// Markdown rapor çıktı yolu / Optional Markdown report output path
        #[arg(long)]
        output_md: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
enum RelayCommands {
    /// Kör Geçici Röle sunucusunu başlatır / Start Blind Ephemeral Relay server
    Start {
        #[arg(long, default_value = "0.0.0.0:9001")]
        listen: String,
        #[arg(long, default_value = "./relay1")]
        storage_dir: PathBuf,
        #[arg(long, default_value_t = 10)]
        max_gb: u64,
        #[arg(long, default_value_t = 86_400)]
        ttl_secs: u64,
        #[arg(long, value_enum, default_value_t = RelayModeArg::FairSwap)]
        mode: RelayModeArg,
        /// NAT geçiş politikası: auto | direct | relay-only / NAT traversal policy
        #[arg(long, value_enum, default_value_t = NatTraversalArg::Auto)]
        nat_traversal: NatTraversalArg,
        /// Bootstrap düğüm / röle multiaddr adresi / Optional bootstrap multiaddr (repeatable)
        #[arg(long)]
        bootstrap: Vec<String>,
    },
}

#[derive(Subcommand, Debug)]
enum LedgerCommands {
    /// Yerel BFT-DAG noter kümesini başlatır / Start local BFT-DAG quorum notary cluster
    Start {
        #[arg(long, default_value_t = 4)]
        nodes: usize,
        #[arg(long, default_value = "127.0.0.1:9100")]
        listen: SocketAddr,
    },
}

#[derive(Subcommand, Debug)]
enum AuditCommands {
    /// Teslimatı tamamlanan oturum için içerik sızdırmayan Groth16 .zkp sertifikası üretir / Prove ZK delivery
    Prove {
        #[arg(long)]
        session: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Üçüncü taraf denetçi olarak .zkp sertifikasını doğrular / Verify .zkp delivery certificate
    Verify {
        certificate: PathBuf,
        #[arg(long)]
        ledger_url: Option<String>,
    },
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum SendModeArg {
    Ephemeral,
    #[value(name = "fairswap", alias = "fair-swap")]
    FairSwap,
    Direct,
    RelaySwarm,
    Auto,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum TransportArg {
    Auto,
    Direct,
    RelaySwarm,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum ReceiveModeArg {
    Ephemeral,
    #[value(name = "fairswap", alias = "fair-swap")]
    FairSwap,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum RelayModeArg {
    Ephemeral,
    #[value(name = "fairswap", alias = "fair-swap")]
    FairSwap,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum LedgerModeArg {
    BftDag,
    Evm,
}

fn parse_rs_arg(raw: &str) -> AegisResult<ErasureCodingConfig> {
    let parts: Vec<&str> = raw.split(',').map(str::trim).collect();
    if parts.len() != 2 {
        return Err(AegisError::Erasure(format!(
            "invalid --rs '{raw}', expected 'k,m' (e.g. 6,4)"
        )));
    }
    let k: usize = parts[0]
        .parse()
        .map_err(|_| AegisError::Erasure(format!("invalid data shards k in '{raw}'")))?;
    let m: usize = parts[1]
        .parse()
        .map_err(|_| AegisError::Erasure(format!("invalid parity shards m in '{raw}'")))?;
    if k == 0 || m == 0 {
        return Err(AegisError::Erasure("k and m must both be >= 1".into()));
    }
    Ok(ErasureCodingConfig {
        data_shards: k,
        parity_shards: m,
    })
}

fn parse_evm_addr_20(s: &str) -> AegisResult<[u8; 20]> {
    let clean = s.strip_prefix("0x").unwrap_or(s);
    let b = hex::decode(clean)
        .map_err(|e| AegisError::Serialization(format!("invalid EVM address hex: {e}")))?;
    if b.len() != 20 {
        return Err(AegisError::Serialization(format!(
            "expected 20-byte EVM address, got {}",
            b.len()
        )));
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(&b);
    Ok(out)
}

fn read_public_bundle_flex(path: &Path) -> AegisResult<PublicKeyBundle> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| AegisError::Io(format!("failed to read {}: {e}", path.display())))?;
    if let Ok(bundle) = serde_json::from_str::<PublicKeyBundle>(&raw) {
        return Ok(bundle);
    }
    let full: SecretKeyProfile = serde_json::from_str(&raw).map_err(|e| {
        AegisError::Serialization(format!(
            "{} is neither a PublicKeyBundle nor a SecretKeyProfile: {e}",
            path.display()
        ))
    })?;
    Ok(full.public_bundle.clone())
}

fn read_secret_profile(path: &Path) -> AegisResult<SecretKeyProfile> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| AegisError::Io(format!("failed to read profile {}: {e}", path.display())))?;
    serde_json::from_str(&raw)
        .map_err(|e| AegisError::Serialization(format!("invalid SecretKeyProfile JSON: {e}")))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Keygen { out, pub_out } => {
            let profile = generate_key_profile()?;
            if let Some(parent) = out.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            std::fs::write(&out, serde_json::to_string_pretty(&profile)?)?;

            let pub_path = pub_out.unwrap_or_else(|| {
                let stem = out
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("profile");
                out.with_file_name(format!("{stem}.pub.json"))
            });
            std::fs::write(
                &pub_path,
                serde_json::to_string_pretty(&profile.public_bundle)?,
            )?;

            println!("==================================================================");
            println!(" [TR] Hibrit Post-Kuantum Kimlik Demeti Oluşturuldu!");
            println!(" [EN] Hybrid Post-Quantum Key Profile Generated!");
            println!("------------------------------------------------------------------");
            println!(" NodeId          : {}", profile.public_bundle.node_id());
            println!(
                " Ed25519 PubKey  : 0x{}",
                hex::encode(profile.public_bundle.ed25519_pub)
            );
            println!(
                " X25519 PubKey   : 0x{}",
                hex::encode(profile.public_bundle.x25519_pub)
            );
            println!(
                " ML-KEM-768 EK   : {} bytes (NIST FIPS 203)",
                profile.public_bundle.ml_kem_768_ek.len()
            );
            println!(
                " EVM L2 Address  : 0x{}",
                hex::encode(profile.public_bundle.evm_address)
            );
            println!(" Secret Profile  : {}", out.display());
            println!(" Public Bundle   : {}", pub_path.display());
            println!("==================================================================");
        }

        Commands::Relay {
            action:
                RelayCommands::Start {
                    listen,
                    storage_dir,
                    max_gb,
                    ttl_secs,
                    mode,
                    nat_traversal,
                    bootstrap,
                },
        } => {
            let listen_addr = prepare_relay_nat(&listen, nat_traversal, &bootstrap).await?;
            let relay_profile = generate_key_profile()?;
            let max_bytes = max_gb.saturating_mul(1024 * 1024 * 1024);
            let handle = match mode {
                RelayModeArg::Ephemeral => {
                    BlindRelayServer::start_ephemeral(
                        listen_addr,
                        max_bytes,
                        ttl_secs,
                        Duration::from_secs(10),
                        relay_profile.clone(),
                    )
                    .await?
                }
                RelayModeArg::FairSwap => {
                    std::fs::create_dir_all(&storage_dir)?;
                    BlindRelayServer::start(RelayConfig {
                        listen_addr,
                        storage_dir: storage_dir.clone(),
                        max_storage_bytes: max_bytes,
                        default_ttl_secs: ttl_secs,
                        reaper_interval: Duration::from_secs(10),
                        relay_profile: relay_profile.clone(),
                    })
                    .await?
                }
            };
            println!("==================================================================");
            println!(" [TR] Kör Geçici Röle (Blind Ephemeral Relay) Aktif!");
            println!(" [EN] Blind Ephemeral Relay Listening!");
            println!("------------------------------------------------------------------");
            println!(" Endpoint   : {}", handle.base_url());
            println!(" RelayId    : {}", relay_profile.public_bundle.node_id());
            if mode == RelayModeArg::Ephemeral {
                println!(" Mode       : Ephemeral RAM-only (zero disk, zero vouchers, Max: {} GiB, TTL: {}s)", max_gb, ttl_secs);
            } else {
                println!(
                    " Storage    : {} (Max: {} GiB, TTL: {}s)",
                    storage_dir.display(),
                    max_gb,
                    ttl_secs
                );
            }
            println!("==================================================================");
            tokio::signal::ctrl_c().await?;
            println!("\n[TR/EN] Röle güvenli şekilde kapatılıyor / Shutting down blind relay...");
            let _ = handle.shutdown().await;
        }

        Commands::Ledger {
            action: LedgerCommands::Start { nodes, listen },
        } => {
            let ledger = Arc::new(BftDagLedger::new(nodes)?);
            println!("==================================================================");
            println!(" [TR] BFT Merkle-DAG Noter Kümesi Aktif!");
            println!(" [EN] BFT Merkle-DAG Quorum Notary Cluster Started!");
            println!("------------------------------------------------------------------");
            println!(" Endpoint        : http://{listen}");
            println!(
                " Quorum          : {}/{} Ed25519 Notaries (3f+1 BFT)",
                ledger.quorum_threshold(),
                ledger.num_notaries()
            );
            println!(" Genesis Hash    : 0x{}", hex::encode(ledger.tip_hash()));
            println!("==================================================================");
            BftLedgerHttpServer::serve(ledger, listen).await?;
        }

        Commands::Send {
            file_path,
            to,
            from,
            mode,
            transport,
            local_relay,
            rs,
            ledger,
            price,
            collateral,
            ledger_url,
            evm_contract,
            relays,
            listen,
            nat_traversal,
            bootstrap,
            session_out,
            wait_secs,
        } => {
            let rs_cfg = parse_rs_arg(&rs)?;
            let mut parsed_relays: Vec<String> = relays
                .as_deref()
                .unwrap_or_default()
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect();
            let (listen_addr, force_relay_only) =
                prepare_send_nat(&listen, nat_traversal, &bootstrap, &mut parsed_relays).await?;

            if mode == SendModeArg::Ephemeral {
                let receiver_pub = match to {
                    Some(ref p) => Some(read_public_bundle_flex(p)?),
                    None => None,
                };
                let sender_profile = match from {
                    Some(ref p) => Some(read_secret_profile(p)?),
                    None => None,
                };
                let lite_transport = if force_relay_only {
                    LiteTransport::RelaySwarm
                } else {
                    match transport {
                        TransportArg::Auto => LiteTransport::Auto,
                        TransportArg::Direct => LiteTransport::Direct,
                        TransportArg::RelaySwarm => LiteTransport::RelaySwarm,
                    }
                };
                let effective_wait = wait_secs.unwrap_or(if local_relay { 300 } else { 2 });
                run_lite_send(LiteSendOptions {
                    file_path,
                    receiver_pub,
                    sender_profile,
                    transport: lite_transport,
                    local_relay,
                    relay_urls: parsed_relays,
                    erasure_config: rs_cfg,
                    listen_addr,
                    wait_secs: effective_wait,
                    ttl_secs: 86_400,
                    ticket_out: session_out,
                    print_banner: true,
                    ready_tx: None,
                })
                .await?;
                return Ok(());
            }

            let to_path = to.ok_or_else(|| {
                anyhow::anyhow!(
                    "--to <RECEIVER_PUB_JSON> is required for fairswap/direct/relay-swarm mode"
                )
            })?;
            let wait_secs = wait_secs.unwrap_or(2);
            let file_bytes = std::fs::read(&file_path)?;
            let receiver_pub = read_public_bundle_flex(&to_path)?;
            let sender_profile = match from {
                Some(ref p) => read_secret_profile(p)?,
                None => generate_key_profile()?,
            };
            let filename = file_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("payload.bin")
                .to_string();

            let use_relays = if force_relay_only {
                true
            } else {
                match mode {
                    SendModeArg::RelaySwarm => true,
                    SendModeArg::Direct => false,
                    SendModeArg::Auto | SendModeArg::FairSwap => match transport {
                        TransportArg::RelaySwarm => true,
                        TransportArg::Direct => false,
                        TransportArg::Auto => !parsed_relays.is_empty(),
                    },
                    SendModeArg::Ephemeral => unreachable!(),
                }
            };

            let meta = FileMetadataPlain {
                filename,
                mime_type: "application/octet-stream".into(),
                created_at_unix: now_unix(),
            };
            let ttl_expiry = now_unix() + 86_400;
            let (prepared, plain_leaf_hashes) = prepare_zk_bound_transfer(
                &sender_profile,
                &receiver_pub,
                &file_bytes,
                &meta,
                ttl_expiry,
                if use_relays { Some(rs_cfg) } else { None },
                None,
            )?;
            let sid = prepared.manifest.session_id;

            // Connect or create settlement ledger
            let mut evm_contract_hex: Option<String> = evm_contract.clone();
            let ledger_box: Box<dyn SettlementLedger> = match ledger {
                LedgerModeArg::BftDag => {
                    if let Some(ref url) = ledger_url {
                        Box::new(BftLedgerHttpClient::new(url))
                    } else {
                        Box::new(BftDagLedger::new(4)?)
                    }
                }
                LedgerModeArg::Evm => {
                    let rpc = ledger_url
                        .clone()
                        .unwrap_or_else(|| "http://127.0.0.1:8545".into());
                    let client = if let Some(ref addr_or_path) = evm_contract {
                        if Path::new(addr_or_path).exists() {
                            let c =
                                EvmLedgerClient::deploy_from_foundry_artifact(&rpc, addr_or_path)
                                    .await?;
                            evm_contract_hex =
                                Some(format!("0x{}", hex::encode(c.contract_address())));
                            c
                        } else {
                            EvmLedgerClient::connect(&rpc, parse_evm_addr_20(addr_or_path)?).await?
                        }
                    } else {
                        let default_artifact = PathBuf::from(
                            "contracts/out/AegisEscrowFairSwap.sol/AegisEscrowFairSwap.json",
                        );
                        let c =
                            EvmLedgerClient::deploy_from_foundry_artifact(&rpc, &default_artifact)
                                .await?;
                        evm_contract_hex = Some(format!("0x{}", hex::encode(c.contract_address())));
                        c
                    };
                    client.register_signer(&sender_profile.evm_secret_key)?;
                    Box::new(client)
                }
            };

            let now_ts = now_unix();
            let committed = ledger_box
                .commit_transfer(TransferCommitmentInput {
                    session_id: sid,
                    c_transfer: prepared.manifest.c_transfer,
                    r_enc: prepared.manifest.r_enc,
                    r_plain: prepared.manifest.r_plain,
                    k_commit: prepared.manifest.k_commit,
                    total_chunks: prepared.manifest.total_chunks,
                    sender_pub: sender_profile.public_bundle.ed25519_pub,
                    receiver_pub: receiver_pub.ed25519_pub,
                    sender_evm_addr: sender_profile.public_bundle.evm_address,
                    receiver_evm_addr: receiver_pub.evm_address,
                    escrow_payment: price,
                    sender_collateral: collateral,
                    voucher_pool_deposit: 10_000,
                    t_receipt_deadline: now_ts + 3600,
                    t_reveal_deadline: now_ts + 7200,
                    t_dispute_window_secs: 600,
                })
                .await?;

            let mut relay_urls_vec: Vec<String> = Vec::new();
            let mut direct_peers_vec: Vec<String> = Vec::new();
            let mut mailbox_opt = None;
            let mut recorded_pre_sig: Option<Vec<u8>> = None;

            if use_relays {
                relay_urls_vec = parsed_relays;
                if relay_urls_vec.is_empty() {
                    return Err(anyhow::anyhow!(
                        "--mode relay-swarm requires --relays http://host1:9001,http://host2:9002,..."
                    ));
                }
                let serialized_stream = bincode::serialize(&prepared.encrypted_chunks)?;
                let shards = encode_encrypted_shards(
                    &serialized_stream,
                    rs_cfg,
                    sid,
                    &prepared.k_env,
                    &prepared.purge_secret,
                    ttl_expiry,
                )?;
                let mb = derive_blind_mailbox_id(&prepared.k_env, &sid);
                mailbox_opt = Some(mb);
                let swarm = RelaySwarmClient::new(&relay_urls_vec)?;
                let up = swarm
                    .upload_distributed_signed(
                        &mb,
                        Some(&prepared.manifest),
                        &shards,
                        &sender_profile,
                        1,
                        ttl_expiry,
                    )
                    .await?;
                println!(
                    "[TR/EN] {} Reed-Solomon ({},{}) şeridi Kör Posta Kutusuna yüklendi: {}",
                    up.uploaded_shards, rs_cfg.data_shards, rs_cfg.parity_shards, mb
                );
                if ledger_url.is_some() {
                    // Poll briefly if receiver immediately submits pre-receipt on remote ledger
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(wait_secs);
                    while tokio::time::Instant::now() < deadline {
                        if let Ok(r) = ledger_box.get_transfer(&sid).await {
                            if r.status == TransferSettlementStatus::PreReceiptSubmitted {
                                recorded_pre_sig = r.pre_receipt_sig.clone();
                                ledger_box.reveal_key(&sid, prepared.k_file).await?;
                                break;
                            }
                        }
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                }
            } else {
                let enc_sibs: Vec<Vec<[u8; 32]>> = (0..prepared.manifest.total_chunks)
                    .map(|i| prepared.enc_tree.prove(i).map(|p| p.siblings))
                    .collect::<AegisResult<_>>()?;
                let b3_sibs: Vec<Vec<[u8; 32]>> = (0..prepared.manifest.total_chunks)
                    .map(|i| prepared.blake3_tree.prove(i))
                    .collect::<AegisResult<_>>()?;
                let quic_node =
                    QuicTransferNode::start(listen_addr, sender_profile.clone()).await?;
                direct_peers_vec.push(quic_node.local_addr().to_string());
                let hosted = HostedSession::new(
                    prepared.manifest.clone(),
                    prepared.encrypted_chunks.clone(),
                    enc_sibs,
                    b3_sibs,
                    Some(prepared.k_file),
                );
                let hosted_arc = quic_node.host_session(hosted);

                let offer_bundle = TransitOfferBundle {
                    session_id: sid,
                    session_id_hex: sid.to_hex(),
                    manifest: prepared.manifest.clone(),
                    plain_leaf_hashes: plain_leaf_hashes.clone(),
                    mailbox_id: None,
                    direct_peers: direct_peers_vec.clone(),
                    relay_urls: Vec::new(),
                    ledger_mode: format!("{ledger:?}"),
                    ledger_url: ledger_url.clone(),
                    evm_contract: evm_contract_hex.clone(),
                };
                let offer_path = session_out
                    .clone()
                    .unwrap_or_else(|| default_session_dir().join(format!("{}.offer.json", sid)));
                save_offer_bundle(&offer_bundle, &offer_path)?;

                println!(
                    "[TR/EN] QUIC P2P Gönderici Dinliyor: {} | Oturum: {}",
                    quic_node.local_addr(),
                    sid
                );
                let deadline = tokio::time::Instant::now() + Duration::from_secs(wait_secs);
                while tokio::time::Instant::now() < deadline {
                    let prs = hosted_arc.recorded_pre_receipts();
                    if let Some(first) = prs.first() {
                        recorded_pre_sig = Some(first.receiver_sig.clone());
                        let _ = ledger_box
                            .submit_pre_receipt(&sid, first.receiver_sig.clone())
                            .await;
                        let _ = ledger_box.reveal_key(&sid, prepared.k_file).await;
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }

            let offer_bundle = TransitOfferBundle {
                session_id: sid,
                session_id_hex: sid.to_hex(),
                manifest: prepared.manifest.clone(),
                plain_leaf_hashes,
                mailbox_id: mailbox_opt,
                direct_peers: direct_peers_vec,
                relay_urls: relay_urls_vec,
                ledger_mode: format!("{ledger:?}"),
                ledger_url: ledger_url.clone(),
                evm_contract: evm_contract_hex,
            };
            let offer_path = session_out
                .unwrap_or_else(|| default_session_dir().join(format!("{}.offer.json", sid)));
            save_offer_bundle(&offer_bundle, &offer_path)?;

            let vault_path = default_session_dir().join(format!("{}.vault.json", sid));
            save_sender_vault(
                &SenderSessionSecretVault {
                    session_id: sid,
                    manifest: prepared.manifest.clone(),
                    receiver_pub: receiver_pub.ed25519_pub,
                    k_file: prepared.k_file,
                    salt_256: prepared.salt_256,
                    purge_secret: prepared.purge_secret,
                    pre_receipt_sig: recorded_pre_sig,
                },
                &vault_path,
            )?;

            println!("==================================================================");
            println!(" [TR] AegisTransit Gönderim Taahhüdü Mühürlendi!");
            println!(" [EN] AegisTransit Transfer Committed!");
            println!("------------------------------------------------------------------");
            println!(" Session ID      : {}", sid);
            println!(" Chunks (64 KiB) : {}", prepared.manifest.total_chunks);
            println!(" C_transfer (ZK) : 0x{}", hex::encode(committed.c_transfer));
            println!(" R_enc           : 0x{}", hex::encode(committed.r_enc));
            println!(" R_plain         : 0x{}", hex::encode(committed.r_plain));
            println!(" Offer Package   : {}", offer_path.display());
            println!("==================================================================");
        }

        Commands::Receive {
            session,
            ticket,
            mailbox,
            relays,
            mode,
            out,
            profile,
            ledger_url,
            nat_traversal,
            bootstrap,
        } => {
            let mut relay_urls: Vec<String> = relays
                .unwrap_or_default()
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect();
            let _force_relay_only =
                prepare_receive_nat(nat_traversal, &bootstrap, &mut relay_urls).await?;

            let is_lite = ticket.is_some()
                || mailbox.is_some()
                || matches!(mode, Some(ReceiveModeArg::Ephemeral));
            if is_lite && !matches!(mode, Some(ReceiveModeArg::FairSwap)) {
                let receiver_profile = match profile {
                    Some(ref p) => Some(read_secret_profile(p)?),
                    None => None,
                };
                run_lite_receive(LiteReceiveOptions {
                    ticket,
                    mailbox,
                    relays: relay_urls,
                    out,
                    receiver_profile,
                    k_file_override: None,
                    purge_secret_override: None,
                    print_banner: true,
                })
                .await?;
                return Ok(());
            }

            let session = session.ok_or_else(|| {
                anyhow::anyhow!(
                    "--session <ID_OR_OFFER_JSON> (or --ticket <aegis1...> for Lite Mode) is required"
                )
            })?;
            std::fs::create_dir_all(&out)?;
            let bundle = load_offer_bundle(&session)?;
            verify_manifest(&bundle.manifest)?;
            let receiver_profile = match profile {
                Some(ref p) => read_secret_profile(p)?,
                None => generate_key_profile()?,
            };

            // Verify authenticated plaintext leaf hashes against `manifest.r_plain` BEFORE signing PreReceipt!
            let plain_tree = KeccakMerkleTree::from_leaves(bundle.plain_leaf_hashes.clone())?;
            if plain_tree.root() != bundle.manifest.r_plain {
                return Err(anyhow::anyhow!(
                    "Plaintext leaf hashes do not match manifest.r_plain — aborting before PreReceipt!"
                ));
            }

            let k_env = hybrid_decapsulate(
                &receiver_profile,
                &bundle.manifest.sender_pub,
                &bundle.session_id,
                &bundle.manifest.kem_ciphertext,
            )?;
            let meta = decrypt_metadata(
                &k_env,
                &bundle.session_id,
                &bundle.manifest.encrypted_metadata,
            )?;

            let remote_ledger_url = ledger_url.or_else(|| bundle.ledger_url.clone());
            let mut k_file_opt: Option<[u8; 32]> = None;
            let encrypted_chunks: Vec<Vec<u8>>;

            if !bundle.relay_urls.is_empty() {
                let mb = bundle
                    .mailbox_id
                    .unwrap_or_else(|| derive_blind_mailbox_id(&k_env, &bundle.session_id));
                let swarm = RelaySwarmClient::new(&bundle.relay_urls)?;
                let fetched = swarm.fetch_surviving_shards(&mb).await?;
                let stream = reconstruct_encrypted_stream(&fetched.shards)?;
                encrypted_chunks = bincode::deserialize(&stream)?;
            } else if !bundle.direct_peers.is_empty() {
                let peers: Vec<SocketAddr> = bundle
                    .direct_peers
                    .iter()
                    .filter_map(|p| p.parse().ok())
                    .collect();
                let quic_recv = QuicTransferNode::start(
                    "127.0.0.1:0".parse().unwrap(),
                    receiver_profile.clone(),
                )
                .await?;
                let staging = tempfile::TempDir::new()?;
                let dl = quic_recv
                    .download_from_peers(
                        &peers,
                        Some(bundle.session_id),
                        staging.path(),
                        &receiver_profile,
                        true,
                        Duration::from_secs(10),
                    )
                    .await?;
                k_file_opt = dl.k_file;
                encrypted_chunks = dl.encrypted_chunks;
            } else {
                return Err(anyhow::anyhow!(
                    "Offer bundle contains neither active QUIC peers nor blind relay URLs"
                ));
            }

            let pre_sig = sign_pre_receipt(
                &receiver_profile,
                &bundle.session_id,
                &bundle.manifest.r_enc,
            );
            let _evm_sig = sign_pre_receipt_evm(
                &receiver_profile,
                &bundle.session_id,
                &bundle.manifest.r_enc,
                [0u8; 20],
                31337,
            )?;

            let remote_bft = remote_ledger_url.as_ref().map(BftLedgerHttpClient::new);
            if let Some(ref client) = remote_bft {
                let _ = client
                    .submit_pre_receipt(&bundle.session_id, pre_sig.to_vec())
                    .await;
                if k_file_opt.is_none() {
                    for _ in 0..25 {
                        if let Ok(rec) = client.get_transfer(&bundle.session_id).await {
                            if let Some(kf) = rec.revealed_k_file {
                                k_file_opt = Some(kf);
                                break;
                            }
                        }
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                }
            }

            // Fallback to local vault in single-machine CLI workflows when sender ran locally
            let mut purge_secret_opt = None;
            if k_file_opt.is_none() {
                if let Ok(mut vault) = load_sender_vault(&bundle.session_id.to_hex()) {
                    vault.pre_receipt_sig = Some(pre_sig.to_vec());
                    k_file_opt = Some(vault.k_file);
                    purge_secret_opt = Some(vault.purge_secret);
                    let vault_path =
                        default_session_dir().join(format!("{}.vault.json", bundle.session_id));
                    let _ = save_sender_vault(&vault, &vault_path);
                }
            }

            let k_file = k_file_opt.ok_or_else(|| {
                anyhow::anyhow!("K_file has not been revealed yet (sender may have timed out)")
            })?;

            match decrypt_and_verify_chunks(
                &bundle.manifest,
                &encrypted_chunks,
                &k_file,
                Some(&plain_tree),
            ) {
                Ok(plain_bytes) => {
                    let target_file = out.join(&meta.filename);
                    std::fs::write(&target_file, &plain_bytes)?;
                    if let (false, Some(purge_sec)) =
                        (bundle.relay_urls.is_empty(), purge_secret_opt)
                    {
                        let mb = bundle
                            .mailbox_id
                            .unwrap_or_else(|| derive_blind_mailbox_id(&k_env, &bundle.session_id));
                        if let Ok(swarm) = RelaySwarmClient::new(&bundle.relay_urls) {
                            let _ = swarm
                                .broadcast_purge(&PurgeToken {
                                    mailbox_id: mb,
                                    session_id: bundle.session_id,
                                    purge_secret: purge_sec,
                                })
                                .await;
                        }
                    }
                    println!("==================================================================");
                    println!(" [TR] Dosya Doğrulandı ve Başarıyla Çözüldü!");
                    println!(" [EN] File Cryptographically Verified & Reconstructed!");
                    println!("------------------------------------------------------------------");
                    println!(" Output File : {}", target_file.display());
                    println!(" Bytes       : {}", plain_bytes.len());
                    println!("==================================================================");
                }
                Err(fraud_proof) => {
                    println!(
                        "[ALERT] Gönderici Sahtekârlığı Tespit Edildi! Blok #{} R_plain ile uyuşmuyor — Tek-Yaprak O(log N) Fraud Proof gönderiliyor!",
                        fraud_proof.chunk_idx
                    );
                    if let Some(ref client) = remote_bft {
                        let slashed = client.dispute_delivery(*fraud_proof.clone()).await?;
                        println!(
                            "[SLASHED] Gönderici teminatı kesildi! Yeni durum: {:?}",
                            slashed.status
                        );
                    }
                    return Err(anyhow::anyhow!(
                        "Seller fraud detected at chunk #{}; SingleChunkFraudProof generated",
                        fraud_proof.chunk_idx
                    ));
                }
            }
        }

        Commands::Audit { action } => match action {
            AuditCommands::Prove { session, out } => {
                let vault = load_sender_vault(&session)?;
                let pre_sig = match vault.pre_receipt_sig {
                    Some(s) => s,
                    None => {
                        return Err(anyhow::anyhow!(
                            "No receiver PreReceipt signature recorded for session {}",
                            vault.session_id
                        ));
                    }
                };
                let proof = generate_zk_delivery_proof(
                    vault.session_id,
                    vault.manifest.r_plain,
                    vault.manifest.r_enc,
                    vault.manifest.sender_pub.ed25519_pub,
                    vault.receiver_pub,
                    vault.manifest.k_commit,
                    vault.manifest.c_transfer,
                    pre_sig,
                    vault.k_file,
                    vault.salt_256,
                )?;
                if let Some(parent) = out.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)?;
                    }
                }
                std::fs::write(&out, serde_json::to_string_pretty(&proof)?)?;
                println!("==================================================================");
                println!(" [TR] Sıfır-Bilgi Teslimat Sertifikası (.zkp) Üretildi!");
                println!(" [EN] Groth16 BN254 Zero-Knowledge Delivery Certificate Issued!");
                println!("------------------------------------------------------------------");
                println!(" Session ID     : {}", proof.session_id);
                println!(" C_transfer     : 0x{}", hex::encode(proof.c_transfer));
                println!(
                    " Groth16 Bytes  : {} bytes",
                    proof.groth16_proof_bytes.len()
                );
                println!(" Output Path    : {}", out.display());
                println!("==================================================================");
            }
            AuditCommands::Verify {
                certificate,
                ledger_url,
            } => {
                let raw = std::fs::read_to_string(&certificate)?;
                let proof: ZkDeliveryProof = serde_json::from_str(&raw)?;
                let mut expected_c: Option<[u8; 32]> = None;
                if let Some(ref url) = ledger_url {
                    let client = BftLedgerHttpClient::new(url);
                    let rec = client.get_transfer(&proof.session_id).await?;
                    expected_c = Some(rec.c_transfer);
                }
                let ok = verify_zk_delivery_proof(&proof, expected_c.as_ref())?;
                if !ok {
                    return Err(anyhow::anyhow!(
                        "ZERO-KNOWLEDGE PROOF VERIFICATION FAILED for {}",
                        certificate.display()
                    ));
                }
                println!("==================================================================");
                println!(" [TR] DOĞRULAMA BAŞARILI — Groth16 ZKP + Ön-Teslim İmzası Geçerli!");
                println!(" [EN] AUDIT VERIFIED — Groth16 BN254 SNARK & Pre-Receipt Valid!");
                println!("------------------------------------------------------------------");
                println!(" Session ID     : {}", proof.session_id);
                println!(" C_transfer     : 0x{}", hex::encode(proof.c_transfer));
                println!(" R_plain        : 0x{}", hex::encode(proof.r_plain));
                println!(" R_enc          : 0x{}", hex::encode(proof.r_enc));
                println!(" Zero-Knowledge : Dosya içeriği, dosya adı, K_file ve salt_256 GİZLİ");
                println!("==================================================================");
            }
        },

        Commands::DemoChaos => {
            run_demo_chaos().await?;
        }

        Commands::Dashboard { listen, static_dir } => {
            let resolved_static = static_dir.or_else(|| {
                let candidate = PathBuf::from("apps/aegis-dashboard/dist");
                if candidate.exists() {
                    Some(candidate)
                } else {
                    None
                }
            });
            run_dashboard_server(listen, resolved_static).await?;
        }

        Commands::Bench {
            sizes,
            mode,
            output_json,
            output_md,
        } => {
            run_bench_cli(BenchOptions {
                sizes,
                mode,
                output_json,
                output_md,
            })
            .await?;
        }
    }

    Ok(())
}
