import type { Language, SettlementStatus } from '../types/aegis';

export interface StepTranslation {
  title: string;
  subtitle: string;
  tooltip: string;
}

export interface Translations {
  appName: string;
  appTagline: string;
  backendOnline: string;
  backendOffline: string;
  wsConnected: string;
  wsConnecting: string;
  wsOffline: string;
  refreshStatus: string;
  copyHash: string;
  copied: string;
  noActiveSession: string;
  backendErrorTitle: string;
  backendHint: string;
  tabs: {
    studio: string;
    swarm: string;
    ledger: string;
    auditor: string;
  };
  common: {
    sessionId: string;
    status: string;
    bytes: string;
    chunks: string;
    loading: string;
    pending: string;
    completed: string;
    inProgress: string;
    failed: string;
    verified: string;
    rejected: string;
    active: string;
    none: string;
  };
  studio: {
    title: string;
    subtitle: string;
    pqBadgeTitle: string;
    pqBadgeDesc: string;
    pqTooltip: string;
    dropzoneTitle: string;
    dropzoneHint: string;
    dropzoneActive: string;
    loadSampleBtn: string;
    selectedFile: string;
    fileSize: string;
    chunkCountLabel: string;
    chunkFormula: string;
    clearFile: string;
    routingTitle: string;
    directQuic: string;
    directQuicDesc: string;
    blindSwarm: string;
    blindSwarmDesc: string;
    advancedSettings: string;
    erasureTitle: string;
    dataShardsLabel: string;
    parityShardsLabel: string;
    totalShardsLabel: string;
    faultToleranceBanner: string;
    faultToleranceDirectNote: string;
    escrowTitle: string;
    escrowAmount: string;
    collateralAmount: string;
    faultInjectionTitle: string;
    simulateCrashes: string;
    corruptChunkTest: string;
    corruptChunkDesc: string;
    startTransferBtn: string;
    startingTransfer: string;
    downloadZkpBtn: string;
    inspectZkpBtn: string;
    timelineTitle: string;
    timelineSubtitle: string;
    steps: StepTranslation[];
  };
  swarm: {
    title: string;
    subtitle: string;
    chunkMatrixTitle: string;
    chunkMatrixSubtitle: string;
    verifiedCount: string;
    corruptedCount: string;
    pendingCount: string;
    bitProgress: string;
    noChunksYet: string;
    chunkDetailTitle: string;
    topologyTitle: string;
    topologySubtitle: string;
    senderNode: string;
    blindMailbox: string;
    receiverNode: string;
    purgeAllBtn: string;
    purging: string;
    toggleRelayHint: string;
    stateOnline: string;
    stateOffline: string;
    statePurged: string;
    storedBytes: string;
    shardLabel: string;
    vouchersTitle: string;
    vouchersSubtitle: string;
    voucherNonce: string;
    cumulativeBytes: string;
    cumulativeReward: string;
    relayId: string;
    noVouchersYet: string;
  };
  ledger: {
    title: string;
    subtitle: string;
    privacyCalloutTitle: string;
    privacyCalloutDesc: string;
    commitmentsTitle: string;
    blockHeight: string;
    lastBlockHash: string;
    escrowStateTitle: string;
    escrowLocked: string;
    collateralLocked: string;
    voucherPool: string;
    receiptDeadline: string;
    revealDeadline: string;
    disputeWindow: string;
    quorumTitle: string;
    quorumBadge: string;
    quorumDesc: string;
    noSettlementYet: string;
    fraudSimTitle: string;
    fraudSimDesc: string;
    fraudSimBtn: string;
    fraudSimRunning: string;
    corruptedChunkIdx: string;
    slashedCollateral: string;
    refundedEscrow: string;
    merkleEncPath: string;
    merklePlainPath: string;
    leafHash: string;
    siblingIndex: string;
    settlementLabels: Record<SettlementStatus, string>;
  };
  auditor: {
    title: string;
    subtitle: string;
    dropZkpTitle: string;
    dropZkpHint: string;
    loadRecentBtn: string;
    togglePasteJson: string;
    pasteJsonLabel: string;
    jsonValid: string;
    jsonInvalid: string;
    verifyBtn: string;
    verifying: string;
    resultsTitle: string;
    overallValid: string;
    overallInvalid: string;
    checkGroth16: string;
    checkGroth16Desc: string;
    checkPreReceipt: string;
    checkPreReceiptDesc: string;
    checkLedgerAnchor: string;
    checkLedgerAnchorDesc: string;
    checkKeyCommit: string;
    checkKeyCommitDesc: string;
    privacyPanelTitle: string;
    privacyPanelDesc: string;
    hiddenItems: {
      fileContent: string;
      filename: string;
      kFile: string;
      salt256: string;
    };
    hiddenBadge: string;
    certFieldsTitle: string;
    noVerificationYet: string;
  };
  sim: {
    stageTag: string;
    stageTitle: string;
    fpsLabel: string;
    clickRelayHint: string;
    btnLiveTransit: string;
    btnCrashSim: string;
    btnFraudSlash: string;
    btnZeroizeWave: string;
    runningLabel: string;
    recorderTitle: string;
    senderTag: string;
    mailboxTag: string;
    receiverTag: string;
    ledgerTag: string;
    hoverClickToCrash: string;
    hoverClickToRestore: string;
    zeroizeCleared: string;
  };
}

export const translations: Record<Language, Translations> = {
  tr: {
    appName: 'AegisTransit',
    appTagline: 'PQ • FairSwap • ZK',
    backendOnline: 'Çevrimiçi',
    backendOffline: 'Bağlantı Yok',
    wsConnected: 'Canlı akış',
    wsConnecting: 'Bağlanıyor',
    wsOffline: 'Bağlı değil',
    refreshStatus: 'Yenile',
    copyHash: 'Kopyala',
    copied: 'Kopyalandı',
    noActiveSession: 'Henüz aktif bir aktarım oturumu yok',
    backendErrorTitle: 'Sunucu bağlantı hatası',
    backendHint: 'Yerel Rust Axum sunucusunun 127.0.0.1:7070 üzerinde çalıştığından emin olun.',
    tabs: {
      studio: 'Aktarım',
      swarm: 'Ağ & Röleler',
      ledger: 'Defter & Adil Takas',
      auditor: 'ZK Doğrulama',
    },
    common: {
      sessionId: 'Oturum',
      status: 'Durum',
      bytes: 'Bayt',
      chunks: 'Parça',
      loading: 'İşleniyor...',
      pending: 'Bekliyor',
      completed: 'Tamamlandı',
      inProgress: 'Devam ediyor',
      failed: 'Başarısız',
      verified: 'Doğrulandı',
      rejected: 'Reddedildi',
      active: 'Aktif',
      none: 'Yok',
    },
    studio: {
      title: 'Dosya Aktarımı',
      subtitle: 'Dosyayı istemcide okuyun, aktarım yönlendirmesini seçin ve teslimat adımlarını izleyin.',
      pqBadgeTitle: 'Kuantum-sonrası şifreleme',
      pqBadgeDesc: 'ML-KEM-768 • X25519 • Ed25519',
      pqTooltip:
        'Geçici X25519 ECDH ile NIST FIPS 203 ML-KEM-768 kapsülleme HKDF ile birleştirilir; dosya üstverisi ChaCha20-Poly1305 ile şifrelenir.',
      dropzoneTitle: 'Dosyayı sürükleyin veya seçmek için tıklayın',
      dropzoneHint: 'Dosya tarayıcıda 64 KiB parçalara ayrılır ve şifrelenerek aktarılır.',
      dropzoneActive: 'Dosyayı bırakın',
      loadSampleBtn: 'Örnek dosya yükle (260 KB)',
      selectedFile: 'Seçilen dosya',
      fileSize: 'Boyut',
      chunkCountLabel: 'Parçalar',
      chunkFormula: '64 KiB / parça',
      clearFile: 'Kaldır',
      routingTitle: 'Yönlendirme Modu',
      directQuic: 'Doğrudan QUIC P2P',
      directQuicDesc: 'Uçtan uca doğrudan QUIC akışı; aracı röle kullanılmaz.',
      blindSwarm: 'Kör Röle Sürüsü (RS 6+4)',
      blindSwarmDesc: 'Geçici kör röleler üzerinden Reed-Solomon hata toleranslı aktarım.',
      advancedSettings: 'Gelişmiş ayarlar',
      erasureTitle: 'Reed-Solomon Parçalama',
      dataShardsLabel: 'Veri parçası (k)',
      parityShardsLabel: 'Eşlik parçası (m)',
      totalShardsLabel: 'Toplam röle',
      faultToleranceBanner: '{n} röleden en fazla {m} tanesi çökse bile veri kayıpsız kurtarılır.',
      faultToleranceDirectNote: 'Doğrudan QUIC modunda Reed-Solomon parçalama kullanılmaz.',
      escrowTitle: 'Emanet ve Hata Testi',
      escrowAmount: 'Emanet ödemesi',
      collateralAmount: 'Gönderici teminatı',
      faultInjectionTitle: 'Hata enjeksiyonu',
      simulateCrashes: 'Röle kesintisi simülasyonu',
      corruptChunkTest: 'Bozuk parça testi',
      corruptChunkDesc: 'FairSwap anti-zehirleme ve tek yapraklı sahtekarlık kanıtını tetikler.',
      startTransferBtn: 'Aktarımı Başlat',
      startingTransfer: 'Aktarılıyor...',
      downloadZkpBtn: '.zkp İndir',
      inspectZkpBtn: 'Denetçide Aç',
      timelineTitle: 'Teslimat Süreci',
      timelineSubtitle: 'WebSocket üzerinden gerçek zamanlı adım durumu',
      steps: [
        {
          title: 'Hibrit PQ Anahtar Anlaşması',
          subtitle: 'X25519 + ML-KEM-768 zarf anahtarı türetimi',
          tooltip: 'X25519 ve ML-KEM-768 paylaşılan sırları HKDF ile birleştirilir.',
        },
        {
          title: 'Çift Merkle & 64 KiB Şifreleme',
          subtitle: 'R_plain, R_enc ve BLAKE3 kökleri hesaplanır',
          tooltip: '64 KiB parçalar şifrelenir ve doğrulama ağaçları oluşturulur.',
        },
        {
          title: 'Defterde ZK Taahhüdü',
          subtitle: 'Tuzlanmış C_transfer ve K_commit kilitlenir',
          tooltip: 'Dosya adı veya boyutu açığa çıkmadan taahhüt sabitlenir.',
        },
        {
          title: 'Kör Posta Kutusu / QUIC Yüklemesi',
          subtitle: 'Şifreli parçalar geçici rölelere dağıtılır',
          tooltip: 'Yük doğrudan QUIC ile veya RS(k, m) parçaları olarak aktarılır.',
        },
        {
          title: 'Anti-Zehirleme & Yeniden İnşa',
          subtitle: 'BLAKE3 + R_enc dal doğrulaması ve RS onarımı',
          tooltip: 'Gelen parçalar anlık doğrulanır, eksik röleler RS ile tamamlanır.',
        },
        {
          title: 'Alıcı Ön-Makbuzu',
          subtitle: 'Alıcı Ed25519 ile R_enc teslimini imzalar',
          tooltip: 'Şifreli ağacın eksiksiz alındığı kriptografik olarak onaylanır.',
        },
        {
          title: 'Anahtar İfşası & İtiraz Kontrolü',
          subtitle: 'K_file açıklanır ve FairSwap kontrolü yapılır',
          tooltip: 'Anahtar uyuşmazlığında O(log N) sahtekarlık kanıtı devreye girer.',
        },
        {
          title: 'Bellek Sıfırlama & .zkp Sertifikası',
          subtitle: 'PurgeToken temizliği ve Groth16 SNARK üretimi',
          tooltip: 'Röle belleği 0x00 ile sıfırlanır ve denetlenebilir .zkp oluşturulur.',
        },
      ],
    },
    swarm: {
      title: 'Ağ & Röleler',
      subtitle: 'Canlı röle topolojisini, parça doğrulama durumunu ve bant genişliği makbuzlarını izleyin.',
      chunkMatrixTitle: 'Parça Doğrulaması (64 KiB)',
      chunkMatrixSubtitle: 'Her parçanın BLAKE3 ve Keccak256 Merkle doğrulama durumu',
      verifiedCount: 'Doğrulanan',
      corruptedCount: 'Bozuk',
      pendingCount: 'Bekleyen',
      bitProgress: 'Doğrulama ilerlemesi',
      noChunksYet: 'Henüz aktarım parçası yok. Aktarım sekmesinden bir dosya gönderin.',
      chunkDetailTitle: 'Parça detayları',
      topologyTitle: 'Canlı Ağ Topolojisi',
      topologySubtitle: 'Göndericiden 10 geçici röle üzerinden alıcıya akış',
      senderNode: 'Gönderici',
      blindMailbox: 'Kör Posta Kutusu',
      receiverNode: 'Alıcı',
      purgeAllBtn: 'Belleği Sıfırla',
      purging: 'Sıfırlanıyor...',
      toggleRelayHint: 'Tıklayarak düğüm kapatıp açın',
      stateOnline: 'Çevrimiçi',
      stateOffline: 'Çevrimdışı',
      statePurged: 'Sıfırlandı',
      storedBytes: 'Depolanan',
      shardLabel: 'Parça',
      vouchersTitle: 'Bant Genişliği Makbuzları',
      vouchersSubtitle: 'Röleler için kümülatif Ed25519/ECDSA ödeme sayaçları',
      voucherNonce: 'Sayaç',
      cumulativeBytes: 'Toplam Veri',
      cumulativeReward: 'Ödül',
      relayId: 'Röle',
      noVouchersYet: 'Aktif oturumda henüz bant genişliği makbuzu oluşmadı.',
    },
    ledger: {
      title: 'Defter & Adil Takas',
      subtitle: 'Zincir üstü taahhütler, noter yeter sayısı ve O(log N) sahtekarlık kesintisi.',
      privacyCalloutTitle: 'Zincir üstü gizlilik',
      privacyCalloutDesc: 'Ham dosya baytları, dosya adı ve açık kimlikler asla deftere yazılmaz.',
      commitmentsTitle: 'Taahhütler & Durum',
      blockHeight: 'Blok Yüksekliği',
      lastBlockHash: 'Son Blok',
      escrowStateTitle: 'Adil Takas Akışı',
      escrowLocked: 'Emanet',
      collateralLocked: 'Gönderici Teminatı',
      voucherPool: 'Röle Havuzu',
      receiptDeadline: 'Ön-Makbuz Süresi',
      revealDeadline: 'Anahtar İfşa Süresi',
      disputeWindow: 'İtiraz Penceresi',
      quorumTitle: 'BFT-DAG Noter Yeter Sayısı',
      quorumBadge: '3 / 4 Ed25519',
      quorumDesc: 'Her durum geçişi noter imzalarıyla kesinleşir.',
      noSettlementYet: 'Aktif defter kaydı yok. Önce bir aktarım başlatın.',
      fraudSimTitle: 'Kötü Niyetli Gönderici Simülasyonu',
      fraudSimDesc:
        'Bozuk şifreli parça veya geçersiz anahtar durumunda O(log N) Merkle kanıtıyla teminat kesintisini ve iadeyi test edin.',
      fraudSimBtn: 'Sahtekarlık Simülasyonu Başlat',
      fraudSimRunning: 'Kanıt doğrulanıyor...',
      corruptedChunkIdx: 'Bozuk Parça',
      slashedCollateral: 'Kesilen Teminat',
      refundedEscrow: 'İade Edilen Emanet',
      merkleEncPath: 'Şifreli Merkle Yolu (R_enc)',
      merklePlainPath: 'Düz Metin Merkle Yolu (R_plain)',
      leafHash: 'Yaprak',
      siblingIndex: 'Seviye',
      settlementLabels: {
        Committed: 'Taahhüt',
        PreReceiptSubmitted: 'Ön-Makbuz',
        KeyRevealed: 'Anahtar Açıldı',
        Finalized: 'Kesinleşti',
        DisputedSlashed: 'Ceza Kesildi',
        ExpiredRefunded: 'Süresi Doldu / İade',
      },
    },
    auditor: {
      title: 'ZK Doğrulama',
      subtitle: 'Dosya içeriğini veya anahtarları görmeden teslimatı matematiksel olarak doğrulayın.',
      dropZkpTitle: '.zkp sertifika dosyasını sürükleyin veya seçin',
      dropZkpHint: 'Dosya içeriği tarayıcıda okunur ve BN254 Groth16 doğrulayıcısına gönderilir.',
      loadRecentBtn: 'Son Oturum Sertifikasını Yükle',
      togglePasteJson: 'Veya JSON yapıştır',
      pasteJsonLabel: 'Ham .zkp JSON içeriği',
      jsonValid: 'Geçerli JSON',
      jsonInvalid: 'Geçersiz JSON',
      verifyBtn: 'Sertifikayı Doğrula',
      verifying: 'Doğrulanıyor...',
      resultsTitle: 'Doğrulama Sonucu',
      overallValid: 'Teslimat matematiksel olarak doğrulandı',
      overallInvalid: 'Doğrulama başarısız — kriptografik uyuşmazlık',
      checkGroth16: 'Groth16 BN254 SNARK',
      checkGroth16Desc: 'Kanıt ve genel girdiler BN254 doğrulama anahtarıyla eşleşir.',
      checkPreReceipt: 'Alıcı Ed25519 Ön-Makbuzu',
      checkPreReceiptDesc: 'Alıcının R_enc ağacını imzaladığı doğrulanır.',
      checkLedgerAnchor: 'Defter Sabitlemesi (C_transfer)',
      checkLedgerAnchorDesc: 'Sertifikadaki C_transfer BFT-DAG defter kaydıyla örtüşür.',
      checkKeyCommit: 'Anahtar Bağlamı (K_commit)',
      checkKeyCommitDesc: 'Keccak256 ve Poseidon ZK anahtar bağlamı geçerlidir.',
      privacyPanelTitle: 'Sıfır-Bilgi Gizlilik Garantisi',
      privacyPanelDesc: 'Aşağıdaki veriler ne sertifikada ne de defterde yer alır:',
      hiddenItems: {
        fileContent: 'Dosya içeriği',
        filename: 'Dosya adı ve türü',
        kFile: 'K_file anahtarı',
        salt256: 'salt_256',
      },
      hiddenBadge: 'Gizli',
      certFieldsTitle: 'Sertifika özeti',
      noVerificationYet: 'Doğrulama sonuçlarını görmek için bir .zkp sertifikası yükleyin.',
    },
    sim: {
      stageTag: 'Canlı Ağ Topolojisi',
      stageTitle: 'Canlı Ağ Topolojisi',
      fpsLabel: 'Durum',
      clickRelayHint: 'Tıklayarak düğüm kapatıp açın',
      btnLiveTransit: 'Örnek Aktarım',
      btnCrashSim: '4 Röle Kesintisi',
      btnFraudSlash: 'Sahtekarlık Testi',
      btnZeroizeWave: 'Belleği Sıfırla',
      runningLabel: 'İşleniyor...',
      recorderTitle: 'Son Olaylar',
      senderTag: 'Gönderici',
      mailboxTag: 'Kör Posta Kutusu',
      receiverTag: 'Alıcı',
      ledgerTag: 'BFT Defteri',
      hoverClickToCrash: 'Kapatmak için tıklayın',
      hoverClickToRestore: 'Açmak için tıklayın',
      zeroizeCleared: 'Sıfırlandı',
    },
  },
  en: {
    appName: 'AegisTransit',
    appTagline: 'PQ • FairSwap • ZK',
    backendOnline: 'Online',
    backendOffline: 'Offline',
    wsConnected: 'Live stream',
    wsConnecting: 'Connecting',
    wsOffline: 'Disconnected',
    refreshStatus: 'Refresh',
    copyHash: 'Copy',
    copied: 'Copied',
    noActiveSession: 'No active transfer session yet',
    backendErrorTitle: 'Backend connection error',
    backendHint: 'Make sure the local Rust Axum server is running on 127.0.0.1:7070.',
    tabs: {
      studio: 'Transfer',
      swarm: 'Network & Relays',
      ledger: 'Ledger & FairSwap',
      auditor: 'ZK Verification',
    },
    common: {
      sessionId: 'Session',
      status: 'Status',
      bytes: 'Bytes',
      chunks: 'Chunks',
      loading: 'Processing...',
      pending: 'Pending',
      completed: 'Completed',
      inProgress: 'In progress',
      failed: 'Failed',
      verified: 'Verified',
      rejected: 'Rejected',
      active: 'Active',
      none: 'None',
    },
    studio: {
      title: 'File Transfer',
      subtitle: 'Load a file locally, choose routing mode, and track atomic delivery steps in real time.',
      pqBadgeTitle: 'Post-quantum security',
      pqBadgeDesc: 'ML-KEM-768 • X25519 • Ed25519',
      pqTooltip:
        'Combines ephemeral X25519 ECDH with NIST FIPS 203 ML-KEM-768 via HKDF; metadata is encrypted with ChaCha20-Poly1305.',
      dropzoneTitle: 'Drag and drop a file, or click to browse',
      dropzoneHint: 'Read locally into 64 KiB chunks and encrypted before transit.',
      dropzoneActive: 'Drop file here',
      loadSampleBtn: 'Load sample file (260 KB)',
      selectedFile: 'Selected file',
      fileSize: 'Size',
      chunkCountLabel: 'Chunks',
      chunkFormula: '64 KiB / chunk',
      clearFile: 'Remove',
      routingTitle: 'Routing Mode',
      directQuic: 'Direct QUIC',
      directQuicDesc: 'Direct end-to-end QUIC stream with zero relay hops.',
      blindSwarm: 'Blind Relay Swarm',
      blindSwarmDesc: 'Ephemeral blind relays with Reed-Solomon (6+4) erasure coding.',
      advancedSettings: 'Advanced settings',
      erasureTitle: 'Reed-Solomon Sharding',
      dataShardsLabel: 'Data shards (k)',
      parityShardsLabel: 'Parity shards (m)',
      totalShardsLabel: 'Total relays',
      faultToleranceBanner: 'Survives up to {m} relay outages out of {n} nodes.',
      faultToleranceDirectNote: 'Reed-Solomon sharding is not used in Direct QUIC mode.',
      escrowTitle: 'Escrow & Fault Injection',
      escrowAmount: 'Escrow payment',
      collateralAmount: 'Sender collateral',
      faultInjectionTitle: 'Fault injection',
      simulateCrashes: 'Simulated relay outages',
      corruptChunkTest: 'Corrupt chunk test',
      corruptChunkDesc: 'Triggers FairSwap anti-poisoning and single-leaf fraud proof slashing.',
      startTransferBtn: 'Start Transfer',
      startingTransfer: 'Transferring...',
      downloadZkpBtn: 'Download .zkp',
      inspectZkpBtn: 'Open in Auditor',
      timelineTitle: 'Delivery Pipeline',
      timelineSubtitle: 'Live step telemetry via WebSocket',
      steps: [
        {
          title: 'Hybrid PQ Key Agreement',
          subtitle: 'X25519 + ML-KEM-768 envelope key derivation',
          tooltip: 'Combines X25519 and ML-KEM-768 shared secrets via HKDF.',
        },
        {
          title: 'Dual Merkle & 64 KiB Encryption',
          subtitle: 'Computes R_plain, R_enc, and BLAKE3 roots',
          tooltip: 'Encrypts 64 KiB chunks and builds verification trees.',
        },
        {
          title: 'Ledger ZK Commitment',
          subtitle: 'Locks salted C_transfer and K_commit on-chain',
          tooltip: 'Anchors commitments without leaking filename or size.',
        },
        {
          title: 'Blind Mailbox / QUIC Upload',
          subtitle: 'Dispatches encrypted shards to ephemeral relays',
          tooltip: 'Streams over QUIC or distributes RS(k, m) shards.',
        },
        {
          title: 'Anti-Poisoning & Reconstruction',
          subtitle: 'Verifies BLAKE3 + R_enc branches and repairs drops',
          tooltip: 'Validates arriving chunks and reconstructs missing shards.',
        },
        {
          title: 'Receiver Pre-Receipt',
          subtitle: 'Receiver signs possession of R_enc with Ed25519',
          tooltip: 'Proves complete receipt of the encrypted Merkle tree.',
        },
        {
          title: 'Key Reveal & Dispute Check',
          subtitle: 'Opens K_file and checks FairSwap consistency',
          tooltip: 'Mismatches trigger an O(log N) fraud proof slash.',
        },
        {
          title: 'Memory Purge & .zkp Issuance',
          subtitle: 'PurgeToken zeroize wipe and Groth16 SNARK proof',
          tooltip: 'Relays wipe shards with 0x00 and issue a verifiable .zkp proof.',
        },
      ],
    },
    swarm: {
      title: 'Network & Relays',
      subtitle: 'Inspect live swarm topology, 64 KiB chunk verification, and bandwidth vouchers.',
      chunkMatrixTitle: 'Chunk Verification (64 KiB)',
      chunkMatrixSubtitle: 'BLAKE3 and Keccak256 Merkle verification per chunk',
      verifiedCount: 'Verified',
      corruptedCount: 'Corrupted',
      pendingCount: 'Pending',
      bitProgress: 'Verification progress',
      noChunksYet: 'No chunk telemetry yet. Start a transfer to inspect chunk proofs.',
      chunkDetailTitle: 'Chunk details',
      topologyTitle: 'Live Network Topology',
      topologySubtitle: 'Sender through 10 ephemeral blind relays to receiver',
      senderNode: 'Sender',
      blindMailbox: 'Blind Mailbox',
      receiverNode: 'Receiver',
      purgeAllBtn: 'Purge Memory',
      purging: 'Purging...',
      toggleRelayHint: 'Click a node to toggle online/offline',
      stateOnline: 'Online',
      stateOffline: 'Offline',
      statePurged: 'Purged',
      storedBytes: 'Stored',
      shardLabel: 'Shard',
      vouchersTitle: 'Bandwidth Vouchers',
      vouchersSubtitle: 'Cumulative Ed25519/ECDSA micropayment counters per relay',
      voucherNonce: 'Nonce',
      cumulativeBytes: 'Cumulative Bytes',
      cumulativeReward: 'Reward',
      relayId: 'Relay',
      noVouchersYet: 'No bandwidth vouchers recorded for this session.',
    },
    ledger: {
      title: 'Ledger & FairSwap',
      subtitle: 'Zero-knowledge on-chain commitments, notary quorum, and O(log N) fraud slashing.',
      privacyCalloutTitle: 'On-chain privacy',
      privacyCalloutDesc: 'Plaintext file bytes, filenames, and persistent identities are never written to the ledger.',
      commitmentsTitle: 'Commitments & State',
      blockHeight: 'Block Height',
      lastBlockHash: 'Last Block',
      escrowStateTitle: 'FairSwap State Machine',
      escrowLocked: 'Escrow',
      collateralLocked: 'Sender Collateral',
      voucherPool: 'Voucher Pool',
      receiptDeadline: 'Pre-Receipt Deadline',
      revealDeadline: 'Key Reveal Deadline',
      disputeWindow: 'Dispute Window',
      quorumTitle: 'BFT-DAG Notary Quorum',
      quorumBadge: '3 / 4 Ed25519',
      quorumDesc: 'Every state transition is finalized by notary Ed25519 signatures.',
      noSettlementYet: 'No ledger record found yet. Start a transfer first.',
      fraudSimTitle: 'FairSwap Fraud Proof Simulation',
      fraudSimDesc:
        'Simulate a malicious sender delivering a corrupted chunk or invalid key, verifying the O(log N) Merkle proof to slash collateral and refund escrow.',
      fraudSimBtn: 'Run Fraud Simulation',
      fraudSimRunning: 'Verifying proof...',
      corruptedChunkIdx: 'Corrupted Chunk',
      slashedCollateral: 'Slashed Collateral',
      refundedEscrow: 'Refunded Escrow',
      merkleEncPath: 'Encrypted Merkle Path (R_enc)',
      merklePlainPath: 'Plaintext Merkle Path (R_plain)',
      leafHash: 'Leaf',
      siblingIndex: 'Level',
      settlementLabels: {
        Committed: 'Committed',
        PreReceiptSubmitted: 'Pre-Receipt',
        KeyRevealed: 'Key Revealed',
        Finalized: 'Finalized',
        DisputedSlashed: 'Slashed',
        ExpiredRefunded: 'Refunded',
      },
    },
    auditor: {
      title: 'ZK Verification',
      subtitle: 'Mathematically verify delivery without learning the file contents, filename, or key.',
      dropZkpTitle: 'Drag and drop a .zkp certificate, or click to select',
      dropZkpHint: 'Parsed locally and verified against BN254 Groth16 and ledger anchors.',
      loadRecentBtn: 'Load Recent Session Certificate',
      togglePasteJson: 'Or paste JSON',
      pasteJsonLabel: 'Raw .zkp JSON',
      jsonValid: 'Valid JSON',
      jsonInvalid: 'Invalid JSON',
      verifyBtn: 'Verify Certificate',
      verifying: 'Verifying...',
      resultsTitle: 'Verification Result',
      overallValid: 'Delivery mathematically verified',
      overallInvalid: 'Verification failed — cryptographic mismatch',
      checkGroth16: 'Groth16 BN254 SNARK',
      checkGroth16Desc: 'Proof and public inputs match the BN254 verifying key.',
      checkPreReceipt: 'Receiver Ed25519 Pre-Receipt',
      checkPreReceiptDesc: 'Confirms receiver signed possession of R_enc.',
      checkLedgerAnchor: 'Ledger Anchor (C_transfer)',
      checkLedgerAnchorDesc: 'Certificate C_transfer matches the BFT-DAG ledger commitment.',
      checkKeyCommit: 'Key Binding (K_commit)',
      checkKeyCommitDesc: 'Keccak256 and Poseidon ZK key binding verified.',
      privacyPanelTitle: 'Zero-Knowledge Privacy Guarantees',
      privacyPanelDesc: 'The following sensitive items are absent from both the certificate and the ledger:',
      hiddenItems: {
        fileContent: 'File content',
        filename: 'Filename & MIME type',
        kFile: 'K_file key',
        salt256: 'salt_256',
      },
      hiddenBadge: 'Hidden',
      certFieldsTitle: 'Certificate summary',
      noVerificationYet: 'Load a .zkp certificate and verify to inspect cryptographic proofs.',
    },
    sim: {
      stageTag: 'Live Network Topology',
      stageTitle: 'Live Network Topology',
      fpsLabel: 'Status',
      clickRelayHint: 'Click any node to toggle online/offline',
      btnLiveTransit: 'Sample Transfer',
      btnCrashSim: '4-Relay Outage',
      btnFraudSlash: 'Fraud Test',
      btnZeroizeWave: 'Purge Memory',
      runningLabel: 'Running...',
      recorderTitle: 'Recent Events',
      senderTag: 'Sender',
      mailboxTag: 'Blind Mailbox',
      receiverTag: 'Receiver',
      ledgerTag: 'BFT Ledger',
      hoverClickToCrash: 'Click to take offline',
      hoverClickToRestore: 'Click to bring online',
      zeroizeCleared: 'Zeroized',
    },
  },
};
