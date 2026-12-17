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
    appTagline: 'Kuantum-Sonrası & Sıfır-Bilgi Geçici Dosya İletim Kontrol Paneli',
    backendOnline: 'Rust Axum Çekirdeği Çevrimiçi',
    backendOffline: 'Arka Uç Çevrimdışı (127.0.0.1:7070)',
    wsConnected: 'WS Canlı',
    wsConnecting: 'WS Bağlanıyor',
    wsOffline: 'WS Kapalı',
    refreshStatus: 'Durumu Yenile',
    copyHash: 'Kopyala',
    copied: 'Kopyalandı',
    noActiveSession: 'Henüz aktif aktarım oturumu yok',
    backendErrorTitle: 'Arka Uç Bağlantı / İstek Hatası',
    backendHint: 'Yerel Rust Axum sunucusunun 127.0.0.1:7070 üzerinde çalıştığından emin olun.',
    tabs: {
      studio: 'Aktarım Stüdyosu',
      swarm: 'Canlı Sürü ve Parça Topolojisi',
      ledger: 'Blokzincir Gözetim Zinciri & Adil Takas',
      auditor: 'Sıfır-Bilgi (ZK) Denetçi Doğrulama',
    },
    common: {
      sessionId: 'Oturum Kimliği',
      status: 'Durum',
      bytes: 'Bayt',
      chunks: 'Parça',
      loading: 'İşleniyor...',
      pending: 'Bekliyor',
      completed: 'Tamamlandı',
      inProgress: 'Devam Ediyor',
      failed: 'Başarısız / Kesildi',
      verified: 'Doğrulandı',
      rejected: 'Reddedildi',
      active: 'Aktif',
      none: 'Yok',
    },
    studio: {
      title: 'Kriptografik Aktarım Stüdyosu',
      subtitle: 'Dosya baytlarını istemcide okuyun, hibrit PQ + FairSwap parametrelerini yapılandırın ve 8 adımlı atomik teslimatı canlı izleyin.',
      pqBadgeTitle: 'Hibrit Kuantum-Sonrası Kilit Aktif',
      pqBadgeDesc: 'Ed25519 + X25519 + NIST ML-KEM-768 / FIPS 203',
      pqTooltip:
        'İleri gizlilik (Forward Secrecy) için geçici X25519 ECDH ile NIST FIPS 203 ML-KEM-768 kapsülleme birleştirilerek zarf anahtarı K_env türetilir; üstveri ChaCha20-Poly1305 ile şifrelenir.',
      dropzoneTitle: 'Dosyayı buraya sürükleyin veya seçmek için tıklayın',
      dropzoneHint: 'Gerçek dosya baytları FileReader ile Base64 olarak okunur ve doğrudan POST /api/transfer/start ucuna gönderilir.',
      dropzoneActive: 'Dosyayı bırakın...',
      selectedFile: 'Seçilen Dosya',
      fileSize: 'Dosya Boyutu',
      chunkCountLabel: 'Parça Sayısı (64 KiB)',
      chunkFormula: 'ceil(boyut / 65536)',
      clearFile: 'Temizle',
      routingTitle: 'Yönlendirme Modu & Silme Kodlaması',
      directQuic: 'Direct QUIC P2P',
      directQuicDesc: 'Doğrudan uçtan uca QUIC akışı (en düşük gecikme, röle yok).',
      blindSwarm: 'Blind Ephemeral Relay Swarm',
      blindSwarmDesc: 'Kör posta kutusu ve Reed-Solomon (k, m) geçici röle sürüsü.',
      erasureTitle: 'İnteraktif Reed-Solomon (k, m) Dağıtımı',
      dataShardsLabel: 'Veri Parçası (k)',
      parityShardsLabel: 'Eşlik Parçası (m)',
      totalShardsLabel: 'Toplam Röle (n = k + m)',
      faultToleranceBanner: 'Hata Toleransı: {n} röle içinden en fazla {m} röle çöküşüne kadar veri kayıpsız kurtarılır (yeniden inşa eşiği: {k}/{n}).',
      faultToleranceDirectNote: 'Direct QUIC P2P seçili — Reed-Solomon parçalama yalnızca Blind Relay Swarm modunda kullanılır.',
      escrowTitle: 'Emanet (Escrow), Teminat & Hata Enjeksiyonu',
      escrowAmount: 'Emanet Ödemesi (Escrow)',
      collateralAmount: 'Gönderici Teminatı (Collateral)',
      faultInjectionTitle: 'İsteğe Bağlı Kaos & Hata Enjeksiyonu',
      simulateCrashes: 'Röle Çöküşü Simüle Et (0–4)',
      corruptChunkTest: 'Kötü Niyetli Bozuk Parça Testi',
      corruptChunkDesc: 'FairSwap anti-zehirleme ve tek yapraklı sahtekarlık kanıtı tetiklemesini test eder.',
      startTransferBtn: 'Atomik Kriptografik Aktarımı Başlat',
      startingTransfer: 'Aktarım Başlatılıyor...',
      downloadZkpBtn: '.zkp Sertifikasını İndir (JSON)',
      inspectZkpBtn: 'Denetçide Aç',
      timelineTitle: '8 Adımlı Atomik Teslimat Zaman Çizelgesi',
      timelineSubtitle: 'WebSocket (/api/ws) ve API yanıtı üzerinden gerçek zamanlı güncellenir',
      steps: [
        {
          title: '1. Hibrit PQ Anahtar Anlaşması',
          subtitle: 'X25519 + ML-KEM-768 → K_env',
          tooltip: 'Klasik X25519 ECDH ve NIST FIPS 203 ML-KEM-768 paylaşılan sırları HKDF ile K_env anahtarında birleştirilir.',
        },
        {
          title: '2. FairSwap Çift Merkle & 64 KiB Şifreleme',
          subtitle: 'R_plain, R_enc, BLAKE3',
          tooltip: '64 KiB parçalar Keccak256-CTR ile şifrelenir; R_plain, R_enc ve anlık doğrulama için BLAKE3 kökü hesaplanır.',
        },
        {
          title: '3. Defterde Tuzlanmış ZK Taahhüdü',
          subtitle: 'C_transfer, K_commit kilitlendi',
          tooltip: 'Dosya adı veya boyutu sızdırmadan tuzlanmış C_transfer ve K_commit değeri emanet defterine sabitlenir.',
        },
        {
          title: '4. QUIC Akışı / RS (k, m) Kör Posta Kutusu Yüklemesi',
          subtitle: 'MailboxId & geçici şifreli parçalar',
          tooltip: 'Şifreli yük Direct QUIC üzerinden veya k+m Reed-Solomon parçaları halinde kör rölelere yüklenir.',
        },
        {
          title: '5. Akan Anti-Zehirleme Doğrulaması & Yeniden İnşa',
          subtitle: 'BLAKE3 + R_enc dal doğrulaması',
          tooltip: 'Her 64 KiB parça geldiği anda BLAKE3 ve Keccak256 Merkle yolu ile doğrulanır; kayıp röleler RS ile onarılır.',
        },
        {
          title: '6. Alıcı Kriptografik Ön-Makbuzu',
          subtitle: 'Sig_R(session_id || R_enc)',
          tooltip: 'Alıcı şifreli R_enc ağacını eksiksiz aldığını Ed25519 ön-makbuzu imzalayarak onaylar.',
        },
        {
          title: '7. Atomik K_file İfşası & FairSwap İtiraz Penceresi',
          subtitle: 'K_commit açılımı ve itiraz kontrolü',
          tooltip: 'Gönderici K_file anahtarını açar; anahtar bozuksa alıcı O(log N) sahtekarlık kanıtı ile teminatı keser.',
        },
        {
          title: '8. Geçici PurgeToken Sıfırlama & Groth16 .zkp Üretimi',
          subtitle: 'Zeroize imha ve BN254 SNARK sertifikası',
          tooltip: 'Rölelerdeki tüm parçalar PurgeToken ile bellekte sıfırlanır ve üçüncü taraf denetimi için .zkp üretilir.',
        },
      ],
    },
    swarm: {
      title: 'Canlı Sürü ve 64 KiB Parça Topolojisi',
      subtitle: 'Gerçek zamanlı BLAKE3 parça doğrulama matrisi, Kör Röle Sürüsü grafiği ve BandwidthVoucher mikro-çek sayaçları.',
      chunkMatrixTitle: '64 KiB Parça BLAKE3 + R_enc Doğrulama Matrisi',
      chunkMatrixSubtitle: 'Her hücre deterministik Keccak256 ve BLAKE3 Merkle yaprak doğrulamasını temsil eder.',
      verifiedCount: 'Doğrulanan Parça',
      corruptedCount: 'Bozuk / Reddedilen',
      pendingCount: 'Bekleyen / Aktarımda',
      bitProgress: 'Bit-Düzeyinde Doğrulama İlerlemesi',
      noChunksYet: 'Henüz parça telemetrisi yok. Tab 1 üzerinden bir dosya aktarımı başlatın.',
      chunkDetailTitle: 'Seçili Parça İncelemesi',
      topologyTitle: 'Kör Geçici Röle Sürüsü Topolojisi (n = k + m)',
      topologySubtitle: 'Gönderici → Kör Posta Kutusu (MailboxId) → Röle Düğümleri → Alıcı',
      senderNode: 'Gönderici',
      blindMailbox: 'Kör Posta Kutusu',
      receiverNode: 'Alıcı',
      purgeAllBtn: 'PurgeToken Sıfırlama İmhasını Tetikle',
      purging: 'İmha Ediliyor...',
      toggleRelayHint: 'Röle durumunu çevrimiçi / çevrimdışı değiştirmek için düğüme veya düğmeye tıklayın',
      stateOnline: 'ÇEVRİMİÇİ & DEPOLUYOR',
      stateOffline: 'ÇEVRİMDIŞI / ÇÖKTÜ',
      statePurged: 'SIFIRLANDI & İMHA EDİLDİ',
      storedBytes: 'Depolanan',
      shardLabel: 'Parça',
      vouchersTitle: 'Canlı Kümülatif BandwidthVoucher Mikro-Çekleri',
      vouchersSubtitle: 'Durum kanalı tabanlı Ed25519 / ECDSA bant genişliği ödeme sayaçları',
      voucherNonce: 'Nonce',
      cumulativeBytes: 'Kümülatif Bayt',
      cumulativeReward: 'Kümülatif Ödül',
      relayId: 'Röle Kimliği',
      noVouchersYet: 'Henüz kayıtlı BandwidthVoucher mikro-çeki bulunmuyor.',
    },
    ledger: {
      title: 'Blokzincir Gözetim Zinciri & FairSwap Atomik Takası',
      subtitle: 'Sıfır-bilgi zincir üstü taahhütler, BFT-DAG noter yeter sayısı ve tek yapraklı O(log N) sahtekarlık kesinti mekanizması.',
      privacyCalloutTitle: 'Zincir Üstü Sıfır-Bilgi Gizlilik Garantisi',
      privacyCalloutDesc:
        'Blokzincirde düz metin dosya adı, dosya boyutu veya kalıcı kullanıcı kimliği KESİNLİKLE yer almaz; yalnızca tuzlanmış C_transfer, K_commit ve Merkle kökleri sabitlenir.',
      commitmentsTitle: 'Zincire Sabitlenmiş Taahhütler',
      blockHeight: 'Blok Yüksekliği',
      lastBlockHash: 'Son Blok Özeti',
      escrowStateTitle: 'Emanet, Teminat & FairSwap Durum Makinesi',
      escrowLocked: 'Kilitli Emanet (Escrow)',
      collateralLocked: 'Gönderici Teminatı',
      voucherPool: 'Kalan Röle Havuzu',
      receiptDeadline: 'Ön-Makbuz Son Süresi',
      revealDeadline: 'Anahtar İfşa Son Süresi',
      disputeWindow: 'İtiraz Penceresi',
      quorumTitle: 'BFT-DAG Noter Yeter Sayısı (Quorum)',
      quorumBadge: '2f + 1 = 3 / 4 Ed25519 Noter',
      quorumDesc: 'Her durum geçişi BFT-DAG konsensüs noterlerinin Ed25519 imzalarıyla kesinleşir.',
      noSettlementYet: 'Aktif defter kaydı bulunamadı. Önce bir aktarım başlatın veya durumu yenileyin.',
      fraudSimTitle: 'FairSwap Sahtekarlık Kanıtı & Teminat Kesintisi (Slashing)',
      fraudSimDesc:
        'Göndericinin bozuk bir şifreli parça veya geçersiz K_file ilettiği senaryoyu tetikleyerek O(log N) Merkle kanıtıyla teminat kesintisini ve alıcı iadesini doğrulayın.',
      fraudSimBtn: 'Kötü Niyetli Gönderici Simülasyonu (Fraud Proof Slashing Testi)',
      fraudSimRunning: 'Sahtekarlık Kanıtı Doğrulanıyor...',
      corruptedChunkIdx: 'Bozuk Parça İndeksi',
      slashedCollateral: 'Kesilen Gönderici Teminatı',
      refundedEscrow: 'Alıcıya İade Edilen Emanet',
      merkleEncPath: 'Şifreli Merkle Kardeş Yolu (merkle_proof_enc)',
      merklePlainPath: 'Düz Metin Merkle Kardeş Yolu (merkle_proof_plain)',
      leafHash: 'Yaprak Özeti',
      siblingIndex: 'Seviye',
      settlementLabels: {
        Committed: 'Taahhüt Edildi (Committed)',
        PreReceiptSubmitted: 'Ön-Makbuz İletildi',
        KeyRevealed: 'Anahtar İfşa Edildi',
        Finalized: 'Kesinleşti (Finalized)',
        DisputedSlashed: 'İtiraz & Kesinti (DisputedSlashed)',
        ExpiredRefunded: 'Süresi Doldu & İade Edildi',
      },
    },
    auditor: {
      title: 'Sıfır-Bilgi (ZK) Denetçi Doğrulama Portalı',
      subtitle: 'Üçüncü taraf denetçiler dosya içeriğini, dosya adını veya şifreleme anahtarını görmeden teslimatı matematiksel olarak doğrular.',
      dropZkpTitle: '.zkp Sertifika Dosyasını (.zkp / .json) Buraya Bırakın',
      dropZkpHint: 'Gerçek JSON dosyası FileReader ile ayrıştırılır ve POST /api/audit/verify ucunda BN254 Groth16 doğrulayıcısına gönderilir.',
      loadRecentBtn: 'Son Oturumun .zkp Sertifikasını Yükle',
      pasteJsonLabel: 'Veya .zkp JSON İçeriğini Doğrudan Yapıştırın',
      jsonValid: 'Geçerli .zkp JSON yapısı algılandı',
      jsonInvalid: 'Geçersiz JSON formatı',
      verifyBtn: 'Groth16 & Ed25519 Matematiksel Doğrulamayı Çalıştır',
      verifying: 'SNARK & İmzalar Doğrulanıyor...',
      resultsTitle: 'Kriptografik Doğrulama Sonuçları',
      overallValid: 'DENETİM GEÇERLİ — TESLİMAT MATEMATİKSEL OLARAK KANITLANDI',
      overallInvalid: 'DENETİM BAŞARISIZ — KRİPTOGRAFİK UYUŞMAZLIK',
      checkGroth16: 'Groth16 BN254 SNARK Kanıtı',
      checkGroth16Desc: 'groth16_proof_bytes ve public_inputs_bytes Arkworks BN254 doğrulama anahtarıyla eşleşti.',
      checkPreReceipt: 'Alıcı Ed25519 Ön-Makbuz İmzası',
      checkPreReceiptDesc: 'Sig_R("AEGIS_PRE_RECEIPT" || session_id || R_enc) doğrulaması.',
      checkLedgerAnchor: 'C_transfer Defter Sabitleme Eşleşmesi',
      checkLedgerAnchorDesc: 'Sertifikadaki C_transfer taahhüdü BFT-DAG defter kaydıyla birebir örtüşür.',
      checkKeyCommit: 'K_commit Bağlama Kontrolü',
      checkKeyCommitDesc: 'Keccak256("AEGIS_KEY_COMMIT_V1" || K_file) ve Poseidon ZK bağlamı doğrulandı.',
      privacyPanelTitle: 'Sıfır-Bilgi Gizlilik Denetimi (Denetçiden Tamamen Gizlenenler)',
      privacyPanelDesc: 'Aşağıdaki hassas veriler ne .zkp dosyasında ne de blokzincirde yer alır; denetçi bunlara erişmeden teslimatı doğrular:',
      hiddenItems: {
        fileContent: 'Dosya İçeriği (Plaintext Bytes)',
        filename: 'Dosya Adı & Üstveri (Filename / MIME)',
        kFile: 'Dosya Şifreleme Anahtarı (K_file)',
        salt256: '256-bit Rastgele Tuz (salt_256)',
      },
      hiddenBadge: 'SIFIR-BİLGİ GİZLİ',
      certFieldsTitle: 'Sertifika Genel Alanları',
      noVerificationYet: 'Bir .zkp sertifikası yükleyin veya yapıştırın, ardından doğrulamayı başlatın.',
    },
    sim: {
      stageTag: 'CANLI FİZİK & PROTOKOL SİMÜLATÖRÜ // 60 FPS',
      stageTitle: 'Kriptografik Transit & Kör Röle Sürüsü Sahnesi',
      fpsLabel: 'TELEMETRİ',
      clickRelayHint: 'Röle düğümlerine doğrudan tıklayarak canlı arıza / kurtarma enjekte edin',
      btnLiveTransit: 'CANLI PQ AKTARIM',
      btnCrashSim: '4 RÖLE ÇÖKMESİ',
      btnFraudSlash: 'FAİRSWAP SLASHİNG',
      btnZeroizeWave: 'ZEROIZE İMHA DALGASI',
      runningLabel: 'YÜRÜTÜLÜYOR...',
      recorderTitle: 'UÇUŞ KAYITÇISI // KRİPTOGRAFİK OLAY BANDI',
      senderTag: 'GÖNDERİCİ // ML-KEM-768',
      mailboxTag: 'KÖR POSTA KUTUSU',
      receiverTag: 'ALICI // FAIRSWAP',
      ledgerTag: 'BFT 3f+1 NOTER DEFTERİ',
      hoverClickToCrash: 'ÇÖKERTMEK İÇİN TIKLA',
      hoverClickToRestore: 'ONARMAK İÇİN TIKLA',
      zeroizeCleared: '0x00 İMHA EDİLDİ',
    },
  },
  en: {
    appName: 'AegisTransit',
    appTagline: 'Post-Quantum & Zero-Knowledge Ephemeral File Transit Control Plane',
    backendOnline: 'Rust Axum Engine Online',
    backendOffline: 'Backend Offline (127.0.0.1:7070)',
    wsConnected: 'WS Live',
    wsConnecting: 'WS Connecting',
    wsOffline: 'WS Offline',
    refreshStatus: 'Refresh Status',
    copyHash: 'Copy',
    copied: 'Copied',
    noActiveSession: 'No active transfer session yet',
    backendErrorTitle: 'Backend Connection / Request Error',
    backendHint: 'Ensure the local Rust Axum backend is running on 127.0.0.1:7070.',
    tabs: {
      studio: 'Transfer Studio',
      swarm: 'Live Swarm & Chunk Topology',
      ledger: 'Blockchain Chain-of-Custody & FairSwap',
      auditor: 'ZK Auditor Verification',
    },
    common: {
      sessionId: 'Session ID',
      status: 'Status',
      bytes: 'Bytes',
      chunks: 'Chunks',
      loading: 'Processing...',
      pending: 'Pending',
      completed: 'Completed',
      inProgress: 'In Progress',
      failed: 'Failed / Slashed',
      verified: 'Verified',
      rejected: 'Rejected',
      active: 'Active',
      none: 'None',
    },
    studio: {
      title: 'Cryptographic Transfer Studio',
      subtitle: 'Read real file bytes client-side, configure hybrid PQ + FairSwap parameters, and monitor the 8-step atomic delivery live.',
      pqBadgeTitle: 'Hybrid Post-Quantum Lock Active',
      pqBadgeDesc: 'Ed25519 + X25519 + NIST ML-KEM-768 / FIPS 203',
      pqTooltip:
        'Combines ephemeral X25519 ECDH with NIST FIPS 203 ML-KEM-768 encapsulation via HKDF to derive K_env for forward secrecy; file metadata is encrypted under ChaCha20-Poly1305.',
      dropzoneTitle: 'Drag & drop a file here, or click to select',
      dropzoneHint: 'Real file bytes are read via FileReader into Base64 and dispatched directly to POST /api/transfer/start.',
      dropzoneActive: 'Drop file here...',
      selectedFile: 'Selected File',
      fileSize: 'File Size',
      chunkCountLabel: 'Chunk Count (64 KiB)',
      chunkFormula: 'ceil(size / 65536)',
      clearFile: 'Clear',
      routingTitle: 'Routing Mode & Erasure Coding',
      directQuic: 'Direct QUIC P2P',
      directQuicDesc: 'Direct end-to-end QUIC stream (lowest latency, zero relay hops).',
      blindSwarm: 'Blind Ephemeral Relay Swarm',
      blindSwarmDesc: 'Blind mailbox rendezvous with Reed-Solomon (k, m) ephemeral relays.',
      erasureTitle: 'Interactive Reed-Solomon (k, m) Sharding',
      dataShardsLabel: 'Data Shards (k)',
      parityShardsLabel: 'Parity Shards (m)',
      totalShardsLabel: 'Total Relays (n = k + m)',
      faultToleranceBanner: 'Fault Tolerance: survives up to {m} relay crashes out of {n} relays (reconstruction threshold: {k}/{n}).',
      faultToleranceDirectNote: 'Direct QUIC P2P selected — Reed-Solomon sharding is used only in Blind Ephemeral Relay Swarm mode.',
      escrowTitle: 'Escrow, Collateral & Fault Injection',
      escrowAmount: 'Escrow Payment Amount',
      collateralAmount: 'Sender Collateral Amount',
      faultInjectionTitle: 'Optional Chaos & Fault Injection',
      simulateCrashes: 'Simulate Relay Crashes (0–4)',
      corruptChunkTest: 'Malicious Corrupt Chunk Test',
      corruptChunkDesc: 'Tests streaming FairSwap anti-poisoning detection and single-leaf fraud proof slashing.',
      startTransferBtn: 'Launch Atomic Cryptographic Transfer',
      startingTransfer: 'Executing Transfer...',
      downloadZkpBtn: 'Download .zkp Certificate (JSON)',
      inspectZkpBtn: 'Open in ZK Auditor',
      timelineTitle: '8-Step Atomic Delivery Timeline',
      timelineSubtitle: 'Updated live over WebSocket (/api/ws) and API response',
      steps: [
        {
          title: '1. Hybrid PQ Key Agreement',
          subtitle: 'X25519 + ML-KEM-768 → K_env',
          tooltip: 'Classical X25519 ECDH and NIST FIPS 203 ML-KEM-768 shared secrets are combined via HKDF into K_env.',
        },
        {
          title: '2. FairSwap Dual Merkle & 64 KiB Encryption',
          subtitle: 'R_plain, R_enc, BLAKE3',
          tooltip: '64 KiB chunks are encrypted with Keccak256-CTR; R_plain, R_enc, and streaming BLAKE3 root are computed.',
        },
        {
          title: '3. Salted ZK Commitment on Ledger',
          subtitle: 'C_transfer, K_commit locked',
          tooltip: 'Salted C_transfer and K_commit are anchored on the ledger with zero plaintext filename or size leakage.',
        },
        {
          title: '4. QUIC Stream / RS (k, m) Blind Mailbox Upload',
          subtitle: 'MailboxId & ephemeral encrypted shards',
          tooltip: 'Encrypted payload streams via Direct QUIC or uploads as k+m Reed-Solomon shards to blind relays.',
        },
        {
          title: '5. Streaming Anti-Poisoning Verification & Reconstruction',
          subtitle: 'BLAKE3 + R_enc sibling verification',
          tooltip: 'Each 64 KiB chunk is verified on arrival via BLAKE3 & Keccak256 paths; crashed relays are reconstructed via RS.',
        },
        {
          title: '6. Receiver Cryptographic Pre-Receipt',
          subtitle: 'Sig_R(session_id || R_enc)',
          tooltip: 'Receiver signs an Ed25519 Pre-Receipt proving full possession of the encrypted Merkle tree R_enc.',
        },
        {
          title: '7. Atomic K_file Reveal & FairSwap Dispute Window',
          subtitle: 'K_commit opening & dispute check',
          tooltip: 'Sender reveals K_file; if mismatched, receiver submits an O(log N) fraud proof to slash collateral.',
        },
        {
          title: '8. Ephemeral PurgeToken Zeroize & Groth16 .zkp Issuance',
          subtitle: 'Memory zeroize wipe & BN254 SNARK certificate',
          tooltip: 'Relays zeroize all shards on PurgeToken verification and a Groth16 .zkp proof-of-delivery is issued.',
        },
      ],
    },
    swarm: {
      title: 'Live Swarm & 64 KiB Chunk Topology',
      subtitle: 'Real-time BLAKE3 chunk verification matrix, Blind Relay Swarm topology graph, and BandwidthVoucher micro-checks.',
      chunkMatrixTitle: '64 KiB Chunk BLAKE3 + R_enc Verification Matrix',
      chunkMatrixSubtitle: 'Each cell tracks deterministic Keccak256 and BLAKE3 Merkle leaf verification.',
      verifiedCount: 'Verified Chunks',
      corruptedCount: 'Corrupted / Rejected',
      pendingCount: 'Pending / In-Transit',
      bitProgress: 'Bit-Level Verification Progress',
      noChunksYet: 'No chunk telemetry yet. Launch a transfer in Tab 1 to inspect chunk proofs.',
      chunkDetailTitle: 'Selected Chunk Inspection',
      topologyTitle: 'Blind Ephemeral Relay Swarm Topology (n = k + m)',
      topologySubtitle: 'Sender → Blind Mailbox (MailboxId) → Relay Nodes → Receiver',
      senderNode: 'Sender',
      blindMailbox: 'Blind Mailbox',
      receiverNode: 'Receiver',
      purgeAllBtn: 'Trigger PurgeToken Zeroize Destruction',
      purging: 'Purging Relays...',
      toggleRelayHint: 'Click a relay node or toggle button to bring it online / offline',
      stateOnline: 'ONLINE & STORING',
      stateOffline: 'OFFLINE / CRASHED',
      statePurged: 'ZEROIZED & PURGED',
      storedBytes: 'Stored',
      shardLabel: 'Shard',
      vouchersTitle: 'Live Cumulative BandwidthVoucher Micro-Checks',
      vouchersSubtitle: 'State-channel Ed25519 / ECDSA relay bandwidth compensation counters',
      voucherNonce: 'Nonce',
      cumulativeBytes: 'Cumulative Bytes',
      cumulativeReward: 'Cumulative Reward',
      relayId: 'Relay ID',
      noVouchersYet: 'No BandwidthVoucher micro-checks recorded yet.',
    },
    ledger: {
      title: 'Blockchain Chain-of-Custody & FairSwap Settlement',
      subtitle: 'Zero-knowledge on-chain commitments, BFT-DAG notary quorum, and O(log N) single-leaf fraud proof slashing.',
      privacyCalloutTitle: 'On-Chain Zero-Knowledge Privacy Guarantee',
      privacyCalloutDesc:
        'Zero plaintext filename, zero file size, and zero persistent user identity are ever written on-chain — only salted C_transfer, K_commit, and Merkle roots are anchored.',
      commitmentsTitle: 'Ledger-Anchored Commitments',
      blockHeight: 'Block Height',
      lastBlockHash: 'Last Block Hash',
      escrowStateTitle: 'Escrow, Collateral & FairSwap State Machine',
      escrowLocked: 'Locked Escrow Payment',
      collateralLocked: 'Sender Collateral',
      voucherPool: 'Voucher Pool Remaining',
      receiptDeadline: 'Pre-Receipt Deadline',
      revealDeadline: 'Key Reveal Deadline',
      disputeWindow: 'Dispute Window',
      quorumTitle: 'BFT-DAG Notary Quorum',
      quorumBadge: '2f + 1 = 3 / 4 Ed25519 Notaries',
      quorumDesc: 'Every settlement transition is finalized by BFT-DAG consensus notary Ed25519 signatures.',
      noSettlementYet: 'No ledger settlement record found yet. Start a transfer or refresh status.',
      fraudSimTitle: 'FairSwap Fraud Proof & Collateral Slashing',
      fraudSimDesc:
        'Simulate a malicious sender delivering a corrupted encrypted chunk or invalid key, verifying the O(log N) Merkle sibling proof to slash collateral and refund the buyer.',
      fraudSimBtn: 'Malicious Sender Simulation (Single-Leaf Fraud Proof Slashing)',
      fraudSimRunning: 'Verifying Fraud Proof...',
      corruptedChunkIdx: 'Corrupted Chunk Index',
      slashedCollateral: 'Slashed Sender Collateral',
      refundedEscrow: 'Refunded Buyer Escrow',
      merkleEncPath: 'Encrypted Merkle Sibling Path (merkle_proof_enc)',
      merklePlainPath: 'Plaintext Merkle Sibling Path (merkle_proof_plain)',
      leafHash: 'Leaf Hash',
      siblingIndex: 'Level',
      settlementLabels: {
        Committed: 'Committed',
        PreReceiptSubmitted: 'PreReceiptSubmitted',
        KeyRevealed: 'KeyRevealed',
        Finalized: 'Finalized',
        DisputedSlashed: 'DisputedSlashed',
        ExpiredRefunded: 'ExpiredRefunded',
      },
    },
    auditor: {
      title: 'Zero-Knowledge (ZK) Auditor Verification',
      subtitle: 'Third-party auditors mathematically verify delivery without ever learning the file contents, filename, or encryption key.',
      dropZkpTitle: 'Drop .zkp Certificate File (.zkp / .json) Here',
      dropZkpHint: 'Real JSON is parsed via FileReader and verified against BN254 Groth16 & ledger commitments via POST /api/audit/verify.',
      loadRecentBtn: 'Load Recent Session .zkp',
      pasteJsonLabel: 'Or Paste Raw .zkp JSON Directly',
      jsonValid: 'Valid .zkp JSON structure detected',
      jsonInvalid: 'Invalid JSON syntax',
      verifyBtn: 'Run Groth16 & Ed25519 Mathematical Verification',
      verifying: 'Verifying SNARK & Signatures...',
      resultsTitle: 'Mathematical Verification Results',
      overallValid: 'AUDIT PASSED — DELIVERY MATHEMATICALLY PROVEN',
      overallInvalid: 'AUDIT FAILED — CRYPTOGRAPHIC MISMATCH',
      checkGroth16: 'Groth16 BN254 SNARK Proof Check',
      checkGroth16Desc: 'groth16_proof_bytes & public_inputs_bytes verified against Arkworks BN254 verifying key.',
      checkPreReceipt: 'Receiver Ed25519 Pre-Receipt Signature',
      checkPreReceiptDesc: 'Sig_R("AEGIS_PRE_RECEIPT" || session_id || R_enc) signature verification.',
      checkLedgerAnchor: 'C_transfer Ledger Anchor Match',
      checkLedgerAnchorDesc: 'Certificate C_transfer matches the immutable BFT-DAG ledger anchor.',
      checkKeyCommit: 'K_commit Binding Check',
      checkKeyCommitDesc: 'Keccak256("AEGIS_KEY_COMMIT_V1" || K_file) and Poseidon ZK binding verified.',
      privacyPanelTitle: 'Zero-Knowledge Privacy Audit (Proven Hidden from Auditor)',
      privacyPanelDesc: 'These sensitive secrets are absent from both the .zkp certificate and the ledger; verification succeeds in full zero-knowledge:',
      hiddenItems: {
        fileContent: 'File Content (Plaintext Bytes)',
        filename: 'Filename & MIME Metadata',
        kFile: 'File Encryption Key (K_file)',
        salt256: '256-bit Random Salt (salt_256)',
      },
      hiddenBadge: 'ZERO-KNOWLEDGE HIDDEN',
      certFieldsTitle: 'Inspected Certificate Public Fields',
      noVerificationYet: 'Drop or paste a .zkp certificate and run verification to inspect cryptographic proofs.',
    },
    sim: {
      stageTag: 'LIVE PHYSICS & PROTOCOL SIMULATOR // 60 FPS',
      stageTitle: 'Cryptographic Transit & Blind Relay Swarm Stage',
      fpsLabel: 'TELEMETRY',
      clickRelayHint: 'Click any relay node directly on canvas to inject live crash / recovery',
      btnLiveTransit: 'LIVE PQ TRANSIT',
      btnCrashSim: '4-RELAY CRASH SIM',
      btnFraudSlash: 'FRAUD SLASHING SIM',
      btnZeroizeWave: 'ZEROIZE PURGE WAVE',
      runningLabel: 'EXECUTING...',
      recorderTitle: 'FLIGHT RECORDER // CRYPTOGRAPHIC EVENT TAPE',
      senderTag: 'SENDER // ML-KEM-768',
      mailboxTag: 'BLIND MAILBOX',
      receiverTag: 'RECEIVER // FAIRSWAP',
      ledgerTag: 'BFT 3f+1 NOTARY LEDGER',
      hoverClickToCrash: 'CLICK TO CRASH',
      hoverClickToRestore: 'CLICK TO RESTORE',
      zeroizeCleared: '0x00 ZEROIZED',
    },
  },
};
