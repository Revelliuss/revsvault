/* ==========================================================================
   REVS VAULT STUDIO v1.0.0 — BILINGUAL i18n ENGINE (TR / EN)
   window.RevsI18n = { t, applyTranslations, getLang, setLang, DICT }
   100% TR/EN Key Parity — Instant Zero-Reload Language Switching
   ========================================================================== */

(function () {
  "use strict";

  const DICT = {
    tr: {
      // Window & Titlebar
      "win.minimize": "Küçült",
      "win.maximize": "Ekranı Kapla / Geri Yükle",
      "win.close": "Kapat",
      "titlebar.lock": "Kilitle",
      "titlebar.lockTitle": "Kasayı Kilitle (Ctrl+L)",
      "titlebar.clipboardClear": "Pano: {sec} sn",
      "titlebar.clipboardClearBtn": "Temizle",

      // Brand & Navigation
      "brand.subtitle": "ŞİFRELİ KASA STÜDYOSU",
      "nav.vault": "Kasa",
      "nav.generator": "Şifre Üreteci",
      "nav.audit": "Kasa Sağlığı",
      "nav.settings": "Ayarlar",
      "sidebar.emailsHeading": "E-posta Kimlikleri",
      "sidebar.emailsEmpty": "Henüz e-posta yok",
      "sidebar.allAccounts": "Tüm Hesaplar",
      "sidebar.statusUnlocked": "Kasa Açık",
      "sidebar.statusLocked": "Kasa Kilitli",
      "sidebar.lockBtn": "Kasayı Kilitle",

      // Auth / Setup / Lock Screen
      "auth.createTitle": "Yeni Şifreli Kasa Oluştur",
      "auth.createSubtitle": "Argon2id (64 MiB) ve AES-256-GCM ile yerel, çevrimdışı şifre kasası başlatın.",
      "auth.unlockTitle": "Kasa Kilitli",
      "auth.unlockSubtitle": "Devam etmek için ana şifrenizi girin.",
      "auth.masterPassword": "Ana Şifre",
      "auth.masterPasswordPlaceholder": "Güçlü bir ana şifre girin (en az 8 karakter)",
      "auth.unlockPasswordPlaceholder": "Ana şifrenizi girin",
      "auth.confirmPassword": "Ana Şifre (Tekrar)",
      "auth.confirmPasswordPlaceholder": "Ana şifrenizi tekrar girin",
      "auth.vaultLocation": "Kasa Konumu",
      "auth.locDefault": "Varsayılan Konum",
      "auth.locCustom": "Özel Klasör / Dosya",
      "auth.customPathPlaceholder": "Özel .rvlt dosya yolunu girin veya gözatın",
      "auth.browseBtn": "Gözat",
      "auth.createSubmit": "Kasayı Oluştur ve Aç",
      "auth.unlockSubmit": "Kilidi Aç",
      "auth.openExistingLink": "Mevcut .rvlt Kasası Aç",
      "auth.selectOtherVault": "Başka Kasa Seç",
      "auth.createNewVaultLink": "Yeni Kasa Oluştur",
      "auth.activePathLabel": "Aktif Kasa",
      "auth.reasonInactivity": "Hareketsizlik süresi dolduğu için kasa otomatik kilitlendi.",
      "auth.reasonMinimize": "Pencere küçültüldüğü için kasa otomatik kilitlendi.",
      "auth.reasonManual": "Kasa güvenle kilitlendi.",
      "auth.errMismatch": "Ana şifreler eşleşmiyor.",
      "auth.errTooShort": "Ana şifre en az 8 karakter olmalıdır.",
      "auth.errWrongPassword": "Ana şifre hatalı veya kasa dosyası bozulmuş. ({sec} sn bekleyin)",
      "auth.errRateLimited": "Çok fazla hatalı deneme. Lütfen {sec} saniye sonra tekrar deneyin.",
      "auth.errVaultExists": "Bu konumda zaten bir kasa dosyası bulunuyor.",
      "auth.errNotFound": "Belirtilen konumda kasa dosyası bulunamadı.",
      "auth.errCorrupt": "Kasa dosyası bozuk veya geçersiz RVLT1 formatında.",

      // Password Strength
      "strength.weak": "Zayıf",
      "strength.fair": "Orta",
      "strength.good": "İyi",
      "strength.strong": "Çok Güçlü",
      "strength.entropy": "{bits} bit entropi",

      // Tab 1: Vault
      "vault.heading": "Kasa",
      "vault.subtitle": "Hesaplarınızı e-posta kimliğine, kategoriye veya etikete göre anında filtreleyin ve güvenle kopyalayın.",
      "vault.newEntry": "Yeni Kayıt",
      "vault.searchPlaceholder": "Servis, e-posta, kullanıcı adı, URL veya etiket ara... (Ctrl+K)",
      "vault.filterAll": "Tümü",
      "vault.filterFavorites": "Favoriler",
      "vault.activeEmailFilter": "E-posta filtresi: {email}",
      "vault.clearFilter": "Filtreyi Temizle",
      "vault.emptyTitle": "Kayıt Bulunamadı",
      "vault.emptyDesc": "İlk hesabınızı ekleyerek şifreli kasanızı oluşturun veya arama filtresini temizleyin.",
      "vault.cardCopyIdentity": "E-posta / Kullanıcı",
      "vault.cardCopyPassword": "Şifre",
      "vault.cardCopyTotp": "2FA Kodu",
      "vault.cardEdit": "Düzenle",
      "vault.cardFav": "Favori",
      "vault.cardNoIdentity": "Kimlik girilmemiş",
      "vault.cardTotpLabel": "2FA",

      // Categories
      "cat.all": "Tümü",
      "cat.email": "E-posta",
      "cat.gaming": "Oyun",
      "cat.work": "İş",
      "cat.finance": "Finans",
      "cat.social": "Sosyal",
      "cat.developer": "Geliştirici",
      "cat.other": "Diğer",

      // Tab 2: Generator
      "gen.heading": "Şifre Üreteci",
      "gen.subtitle": "Kriptografik rastgele (CSPRNG) güçlü şifreler veya akılda kalıcı kelime öbekleri üretin.",
      "gen.modePassword": "Şifre Modu",
      "gen.modePassphrase": "Kelime Öbeği",
      "gen.copyBtn": "Güvenli Kopyala",
      "gen.regenerateBtn": "Yeniden Üret",
      "gen.lengthLabel": "Uzunluk",
      "gen.optUpper": "Büyük Harf (A-Z)",
      "gen.optLower": "Küçük Harf (a-z)",
      "gen.optDigits": "Rakamlar (0-9)",
      "gen.optSymbols": "Semboller (!@#$...)",
      "gen.optExcludeAmbiguous": "Benzer Karakterleri Hariç Tut (0, O, 1, l, I)",
      "gen.wordCountLabel": "Kelime Sayısı",
      "gen.separatorLabel": "Ayırıcı",
      "gen.sepDash": "Tire (-)",
      "gen.sepUnderscore": "Alt Çizgi (_)",
      "gen.sepDot": "Nokta (.)",
      "gen.sepSpace": "Boşluk",
      "gen.optCapitalize": "Baş Harfleri Büyüt",
      "gen.optIncludeNumber": "Rastgele Sayı Ekle",

      // Tab 3: Security Audit
      "audit.heading": "Kasa Sağlığı",
      "audit.subtitle": "Tekrarlanan şifreleri, zayıf parolaları ve 2FA kapsamını tek bakışta denetleyin.",
      "audit.refreshBtn": "Denetimi Yenile",
      "audit.metricScore": "Güvenlik Puanı",
      "audit.metricReused": "Tekrarlanan Şifre",
      "audit.metricWeak": "Zayıf Şifre",
      "audit.metricTotp": "2FA Korumalı",
      "audit.reusedHeading": "Tekrarlanan Şifreler",
      "audit.reusedEmpty": "Aynı şifreyi paylaşan hesap tespit edilmedi.",
      "audit.reusedGroupLabel": "{count} hesap aynı şifreyi kullanıyor",
      "audit.weakHeading": "Zayıf Şifreler",
      "audit.weakEmpty": "Tüm şifreleriniz güçlü görünüyor.",
      "audit.totpHeading": "2FA (TOTP) Eksik Hesaplar",
      "audit.totpEmpty": "Tüm hesaplarınızda 2FA etkin.",
      "audit.editAction": "Düzenle",
      "audit.scoreTag": "Puan: {score}",

      // Tab 4: Settings
      "settings.heading": "Ayarlar",
      "settings.subtitle": "Dil, görünüm teması, kasa dosya konumu ve oturum güvenliği tercihleri.",
      "settings.langHeading": "Dil / Language",
      "settings.langHint": "Revs Studio ekosistemiyle (Hub, Media, Novel, Clipper, Vault) senkronize dil tercihi.",
      "settings.langAuto": "Otomatik (Sistem)",
      "settings.langActive": "Etkin dil: {lang}",
      "settings.themeHeading": "Görünüm & Tema",
      "settings.themeHint": "Revs Studio renk paletleri ve arka plan stili.",
      "settings.theme.purple": "Neon Mor",
      "settings.theme.cyan": "Siber Camgöbeği",
      "settings.theme.oled": "Saf OLED",
      "settings.theme.emerald": "Zümrüt",
      "settings.theme.crimson": "Kızıl",
      "settings.theme.sakura": "Sakura",
      "settings.theme.blue": "Kobalt Mavi",
      "settings.theme.amber": "Kehribar",
      "settings.bgLabel": "Arka Plan Stili",
      "settings.bgHint": "Aurora ışımalı koyu arka plan veya sade düz zemin.",
      "settings.bgAurora": "Aurora",
      "settings.bgSolid": "Sade",
      "settings.vaultLocHeading": "Kasa Konumu & Yedekler",
      "settings.vaultLocHint": "Aktif kasa dosyasını doğrulayarak taşıyın, başka bir kasa açın veya dönen şifreli yedeklere ulaşın.",
      "settings.activeVaultPath": "Aktif Kasa Dosyası",
      "settings.backupDirLabel": "Şifreli Yedek Klasörü (Son 5 Sürüm)",
      "settings.btnMoveVault": "Kasayı Taşı",
      "settings.btnOpenAnother": "Başka Kasa Aç",
      "settings.btnOpenBackups": "Yedek Klasörünü Aç",
      "settings.securityHeading": "Oturum & Pano Güvenliği",
      "settings.securityHint": "Otomatik kilitleme, pano geçmişinden gizleme ve ana şifre yönetimi.",
      "settings.autoLockLabel": "Otomatik Kilit Süresi",
      "settings.autoLockHint": "Hareketsizlik sonrasında bellek içi anahtar sıfırlanır.",
      "settings.autoLockOff": "Kapalı",
      "settings.autoLockMin": "{min} dakika",
      "settings.lockMinimizeLabel": "Küçültünce Otomatik Kilitle",
      "settings.lockMinimizeHint": "Pencere simge durumuna alındığında kasayı anında kilitle.",
      "settings.clipboardLabel": "Pano Temizleme Süresi",
      "settings.clipboardHint": "Kopyalanan şifre/2FA kodu yalnızca pano değişmediyse temizlenir.",
      "settings.clipboardSec": "{sec} saniye",
      "settings.changeMasterBtn": "Ana Şifreyi Değiştir",

      // Entry Modal
      "entry.modalNew": "Yeni Hesap Kaydı",
      "entry.modalEdit": "Hesap Kaydını Düzenle",
      "entry.service": "Servis / Site Adı *",
      "entry.servicePlaceholder": "Örn: GitHub, Steam, Gmail",
      "entry.category": "Kategori",
      "entry.email": "E-posta Adresi",
      "entry.emailPlaceholder": "ornek@eposta.com",
      "entry.username": "Kullanıcı Adı",
      "entry.usernamePlaceholder": "kullanici_adi",
      "entry.password": "Şifre",
      "entry.passwordPlaceholder": "Hesap şifresi",
      "entry.generateInline": "Üret",
      "entry.url": "Web Adresi (URL)",
      "entry.urlPlaceholder": "https://...",
      "entry.tags": "Etiketler (virgülle ayırın)",
      "entry.tagsPlaceholder": "iş, kişisel, fatura",
      "entry.totp": "2FA (TOTP Base32 Gizli Anahtarı — Opsiyonel)",
      "entry.totpPlaceholder": "JBSWY3DPEHPK3PXP veya otpauth://...",
      "entry.totpPreview": "Canlı Kod: {code} ({rem} sn)",
      "entry.totpInvalid": "Geçersiz Base32 2FA anahtarı",
      "entry.notes": "Notlar & Kurtarma Kodları",
      "entry.notesPlaceholder": "Kurtarma kodları, güvenlik soruları veya ek notlar...",
      "entry.customFields": "Özel Alanlar (Anahtar - Değer)",
      "entry.addCustomField": "Alan Ekle",
      "entry.customKeyPlaceholder": "Alan adı (örn: PIN)",
      "entry.customValPlaceholder": "Değer",
      "entry.favorite": "Favorilere Ekle",
      "entry.lastUpdated": "Son güncelleme: {date}",
      "entry.deleteBtn": "Kaydı Sil",
      "entry.saveBtn": "Kaydet",

      // Change Master Password Modal
      "masterPw.title": "Ana Şifreyi Değiştir",
      "masterPw.desc": "Kasa yeni rastgele salt ile yeniden şifrelenir ve önceki sürüm yedeklenir.",
      "masterPw.current": "Mevcut Ana Şifre",
      "masterPw.new": "Yeni Ana Şifre",
      "masterPw.confirm": "Yeni Ana Şifre (Tekrar)",
      "masterPw.submit": "Şifreyi Güncelle",
      "masterPw.errWrongCurrent": "Mevcut ana şifre doğrulanamadı.",

      // Vault Path Modal
      "pathModal.moveTitle": "Kasayı Yeni Konuma Taşı",
      "pathModal.moveDesc": "Kasa önce yeni konuma yazılıp AES-256-GCM ile doğrulanır; doğrulama tamamlanmadan eski dosya silinmez.",
      "pathModal.openTitle": "Başka Kasa Aç (.rvlt)",
      "pathModal.openDesc": "Açmak istediğiniz mevcut .rvlt kasa dosyasının yolunu seçin veya girin.",
      "pathModal.pathLabel": "Hedef Kasa Dosyası (.rvlt)",
      "pathModal.confirmMove": "Doğrula ve Taşı",
      "pathModal.confirmOpen": "Kasaya Geç",

      // Common & Confirm & Toasts
      "common.cancel": "Vazgeç",
      "common.ok": "Onayla",
      "common.confirm": "Onay",
      "common.showHide": "Göster / Gizle",
      "confirm.deleteTitle": "Kaydı Sil",
      "confirm.deleteBody": "\"{service}\" kaydını kalıcı olarak silmek istediğinize emin misiniz?",
      "toast.vaultCreated": "Şifreli kasa oluşturuldu ve açıldı.",
      "toast.vaultUnlocked": "Kasa başarıyla açıldı.",
      "toast.vaultLocked": "Kasa kilitlendi ve bellek anahtarı sıfırlandı.",
      "toast.entrySaved": "Kayıt şifrelenerek kaydedildi.",
      "toast.entryDeleted": "Kayıt silindi.",
      "toast.copiedSecret": "Güvenli panoya kopyalandı ({sec} sn sonra temizlenir).",
      "toast.copiedPlain": "Panoya kopyalandı.",
      "toast.clipboardCleared": "Pano temizlendi.",
      "toast.settingsSaved": "Ayarlar kaydedildi.",
      "toast.vaultMoved": "Kasa doğrulandı ve yeni konuma taşındı.",
      "toast.vaultSwitched": "Aktif kasa konumu güncellendi.",
      "toast.masterChanged": "Ana şifre yeni salt ile başarıyla güncellendi.",
      "toast.backupOpened": "Şifreli yedek klasörü açıldı.",
      "toast.errGeneric": "İşlem tamamlanamadı."
    },

    en: {
      // Window & Titlebar
      "win.minimize": "Minimize",
      "win.maximize": "Maximize / Restore",
      "win.close": "Close",
      "titlebar.lock": "Lock",
      "titlebar.lockTitle": "Lock Vault (Ctrl+L)",
      "titlebar.clipboardClear": "Clipboard: {sec}s",
      "titlebar.clipboardClearBtn": "Clear",

      // Brand & Navigation
      "brand.subtitle": "ENCRYPTED VAULT STUDIO",
      "nav.vault": "Vault",
      "nav.generator": "Generator",
      "nav.audit": "Security Audit",
      "nav.settings": "Settings",
      "sidebar.emailsHeading": "Email Identities",
      "sidebar.emailsEmpty": "No emails yet",
      "sidebar.allAccounts": "All Accounts",
      "sidebar.statusUnlocked": "Vault Unlocked",
      "sidebar.statusLocked": "Vault Locked",
      "sidebar.lockBtn": "Lock Vault",

      // Auth / Setup / Lock Screen
      "auth.createTitle": "Create Encrypted Vault",
      "auth.createSubtitle": "Start a local, offline password vault secured by Argon2id (64 MiB) and AES-256-GCM.",
      "auth.unlockTitle": "Vault Locked",
      "auth.unlockSubtitle": "Enter your master password to unlock.",
      "auth.masterPassword": "Master Password",
      "auth.masterPasswordPlaceholder": "Enter a strong master password (min 8 chars)",
      "auth.unlockPasswordPlaceholder": "Enter master password",
      "auth.confirmPassword": "Confirm Master Password",
      "auth.confirmPasswordPlaceholder": "Re-enter your master password",
      "auth.vaultLocation": "Vault Location",
      "auth.locDefault": "Default Location",
      "auth.locCustom": "Custom Folder / File",
      "auth.customPathPlaceholder": "Enter or browse custom .rvlt file path",
      "auth.browseBtn": "Browse",
      "auth.createSubmit": "Create & Unlock Vault",
      "auth.unlockSubmit": "Unlock Vault",
      "auth.openExistingLink": "Open Existing .rvlt Vault",
      "auth.selectOtherVault": "Select Another Vault",
      "auth.createNewVaultLink": "Create New Vault",
      "auth.activePathLabel": "Active Vault",
      "auth.reasonInactivity": "Vault was automatically locked due to inactivity.",
      "auth.reasonMinimize": "Vault was automatically locked on window minimize.",
      "auth.reasonManual": "Vault securely locked.",
      "auth.errMismatch": "Master passwords do not match.",
      "auth.errTooShort": "Master password must be at least 8 characters.",
      "auth.errWrongPassword": "Incorrect master password or tampered vault file. (Wait {sec}s)",
      "auth.errRateLimited": "Too many failed attempts. Please wait {sec} seconds.",
      "auth.errVaultExists": "A vault file already exists at this location.",
      "auth.errNotFound": "No vault file found at the selected location.",
      "auth.errCorrupt": "Vault file is corrupted or not a valid RVLT1 file.",

      // Password Strength
      "strength.weak": "Weak",
      "strength.fair": "Fair",
      "strength.good": "Good",
      "strength.strong": "Strong",
      "strength.entropy": "{bits} bits entropy",

      // Tab 1: Vault
      "vault.heading": "Vault",
      "vault.subtitle": "Filter accounts instantly by email identity, category, or tags and copy secrets safely.",
      "vault.newEntry": "New Entry",
      "vault.searchPlaceholder": "Search service, email, username, URL, or tags... (Ctrl+K)",
      "vault.filterAll": "All",
      "vault.filterFavorites": "Favorites",
      "vault.activeEmailFilter": "Email filter: {email}",
      "vault.clearFilter": "Clear Filter",
      "vault.emptyTitle": "No Entries Found",
      "vault.emptyDesc": "Add your first account to populate your encrypted vault or clear the active filter.",
      "vault.cardCopyIdentity": "Email / User",
      "vault.cardCopyPassword": "Password",
      "vault.cardCopyTotp": "2FA Code",
      "vault.cardEdit": "Edit",
      "vault.cardFav": "Favorite",
      "vault.cardNoIdentity": "No identity set",
      "vault.cardTotpLabel": "2FA",

      // Categories
      "cat.all": "All",
      "cat.email": "Email",
      "cat.gaming": "Gaming",
      "cat.work": "Work",
      "cat.finance": "Finance",
      "cat.social": "Social",
      "cat.developer": "Developer",
      "cat.other": "Other",

      // Tab 2: Generator
      "gen.heading": "Password Generator",
      "gen.subtitle": "Generate cryptographically secure (CSPRNG) passwords or memorable passphrases.",
      "gen.modePassword": "Password Mode",
      "gen.modePassphrase": "Passphrase",
      "gen.copyBtn": "Secure Copy",
      "gen.regenerateBtn": "Regenerate",
      "gen.lengthLabel": "Length",
      "gen.optUpper": "Uppercase (A-Z)",
      "gen.optLower": "Lowercase (a-z)",
      "gen.optDigits": "Digits (0-9)",
      "gen.optSymbols": "Symbols (!@#$...)",
      "gen.optExcludeAmbiguous": "Exclude Ambiguous Characters (0, O, 1, l, I)",
      "gen.wordCountLabel": "Word Count",
      "gen.separatorLabel": "Separator",
      "gen.sepDash": "Dash (-)",
      "gen.sepUnderscore": "Underscore (_)",
      "gen.sepDot": "Dot (.)",
      "gen.sepSpace": "Space",
      "gen.optCapitalize": "Capitalize Words",
      "gen.optIncludeNumber": "Include Random Number",

      // Tab 3: Security Audit
      "audit.heading": "Security Audit",
      "audit.subtitle": "Review reused passwords, weak credentials, and 2FA coverage at a glance.",
      "audit.refreshBtn": "Refresh Audit",
      "audit.metricScore": "Health Score",
      "audit.metricReused": "Reused Passwords",
      "audit.metricWeak": "Weak Passwords",
      "audit.metricTotp": "2FA Protected",
      "audit.reusedHeading": "Reused Passwords",
      "audit.reusedEmpty": "No accounts share the same password.",
      "audit.reusedGroupLabel": "{count} accounts share this password",
      "audit.weakHeading": "Weak Passwords",
      "audit.weakEmpty": "All your passwords look strong.",
      "audit.totpHeading": "Accounts Missing 2FA (TOTP)",
      "audit.totpEmpty": "All accounts have 2FA configured.",
      "audit.editAction": "Edit",
      "audit.scoreTag": "Score: {score}",

      // Tab 4: Settings
      "settings.heading": "Settings",
      "settings.subtitle": "Language, visual theme, vault file location, and session security preferences.",
      "settings.langHeading": "Language / Dil",
      "settings.langHint": "Shared language preference across the Revs Studio ecosystem (Hub, Media, Novel, Clipper, Vault).",
      "settings.langAuto": "Auto (System)",
      "settings.langActive": "Active language: {lang}",
      "settings.themeHeading": "Appearance & Theme",
      "settings.themeHint": "Revs Studio color palettes and ambient background style.",
      "settings.theme.purple": "Neon Purple",
      "settings.theme.cyan": "Cyber Cyan",
      "settings.theme.oled": "Pure OLED",
      "settings.theme.emerald": "Emerald",
      "settings.theme.crimson": "Crimson",
      "settings.theme.sakura": "Sakura",
      "settings.theme.blue": "Cobalt Blue",
      "settings.theme.amber": "Amber",
      "settings.bgLabel": "Background Style",
      "settings.bgHint": "Ambient aurora glow backdrop or clean solid dark surface.",
      "settings.bgAurora": "Aurora",
      "settings.bgSolid": "Solid",
      "settings.vaultLocHeading": "Vault Location & Backups",
      "settings.vaultLocHint": "Safely move your active vault with verification, switch to another file, or open encrypted backups.",
      "settings.activeVaultPath": "Active Vault File",
      "settings.backupDirLabel": "Encrypted Backup Folder (Latest 5)",
      "settings.btnMoveVault": "Move Vault",
      "settings.btnOpenAnother": "Open Another Vault",
      "settings.btnOpenBackups": "Open Backup Folder",
      "settings.securityHeading": "Session & Clipboard Security",
      "settings.securityHint": "Auto-lock timer, Windows clipboard history exclusion, and master password rotation.",
      "settings.autoLockLabel": "Auto-Lock Timeout",
      "settings.autoLockHint": "In-memory key is zeroed automatically after inactivity.",
      "settings.autoLockOff": "Off",
      "settings.autoLockMin": "{min} minutes",
      "settings.lockMinimizeLabel": "Lock on Minimize",
      "settings.lockMinimizeHint": "Immediately lock the vault whenever the window is minimized.",
      "settings.clipboardLabel": "Clipboard Clear Timeout",
      "settings.clipboardHint": "Copied password/2FA code is cleared only if clipboard still matches.",
      "settings.clipboardSec": "{sec} seconds",
      "settings.changeMasterBtn": "Change Master Password",

      // Entry Modal
      "entry.modalNew": "New Vault Entry",
      "entry.modalEdit": "Edit Vault Entry",
      "entry.service": "Service / Site Name *",
      "entry.servicePlaceholder": "e.g. GitHub, Steam, Gmail",
      "entry.category": "Category",
      "entry.email": "Email Address",
      "entry.emailPlaceholder": "name@example.com",
      "entry.username": "Username",
      "entry.usernamePlaceholder": "username",
      "entry.password": "Password",
      "entry.passwordPlaceholder": "Account password",
      "entry.generateInline": "Generate",
      "entry.url": "Website URL",
      "entry.urlPlaceholder": "https://...",
      "entry.tags": "Tags (comma-separated)",
      "entry.tagsPlaceholder": "work, personal, billing",
      "entry.totp": "2FA (TOTP Base32 Secret — Optional)",
      "entry.totpPlaceholder": "JBSWY3DPEHPK3PXP or otpauth://...",
      "entry.totpPreview": "Live Code: {code} ({rem}s)",
      "entry.totpInvalid": "Invalid Base32 2FA secret",
      "entry.notes": "Notes & Recovery Codes",
      "entry.notesPlaceholder": "Recovery codes, security questions, or extra notes...",
      "entry.customFields": "Custom Fields (Key - Value)",
      "entry.addCustomField": "Add Field",
      "entry.customKeyPlaceholder": "Field name (e.g. PIN)",
      "entry.customValPlaceholder": "Value",
      "entry.favorite": "Add to Favorites",
      "entry.lastUpdated": "Last updated: {date}",
      "entry.deleteBtn": "Delete Entry",
      "entry.saveBtn": "Save Entry",

      // Change Master Password Modal
      "masterPw.title": "Change Master Password",
      "masterPw.desc": "The vault will be re-encrypted with a fresh random salt and the previous version backed up.",
      "masterPw.current": "Current Master Password",
      "masterPw.new": "New Master Password",
      "masterPw.confirm": "Confirm New Master Password",
      "masterPw.submit": "Update Password",
      "masterPw.errWrongCurrent": "Current master password is incorrect.",

      // Vault Path Modal
      "pathModal.moveTitle": "Move Vault to New Location",
      "pathModal.moveDesc": "The vault is written and verified via AES-256-GCM at the target path before removing the old file.",
      "pathModal.openTitle": "Open Another Vault (.rvlt)",
      "pathModal.openDesc": "Browse or enter the path to an existing .rvlt vault file.",
      "pathModal.pathLabel": "Target Vault File (.rvlt)",
      "pathModal.confirmMove": "Verify & Move",
      "pathModal.confirmOpen": "Switch Vault",

      // Common & Confirm & Toasts
      "common.cancel": "Cancel",
      "common.ok": "Confirm",
      "common.confirm": "Confirmation",
      "common.showHide": "Show / Hide",
      "confirm.deleteTitle": "Delete Entry",
      "confirm.deleteBody": "Are you sure you want to permanently delete \"{service}\"?",
      "toast.vaultCreated": "Encrypted vault created and unlocked.",
      "toast.vaultUnlocked": "Vault unlocked successfully.",
      "toast.vaultLocked": "Vault locked and memory key zeroed.",
      "toast.entrySaved": "Entry encrypted and saved.",
      "toast.entryDeleted": "Entry deleted.",
      "toast.copiedSecret": "Copied to secure clipboard (clears in {sec}s).",
      "toast.copiedPlain": "Copied to clipboard.",
      "toast.clipboardCleared": "Clipboard cleared.",
      "toast.settingsSaved": "Settings saved.",
      "toast.vaultMoved": "Vault verified and moved to new location.",
      "toast.vaultSwitched": "Active vault location updated.",
      "toast.masterChanged": "Master password rotated with a new salt.",
      "toast.backupOpened": "Encrypted backup folder opened.",
      "toast.errGeneric": "Operation failed."
    }
  };

  let currentLang = (
    (window.__REVS_BOOT__ && window.__REVS_BOOT__.effective_language) ||
    document.documentElement.getAttribute("lang") ||
    "tr"
  ).toLowerCase();
  if (currentLang !== "tr" && currentLang !== "en") {
    currentLang = "tr";
  }

  function t(key, vars) {
    const pack = DICT[currentLang] || DICT.tr;
    let str = Object.prototype.hasOwnProperty.call(pack, key)
      ? pack[key]
      : (Object.prototype.hasOwnProperty.call(DICT.en, key) ? DICT.en[key] : key);
    if (vars && typeof vars === "object") {
      Object.keys(vars).forEach(function (k) {
        str = str.split("{" + k + "}").join(String(vars[k]));
      });
    }
    return str;
  }

  function applyTranslations(root) {
    const scope = root || document;
    scope.querySelectorAll("[data-i18n]").forEach(function (el) {
      const k = el.getAttribute("data-i18n");
      if (k) el.textContent = t(k);
    });
    scope.querySelectorAll("[data-i18n-placeholder]").forEach(function (el) {
      const k = el.getAttribute("data-i18n-placeholder");
      if (k) el.setAttribute("placeholder", t(k));
    });
    scope.querySelectorAll("[data-i18n-title]").forEach(function (el) {
      const k = el.getAttribute("data-i18n-title");
      if (k) el.setAttribute("title", t(k));
    });
    scope.querySelectorAll("[data-i18n-aria]").forEach(function (el) {
      const k = el.getAttribute("data-i18n-aria");
      if (k) el.setAttribute("aria-label", t(k));
    });
    document.documentElement.setAttribute("lang", currentLang);
  }

  function getLang() {
    return currentLang;
  }

  function setLang(lang) {
    const norm = String(lang || "tr").toLowerCase();
    currentLang = norm === "en" ? "en" : "tr";
    applyTranslations(document);
    return currentLang;
  }

  window.RevsI18n = {
    t: t,
    applyTranslations: applyTranslations,
    getLang: getLang,
    setLang: setLang,
    DICT: DICT
  };
})();
