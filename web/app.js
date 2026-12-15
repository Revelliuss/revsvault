/* ==========================================================================
   REVS VAULT STUDIO v1.0.0 — FRONTEND CONTROLLER
   Strictly PyWebView JS-Python Bridge Only (Zero HTTP API, Zero Web Storage,
   Zero console secret logging, Zero native alert/confirm/prompt)
   ========================================================================== */

(function () {
  "use strict";

  const i18n = window.RevsI18n;
  const t = function (k, v) { return i18n.t(k, v); };

  const state = {
    initialized: false,
    unlocked: false,
    vaultExists: false,
    vaultPath: "",
    defaultVaultPath: "",
    backupDir: "",
    vaultMeta: null,
    settings: {},
    activeTab: "tab-vault",
    authMode: "create", // "create" | "unlock" | "recovery_setup" | "forgot"
    setupLocMode: "default", // "default" | "custom"
    forgotMode: "recovery_key", // "recovery_key" | "recovery_file"
    pathModalMode: "open", // "open" | "move"
    recoveryAuthAction: "", // "rotate_key" | "revoke_key" | "revoke_file"
    pendingRecoveryKey: "",
    pendingRecoveryLast4: "",
    revealRecoveryKey: "",
    searchQuery: "",
    filterCategory: "all",
    favoritesOnly: false,
    emailFilter: "",
    entries: [],
    emailGroups: [],
    genMode: "password",
    lastGenerated: "",
    clipboardRemaining: 0,
    confirmCallback: null,
    tickerHandle: null,
    lastPingAt: 0,
  };

  function api() {
    return window.pywebview && window.pywebview.api ? window.pywebview.api : null;
  }

  function $(id) {
    return document.getElementById(id);
  }

  function showToast(msg, kind) {
    const container = $("toast-container");
    if (!container) return;
    const el = document.createElement("div");
    el.className = "toast" + (kind ? " toast-" + kind : "");
    el.textContent = msg;
    container.appendChild(el);
    setTimeout(function () {
      if (el.parentNode) el.parentNode.removeChild(el);
    }, 3200);
  }

  function escapeHtml(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function formatTotpCode(code) {
    const s = String(code || "");
    if (s.length === 6) return s.slice(0, 3) + " " + s.slice(3);
    return s;
  }

  function basename(path) {
    const p = String(path || "");
    const parts = p.split(/[\\/]/);
    return parts[parts.length - 1] || "vault.rvlt";
  }

  // =========================================================================
  // THEME, LANGUAGE & SETTINGS VISUAL SYNC
  // =========================================================================

  function applyThemeAndBg(theme, bgStyle) {
    const validTheme = theme || "purple";
    const validBg = bgStyle === "solid" ? "solid" : "aurora";
    document.documentElement.setAttribute("data-theme", validTheme);
    document.documentElement.setAttribute("data-bg-style", validBg);

    document.querySelectorAll("#theme-selector-grid .theme-swatch").forEach(function (btn) {
      btn.classList.toggle("active", btn.getAttribute("data-theme-val") === validTheme);
    });
    document.querySelectorAll("#bg-style-group .seg-btn").forEach(function (btn) {
      btn.classList.toggle("active", btn.getAttribute("data-bg-val") === validBg);
    });
  }

  function refreshSelectLabels() {
    const autoLock = $("sel-auto-lock");
    if (autoLock) {
      Array.from(autoLock.options).forEach(function (opt) {
        const val = parseInt(opt.value, 10);
        opt.textContent = val === 0 ? t("settings.autoLockOff") : t("settings.autoLockMin", { min: val });
      });
    }
    const clipSel = $("sel-clipboard-clear");
    if (clipSel) {
      Array.from(clipSel.options).forEach(function (opt) {
        const val = parseInt(opt.value, 10);
        opt.textContent = t("settings.clipboardSec", { sec: val });
      });
    }
  }

  function applyLanguageState(langPref, effectiveLang) {
    const prevLang = i18n.getLang();
    i18n.setLang(effectiveLang || "tr");
    refreshSelectLabels();

    if (prevLang !== i18n.getLang()) {
      const tc = $("toast-container");
      if (tc) tc.innerHTML = "";
    }

    document.querySelectorAll("#lang-selector-group .lang-btn").forEach(function (btn) {
      btn.classList.toggle("active", btn.getAttribute("data-lang-val") === (langPref || "auto"));
    });
    const statusEl = $("lang-active-status");
    if (statusEl) {
      const langLabel = i18n.getLang() === "en" ? "English" : "Türkçe";
      statusEl.textContent = t("settings.langActive", { lang: langLabel });
    }

    // Re-render dynamic views so translated labels update instantly across all tabs
    renderAuthView();
    if (state.unlocked) {
      renderEmailGroups();
      renderEntries();
      renderRecoverySettingsCard();
      if (state.activeTab === "tab-audit") {
        loadSecurityAudit();
      }
      if (state.lastGenerated) {
        updateStrengthUI(
          "gen-strength-fill",
          "gen-strength-label",
          "gen-entropy-label",
          state.lastGenStrength,
          state.lastGenEntropy
        );
      }
    }
    updateClipboardPill();
  }

  function syncSettingsControls(cfg) {
    if (!cfg) return;
    state.settings = cfg;
    applyThemeAndBg(cfg.theme, cfg.bg_style);
    applyLanguageState(cfg.language, cfg.effective_language);

    const autoLock = $("sel-auto-lock");
    if (autoLock) autoLock.value = String(cfg.auto_lock_minutes !== undefined ? cfg.auto_lock_minutes : 3);
    const lockMin = $("chk-lock-minimize");
    if (lockMin) lockMin.checked = cfg.lock_on_minimize !== false;
    const clipSel = $("sel-clipboard-clear");
    if (clipSel) clipSel.value = String(cfg.clipboard_clear_seconds || 20);

    const activePathEl = $("settings-active-vault-path");
    if (activePathEl) activePathEl.textContent = state.vaultPath || cfg.effective_vault_path || "";
    const backupEl = $("settings-backup-dir-path");
    if (backupEl) backupEl.textContent = state.backupDir || "";
    const sbName = $("sidebar-vault-filename");
    if (sbName) sbName.textContent = basename(state.vaultPath || cfg.effective_vault_path);
  }

  // =========================================================================
  // STRENGTH METER HELPER
  // =========================================================================

  function updateStrengthUI(fillId, labelId, entropyId, strengthObj, entropyOverride) {
    const fill = $(fillId);
    const lbl = $(labelId);
    const ent = $(entropyId);
    if (!fill) return;

    if (!strengthObj) {
      fill.style.width = "0%";
      fill.className = "strength-fill";
      if (lbl) lbl.textContent = "";
      if (ent) ent.textContent = "";
      return;
    }

    const score = Math.max(0, Math.min(100, Number(strengthObj.score || 0)));
    const level = strengthObj.level || "weak";
    fill.style.width = score + "%";
    fill.className = "strength-fill " + level;
    if (lbl) lbl.textContent = t("strength." + level);
    const bits = entropyOverride !== undefined ? entropyOverride : strengthObj.entropy_bits;
    if (ent) ent.textContent = bits ? t("strength.entropy", { bits: bits }) : "";
  }

  async function evalStrengthForInput(password, fillId, labelId, entropyId) {
    if (!password) {
      updateStrengthUI(fillId, labelId, entropyId, null);
      return;
    }
    const bridge = api();
    if (!bridge) return;
    try {
      const res = await bridge.evaluate_strength(password);
      if (res && res.success) {
        updateStrengthUI(fillId, labelId, entropyId, res.strength);
      }
    } catch (_e) {}
  }

  // =========================================================================
  // AUTH / LOCK / SETUP SCREEN
  // =========================================================================

  function showAuthError(msg) {
    const el = $("auth-error-banner");
    if (!el) return;
    if (!msg) {
      el.hidden = true;
      el.textContent = "";
    } else {
      el.textContent = msg;
      el.hidden = false;
    }
  }

  function showAuthInfo(msg) {
    const el = $("auth-info-banner");
    if (!el) return;
    if (!msg) {
      el.hidden = true;
      el.textContent = "";
    } else {
      el.textContent = msg;
      el.hidden = false;
    }
  }

  function renderRecoverySettingsCard() {
    const meta = state.vaultMeta || {};
    const hasKey = Boolean(meta.has_recovery_key);
    const hasFile = Boolean(meta.has_recovery_file);
    const hint = String(meta.password_hint || "").trim();
    const fmt = meta.format_version === 2 ? "RVLT2" : meta.format_version === 1 ? "RVLT1" : "—";

    const keyPill = $("rec-status-key-pill");
    if (keyPill) {
      keyPill.textContent = t(hasKey ? "recovery.active" : "recovery.inactive");
      keyPill.className = "pill " + (hasKey ? "pill-success" : "pill-muted");
    }
    const keyDate = $("rec-status-key-date");
    if (keyDate) {
      keyDate.textContent = meta.recovery_created_at
        ? String(meta.recovery_created_at).replace("T", " ").replace("Z", " UTC")
        : "—";
    }

    const filePill = $("rec-status-file-pill");
    if (filePill) {
      filePill.textContent = t(hasFile ? "recovery.active" : "recovery.inactive");
      filePill.className = "pill " + (hasFile ? "pill-success" : "pill-muted");
    }
    const fmtEl = $("rec-status-vault-fmt");
    if (fmtEl) fmtEl.textContent = fmt;

    const hintPill = $("rec-status-hint-pill");
    if (hintPill) {
      hintPill.textContent = t(hint ? "recovery.active" : "recovery.inactive");
      hintPill.className = "pill " + (hint ? "pill-accent" : "pill-muted");
    }
    const hintPrev = $("rec-status-hint-preview");
    if (hintPrev) hintPrev.textContent = hint || "—";

    const btnRevKey = $("btn-settings-revoke-rk");
    if (btnRevKey) btnRevKey.hidden = !hasKey;
    const btnRevFile = $("btn-settings-revoke-rkey");
    if (btnRevFile) btnRevFile.hidden = !hasFile;
  }

  function clearPendingRecoveryDOM() {
    state.pendingRecoveryKey = "";
    state.pendingRecoveryLast4 = "";
    state.revealRecoveryKey = "";
    const d1 = $("setup-recovery-key-display");
    if (d1) d1.textContent = "";
    const d2 = $("reveal-recovery-key-display");
    if (d2) d2.textContent = "";
    const c4 = $("setup-rk-confirm-last4");
    if (c4) c4.value = "";
    const fk = $("forgot-rk-input");
    if (fk) fk.value = "";
    const fnp = $("forgot-new-pw");
    if (fnp) fnp.value = "";
    const fcp = $("forgot-confirm-pw");
    if (fcp) fcp.value = "";
  }

  function renderAuthView() {
    const mode = state.authMode;
    const heading = $("auth-heading");
    const sub = $("auth-subtitle");
    const createPanel = $("auth-create-panel");
    const unlockPanel = $("auth-unlock-panel");
    const recSetupPanel = $("auth-recovery-setup-panel");
    const forgotPanel = $("auth-forgot-panel");

    if (mode === "recovery_setup") {
      if (heading) heading.textContent = t("recSetup.title");
      if (sub) sub.textContent = t("recSetup.subtitle");
    } else if (mode === "forgot") {
      if (heading) heading.textContent = t("forgot.title");
      if (sub) sub.textContent = t("forgot.subtitle");
    } else if (mode === "create") {
      if (heading) heading.textContent = t("auth.createTitle");
      if (sub) sub.textContent = t("auth.createSubtitle");
    } else {
      if (heading) heading.textContent = t("auth.unlockTitle");
      if (sub) sub.textContent = t("auth.unlockSubtitle");
    }

    if (createPanel) createPanel.hidden = mode !== "create";
    if (unlockPanel) unlockPanel.hidden = mode !== "unlock";
    if (recSetupPanel) recSetupPanel.hidden = mode !== "recovery_setup";
    if (forgotPanel) forgotPanel.hidden = mode !== "forgot";

    const defPath = $("setup-default-path-text");
    if (defPath) defPath.textContent = state.defaultVaultPath || state.vaultPath || "";
    const unlockPath = $("unlock-vault-path-text");
    if (unlockPath) unlockPath.textContent = state.vaultPath || state.defaultVaultPath || "";

    const customRow = $("setup-custom-path-row");
    const defBox = $("setup-default-path-box");
    if (customRow && defBox) {
      customRow.hidden = state.setupLocMode !== "custom";
      defBox.hidden = state.setupLocMode === "custom";
    }
    document.querySelectorAll("#setup-loc-mode .seg-btn").forEach(function (btn) {
      btn.classList.toggle("active", btn.getAttribute("data-loc-mode") === state.setupLocMode);
    });

    // Forgot panel sub-tabs & hint display
    if (mode === "forgot") {
      const hintTxt = String((state.vaultMeta && state.vaultMeta.password_hint) || "").trim();
      const hintEl = $("forgot-hint-text");
      if (hintEl) hintEl.textContent = hintTxt || t("forgot.noHint");
      const keyGroup = $("forgot-key-group");
      const fileGroup = $("forgot-file-group");
      const rotWrap = $("forgot-rotate-wrap");
      if (keyGroup) keyGroup.hidden = state.forgotMode !== "recovery_key";
      if (fileGroup) fileGroup.hidden = state.forgotMode !== "recovery_file";
      if (rotWrap) rotWrap.hidden = state.forgotMode !== "recovery_key";
      document.querySelectorAll("#forgot-mode-group .seg-btn").forEach(function (btn) {
        btn.classList.toggle("active", btn.getAttribute("data-rec-mode") === state.forgotMode);
      });
    }
  }

  function setScreenLocked(isLocked, lockReason) {
    state.unlocked = !isLocked;
    const authEl = $("auth-screen");
    const shellEl = $("app-shell");
    const lockBtn = $("btn-titlebar-lock");

    // If we are in the one-time initial recovery setup right after create_vault, keep auth-screen visible
    if (!isLocked && state.authMode === "recovery_setup" && state.pendingRecoveryKey) {
      if (authEl) authEl.hidden = false;
      if (shellEl) shellEl.hidden = true;
      if (lockBtn) lockBtn.hidden = true;
      renderAuthView();
      return;
    }

    if (authEl) authEl.hidden = !isLocked;
    if (shellEl) shellEl.hidden = isLocked;
    if (lockBtn) lockBtn.hidden = isLocked;

    if (isLocked) {
      clearPendingRecoveryDOM();
      const pwFields = [
        "unlock-master-pw", "setup-master-pw", "setup-confirm-pw", "setup-password-hint",
        "entry-password", "entry-totp", "mpw-current", "mpw-new", "mpw-confirm",
        "hint-current-pw", "recovery-auth-pw", "rkey-create-pw",
      ];
      pwFields.forEach(function (id) {
        const inp = $(id);
        if (inp) inp.value = "";
      });
      closeAllModals();
      state.entries = [];
      state.emailGroups = [];
      state.emailFilter = "";
      const grid = $("entries-grid");
      if (grid) grid.innerHTML = "";

      state.authMode = state.vaultExists ? "unlock" : "create";
      renderAuthView();
      showAuthError("");

      if (lockReason === "inactivity") {
        showAuthInfo(t("auth.reasonInactivity"));
      } else if (lockReason === "minimize") {
        showAuthInfo(t("auth.reasonMinimize"));
      } else if (lockReason === "manual") {
        showAuthInfo(t("auth.reasonManual"));
      } else {
        showAuthInfo("");
      }

      setTimeout(function () {
        const focusEl = state.authMode === "unlock" ? $("unlock-master-pw") : $("setup-master-pw");
        if (focusEl) focusEl.focus();
      }, 40);
    } else {
      showAuthError("");
      showAuthInfo("");
      renderRecoverySettingsCard();
      loadVaultEntries();
      if (state.activeTab === "tab-generator" && !state.lastGenerated) {
        runGenerator();
      }
      loadSecurityAudit();
    }
  }

  // Global hook called from Python on auto-lock / minimize lock
  window.__onVaultLocked = function (reason) {
    state.vaultExists = true;
    setScreenLocked(true, reason || "inactivity");
  };

  async function refreshAppState(lockReason) {
    const bridge = api();
    if (!bridge) return;
    const res = await bridge.get_app_state();
    if (!res || !res.success) return;

    state.vaultExists = Boolean(res.vault_exists);
    state.vaultPath = res.vault_path || "";
    state.defaultVaultPath = res.default_vault_path || "";
    state.backupDir = res.backup_dir || "";
    state.vaultMeta = res.vault_meta || null;
    if (res.clipboard && res.clipboard.active) {
      state.clipboardRemaining = res.clipboard.remaining || 0;
    } else {
      state.clipboardRemaining = 0;
    }
    updateClipboardPill();

    if (res.settings) {
      syncSettingsControls(res.settings);
    }
    setScreenLocked(!res.unlocked, lockReason);
  }

  // =========================================================================
  // CLIPBOARD COUNTDOWN PILL
  // =========================================================================

  function updateClipboardPill() {
    const pill = $("titlebar-clipboard-pill");
    const txt = $("titlebar-clipboard-text");
    if (!pill || !txt) return;
    if (state.clipboardRemaining > 0) {
      txt.textContent = t("titlebar.clipboardClear", { sec: state.clipboardRemaining });
      pill.hidden = false;
    } else {
      pill.hidden = true;
      txt.textContent = "";
    }
  }

  function startClipboardCountdown(seconds) {
    state.clipboardRemaining = Math.max(0, parseInt(seconds, 10) || 0);
    updateClipboardPill();
  }

  // =========================================================================
  // TAB NAVIGATION
  // =========================================================================

  function switchTab(tabId) {
    state.activeTab = tabId;
    document.querySelectorAll(".nav-item[data-tab]").forEach(function (btn) {
      btn.classList.toggle("active", btn.getAttribute("data-tab") === tabId);
    });
    document.querySelectorAll(".tab-panel").forEach(function (panel) {
      panel.classList.toggle("active", panel.id === tabId);
    });

    if (tabId === "tab-generator" && !state.lastGenerated) {
      runGenerator();
    } else if (tabId === "tab-audit" && state.unlocked) {
      loadSecurityAudit();
    } else if (tabId === "tab-vault" && state.unlocked) {
      loadVaultEntries();
    }
  }

  // =========================================================================
  // TAB 1: VAULT ENTRIES, EMAIL GROUPING & LIVE TOTP
  // =========================================================================

  async function loadVaultEntries() {
    const bridge = api();
    if (!bridge || !state.unlocked) return;
    const res = await bridge.list_entries(
      state.searchQuery,
      state.filterCategory,
      state.emailFilter,
      state.favoritesOnly
    );
    if (!res || !res.success) {
      if (res && res.error_code === "vault_locked") {
        setScreenLocked(true, "inactivity");
      }
      return;
    }

    state.entries = res.entries || [];
    state.emailGroups = res.email_groups || [];

    const badge = $("nav-vault-count");
    if (badge) badge.textContent = String(res.total_count || 0);

    renderEmailGroups();
    renderEntries();
  }

  function renderEmailGroups() {
    const container = $("sidebar-email-list");
    if (!container) return;

    if (!state.emailGroups || state.emailGroups.length === 0) {
      container.innerHTML = '<div class="sidebar-email-empty">' + escapeHtml(t("sidebar.emailsEmpty")) + "</div>";
      return;
    }

    const html = state.emailGroups.map(function (grp) {
      const active = state.emailFilter && state.emailFilter.toLowerCase() === grp.email.toLowerCase();
      return (
        '<button type="button" class="email-group-item' + (active ? " active" : "") + '" data-email-group="' + escapeHtml(grp.email) + '" title="' + escapeHtml(grp.email) + '">' +
        '<span class="email-group-addr">' + escapeHtml(grp.email) + "</span>" +
        '<span class="email-group-count">' + grp.count + "</span>" +
        "</button>"
      );
    }).join("");

    container.innerHTML = html;
    container.querySelectorAll(".email-group-item").forEach(function (btn) {
      btn.addEventListener("click", function () {
        const chosen = btn.getAttribute("data-email-group") || "";
        if (state.emailFilter.toLowerCase() === chosen.toLowerCase()) {
          state.emailFilter = "";
        } else {
          state.emailFilter = chosen;
        }
        if (state.activeTab !== "tab-vault") {
          switchTab("tab-vault");
        }
        updateEmailFilterBanner();
        loadVaultEntries();
      });
    });
  }

  function updateEmailFilterBanner() {
    const banner = $("active-email-banner");
    const text = $("active-email-banner-text");
    if (!banner || !text) return;
    if (state.emailFilter) {
      text.textContent = t("vault.activeEmailFilter", { email: state.emailFilter });
      banner.hidden = false;
    } else {
      banner.hidden = true;
      text.textContent = "";
    }
  }

  function renderEntries() {
    const grid = $("entries-grid");
    if (!grid) return;

    updateEmailFilterBanner();

    if (!state.entries || state.entries.length === 0) {
      grid.innerHTML =
        '<div class="empty-state-box">' +
        "<h3>" + escapeHtml(t("vault.emptyTitle")) + "</h3>" +
        "<p>" + escapeHtml(t("vault.emptyDesc")) + "</p>" +
        "</div>";
      return;
    }

    const cardsHtml = state.entries.map(function (e) {
      const initial = (e.service || "?").trim().charAt(0).toUpperCase() || "?";
      const identity = e.email || e.username || t("vault.cardNoIdentity");
      const catLabel = t("cat." + (e.category || "other"));
      const strength = e.password_strength || { level: "weak" };
      const strengthClass =
        strength.level === "strong" ? "pill-success"
          : strength.level === "good" ? "pill-accent"
            : strength.level === "fair" ? "pill-warning"
              : "pill-danger";

      let tagsHtml = "";
      if (e.tags && e.tags.length > 0) {
        tagsHtml = e.tags.slice(0, 3).map(function (tg) {
          return '<span class="pill pill-muted">#' + escapeHtml(tg) + "</span>";
        }).join("");
      }

      let totpHtml = "";
      if (e.has_totp && e.totp) {
        totpHtml =
          '<div class="vault-totp-bar" data-totp-card="' + escapeHtml(e.id) + '">' +
          '<div class="vault-totp-left">' +
          '<span class="pill pill-accent">' + escapeHtml(t("vault.cardTotpLabel")) + "</span>" +
          '<span class="vault-totp-code" data-totp-code="' + escapeHtml(e.id) + '">' + escapeHtml(formatTotpCode(e.totp.code)) + "</span>" +
          "</div>" +
          '<span class="vault-totp-timer" data-totp-rem="' + escapeHtml(e.id) + '">' + e.totp.remaining + "s</span>" +
          "</div>";
      }

      const totpBtnHtml = e.has_totp
        ? '<button type="button" class="btn btn-xs btn-secondary" data-action="copy-totp" data-id="' + escapeHtml(e.id) + '">' + escapeHtml(t("vault.cardCopyTotp")) + "</button>"
        : "";

      return (
        '<article class="vault-card" data-entry-id="' + escapeHtml(e.id) + '">' +
        '<div class="vault-card-top">' +
        '<div class="vault-card-id">' +
        '<div class="vault-avatar">' + escapeHtml(initial) + "</div>" +
        '<div class="vault-card-titles">' +
        '<div class="vault-card-service">' + escapeHtml(e.service) + "</div>" +
        '<div class="vault-card-identity">' + escapeHtml(identity) + "</div>" +
        "</div>" +
        "</div>" +
        '<div class="vault-card-tools">' +
        '<button type="button" class="icon-btn' + (e.favorite ? " fav-active" : "") + '" data-action="toggle-fav" data-id="' + escapeHtml(e.id) + '" title="' + escapeHtml(t("vault.cardFav")) + '" aria-label="' + escapeHtml(t("vault.cardFav")) + '">' +
        '<svg width="14" height="14" viewBox="0 0 24 24" fill="' + (e.favorite ? "currentColor" : "none") + '" stroke="currentColor" stroke-width="2"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>' +
        "</button>" +
        '<button type="button" class="icon-btn" data-action="edit" data-id="' + escapeHtml(e.id) + '" title="' + escapeHtml(t("vault.cardEdit")) + '" aria-label="' + escapeHtml(t("vault.cardEdit")) + '">' +
        '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/></svg>' +
        "</button>" +
        "</div>" +
        "</div>" +
        '<div class="vault-card-meta">' +
        '<span class="pill pill-muted">' + escapeHtml(catLabel) + "</span>" +
        '<span class="pill ' + strengthClass + '">' + escapeHtml(t("strength." + strength.level)) + "</span>" +
        tagsHtml +
        "</div>" +
        totpHtml +
        '<div class="vault-card-actions">' +
        '<button type="button" class="btn btn-xs btn-ghost" data-action="copy-identity" data-id="' + escapeHtml(e.id) + '">' + escapeHtml(t("vault.cardCopyIdentity")) + "</button>" +
        '<button type="button" class="btn btn-xs btn-primary" data-action="copy-password" data-id="' + escapeHtml(e.id) + '">' + escapeHtml(t("vault.cardCopyPassword")) + "</button>" +
        totpBtnHtml +
        "</div>" +
        "</article>"
      );
    }).join("");

    grid.innerHTML = cardsHtml;
  }

  async function handleCardAction(action, entryId) {
    const bridge = api();
    if (!bridge || !entryId) return;

    if (action === "edit") {
      openEntryModal(entryId);
      return;
    }
    if (action === "toggle-fav") {
      const res = await bridge.toggle_favorite(entryId);
      if (res && res.success) {
        loadVaultEntries();
      }
      return;
    }
    if (action === "copy-identity") {
      const res = await bridge.copy_entry_field(entryId, "identity");
      if (res && res.success) {
        showToast(t("toast.copiedPlain"), "success");
      }
      return;
    }
    if (action === "copy-password") {
      const res = await bridge.copy_entry_field(entryId, "password");
      if (res && res.success) {
        startClipboardCountdown(res.clear_seconds || 20);
        showToast(t("toast.copiedSecret", { sec: res.clear_seconds || 20 }), "success");
      }
      return;
    }
    if (action === "copy-totp") {
      const res = await bridge.copy_entry_field(entryId, "totp");
      if (res && res.success) {
        startClipboardCountdown(res.clear_seconds || 20);
        showToast(t("toast.copiedSecret", { sec: res.clear_seconds || 20 }), "success");
      }
    }
  }

  // =========================================================================
  // ENTRY MODAL (ADD / EDIT / DELETE / CUSTOM FIELDS / TOTP PREVIEW)
  // =========================================================================

  function addCustomFieldRow(label, value) {
    const list = $("entry-custom-fields-list");
    if (!list) return;
    const row = document.createElement("div");
    row.className = "custom-field-row";
    row.innerHTML =
      '<input type="text" class="text-input cf-key" placeholder="' + escapeHtml(t("entry.customKeyPlaceholder")) + '" value="' + escapeHtml(label || "") + '">' +
      '<input type="text" class="text-input cf-val" placeholder="' + escapeHtml(t("entry.customValPlaceholder")) + '" value="' + escapeHtml(value || "") + '">' +
      '<button type="button" class="icon-btn cf-remove" aria-label="Remove">&times;</button>';
    row.querySelector(".cf-remove").addEventListener("click", function () {
      if (row.parentNode) row.parentNode.removeChild(row);
    });
    list.appendChild(row);
  }

  async function updateEntryTotpPreview() {
    const inp = $("entry-totp");
    const prev = $("entry-totp-preview");
    if (!inp || !prev) return;
    const val = inp.value.trim();
    if (!val) {
      prev.textContent = "";
      prev.style.color = "";
      return;
    }
    const bridge = api();
    if (!bridge) return;
    const res = await bridge.preview_totp(val);
    if (res && res.success && res.totp) {
      prev.textContent = t("entry.totpPreview", {
        code: formatTotpCode(res.totp.code),
        rem: res.totp.remaining,
      });
      prev.style.color = "var(--success)";
    } else {
      prev.textContent = t("entry.totpInvalid");
      prev.style.color = "var(--danger)";
    }
  }

  async function openEntryModal(entryId) {
    const modal = $("entry-modal");
    if (!modal) return;
    const titleEl = $("entry-modal-title");
    const delBtn = $("btn-entry-delete");
    const cfList = $("entry-custom-fields-list");
    if (cfList) cfList.innerHTML = "";

    $("entry-id").value = "";
    $("entry-service").value = "";
    $("entry-category").value = "other";
    $("entry-email").value = state.emailFilter || "";
    $("entry-username").value = "";
    $("entry-password").value = "";
    $("entry-password").type = "password";
    $("entry-url").value = "";
    $("entry-tags").value = "";
    $("entry-totp").value = "";
    $("entry-totp-preview").textContent = "";
    $("entry-notes").value = "";
    $("entry-favorite").checked = false;
    $("entry-updated-meta").textContent = "";
    updateStrengthUI("entry-strength-fill", "entry-strength-label", "entry-strength-entropy", null);

    if (entryId) {
      const bridge = api();
      if (!bridge) return;
      const res = await bridge.get_entry(entryId);
      if (!res || !res.success || !res.entry) return;
      const e = res.entry;
      if (titleEl) titleEl.textContent = t("entry.modalEdit");
      if (delBtn) delBtn.hidden = false;

      $("entry-id").value = e.id || "";
      $("entry-service").value = e.service || "";
      $("entry-category").value = e.category || "other";
      $("entry-email").value = e.email || "";
      $("entry-username").value = e.username || "";
      $("entry-password").value = e.password || "";
      $("entry-url").value = e.url || "";
      $("entry-tags").value = Array.isArray(e.tags) ? e.tags.join(", ") : "";
      $("entry-totp").value = e.totp_secret || "";
      $("entry-notes").value = e.notes || "";
      $("entry-favorite").checked = Boolean(e.favorite);
      if (e.updated_at) {
        $("entry-updated-meta").textContent = t("entry.lastUpdated", { date: e.updated_at.replace("T", " ").replace("Z", "") });
      }
      if (Array.isArray(e.custom_fields)) {
        e.custom_fields.forEach(function (cf) {
          addCustomFieldRow(cf.label, cf.value);
        });
      }
      updateStrengthUI("entry-strength-fill", "entry-strength-label", "entry-strength-entropy", e.password_strength);
      if (e.totp_secret) updateEntryTotpPreview();
    } else {
      if (titleEl) titleEl.textContent = t("entry.modalNew");
      if (delBtn) delBtn.hidden = true;
    }

    modal.hidden = false;
    setTimeout(function () { $("entry-service").focus(); }, 30);
  }

  function closeEntryModal() {
    const modal = $("entry-modal");
    if (modal) modal.hidden = true;
    const pw = $("entry-password");
    if (pw) {
      pw.value = "";
      pw.type = "password";
    }
    const totp = $("entry-totp");
    if (totp) totp.value = "";
  }

  // =========================================================================
  // TAB 2: PASSWORD GENERATOR
  // =========================================================================

  async function runGenerator() {
    const bridge = api();
    if (!bridge) return;

    const opts = state.genMode === "passphrase"
      ? {
          mode: "passphrase",
          word_count: parseInt($("gen-words-range").value, 10) || 5,
          separator: $("gen-sep-select").value || "-",
          capitalize: $("gen-opt-cap").checked,
          include_number: $("gen-opt-num").checked,
        }
      : {
          mode: "password",
          length: parseInt($("gen-length-range").value, 10) || 20,
          use_upper: $("gen-opt-upper").checked,
          use_lower: $("gen-opt-lower").checked,
          use_digits: $("gen-opt-digits").checked,
          use_symbols: $("gen-opt-symbols").checked,
          exclude_ambiguous: $("gen-opt-ambiguous").checked,
        };

    const res = await bridge.generate_password(opts);
    if (res && res.success) {
      state.lastGenerated = res.password || "";
      state.lastGenStrength = res.strength;
      state.lastGenEntropy = res.entropy_bits;
      $("gen-output-text").textContent = state.lastGenerated;
      updateStrengthUI("gen-strength-fill", "gen-strength-label", "gen-entropy-label", res.strength, res.entropy_bits);
    }
  }

  // =========================================================================
  // TAB 3: SECURITY AUDIT
  // =========================================================================

  async function loadSecurityAudit() {
    const bridge = api();
    if (!bridge || !state.unlocked) return;
    const res = await bridge.get_security_audit();
    if (!res || !res.success || !res.audit) return;
    const a = res.audit;

    $("audit-score-val").textContent = String(a.overall_score);
    $("audit-reused-val").textContent = String(a.reused_count);
    $("audit-weak-val").textContent = String(a.weak_count);
    $("audit-totp-val").textContent = a.totp_enabled_count + " / " + a.total_entries;

    const dot = $("nav-audit-dot");
    if (dot) {
      dot.className = "nav-dot " + (a.reused_count > 0 || a.weak_count > 0 ? "warn" : "ok");
    }

    // Reused
    const reusedEl = $("audit-reused-list");
    if (!a.reused_groups || a.reused_groups.length === 0) {
      reusedEl.innerHTML = '<p class="field-hint">' + escapeHtml(t("audit.reusedEmpty")) + "</p>";
    } else {
      reusedEl.innerHTML = a.reused_groups.map(function (grp) {
        const rows = grp.entries.map(function (item) {
          return (
            '<div class="audit-row">' +
            '<div class="audit-row-info">' +
            "<strong>" + escapeHtml(item.service) + "</strong>" +
            "<small>" + escapeHtml(item.email || item.username || "") + " · " + escapeHtml(t("audit.reusedGroupLabel", { count: grp.count })) + "</small>" +
            "</div>" +
            '<button type="button" class="btn btn-xs btn-secondary" data-audit-edit="' + escapeHtml(item.id) + '">' + escapeHtml(t("audit.editAction")) + "</button>" +
            "</div>"
          );
        }).join("");
        return rows;
      }).join("");
    }

    // Weak
    const weakEl = $("audit-weak-list");
    if (!a.weak_entries || a.weak_entries.length === 0) {
      weakEl.innerHTML = '<p class="field-hint">' + escapeHtml(t("audit.weakEmpty")) + "</p>";
    } else {
      weakEl.innerHTML = a.weak_entries.map(function (item) {
        return (
          '<div class="audit-row">' +
          '<div class="audit-row-info">' +
          "<strong>" + escapeHtml(item.service) + ' <span class="pill pill-danger">' + escapeHtml(t("audit.scoreTag", { score: item.score })) + "</span></strong>" +
          "<small>" + escapeHtml(item.email || item.username || "") + "</small>" +
          "</div>" +
          '<button type="button" class="btn btn-xs btn-secondary" data-audit-edit="' + escapeHtml(item.id) + '">' + escapeHtml(t("audit.editAction")) + "</button>" +
          "</div>"
        );
      }).join("");
    }

    // Missing 2FA
    const totpEl = $("audit-totp-list");
    if (!a.totp_missing_entries || a.totp_missing_entries.length === 0) {
      totpEl.innerHTML = '<p class="field-hint">' + escapeHtml(t("audit.totpEmpty")) + "</p>";
    } else {
      totpEl.innerHTML = a.totp_missing_entries.map(function (item) {
        return (
          '<div class="audit-row">' +
          '<div class="audit-row-info">' +
          "<strong>" + escapeHtml(item.service) + "</strong>" +
          "<small>" + escapeHtml(item.email || item.username || "") + "</small>" +
          "</div>" +
          '<button type="button" class="btn btn-xs btn-secondary" data-audit-edit="' + escapeHtml(item.id) + '">' + escapeHtml(t("audit.editAction")) + "</button>" +
          "</div>"
        );
      }).join("");
    }
  }

  // =========================================================================
  // MODALS: CONFIRM, MASTER PASSWORD, VAULT PATH
  // =========================================================================

  function openConfirm(title, message, onOk) {
    $("confirm-modal-title").textContent = title;
    $("confirm-modal-message").textContent = message;
    state.confirmCallback = onOk;
    $("confirm-modal").hidden = false;
  }

  function closeConfirm() {
    $("confirm-modal").hidden = true;
    state.confirmCallback = null;
  }

  function openVaultPathModal(mode) {
    state.pathModalMode = mode;
    const isMove = mode === "move";
    $("vault-path-modal-title").textContent = t(isMove ? "pathModal.moveTitle" : "pathModal.openTitle");
    $("vault-path-modal-desc").textContent = t(isMove ? "pathModal.moveDesc" : "pathModal.openDesc");
    $("vault-path-submit").textContent = t(isMove ? "pathModal.confirmMove" : "pathModal.confirmOpen");
    $("vault-path-input").value = "";
    const err = $("vault-path-error");
    err.hidden = true;
    err.textContent = "";
    $("vault-path-modal").hidden = false;
    setTimeout(function () { $("vault-path-input").focus(); }, 30);
  }

  function openRecoveryRevealModal(recoveryKey) {
    state.revealRecoveryKey = String(recoveryKey || "");
    const disp = $("reveal-recovery-key-display");
    if (disp) disp.textContent = state.revealRecoveryKey;
    $("recovery-reveal-modal").hidden = false;
  }

  function closeRecoveryRevealModal() {
    state.revealRecoveryKey = "";
    const disp = $("reveal-recovery-key-display");
    if (disp) disp.textContent = "";
    const m = $("recovery-reveal-modal");
    if (m) m.hidden = true;
  }

  function closeAllModals() {
    closeEntryModal();
    closeConfirm();
    closeRecoveryRevealModal();
    ["master-pw-modal", "vault-path-modal", "hint-modal", "recovery-auth-modal", "rkey-create-modal"].forEach(function (id) {
      const m = $(id);
      if (m) m.hidden = true;
    });
  }

  // =========================================================================
  // LIVE 1-SECOND TICKER (TOTP CODES + CLIPBOARD COUNTDOWN)
  // =========================================================================

  function startTicker() {
    if (state.tickerHandle) clearInterval(state.tickerHandle);
    state.tickerHandle = setInterval(async function () {
      if (state.clipboardRemaining > 0) {
        state.clipboardRemaining = Math.max(0, state.clipboardRemaining - 1);
        updateClipboardPill();
      }
      const bridge = api();
      if (!bridge || !state.unlocked) return;
      try {
        const res = await bridge.get_live_totps();
        if (res && res.success) {
          if (res.codes) {
            Object.keys(res.codes).forEach(function (eid) {
              const info = res.codes[eid];
              const codeEl = document.querySelector('[data-totp-code="' + eid + '"]');
              const remEl = document.querySelector('[data-totp-rem="' + eid + '"]');
              if (codeEl) codeEl.textContent = formatTotpCode(info.code);
              if (remEl) remEl.textContent = info.remaining + "s";
            });
          }
          if (res.clipboard) {
            state.clipboardRemaining = res.clipboard.active ? (res.clipboard.remaining || 0) : 0;
            updateClipboardPill();
          }
        } else if (res && res.error_code === "vault_locked") {
          setScreenLocked(true, "inactivity");
        }
      } catch (_e) {}
    }, 1000);
  }

  // =========================================================================
  // EVENT BINDINGS
  // =========================================================================

  function bindEvents() {
    // Window controls & frameless resize handles
    $("win-btn-min").addEventListener("click", function () {
      const b = api();
      if (b) b.minimize_window();
    });
    $("win-btn-max").addEventListener("click", function () {
      const b = api();
      if (b) b.toggle_maximize();
    });
    $("win-btn-close").addEventListener("click", function () {
      const b = api();
      if (b) b.close_app();
    });
    document.querySelectorAll(".win-resize-handle").forEach(function (h) {
      h.addEventListener("mousedown", function () {
        const b = api();
        if (b) b.start_resize(h.getAttribute("data-resize"));
      });
    });

    // Titlebar clipboard clear & quick lock
    $("btn-clipboard-clear-now").addEventListener("click", async function () {
      const b = api();
      if (!b) return;
      await b.clear_clipboard_now();
      state.clipboardRemaining = 0;
      updateClipboardPill();
      showToast(t("toast.clipboardCleared"), "success");
    });

    async function doManualLock() {
      const b = api();
      if (!b) return;
      await b.lock_vault("manual");
      state.vaultExists = true;
      setScreenLocked(true, "manual");
      showToast(t("toast.vaultLocked"), "success");
    }
    $("btn-titlebar-lock").addEventListener("click", doManualLock);
    $("btn-sidebar-lock").addEventListener("click", doManualLock);

    // Setup / Create Vault Panel
    $("btn-toggle-setup-pw").addEventListener("click", function () {
      const inp = $("setup-master-pw");
      inp.type = inp.type === "password" ? "text" : "password";
    });
    $("btn-toggle-unlock-pw").addEventListener("click", function () {
      const inp = $("unlock-master-pw");
      inp.type = inp.type === "password" ? "text" : "password";
    });
    $("setup-master-pw").addEventListener("input", function () {
      evalStrengthForInput(this.value, "setup-strength-fill", "setup-strength-label", "setup-strength-entropy");
    });

    document.querySelectorAll("#setup-loc-mode .seg-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.setupLocMode = btn.getAttribute("data-loc-mode") || "default";
        renderAuthView();
      });
    });

    $("btn-setup-browse").addEventListener("click", async function () {
      const b = api();
      if (!b) return;
      const res = await b.pick_vault_file_save("vault.rvlt");
      if (res && res.success && res.path) {
        $("setup-custom-path-input").value = res.path;
      }
    });

    $("auth-create-panel").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      showAuthError("");
      const pw = $("setup-master-pw").value;
      const pw2 = $("setup-confirm-pw").value;
      if (pw.length < 8) {
        showAuthError(t("auth.errTooShort"));
        return;
      }
      if (pw !== pw2) {
        showAuthError(t("auth.errMismatch"));
        return;
      }
      const customPath = state.setupLocMode === "custom" ? $("setup-custom-path-input").value.trim() : null;
      const hintVal = ($("setup-password-hint") ? $("setup-password-hint").value : "").trim();
      const b = api();
      if (!b) return;
      const btn = $("btn-create-vault-submit");
      btn.disabled = true;
      try {
        const res = await b.create_vault(pw, customPath || null, hintVal, true);
        if (res && res.success) {
          $("setup-master-pw").value = "";
          $("setup-confirm-pw").value = "";
          if ($("setup-password-hint")) $("setup-password-hint").value = "";
          if (res.recovery_key) {
            state.pendingRecoveryKey = res.recovery_key;
            state.pendingRecoveryLast4 = (res.recovery_last4 || "").toUpperCase();
            state.authMode = "recovery_setup";
            const disp = $("setup-recovery-key-display");
            if (disp) disp.textContent = state.pendingRecoveryKey;
            if ($("setup-rk-confirm-last4")) $("setup-rk-confirm-last4").value = "";
          }
          await refreshAppState("");
          showToast(t("toast.vaultCreated"), "success");
        } else {
          const code = res && res.error_code;
          if (code === "vault_already_exists") showAuthError(t("auth.errVaultExists"));
          else if (code === "password_too_short") showAuthError(t("auth.errTooShort"));
          else showAuthError((res && res.error) || t("toast.errGeneric"));
        }
      } finally {
        btn.disabled = false;
      }
    });

    // One-Time Emergency Recovery Setup Actions
    $("btn-setup-copy-rk").addEventListener("click", async function () {
      const b = api();
      if (!b || !state.pendingRecoveryKey) return;
      const res = await b.copy_secret_text(state.pendingRecoveryKey);
      if (res && res.success) {
        startClipboardCountdown(res.clear_seconds || 20);
        showToast(t("toast.copiedSecret", { sec: res.clear_seconds || 20 }), "success");
      }
    });

    $("btn-setup-save-kit").addEventListener("click", async function () {
      const b = api();
      if (!b || !state.pendingRecoveryKey) return;
      const res = await b.export_emergency_kit_html(state.pendingRecoveryKey, null);
      if (res && res.success) {
        showToast(t("toast.kitSaved"), "success");
      } else if (res && !res.cancelled) {
        showToast(t("toast.errGeneric"), "error");
      }
    });

    $("btn-setup-save-rkey").addEventListener("click", async function () {
      const b = api();
      if (!b) return;
      const res = await b.create_or_rotate_recovery_file(null, null);
      if (res && res.success) {
        if (res.state && res.state.vault_meta) state.vaultMeta = res.state.vault_meta;
        showToast(t("toast.rkeySaved"), "success");
      } else if (res && !res.cancelled) {
        showToast(t("toast.errGeneric"), "error");
      }
    });

    $("auth-recovery-setup-panel").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      showAuthError("");
      const entered = ($("setup-rk-confirm-last4").value || "").trim().toUpperCase()
        .replace(/I/g, "1").replace(/L/g, "1").replace(/O/g, "0");
      if (!state.pendingRecoveryLast4 || entered !== state.pendingRecoveryLast4) {
        showAuthError(t("recSetup.errLast4"));
        return;
      }
      const b = api();
      if (!b) return;
      await b.finish_initial_recovery_setup(true);
      clearPendingRecoveryDOM();
      state.authMode = "unlock";
      await refreshAppState("");
    });

    $("btn-setup-rk-skip").addEventListener("click", function () {
      openConfirm(t("recSetup.skipConfirmTitle"), t("recSetup.skipConfirmBody"), async function () {
        const b = api();
        if (!b) return;
        await b.finish_initial_recovery_setup(false);
        clearPendingRecoveryDOM();
        state.authMode = "unlock";
        await refreshAppState("");
      });
    });

    // Lock Screen -> Forgot Password / Recovery Reset
    $("btn-unlock-forgot").addEventListener("click", async function () {
      showAuthError("");
      showAuthInfo("");
      const b = api();
      if (b) {
        const meta = await b.get_vault_meta(null);
        if (meta && meta.success) state.vaultMeta = meta;
      }
      state.forgotMode = "recovery_key";
      state.authMode = "forgot";
      if ($("forgot-rk-input")) $("forgot-rk-input").value = "";
      if ($("forgot-rkey-path")) $("forgot-rkey-path").value = "";
      if ($("forgot-new-pw")) $("forgot-new-pw").value = "";
      if ($("forgot-confirm-pw")) $("forgot-confirm-pw").value = "";
      if ($("forgot-rotate-recovery")) $("forgot-rotate-recovery").checked = false;
      updateStrengthUI("forgot-strength-fill", "forgot-strength-label", "forgot-strength-entropy", null);
      renderAuthView();
    });

    $("btn-forgot-back").addEventListener("click", function () {
      showAuthError("");
      state.authMode = "unlock";
      renderAuthView();
    });

    document.querySelectorAll("#forgot-mode-group .seg-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.forgotMode = btn.getAttribute("data-rec-mode") || "recovery_key";
        showAuthError("");
        renderAuthView();
      });
    });

    $("btn-forgot-browse-rkey").addEventListener("click", async function () {
      const b = api();
      if (!b) return;
      const res = await b.pick_rkey_file_open();
      if (res && res.success && res.path) {
        $("forgot-rkey-path").value = res.path;
      }
    });

    $("forgot-new-pw").addEventListener("input", function () {
      evalStrengthForInput(this.value, "forgot-strength-fill", "forgot-strength-label", "forgot-strength-entropy");
    });

    $("auth-forgot-panel").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      showAuthError("");
      const newPw = $("forgot-new-pw").value;
      const newPw2 = $("forgot-confirm-pw").value;
      if (newPw.length < 8) {
        showAuthError(t("auth.errTooShort"));
        return;
      }
      if (newPw !== newPw2) {
        showAuthError(t("auth.errMismatch"));
        return;
      }
      const mode = state.forgotMode;
      const secretOrPath = mode === "recovery_key"
        ? ($("forgot-rk-input").value || "").trim()
        : ($("forgot-rkey-path").value || "").trim();
      if (!secretOrPath) {
        showAuthError(t("forgot.errInvalid", { sec: 1 }));
        return;
      }
      const rotate = mode === "recovery_key" && Boolean($("forgot-rotate-recovery").checked);
      const b = api();
      if (!b) return;
      const btn = $("btn-forgot-submit");
      btn.disabled = true;
      try {
        const res = await b.reset_password_with_recovery(mode, secretOrPath, newPw, null, rotate, null);
        if (res && res.success) {
          clearPendingRecoveryDOM();
          state.authMode = "unlock";
          await refreshAppState("");
          showToast(t("toast.recoveryResetDone"), "success");
          if (res.rotated_recovery_key) {
            openRecoveryRevealModal(res.rotated_recovery_key);
          }
        } else {
          const code = res && res.error_code;
          if (code === "rate_limited") {
            showAuthError(t("auth.errRateLimited", { sec: res.retry_after || 1 }));
          } else if (code === "wrong_vault_rkey") {
            showAuthError(t("forgot.errWrongVault", { sec: res.retry_after || 1 }));
          } else if (code === "slot_not_configured") {
            showAuthError(t("forgot.errNotConfigured"));
          } else if (code === "rkey_not_found") {
            showAuthError(t("forgot.errFileNotFound"));
          } else {
            showAuthError(t("forgot.errInvalid", { sec: (res && res.retry_after) || 1 }));
          }
        }
      } finally {
        btn.disabled = false;
      }
    });

    $("auth-unlock-panel").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      showAuthError("");
      const pw = $("unlock-master-pw").value;
      const b = api();
      if (!b) return;
      const btn = $("btn-unlock-vault-submit");
      btn.disabled = true;
      try {
        const res = await b.unlock_vault(pw, null);
        if (res && res.success) {
          $("unlock-master-pw").value = "";
          await refreshAppState("");
          showToast(t("toast.vaultUnlocked"), "success");
        } else {
          const code = res && res.error_code;
          if (code === "rate_limited") {
            showAuthError(t("auth.errRateLimited", { sec: res.retry_after || 1 }));
          } else if (code === "invalid_password") {
            showAuthError(t("auth.errWrongPassword", { sec: res.retry_after || 1 }));
          } else if (code === "corrupt_format") {
            showAuthError(t("auth.errCorrupt"));
          } else if (code === "vault_not_found") {
            showAuthError(t("auth.errNotFound"));
          } else {
            showAuthError((res && res.error) || t("toast.errGeneric"));
          }
        }
      } finally {
        btn.disabled = false;
      }
    });

    $("btn-setup-open-existing").addEventListener("click", function () {
      openVaultPathModal("open");
    });
    $("btn-unlock-select-other").addEventListener("click", function () {
      openVaultPathModal("open");
    });
    $("btn-unlock-create-new").addEventListener("click", function () {
      state.authMode = "create";
      state.setupLocMode = "custom";
      showAuthError("");
      showAuthInfo("");
      renderAuthView();
    });

    // Sidebar Navigation Tabs
    document.querySelectorAll(".nav-item[data-tab]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        switchTab(btn.getAttribute("data-tab"));
      });
    });

    // Vault Tab: New Entry, Search, Filters, Cards Delegation
    $("btn-new-entry").addEventListener("click", function () {
      openEntryModal(null);
    });

    $("vault-search-input").addEventListener("input", function () {
      state.searchQuery = this.value;
      loadVaultEntries();
    });

    document.querySelectorAll("#vault-filter-bar .filter-chip").forEach(function (chip) {
      chip.addEventListener("click", function () {
        document.querySelectorAll("#vault-filter-bar .filter-chip").forEach(function (c) {
          c.classList.remove("active");
        });
        chip.classList.add("active");
        const ftype = chip.getAttribute("data-filter-type");
        if (ftype === "all") {
          state.filterCategory = "all";
          state.favoritesOnly = false;
        } else if (ftype === "favorites") {
          state.filterCategory = "all";
          state.favoritesOnly = true;
        } else if (ftype === "cat") {
          state.filterCategory = chip.getAttribute("data-cat") || "other";
          state.favoritesOnly = false;
        }
        loadVaultEntries();
      });
    });

    $("btn-clear-email-filter").addEventListener("click", function () {
      state.emailFilter = "";
      updateEmailFilterBanner();
      loadVaultEntries();
    });

    $("entries-grid").addEventListener("click", function (ev) {
      const btn = ev.target.closest("[data-action]");
      if (!btn) return;
      handleCardAction(btn.getAttribute("data-action"), btn.getAttribute("data-id"));
    });

    // Entry Modal
    $("entry-modal-close").addEventListener("click", closeEntryModal);
    $("btn-entry-cancel").addEventListener("click", closeEntryModal);
    $("btn-entry-toggle-pw").addEventListener("click", function () {
      const inp = $("entry-password");
      inp.type = inp.type === "password" ? "text" : "password";
    });
    $("entry-password").addEventListener("input", function () {
      evalStrengthForInput(this.value, "entry-strength-fill", "entry-strength-label", "entry-strength-entropy");
    });
    $("btn-entry-gen-pw").addEventListener("click", async function () {
      const b = api();
      if (!b) return;
      const res = await b.generate_password({ mode: "password", length: 20, use_upper: true, use_lower: true, use_digits: true, use_symbols: true });
      if (res && res.success) {
        $("entry-password").value = res.password;
        $("entry-password").type = "text";
        updateStrengthUI("entry-strength-fill", "entry-strength-label", "entry-strength-entropy", res.strength, res.entropy_bits);
      }
    });
    $("entry-totp").addEventListener("input", updateEntryTotpPreview);
    $("btn-add-custom-field").addEventListener("click", function () {
      addCustomFieldRow("", "");
    });

    $("entry-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      const b = api();
      if (!b) return;
      const customFields = [];
      document.querySelectorAll("#entry-custom-fields-list .custom-field-row").forEach(function (row) {
        const k = row.querySelector(".cf-key").value.trim();
        const v = row.querySelector(".cf-val").value.trim();
        if (k || v) customFields.push({ label: k, value: v });
      });

      const payload = {
        id: $("entry-id").value.trim(),
        service: $("entry-service").value.trim(),
        category: $("entry-category").value,
        email: $("entry-email").value.trim(),
        username: $("entry-username").value.trim(),
        password: $("entry-password").value,
        url: $("entry-url").value.trim(),
        tags: $("entry-tags").value,
        totp_secret: $("entry-totp").value.trim(),
        notes: $("entry-notes").value,
        favorite: $("entry-favorite").checked,
        custom_fields: customFields,
      };
      const res = await b.save_entry(payload);
      if (res && res.success) {
        closeEntryModal();
        showToast(t("toast.entrySaved"), "success");
        await loadVaultEntries();
        loadSecurityAudit();
      } else if (res && res.error_code === "invalid_totp") {
        showToast(t("entry.totpInvalid"), "error");
      } else {
        showToast(t("toast.errGeneric"), "error");
      }
    });

    $("btn-entry-delete").addEventListener("click", function () {
      const eid = $("entry-id").value.trim();
      const service = $("entry-service").value.trim();
      if (!eid) return;
      openConfirm(t("confirm.deleteTitle"), t("confirm.deleteBody", { service: service }), async function () {
        const b = api();
        if (!b) return;
        const res = await b.delete_entry(eid);
        if (res && res.success) {
          closeEntryModal();
          showToast(t("toast.entryDeleted"), "success");
          await loadVaultEntries();
          loadSecurityAudit();
        }
      });
    });

    // Generator Tab
    document.querySelectorAll("#gen-mode-group .seg-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.genMode = btn.getAttribute("data-gen-mode") || "password";
        document.querySelectorAll("#gen-mode-group .seg-btn").forEach(function (x) {
          x.classList.toggle("active", x === btn);
        });
        $("gen-password-options").hidden = state.genMode !== "password";
        $("gen-passphrase-options").hidden = state.genMode !== "passphrase";
        runGenerator();
      });
    });

    $("gen-length-range").addEventListener("input", function () {
      $("gen-length-val").textContent = this.value;
      runGenerator();
    });
    $("gen-words-range").addEventListener("input", function () {
      $("gen-words-val").textContent = this.value;
      runGenerator();
    });
    ["gen-opt-upper", "gen-opt-lower", "gen-opt-digits", "gen-opt-symbols", "gen-opt-ambiguous", "gen-sep-select", "gen-opt-cap", "gen-opt-num"].forEach(function (id) {
      $(id).addEventListener("change", runGenerator);
    });
    $("btn-gen-regenerate").addEventListener("click", runGenerator);
    $("btn-gen-copy").addEventListener("click", async function () {
      const b = api();
      if (!b || !state.lastGenerated) return;
      const res = await b.copy_secret_text(state.lastGenerated);
      if (res && res.success) {
        startClipboardCountdown(res.clear_seconds || 20);
        showToast(t("toast.copiedSecret", { sec: res.clear_seconds || 20 }), "success");
      }
    });

    // Audit Tab
    $("btn-audit-refresh").addEventListener("click", loadSecurityAudit);
    $("tab-audit").addEventListener("click", function (ev) {
      const btn = ev.target.closest("[data-audit-edit]");
      if (!btn) return;
      openEntryModal(btn.getAttribute("data-audit-edit"));
    });

    // Settings Tab
    async function saveSettingUpdate(patch) {
      const b = api();
      if (!b) return;
      const res = await b.save_settings(patch);
      if (res && res.success && res.settings) {
        syncSettingsControls(res.settings);
        showToast(t("toast.settingsSaved"), "success");
      }
    }

    document.querySelectorAll("#lang-selector-group .lang-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        saveSettingUpdate({ language: btn.getAttribute("data-lang-val") });
      });
    });

    document.querySelectorAll("#theme-selector-grid .theme-swatch").forEach(function (btn) {
      btn.addEventListener("click", function () {
        saveSettingUpdate({ theme: btn.getAttribute("data-theme-val") });
      });
    });

    document.querySelectorAll("#bg-style-group .seg-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        saveSettingUpdate({ bg_style: btn.getAttribute("data-bg-val") });
      });
    });

    $("sel-auto-lock").addEventListener("change", function () {
      saveSettingUpdate({ auto_lock_minutes: parseInt(this.value, 10) });
    });
    $("chk-lock-minimize").addEventListener("change", function () {
      saveSettingUpdate({ lock_on_minimize: this.checked });
    });
    $("sel-clipboard-clear").addEventListener("change", function () {
      saveSettingUpdate({ clipboard_clear_seconds: parseInt(this.value, 10) });
    });

    $("btn-settings-move-vault").addEventListener("click", function () {
      openVaultPathModal("move");
    });
    $("btn-settings-open-other").addEventListener("click", function () {
      openVaultPathModal("open");
    });
    $("btn-settings-open-backups").addEventListener("click", async function () {
      const b = api();
      if (!b) return;
      const res = await b.open_backup_folder();
      if (res && res.success) showToast(t("toast.backupOpened"), "success");
    });

    // Change Master Password Modal
    $("btn-open-change-master").addEventListener("click", function () {
      $("mpw-current").value = "";
      $("mpw-new").value = "";
      $("mpw-confirm").value = "";
      $("master-pw-error").hidden = true;
      updateStrengthUI("mpw-strength-fill", "mpw-strength-label", "mpw-strength-entropy", null);
      $("master-pw-modal").hidden = false;
      setTimeout(function () { $("mpw-current").focus(); }, 30);
    });
    $("master-pw-close").addEventListener("click", function () { $("master-pw-modal").hidden = true; });
    $("mpw-cancel").addEventListener("click", function () { $("master-pw-modal").hidden = true; });
    $("mpw-new").addEventListener("input", function () {
      evalStrengthForInput(this.value, "mpw-strength-fill", "mpw-strength-label", "mpw-strength-entropy");
    });
    $("master-pw-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      const errEl = $("master-pw-error");
      errEl.hidden = true;
      const cur = $("mpw-current").value;
      const nw = $("mpw-new").value;
      const nw2 = $("mpw-confirm").value;
      if (nw.length < 8) {
        errEl.textContent = t("auth.errTooShort");
        errEl.hidden = false;
        return;
      }
      if (nw !== nw2) {
        errEl.textContent = t("auth.errMismatch");
        errEl.hidden = false;
        return;
      }
      const b = api();
      if (!b) return;
      const res = await b.change_master_password(cur, nw);
      if (res && res.success) {
        $("mpw-current").value = "";
        $("mpw-new").value = "";
        $("mpw-confirm").value = "";
        $("master-pw-modal").hidden = true;
        showToast(t("toast.masterChanged"), "success");
      } else {
        errEl.textContent = (res && res.error_code === "invalid_current_password")
          ? t("masterPw.errWrongCurrent")
          : t("toast.errGeneric");
        errEl.hidden = false;
      }
    });

    // Vault Path Modal (Move / Open)
    $("vault-path-modal-close").addEventListener("click", function () { $("vault-path-modal").hidden = true; });
    $("vault-path-cancel").addEventListener("click", function () { $("vault-path-modal").hidden = true; });
    $("btn-path-modal-browse").addEventListener("click", async function () {
      const b = api();
      if (!b) return;
      const res = state.pathModalMode === "move"
        ? await b.pick_vault_file_save("vault.rvlt")
        : await b.pick_vault_file_open();
      if (res && res.success && res.path) {
        $("vault-path-input").value = res.path;
      }
    });
    $("vault-path-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      const target = $("vault-path-input").value.trim();
      if (!target) return;
      const errEl = $("vault-path-error");
      errEl.hidden = true;
      const b = api();
      if (!b) return;

      if (state.pathModalMode === "move") {
        const res = await b.move_vault(target);
        if (res && res.success) {
          $("vault-path-modal").hidden = true;
          await refreshAppState("");
          showToast(t("toast.vaultMoved"), "success");
        } else {
          errEl.textContent = (res && res.error_code === "target_exists")
            ? t("auth.errVaultExists")
            : ((res && res.error) || t("toast.errGeneric"));
          errEl.hidden = false;
        }
      } else {
        const res = await b.select_vault_path(target);
        if (res && res.success) {
          $("vault-path-modal").hidden = true;
          await refreshAppState("");
          showToast(t("toast.vaultSwitched"), "success");
        } else {
          errEl.textContent = (res && res.error) || t("toast.errGeneric");
          errEl.hidden = false;
        }
      }
    });

    // Settings -> Recovery & Password Hint Actions
    $("btn-settings-edit-hint").addEventListener("click", function () {
      $("hint-current-pw").value = "";
      $("hint-text-input").value = (state.vaultMeta && state.vaultMeta.password_hint) || "";
      $("hint-modal-error").hidden = true;
      $("hint-modal").hidden = false;
      setTimeout(function () { $("hint-current-pw").focus(); }, 30);
    });
    $("hint-modal-close").addEventListener("click", function () { $("hint-modal").hidden = true; });
    $("hint-modal-cancel").addEventListener("click", function () { $("hint-modal").hidden = true; });
    $("hint-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      const errEl = $("hint-modal-error");
      errEl.hidden = true;
      const b = api();
      if (!b) return;
      const res = await b.update_password_hint($("hint-current-pw").value, $("hint-text-input").value);
      $("hint-current-pw").value = "";
      if (res && res.success) {
        $("hint-modal").hidden = true;
        if (res.state && res.state.vault_meta) state.vaultMeta = res.state.vault_meta;
        renderRecoverySettingsCard();
        showToast(t("toast.hintSaved"), "success");
      } else {
        errEl.textContent = (res && res.error_code === "invalid_current_password")
          ? t("masterPw.errWrongCurrent")
          : t("toast.errGeneric");
        errEl.hidden = false;
      }
    });

    function openRecoveryAuthModal(action, descKey) {
      state.recoveryAuthAction = action;
      $("recovery-auth-desc").textContent = t(descKey);
      $("recovery-auth-pw").value = "";
      $("recovery-auth-error").hidden = true;
      $("recovery-auth-modal").hidden = false;
      setTimeout(function () { $("recovery-auth-pw").focus(); }, 30);
    }
    $("btn-settings-rotate-rk").addEventListener("click", function () {
      openRecoveryAuthModal("rotate_key", "recovery.authRotateKeyDesc");
    });
    $("btn-settings-revoke-rk").addEventListener("click", function () {
      openRecoveryAuthModal("revoke_key", "recovery.authRevokeKeyDesc");
    });
    $("btn-settings-revoke-rkey").addEventListener("click", function () {
      openRecoveryAuthModal("revoke_file", "recovery.authRevokeFileDesc");
    });
    $("recovery-auth-close").addEventListener("click", function () { $("recovery-auth-modal").hidden = true; });
    $("recovery-auth-cancel").addEventListener("click", function () { $("recovery-auth-modal").hidden = true; });
    $("recovery-auth-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      const errEl = $("recovery-auth-error");
      errEl.hidden = true;
      const curPw = $("recovery-auth-pw").value;
      const b = api();
      if (!b) return;
      let res = null;
      if (state.recoveryAuthAction === "rotate_key") {
        res = await b.setup_or_rotate_recovery_key(curPw);
      } else if (state.recoveryAuthAction === "revoke_key") {
        res = await b.revoke_recovery_method(curPw, "recovery_key");
      } else if (state.recoveryAuthAction === "revoke_file") {
        res = await b.revoke_recovery_method(curPw, "recovery_file");
      }
      $("recovery-auth-pw").value = "";
      if (res && res.success) {
        $("recovery-auth-modal").hidden = true;
        if (res.state && res.state.vault_meta) state.vaultMeta = res.state.vault_meta;
        renderRecoverySettingsCard();
        if (state.recoveryAuthAction === "rotate_key" && res.recovery_key) {
          showToast(t("toast.rkGenerated"), "success");
          openRecoveryRevealModal(res.recovery_key);
        } else {
          showToast(t("toast.recoveryRevoked"), "success");
        }
      } else {
        errEl.textContent = (res && res.error_code === "invalid_current_password")
          ? t("masterPw.errWrongCurrent")
          : t("toast.errGeneric");
        errEl.hidden = false;
      }
    });

    // Settings -> Create / Rotate .rkey Recovery File Modal
    $("btn-settings-create-rkey").addEventListener("click", function () {
      $("rkey-create-pw").value = "";
      $("rkey-create-path").value = "";
      $("rkey-create-error").hidden = true;
      $("rkey-create-modal").hidden = false;
      setTimeout(function () { $("rkey-create-pw").focus(); }, 30);
    });
    $("rkey-create-close").addEventListener("click", function () { $("rkey-create-modal").hidden = true; });
    $("rkey-create-cancel").addEventListener("click", function () { $("rkey-create-modal").hidden = true; });
    $("btn-rkey-create-browse").addEventListener("click", async function () {
      const b = api();
      if (!b) return;
      const res = await b.pick_rkey_file_save("Revs_Vault_Recovery.rkey");
      if (res && res.success && res.path) {
        $("rkey-create-path").value = res.path;
      }
    });
    $("rkey-create-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      const errEl = $("rkey-create-error");
      errEl.hidden = true;
      const curPw = $("rkey-create-pw").value;
      const targetPath = $("rkey-create-path").value.trim() || null;
      const b = api();
      if (!b) return;
      const res = await b.create_or_rotate_recovery_file(curPw, targetPath);
      $("rkey-create-pw").value = "";
      if (res && res.success) {
        $("rkey-create-modal").hidden = true;
        if (res.state && res.state.vault_meta) state.vaultMeta = res.state.vault_meta;
        renderRecoverySettingsCard();
        showToast(t("toast.rkeySaved"), "success");
      } else if (res && res.cancelled) {
        return;
      } else {
        errEl.textContent = (res && res.error_code === "invalid_current_password")
          ? t("masterPw.errWrongCurrent")
          : ((res && res.error) || t("toast.errGeneric"));
        errEl.hidden = false;
      }
    });

    // One-Time Recovery Reveal Modal Actions
    $("btn-reveal-copy-rk").addEventListener("click", async function () {
      const b = api();
      if (!b || !state.revealRecoveryKey) return;
      const res = await b.copy_secret_text(state.revealRecoveryKey);
      if (res && res.success) {
        startClipboardCountdown(res.clear_seconds || 20);
        showToast(t("toast.copiedSecret", { sec: res.clear_seconds || 20 }), "success");
      }
    });
    $("btn-reveal-save-kit").addEventListener("click", async function () {
      const b = api();
      if (!b || !state.revealRecoveryKey) return;
      const res = await b.export_emergency_kit_html(state.revealRecoveryKey, null);
      if (res && res.success) {
        showToast(t("toast.kitSaved"), "success");
      }
    });
    $("btn-reveal-close").addEventListener("click", closeRecoveryRevealModal);

    // Confirm Modal
    $("confirm-modal-x").addEventListener("click", closeConfirm);
    $("confirm-modal-cancel").addEventListener("click", closeConfirm);
    $("confirm-modal-ok").addEventListener("click", function () {
      const cb = state.confirmCallback;
      closeConfirm();
      if (typeof cb === "function") cb();
    });

    // Global Keyboard Shortcuts & Activity Heartbeat
    document.addEventListener("keydown", function (ev) {
      if (ev.ctrlKey && !ev.shiftKey && !ev.altKey && ev.key.toLowerCase() === "k") {
        if (state.unlocked) {
          ev.preventDefault();
          if (state.activeTab !== "tab-vault") switchTab("tab-vault");
          const s = $("vault-search-input");
          if (s) {
            s.focus();
            s.select();
          }
        }
      } else if (ev.ctrlKey && !ev.shiftKey && !ev.altKey && ev.key.toLowerCase() === "l") {
        if (state.unlocked) {
          ev.preventDefault();
          doManualLock();
        }
      } else if (ev.key === "Escape") {
        closeAllModals();
      }
    });

    function recordActivity() {
      if (!state.unlocked) return;
      const now = Date.now();
      if (now - state.lastPingAt > 15000) {
        state.lastPingAt = now;
        const b = api();
        if (b) b.ping_activity();
      }
    }
    document.addEventListener("mousemove", recordActivity, { passive: true });
    document.addEventListener("keydown", recordActivity, { passive: true });
  }

  // =========================================================================
  // BOOTSTRAP (SSR FIRST-FRAME + PYWEBVIEW READY)
  // =========================================================================

  function applySsrBoot() {
    const boot = window.__REVS_BOOT__ || {};
    state.vaultExists = Boolean(boot.vault_exists);
    state.vaultPath = boot.vault_path || "";
    state.defaultVaultPath = boot.default_vault_path || "";
    applyThemeAndBg(boot.theme || "purple", boot.bg_style || "aurora");
    applyLanguageState(boot.language || "auto", boot.effective_language || document.documentElement.lang || "tr");
    state.authMode = state.vaultExists ? "unlock" : "create";
    renderAuthView();
  }

  async function initApp() {
    if (state.initialized) return;
    state.initialized = true;
    applySsrBoot();
    bindEvents();
    startTicker();
    if (api()) {
      await refreshAppState("");
    }
  }

  window.addEventListener("pywebviewready", function () {
    if (!state.initialized) {
      initApp();
    } else {
      refreshAppState("");
    }
  });

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initApp);
  } else {
    initApp();
  }
})();
