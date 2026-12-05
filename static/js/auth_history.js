/* Authentication & Per-User Lifetime History Manager (Strict Per-Tab Token Isolation) */
(function (root) {
  "use strict";

  const TOKEN_KEY = "stegoscan_tab_auth_token";
  let _user = null;
  let _googleConfigured = false;
  let _storageConfigured = false;
  let _authMode = "login";
  let _pendingOtpEmail = "";
  let _resendTimer = null;
  let _historyFilter = "all";
  let _historyItems = [];
  let _historySearchTimer = null;

  function el(id) {
    return document.getElementById(id);
  }

  function getTabToken() {
    try {
      return window.sessionStorage.getItem(TOKEN_KEY) || "";
    } catch (_) {
      return "";
    }
  }

  function setTabToken(token) {
    try {
      if (token) window.sessionStorage.setItem(TOKEN_KEY, token);
      else window.sessionStorage.removeItem(TOKEN_KEY);
    } catch (_) {}
  }

  function authFetch(url, options = {}) {
    const token = getTabToken();
    const headers = Object.assign({}, options.headers || {});
    if (token) {
      headers["Authorization"] = "Bearer " + token;
    }
    return fetch(url, Object.assign({}, options, { headers, credentials: "same-origin" }));
  }

  function escapeHtml(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function formatBytes(bytes) {
    const b = Number(bytes || 0);
    if (!b) return "0 B";
    if (b < 1024) return b + " B";
    if (b < 1024 * 1024) return (b / 1024).toFixed(1) + " KB";
    return (b / (1024 * 1024)).toFixed(2) + " MB";
  }

  function formatDateTime(iso) {
    if (!iso) return "";
    try {
      return new Date(iso).toLocaleString(undefined, {
        dateStyle: "medium",
        timeStyle: "short",
      });
    } catch (_) {
      return iso;
    }
  }

  // ─── HEADER & AUTH UI ──────────────────────────────────────────────────────────
  function renderAuthHeader() {
    const adminTabBtn = el("tab-admin-btn");
    const adminMobOpt = el("opt-admin");
    const isAdmin = !!(_user && _user.is_admin);
    if (adminTabBtn) adminTabBtn.style.display = isAdmin ? "inline-flex" : "none";
    if (adminMobOpt) adminMobOpt.style.display = isAdmin ? "flex" : "none";
    const adminPanel = el("panel-admin");
    if (!isAdmin && adminPanel && adminPanel.classList.contains("active") && typeof switchTab === "function") {
      switchTab("embed", null);
    }

    const loggedOutSlot = el("hdr-auth-logged-out");
    const loggedInSlot = el("hdr-auth-logged-in");
    if (!loggedOutSlot || !loggedInSlot) return;

    if (_user) {
      loggedOutSlot.style.display = "none";
      loggedInSlot.style.display = "inline-flex";

      const nameEl = el("hdr-user-name");
      const avImg = el("hdr-user-avatar");
      const avFallback = el("hdr-user-initial");
      if (nameEl) nameEl.textContent = _user.name || _user.email;

      const initialChar = (_user.name || _user.email || "U")[0].toUpperCase();
      if (avFallback) {
        avFallback.textContent = initialChar;
        avFallback.style.display = "grid";
      }
      if (avImg) {
        avImg.style.display = "none";
        if (_user.avatar_url) {
          avImg.referrerPolicy = "no-referrer";
          avImg.onload = () => {
            avImg.style.display = "block";
            if (avFallback) avFallback.style.display = "none";
          };
          avImg.onerror = () => {
            avImg.style.display = "none";
            if (avFallback) avFallback.style.display = "grid";
          };
          avImg.src = _user.avatar_url;
        } else {
          avImg.removeAttribute("src");
        }
      }
    } else {
      loggedOutSlot.style.display = "inline-flex";
      loggedInSlot.style.display = "none";
      const badge = el("tab-history-count");
      if (badge) badge.style.display = "none";
    }
  }

  function renderHistoryPanelState() {
    const guestGate = el("history-guest-gate");
    const authedArea = el("history-authed-area");
    if (!guestGate || !authedArea) return;

    if (_user) {
      guestGate.style.display = "none";
      authedArea.style.display = "block";
      const userBannerName = el("history-user-label");
      if (userBannerName) userBannerName.textContent = `${_user.name} (${_user.email})`;
    } else {
      guestGate.style.display = "block";
      authedArea.style.display = "none";
    }
  }

  async function refreshSession() {
    try {
      const resp = await authFetch("/auth/me");
      const data = await resp.json();
      _user = data.authenticated ? data.user : null;
      if (!data.authenticated && getTabToken()) {
        setTabToken("");
      }
      _googleConfigured = Boolean(data.google_configured);
      _storageConfigured = Boolean(data.storage_configured);
    } catch (_) {
      _user = null;
    }
    renderAuthHeader();
    renderHistoryPanelState();
    if (_user) {
      loadHistory(_historyFilter);
    }
  }

  function showCredentialsStep() {
    const credStep = el("auth-credentials-step");
    const otpStep = el("auth-otp-step");
    if (credStep) credStep.style.display = "block";
    if (otpStep) otpStep.style.display = "none";
  }

  function startResendCooldown(seconds = 30) {
    if (_resendTimer) {
      clearInterval(_resendTimer);
      _resendTimer = null;
    }
    const btn = el("auth-otp-resend-btn");
    if (!btn) return;
    let left = Math.max(0, Number(seconds) || 0);
    if (left === 0) {
      btn.disabled = false;
      btn.textContent = "↻ Resend Code";
      return;
    }
    btn.disabled = true;
    btn.textContent = `↻ Resend (${left}s)`;
    _resendTimer = setInterval(() => {
      left -= 1;
      if (left <= 0) {
        clearInterval(_resendTimer);
        _resendTimer = null;
        btn.disabled = false;
        btn.textContent = "↻ Resend Code";
      } else {
        btn.textContent = `↻ Resend (${left}s)`;
      }
    }, 1000);
  }

  function showOtpStep(email, cooldownSeconds = 30) {
    _pendingOtpEmail = email;
    const credStep = el("auth-credentials-step");
    const otpStep = el("auth-otp-step");
    const lbl = el("auth-otp-email-label");
    const otpErr = el("auth-otp-err");
    const otpInp = el("auth-otp-code");
    if (credStep) credStep.style.display = "none";
    if (otpStep) otpStep.style.display = "block";
    if (lbl) lbl.textContent = email;
    if (otpErr) otpErr.style.display = "none";
    if (otpInp) {
      otpInp.value = "";
      setTimeout(() => otpInp.focus(), 80);
    }
    startResendCooldown(cooldownSeconds);
  }

  function setAuthMode(mode) {
    _authMode = mode === "signup" ? "signup" : "login";
    showCredentialsStep();
    const btnLogin = el("auth-tab-login");
    const btnSignup = el("auth-tab-signup");
    const nameField = el("auth-name-wrap");
    const submitBtn = el("auth-submit-btn");
    const errBox = el("auth-form-err");
    if (errBox) errBox.style.display = "none";

    if (btnLogin) btnLogin.classList.toggle("active", _authMode === "login");
    if (btnSignup) btnSignup.classList.toggle("active", _authMode === "signup");
    if (nameField) nameField.style.display = _authMode === "signup" ? "block" : "none";
    if (submitBtn) submitBtn.textContent = _authMode === "signup" ? "Send Verification Code →" : "Sign In";
  }

  function openAuthModal(mode = "login") {
    setAuthMode(mode);
    const gNote = el("google-config-note");
    if (gNote) {
      gNote.style.display = _googleConfigured ? "none" : "block";
    }
    if (typeof openModal === "function") openModal("auth-modal");
  }

  function showAuthErr(msg, targetId = "auth-form-err") {
    const errBox = el(targetId);
    if (!errBox) return;
    errBox.textContent = msg;
    errBox.style.display = "block";
  }

  async function submitAuthForm(e) {
    if (e) e.preventDefault();
    const name = (el("auth-name")?.value || "").trim();
    const email = (el("auth-email")?.value || "").trim();
    const password = el("auth-password")?.value || "";
    const submitBtn = el("auth-submit-btn");

    const errBox = el("auth-form-err");
    if (errBox) errBox.style.display = "none";

    if (_authMode === "signup" && name.length < 2) {
      return showAuthErr("Please enter your name (at least 2 characters).");
    }
    if (!email || !email.includes("@")) {
      return showAuthErr("Please enter a valid email address.");
    }
    if (password.length < 8) {
      return showAuthErr("Password must be at least 8 characters long.");
    }

    const endpoint = _authMode === "signup" ? "/auth/signup" : "/auth/login";
    const payload = _authMode === "signup" ? { name, email, password } : { email, password };

    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.textContent = _authMode === "signup" ? "Sending verification code..." : "Signing in...";
    }

    try {
      const resp = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify(payload),
      });
      const data = await resp.json();

      if (data.otp_required && _authMode === "signup") {
        showOtpStep(data.email || email, data.cooldown_seconds || 30);
        if (resp.status === 429 && data.error) {
          showAuthErr(data.error, "auth-otp-err");
        } else if (typeof showActionBanner === "function") {
          showActionBanner(
            "Verification Code Sent",
            `Check ${data.email || email} for your 6-digit signup OTP.`,
            "success",
            3600
          );
        }
        return;
      }

      if (!resp.ok || !data.token) {
        return showAuthErr(data.error || "Authentication failed.");
      }

      setTabToken(data.token);
      _user = data.user;
      if (typeof closeModal === "function") closeModal("auth-modal");
      if (el("auth-password")) el("auth-password").value = "";
      renderAuthHeader();
      renderHistoryPanelState();
      await loadHistory(_historyFilter);

      if (typeof showActionBanner === "function") {
        showActionBanner(
          "Signed In (This Tab)",
          `Logged in as ${_user.name} (${_user.email})`,
          "success",
          3200
        );
      }
    } catch (err) {
      showAuthErr(err && err.message ? err.message : "Network error during sign in.");
    } finally {
      if (submitBtn) {
        submitBtn.disabled = false;
        submitBtn.textContent = _authMode === "signup" ? "Send Verification Code →" : "Sign In";
      }
    }
  }

  async function submitOtpForm(e) {
    if (e) e.preventDefault();
    const email = _pendingOtpEmail || (el("auth-email")?.value || "").trim();
    const otp = (el("auth-otp-code")?.value || "").replace(/\s+/g, "");
    const verifyBtn = el("auth-otp-verify-btn");
    const errBox = el("auth-otp-err");
    if (errBox) errBox.style.display = "none";

    if (!/^\d{6}$/.test(otp)) {
      return showAuthErr("Please enter the 6-digit numeric code sent to your email.", "auth-otp-err");
    }

    if (verifyBtn) {
      verifyBtn.disabled = true;
      verifyBtn.textContent = "Verifying code...";
    }

    try {
      const resp = await fetch("/auth/verify-signup-otp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify({ email, otp }),
      });
      const data = await resp.json();
      if (!resp.ok || !data.token) {
        return showAuthErr(data.error || "Verification failed.", "auth-otp-err");
      }

      setTabToken(data.token);
      _user = data.user;
      _pendingOtpEmail = "";
      showCredentialsStep();
      if (typeof closeModal === "function") closeModal("auth-modal");
      if (el("auth-password")) el("auth-password").value = "";
      renderAuthHeader();
      renderHistoryPanelState();
      await loadHistory(_historyFilter);

      if (typeof showActionBanner === "function") {
        showActionBanner(
          "Email Verified & Signed In",
          `Welcome ${_user.name}! Your account (${_user.email}) is verified.`,
          "success",
          3600
        );
      }
    } catch (err) {
      showAuthErr(err && err.message ? err.message : "Network error during verification.", "auth-otp-err");
    } finally {
      if (verifyBtn) {
        verifyBtn.disabled = false;
        verifyBtn.textContent = "✓ Verify & Create Account";
      }
    }
  }

  async function resendOtp() {
    const email = _pendingOtpEmail || (el("auth-email")?.value || "").trim();
    const errBox = el("auth-otp-err");
    if (errBox) errBox.style.display = "none";
    if (!email) return showCredentialsStep();

    const btn = el("auth-otp-resend-btn");
    if (btn) btn.disabled = true;

    try {
      const resp = await fetch("/auth/resend-signup-otp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify({ email }),
      });
      const data = await resp.json();
      if (resp.status === 429) {
        startResendCooldown(data.cooldown_seconds || 30);
        return showAuthErr(data.error || "Please wait before resending.", "auth-otp-err");
      }
      if (!resp.ok) {
        if (btn) btn.disabled = false;
        return showAuthErr(data.error || "Could not resend verification code.", "auth-otp-err");
      }
      startResendCooldown(data.cooldown_seconds || 30);
      if (typeof showToast === "function") showToast(`✓ Sent fresh code to ${email}`);
    } catch (err) {
      if (btn) btn.disabled = false;
      showAuthErr(err && err.message ? err.message : "Network error resending code.", "auth-otp-err");
    }
  }

  async function logout() {
    try {
      await authFetch("/auth/logout", { method: "POST" });
    } catch (_) {}
    setTabToken("");
    _user = null;
    _historyItems = [];
    renderAuthHeader();
    renderHistoryPanelState();
    if (typeof clearAllTabsState === "function") clearAllTabsState();
    const grid = el("history-grid");
    if (grid) grid.innerHTML = "";
    if (typeof showActionBanner === "function") {
      showActionBanner("Signed Out", "This tab's private session has been locked cleanly.", "success", 2800);
    }
  }

  function startGoogleLogin(nextTab = "") {
    const url = nextTab ? `/auth/google/login?next_tab=${encodeURIComponent(nextTab)}` : "/auth/google/login";
    window.location.href = url;
  }

  // ─── THUMBNAIL + CLOUD UPLOAD + HISTORY RECORDING ─────────────────────────────
  async function buildPreviewDataUrl(blobOrFile) {
    if (!blobOrFile) return "";
    try {
      const url = URL.createObjectURL(blobOrFile);
      const img = await new Promise((resolve, reject) => {
        const image = new Image();
        image.onload = () => resolve(image);
        image.onerror = reject;
        image.src = url;
      });
      const maxSide = 360;
      const scale = Math.min(1, maxSide / Math.max(img.width || 1, img.height || 1));
      const tw = Math.max(1, Math.round(img.width * scale));
      const th = Math.max(1, Math.round(img.height * scale));
      const canvas = document.createElement("canvas");
      canvas.width = tw;
      canvas.height = th;
      const ctx = canvas.getContext("2d");
      ctx.drawImage(img, 0, 0, tw, th);
      URL.revokeObjectURL(url);
      let dataUrl = canvas.toDataURL("image/webp", 0.8);
      if (!dataUrl.startsWith("data:image/webp")) {
        dataUrl = canvas.toDataURL("image/jpeg", 0.8);
      }
      return dataUrl;
    } catch (_) {
      return "";
    }
  }

  async function saveRecord({
    action,
    blobOrFile,
    filename,
    outputFilename = "",
    width = 0,
    height = 0,
    details = {},
  }) {
    if (!_user || !getTabToken()) return { saved: false, reason: "guest" };

    let storagePath = "";
    let storageNote = "";
    const byteSize = blobOrFile ? blobOrFile.size : 0;
    const cloudTargetName = outputFilename || filename || "image.png";

    try {
      if (blobOrFile && byteSize > 0) {
        const prepResp = await authFetch("/api/history/prepare-upload", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            filename: cloudTargetName,
            byte_size: byteSize,
          }),
        });
        if (prepResp.ok) {
          const prep = await prepResp.json();
          if (prep.upload_needed && prep.signed_url) {
            const upResp = await fetch(prep.signed_url, {
              method: "PUT",
              headers: {
                "Content-Type": blobOrFile.type || "image/png",
                "x-upsert": "true",
              },
              body: blobOrFile,
            });
            if (upResp.ok) {
              storagePath = prep.storage_path;
            } else {
              storageNote = `Cloud upload skipped (${upResp.status}); preview + metadata saved.`;
            }
          } else if (prep.reason) {
            storageNote = prep.reason;
          }
        }
      }

      const previewDataUrl = await buildPreviewDataUrl(blobOrFile);
      const saveResp = await authFetch("/api/history", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action,
          filename: filename || "image.png",
          output_filename: outputFilename,
          width,
          height,
          file_size_bytes: byteSize,
          storage_path: storagePath,
          storage_note: storageNote,
          preview_data_url: previewDataUrl,
          details,
        }),
      });

      if (saveResp.ok) {
        if (typeof showToast === "function") {
          showToast(
            storagePath
              ? "✓ Saved full PNG & report to your Lifetime History"
              : "✓ Saved entry to your Lifetime History"
          );
        }
        loadHistory(_historyFilter);
        return { saved: true, cloud: Boolean(storagePath) };
      }
      return { saved: false };
    } catch (_) {
      return { saved: false };
    }
  }

  // ─── HISTORY GALLERY RENDERING & ACTIONS ───────────────────────────────────────
  function updateCountsUI(counts, cloudBytes) {
    const cAll = counts?.all ?? 0;
    const tabBadge = el("tab-history-count");
    if (tabBadge) {
      tabBadge.textContent = String(cAll);
      tabBadge.style.display = _user && cAll > 0 ? "inline-flex" : "none";
    }
    const map = {
      all: el("hcount-all"),
      embed: el("hcount-embed"),
      extract: el("hcount-extract"),
      detect: el("hcount-detect"),
    };
    Object.entries(map).forEach(([k, node]) => {
      if (node) node.textContent = `(${counts?.[k] ?? 0})`;
    });
    const usedEl = el("history-storage-used");
    if (usedEl) {
      const usedMb = ((cloudBytes || 0) / (1024 * 1024)).toFixed(2);
      usedEl.textContent = _storageConfigured
        ? `${usedMb} MB used of 1,024 MB Free Cloud Locker`
        : "Thumbnail + Metadata mode";
    }
  }

  function renderDetailsSummary(item) {
    const d = item.details || {};
    if (item.action === "embed") {
      const sec = d.password_protected ? "AES-256-GCM Encrypted" : "Standard STG2";
      return `Payload: <strong>${escapeHtml(d.payload_type || "text")}</strong> · ${d.bit_depth || 1}-bit LSB (${d.capacity_pct || "?"}%) · ${sec}`;
    }
    if (item.action === "extract") {
      if (d.found) {
        const label = d.payload_type === "text" ? "Text recovered" : `Recovered file: ${escapeHtml(d.recovered_name || "file")}`;
        return `<strong>Success:</strong> ${label}`;
      }
      return d.password_protected
        ? "Password required / decryption attempted"
        : "No embedded StegoScan payload found";
    }
    const sc = d.score ?? 0;
    const verdictColor = sc >= 60 ? "#f87171" : sc >= 35 ? "#fbbf24" : "#34d399";
    return `Risk Score: <strong style="color:${verdictColor};">${sc}/100</strong> · ${escapeHtml(d.status || "")}`;
  }

  function renderHistoryGrid(items) {
    const grid = el("history-grid");
    const empty = el("history-empty");
    if (!grid || !empty) return;

    if (!items || items.length === 0) {
      grid.innerHTML = "";
      empty.style.display = "block";
      return;
    }

    empty.style.display = "none";
    const actionLabel = {
      embed: { icon: "🔒", text: "Embedded", cls: "tag-embed" },
      extract: { icon: "🔍", text: "Extracted", cls: "tag-extract" },
      detect: { icon: "📊", text: "Detected", cls: "tag-detect" },
    };

    grid.innerHTML = items
      .map((item) => {
        const badge = actionLabel[item.action] || actionLabel.detect;
        const dims = item.width && item.height ? `${item.width}×${item.height}` : "—";
        const sizeStr = item.file_size_bytes ? formatBytes(item.file_size_bytes) : "—";
        const thumbHtml = item.preview_data_url
          ? `<img src="${escapeHtml(item.preview_data_url)}" alt="${escapeHtml(item.filename)}" loading="lazy" />`
          : `<div style="color:var(--text3);font-size:12px;">No preview</div>`;

        const downloadBtn = item.has_full_file
          ? `<button type="button" class="h-act-btn primary" onclick="StegoHistory.downloadItem('${item.id}')">⬇ Download</button>`
          : `<span style="font-size:11px;color:var(--text3);align-self:center;">Preview only</span>`;

        const quickActions = item.has_full_file
          ? `
            <button type="button" class="h-act-btn" onclick="StegoHistory.openInTool('${item.id}', 'extract')" title="Load directly into Extract tab">🔍 Extract</button>
            <button type="button" class="h-act-btn" onclick="StegoHistory.openInTool('${item.id}', 'detect')" title="Load directly into Detect tab">📊 Detect</button>
          `
          : "";

        return `
          <div class="history-card" id="hcard-${item.id}">
            <div class="history-thumb-wrap">
              ${thumbHtml}
              <span class="history-action-tag ${badge.cls}">${badge.icon} ${badge.text}</span>
            </div>
            <div class="history-card-body">
              <div class="history-filename" title="${escapeHtml(item.output_filename || item.filename)}">
                ${escapeHtml(item.output_filename || item.filename)}
              </div>
              <div class="history-meta-row">
                <span>${dims}</span>
                <span>•</span>
                <span>${sizeStr}</span>
                <span>•</span>
                <span>${escapeHtml(formatDateTime(item.created_at))}</span>
              </div>
              <div class="history-detail-summary">
                ${renderDetailsSummary(item)}
              </div>
              <div class="history-card-actions">
                ${downloadBtn}
                ${quickActions}
                <button type="button" class="h-act-btn danger" onclick="StegoHistory.deleteItem('${item.id}')" title="Delete entry & cloud file">🗑</button>
              </div>
            </div>
          </div>
        `;
      })
      .join("");
  }

  async function loadHistory(filter = _historyFilter) {
    if (!_user || !getTabToken()) return;
    _historyFilter = filter || "all";
    const q = (el("history-search")?.value || "").trim();
    const loading = el("history-loading");
    if (loading) loading.style.display = "block";

    try {
      const params = new URLSearchParams({ action: _historyFilter, limit: "60" });
      if (q) params.set("q", q);
      const resp = await authFetch(`/api/history?${params.toString()}`);
      if (resp.status === 401) {
        setTabToken("");
        _user = null;
        renderAuthHeader();
        renderHistoryPanelState();
        return;
      }
      const data = await resp.json();
      if (data.ok) {
        _historyItems = data.items || [];
        updateCountsUI(data.counts, data.cloud_bytes_used);
        renderHistoryGrid(_historyItems);
      }
    } catch (_) {
    } finally {
      if (loading) loading.style.display = "none";
    }
  }

  function setFilter(action, btn) {
    _historyFilter = action;
    document.querySelectorAll(".history-filter-btn").forEach((b) => b.classList.remove("active"));
    if (btn) btn.classList.add("active");
    loadHistory(action);
  }

  function onSearchInput() {
    clearTimeout(_historySearchTimer);
    _historySearchTimer = setTimeout(() => loadHistory(_historyFilter), 280);
  }

  async function downloadItem(itemId) {
    try {
      const resp = await authFetch(`/api/history/${encodeURIComponent(itemId)}/download`);
      const data = await resp.json();
      if (!resp.ok || !data.download_url) {
        return showToast(data.error || "Could not fetch download URL");
      }
      const a = document.createElement("a");
      a.href = data.download_url;
      a.download = data.filename || "stegoscan_image.png";
      a.rel = "noopener";
      document.body.appendChild(a);
      a.click();
      a.remove();
    } catch (err) {
      showToast("Download error: " + (err && err.message ? err.message : err));
    }
  }

  async function openRemoteInTool(fileUrl, filename, toolName) {
    if (!fileUrl) throw new Error("Missing download URL.");
    const fileResp = await fetch(fileUrl);
    if (!fileResp.ok) throw new Error(`Download failed (${fileResp.status})`);
    const blob = await fileResp.blob();
    const file = new File([blob], filename || "cloud_image.png", { type: blob.type || "image/png" });

    if (typeof switchTab === "function") switchTab(toolName, null);
    const inputId = toolName === "extract" ? "extract-file" : "detect-file";
    const prevId = toolName === "extract" ? "extract-prev" : "detect-prev";
    const errId = toolName === "extract" ? "extract-err" : "detect-err";
    const input = el(inputId);
    if (input) {
      const dt = new DataTransfer();
      dt.items.add(file);
      input.files = dt.files;
      if (typeof handleImageSelection === "function") {
        handleImageSelection(input, {
          errId,
          previewId: prevId,
          allowedExts: toolName === "extract" ? PNG_ONLY_EXTS : ALLOWED_IMAGE_EXTS,
          customMsg: null,
          showCapacity: false,
        });
      }
    }
    if (typeof showToast === "function") showToast(`✓ Loaded "${file.name}" into ${toolName.toUpperCase()}`);
  }

  async function openInTool(itemId, toolName) {
    try {
      if (typeof showToast === "function") showToast("Loading full-quality PNG from cloud locker...");
      const resp = await authFetch(`/api/history/${encodeURIComponent(itemId)}/download`);
      const data = await resp.json();
      if (!resp.ok || !data.fetch_url) {
        return showToast(data.error || "Could not load original PNG");
      }
      await openRemoteInTool(data.fetch_url, data.filename || "cloud_image.png", toolName);
    } catch (err) {
      if (typeof showToast === "function") showToast("Could not load file: " + (err && err.message ? err.message : err));
    }
  }

  async function deleteItem(itemId) {
    const card = el("hcard-" + itemId);
    if (card) card.style.opacity = "0.5";
    try {
      const resp = await authFetch(`/api/history/${encodeURIComponent(itemId)}`, {
        method: "DELETE",
      });
      if (resp.ok) {
        if (typeof showToast === "function") showToast("✓ Deleted entry from History & Cloud Storage");
        await loadHistory(_historyFilter);
      } else if (card) {
        card.style.opacity = "1";
      }
    } catch (_) {
      if (card) card.style.opacity = "1";
    }
  }

  async function handleOAuthRedirectParams() {
    const params = new URLSearchParams(window.location.search);
    const authOk = params.get("auth");
    const authCode = params.get("auth_code");
    const authErr = params.get("auth_error");
    const targetTab = params.get("tab");

    if (authOk || authCode || authErr || targetTab) {
      const cleanUrl = window.location.pathname;
      window.history.replaceState({}, document.title, cleanUrl);
    }

    if (authErr && typeof showActionBanner === "function") {
      showActionBanner("Google Sign-In Issue", authErr, "danger", 6000);
      return;
    }

    if (authCode) {
      try {
        const resp = await fetch("/auth/exchange-code", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          credentials: "same-origin",
          body: JSON.stringify({ code: authCode }),
        });
        const data = await resp.json();
        if (resp.ok && data.token) {
          setTabToken(data.token);
          _user = data.user;
          if (typeof showActionBanner === "function") {
            showActionBanner(
              "Google Sign-In Successful (This Tab)",
              `Signed in as ${_user.name} (${_user.email}). Other tabs remain isolated.`,
              "success",
              3600
            );
          }
        } else if (typeof showActionBanner === "function") {
          showActionBanner("Google Sign-In Error", data.error || "Could not complete login.", "danger", 5000);
        }
      } catch (err) {
        if (typeof showActionBanner === "function") {
          showActionBanner("Google Sign-In Error", err.message || "Network error.", "danger", 5000);
        }
      }
    }

    if (targetTab && typeof switchTab === "function") {
      switchTab(targetTab, null);
    }
  }

  async function init() {
    await handleOAuthRedirectParams();
    await refreshSession();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }

  root.StegoAuth = {
    refreshSession,
    authFetch,
    getUser: () => _user,
    openModal: openAuthModal,
    setMode: setAuthMode,
    submitForm: submitAuthForm,
    submitOtpForm,
    resendOtp,
    backToSignup: showCredentialsStep,
    startGoogleLogin,
    logout,
  };

  root.StegoHistory = {
    saveRecord,
    loadHistory,
    setFilter,
    onSearchInput,
    downloadItem,
    openInTool,
    openRemoteInTool,
    deleteItem,
    onTabOpened: () => {
      renderHistoryPanelState();
      if (_user) loadHistory(_historyFilter);
    },
  };
})(window);
