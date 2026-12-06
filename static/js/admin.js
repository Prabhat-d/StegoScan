(function (root) {
  "use strict";

  const TOTAL_QUOTA_MB = 1024;
  let _section = "users";
  let _userQuery = "";
  let _userRoleFilter = "all";
  let _histAction = "all";
  let _histUserId = "";
  let _histUserLabel = "";
  let _histQuery = "";
  let _usersTimer = null;
  let _histTimer = null;
  let _pendingConfirmFinish = null;

  function _confirmDialog(opts) {
    const o = opts || {};
    const modal = document.getElementById("stego-confirm-modal");
    const titleEl = document.getElementById("stego-confirm-title");
    const iconEl = document.getElementById("stego-confirm-icon");
    const msgEl = document.getElementById("stego-confirm-msg");
    const subEl = document.getElementById("stego-confirm-sub");
    const okBtn = document.getElementById("stego-confirm-ok");
    const cancelBtn = document.getElementById("stego-confirm-cancel");
    const closeX = document.getElementById("stego-confirm-close-x");

    if (!modal || !okBtn || !cancelBtn) {
      return Promise.resolve(false);
    }

    if (typeof _pendingConfirmFinish === "function") {
      _pendingConfirmFinish(false);
    }

    if (titleEl) titleEl.textContent = o.title || "🛡️ Confirm Action";
    if (iconEl) {
      iconEl.textContent = o.icon || (o.danger ? "⚠️" : "🛡️");
      iconEl.classList.toggle("danger", !!o.danger);
    }
    if (msgEl) msgEl.textContent = o.message || "Are you sure you want to proceed?";
    if (subEl) {
      if (o.detail) {
        subEl.textContent = o.detail;
        subEl.style.display = "block";
      } else {
        subEl.textContent = "";
        subEl.style.display = "none";
      }
    }
    okBtn.textContent = o.confirmText || "Confirm";
    okBtn.classList.remove("primary", "danger");
    okBtn.classList.add(o.danger ? "danger" : "primary");

    return new Promise((resolve) => {
      let settled = false;
      const finish = (result) => {
        if (settled) return;
        settled = true;
        _pendingConfirmFinish = null;
        document.removeEventListener("keydown", onKeyDown);
        modal.removeEventListener("click", onBackdropClick);
        okBtn.removeEventListener("click", onOk);
        cancelBtn.removeEventListener("click", onCancel);
        if (closeX) closeX.removeEventListener("click", onCancel);
        if (typeof root.closeModal === "function") root.closeModal("stego-confirm-modal");
        else modal.classList.remove("active");
        resolve(!!result);
      };

      const onOk = () => finish(true);
      const onCancel = () => finish(false);
      const onBackdropClick = (e) => {
        if (e.target === modal) finish(false);
      };
      const onKeyDown = (e) => {
        if (e.key === "Escape") {
          e.preventDefault();
          finish(false);
        }
      };

      _pendingConfirmFinish = finish;
      document.addEventListener("keydown", onKeyDown);
      modal.addEventListener("click", onBackdropClick);
      okBtn.addEventListener("click", onOk);
      cancelBtn.addEventListener("click", onCancel);
      if (closeX) closeX.addEventListener("click", onCancel);

      if (typeof root.openModal === "function") root.openModal("stego-confirm-modal");
      else modal.classList.add("active");
      requestAnimationFrame(() => cancelBtn.focus());
    });
  }

  function _esc(s) {
    return String(s || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function _fmtBytes(bytes) {
    const n = Number(bytes || 0);
    if (!n || n <= 0) return "0 B";
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
    return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }

  function _fmtDate(iso) {
    if (!iso) return "—";
    try {
      const d = new Date(iso);
      return d.toLocaleString(undefined, {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
      });
    } catch (_) {
      return "—";
    }
  }

  function _notify(msg, type) {
    if (typeof root.showToast === "function") {
      root.showToast(msg, type || "info");
    } else if (typeof root.showActionBanner === "function") {
      root.showActionBanner(msg);
    }
  }

  async function _api(path, opts) {
    const authFetch = root.StegoAuth && root.StegoAuth.authFetch;
    if (!authFetch) {
      throw new Error("Auth module not ready.");
    }
    const res = await authFetch(path, opts || {});
    let data = {};
    try {
      data = await res.json();
    } catch (_) {
      data = {};
    }
    if (!res.ok) {
      throw new Error(data.error || `Request failed (${res.status})`);
    }
    return data;
  }

  function _isCurrentAdmin() {
    const u = root.StegoAuth && root.StegoAuth.getUser ? root.StegoAuth.getUser() : null;
    return !!(u && u.is_admin);
  }

  function renderOverview(data) {
    const stats = (data && data.stats) || {};
    const services = (data && data.services) || {};
    const counts = stats.history_counts || {};
    const mbUsed = ((stats.cloud_bytes_used || 0) / (1024 * 1024)).toFixed(1);

    const kpiEl = document.getElementById("admin-kpi-grid");
    if (kpiEl) {
      kpiEl.innerHTML = `
        <div class="admin-kpi-card">
          <div class="admin-kpi-label">Registered Users</div>
          <div class="admin-kpi-val">${_esc(stats.total_users ?? 0)}</div>
          <div class="admin-kpi-sub">${_esc(stats.admin_count ?? 0)} admins · ${_esc(stats.google_users ?? 0)} Google · ${_esc(stats.suspended_users ?? 0)} suspended</div>
        </div>
        <div class="admin-kpi-card">
          <div class="admin-kpi-label">All Operations</div>
          <div class="admin-kpi-val">${_esc(counts.all ?? 0)}</div>
          <div class="admin-kpi-sub">🔒 ${_esc(counts.embed ?? 0)} · 🔍 ${_esc(counts.extract ?? 0)} · 📊 ${_esc(counts.detect ?? 0)}</div>
        </div>
        <div class="admin-kpi-card">
          <div class="admin-kpi-label">Supabase Cloud</div>
          <div class="admin-kpi-val">${_esc(mbUsed)} <span class="admin-kpi-unit">/ ${TOTAL_QUOTA_MB} MB</span></div>
          <div class="admin-kpi-sub">${_esc(stats.cloud_file_count ?? 0)} stored files across all users</div>
        </div>
        <div class="admin-kpi-card">
          <div class="admin-kpi-label">Live Sessions &amp; OTPs</div>
          <div class="admin-kpi-val">${_esc(stats.active_sessions ?? 0)} <span class="admin-kpi-unit">tabs</span></div>
          <div class="admin-kpi-sub">${_esc(stats.pending_otps ?? 0)} pending unverified OTP sign-ups</div>
        </div>
      `;
    }

    const svcEl = document.getElementById("admin-service-chips");
    if (svcEl) {
      const chip = (label, ok) =>
        `<span class="admin-svc-chip ${ok ? "ok" : "off"}"><span class="admin-svc-dot"></span>${_esc(label)}</span>`;
      svcEl.innerHTML = [
        chip("MongoDB Atlas", !!services.mongodb),
        chip("Supabase Vault", !!services.supabase_storage),
        chip("Google OAuth", !!services.google_oauth),
        chip("SMTP OTP Mailer", !!services.smtp_otp),
      ].join("");
    }
  }

  function renderUsers(users) {
    const listEl = document.getElementById("admin-users-list");
    if (!listEl) return;

    const me = root.StegoAuth && root.StegoAuth.getUser ? root.StegoAuth.getUser() : null;
    const myId = me ? String(me.id || "") : "";

    if (!users || users.length === 0) {
      listEl.innerHTML = `
        <div class="history-empty-box">
          <div style="font-size:28px;margin-bottom:8px;">👥</div>
          <div style="font-weight:700;color:#fff;margin-bottom:4px;">No matching users found</div>
          <div style="font-size:12px;">Try clearing your search filter or switching role filter.</div>
        </div>`;
      return;
    }

    listEl.innerHTML = users
      .map((u) => {
        const uid = String(u.id || "");
        const isSelf = myId && uid === myId;
        const isRoot = !!u.is_root_admin;
        const isSuspended = !!u.suspended;
        const isAdmin = !!u.is_admin;
        const initials = (u.name || u.email || "?").trim().slice(0, 1).toUpperCase();
        const avatarHtml = u.avatar_url
          ? `<img src="${_esc(u.avatar_url)}" alt="" class="admin-user-avatar" referrerpolicy="no-referrer" />`
          : `<span class="admin-user-avatar admin-user-avatar-fallback">${_esc(initials)}</span>`;

        const badges = [];
        if (isRoot) badges.push(`<span class="admin-badge root">🛡️ Root Admin</span>`);
        else if (isAdmin) badges.push(`<span class="admin-badge admin">⭐ Admin</span>`);
        else badges.push(`<span class="admin-badge user">User</span>`);
        if (isSelf) badges.push(`<span class="admin-badge self">You</span>`);
        if (isSuspended) badges.push(`<span class="admin-badge suspended">Suspended</span>`);
        if (u.email_verified) badges.push(`<span class="admin-badge verified">✓ Verified</span>`);
        badges.push(`<span class="admin-badge provider">${_esc(u.auth_provider || "local")}</span>`);

        const disableRole = isSelf || isRoot;
        const disableSuspend = isSelf || isRoot;
        const disableDelete = isSelf || isRoot;
        const disableRevoke = isSelf;

        return `
          <div class="admin-user-card ${isSuspended ? "is-suspended" : ""}">
            <div class="admin-user-head">
              <div class="admin-user-ident">
                ${avatarHtml}
                <div class="admin-user-meta">
                  <div class="admin-user-name">${_esc(u.name || "Unnamed User")}</div>
                  <div class="admin-user-email">${_esc(u.email)}</div>
                </div>
              </div>
              <div class="admin-user-badges">${badges.join("")}</div>
            </div>

            <div class="admin-user-telemetry">
              <span><strong>${_esc(u.history_count ?? 0)}</strong> ops (${_esc(u.embed_count ?? 0)} embeds)</span>
              <span><strong>${_esc(_fmtBytes(u.cloud_bytes_used || 0))}</strong> cloud</span>
              <span><strong>${_esc(u.active_sessions ?? 0)}</strong> active tabs</span>
              <span>Joined ${_esc(_fmtDate(u.created_at))}</span>
              <span>Last login ${_esc(_fmtDate(u.last_login_at))}</span>
            </div>

            <div class="admin-user-actions">
              <button type="button" class="h-act-btn primary" onclick="StegoAdmin.inspectUserHistory('${_esc(uid)}', '${_esc(u.email || u.name || uid)}')">
                🗂️ Inspect Files
              </button>
              <button type="button" class="h-act-btn" ${disableRole ? "disabled title='Self or Root Admin role cannot be changed'" : ""} onclick="StegoAdmin.toggleRole('${_esc(uid)}', '${isAdmin ? "user" : "admin"}', '${_esc(u.email)}')">
                ${isAdmin ? "⬇️ Demote" : "⬆️ Make Admin"}
              </button>
              <button type="button" class="h-act-btn" ${disableSuspend ? "disabled title='Self or Root Admin cannot be suspended'" : ""} onclick="StegoAdmin.toggleSuspend('${_esc(uid)}', ${isSuspended ? "false" : "true"}, '${_esc(u.email)}')">
                ${isSuspended ? "✅ Activate" : "🚫 Suspend"}
              </button>
              <button type="button" class="h-act-btn" ${disableRevoke ? "disabled title='Use normal Logout to sign out your current tab'" : ""} onclick="StegoAdmin.revokeSessions('${_esc(uid)}', '${_esc(u.email)}')">
                🔌 Revoke Tabs
              </button>
              <button type="button" class="h-act-btn danger" ${disableDelete ? "disabled title='Self or Root Admin cannot be deleted'" : ""} onclick="StegoAdmin.deleteUser('${_esc(uid)}', '${_esc(u.email)}')">
                🗑 Delete
              </button>
            </div>
          </div>
        `;
      })
      .join("");
  }

  function renderHistory(items) {
    const gridEl = document.getElementById("admin-history-grid");
    if (!gridEl) return;

    const chipEl = document.getElementById("admin-active-user-chip");
    if (chipEl) {
      if (_histUserId) {
        chipEl.style.display = "inline-flex";
        chipEl.innerHTML = `Filtered user: <strong>${_esc(_histUserLabel || _histUserId)}</strong> <button type="button" onclick="StegoAdmin.clearHistoryUserFilter()" aria-label="Clear user filter">×</button>`;
      } else {
        chipEl.style.display = "none";
        chipEl.innerHTML = "";
      }
    }

    if (!items || items.length === 0) {
      gridEl.innerHTML = `
        <div class="history-empty-box" style="grid-column: 1 / -1;">
          <div style="font-size:28px;margin-bottom:8px;">🗂️</div>
          <div style="font-weight:700;color:#fff;margin-bottom:4px;">No global operations match this filter</div>
          <div style="font-size:12px;">Switch category filters or clear the user/search filter.</div>
        </div>`;
      return;
    }

    const actionBadge = (act) => {
      if (act === "embed") return `<span class="history-action-tag tag-embed">🔒 Embed</span>`;
      if (act === "extract") return `<span class="history-action-tag tag-extract">🔍 Extract</span>`;
      return `<span class="history-action-tag tag-detect">📊 Detect</span>`;
    };

    gridEl.innerHTML = items
      .map((item) => {
        const id = _esc(item.id);
        const ownerName = _esc(item.owner_name || "Unknown");
        const ownerEmail = _esc(item.owner_email || item.user_id || "—");
        const dlName = _esc(item.output_filename || item.filename || "image.png");
        const hasCloud = !!item.has_full_file;
        const d = item.details || {};

        let detailLine = "";
        if (item.action === "embed") {
          detailLine = `${_esc(d.payload_length || 0)} chars · ${_esc(d.channel_mode || "lsb")} · ${_esc(d.encrypted ? "AES" : "Plain")}`;
        } else if (item.action === "extract") {
          detailLine = d.success ? `Recovered ${_esc(d.recovered_length || 0)} chars` : "No payload / wrong key";
        } else {
          detailLine = `${_esc(d.verdict || "Analyzed")} (${_esc(d.confidence ?? d.confidence_score ?? 0)}%)`;
        }

        const thumbHtml = item.preview_data_url
          ? `<img src="${_esc(item.preview_data_url)}" alt="${dlName}" class="history-thumb-img" />`
          : `<div class="history-thumb-placeholder">🖼️</div>`;

        return `
          <div class="history-card">
            <div class="history-thumb-wrap">
              ${thumbHtml}
              ${actionBadge(item.action)}
            </div>
            <div class="admin-hist-owner">
              <span class="admin-hist-owner-name">👤 ${ownerName}</span>
              <span class="admin-hist-owner-email">${ownerEmail}</span>
            </div>
            <div class="history-card-title" title="${dlName}">${dlName}</div>
            <div class="history-card-meta">
              <span>${_esc(item.width || 0)}×${_esc(item.height || 0)}</span>
              <span>${_esc(_fmtBytes(item.file_size_bytes || 0))}</span>
              <span>${_esc(_fmtDate(item.created_at))}</span>
            </div>
            <div class="history-detail-chip">${detailLine}</div>
            ${!hasCloud && item.storage_note ? `<div class="admin-hist-note">${_esc(item.storage_note)}</div>` : ""}
            <div class="history-card-actions">
              ${
                hasCloud
                  ? `<button type="button" class="h-act-btn primary" onclick="StegoAdmin.downloadHistory('${id}')">⬇ Download</button>
                     <button type="button" class="h-act-btn" onclick="StegoAdmin.openInTool('${id}', 'extract')">🔍 Extract</button>
                     <button type="button" class="h-act-btn" onclick="StegoAdmin.openInTool('${id}', 'detect')">📊 Detect</button>`
                  : `<span style="font-size:11px;color:var(--text3);align-self:center;">Metadata only</span>`
              }
              <button type="button" class="h-act-btn danger" onclick="StegoAdmin.deleteHistory('${id}')">🗑</button>
            </div>
          </div>
        `;
      })
      .join("");
  }

  async function loadOverview() {
    if (!_isCurrentAdmin()) return;
    try {
      const data = await _api("/api/admin/overview");
      renderOverview(data);
    } catch (err) {
      _notify(`Overview error: ${err.message}`, "error");
    }
  }

  async function loadUsers() {
    if (!_isCurrentAdmin()) return;
    const listEl = document.getElementById("admin-users-list");
    if (listEl && !listEl.children.length) {
      listEl.innerHTML = `<div class="history-empty-box">Loading registered users...</div>`;
    }
    try {
      const params = new URLSearchParams({
        q: _userQuery,
        role: _userRoleFilter,
        limit: "100",
      });
      const data = await _api(`/api/admin/users?${params.toString()}`);
      renderUsers(data.users || []);
    } catch (err) {
      if (listEl) {
        listEl.innerHTML = `<div class="history-empty-box" style="color:#fca5a5;">${_esc(err.message)}</div>`;
      }
    }
  }

  async function loadHistory() {
    if (!_isCurrentAdmin()) return;
    const gridEl = document.getElementById("admin-history-grid");
    if (gridEl && !gridEl.children.length) {
      gridEl.innerHTML = `<div class="history-empty-box" style="grid-column:1 / -1;">Loading global cloud operations...</div>`;
    }
    try {
      const params = new URLSearchParams({
        action: _histAction,
        user_id: _histUserId,
        q: _histQuery,
        limit: "60",
      });
      const data = await _api(`/api/admin/history?${params.toString()}`);
      renderHistory(data.items || []);
    } catch (err) {
      if (gridEl) {
        gridEl.innerHTML = `<div class="history-empty-box" style="grid-column:1 / -1;color:#fca5a5;">${_esc(err.message)}</div>`;
      }
    }
  }

  async function refreshAll() {
    await Promise.all([loadOverview(), loadUsers(), loadHistory()]);
  }

  function switchSection(sec) {
    _section = sec === "history" ? "history" : "users";
    const uBtn = document.getElementById("admin-subtab-users");
    const hBtn = document.getElementById("admin-subtab-history");
    const uPane = document.getElementById("admin-pane-users");
    const hPane = document.getElementById("admin-pane-history");
    if (uBtn) uBtn.classList.toggle("active", _section === "users");
    if (hBtn) hBtn.classList.toggle("active", _section === "history");
    if (uPane) uPane.style.display = _section === "users" ? "block" : "none";
    if (hPane) hPane.style.display = _section === "history" ? "block" : "none";
    if (_section === "users") loadUsers();
    else loadHistory();
  }

  function onTabOpened() {
    if (!_isCurrentAdmin()) {
      _notify("Admin privileges required.", "error");
      if (typeof root.switchTab === "function") root.switchTab("embed", null);
      return;
    }
    refreshAll();
  }

  function onUserSearch(val) {
    _userQuery = String(val || "").trim();
    clearTimeout(_usersTimer);
    _usersTimer = setTimeout(loadUsers, 260);
  }

  function onUserRoleFilter(val) {
    _userRoleFilter = String(val || "all");
    loadUsers();
  }

  function inspectUserHistory(uid, label) {
    _histUserId = uid || "";
    _histUserLabel = label || uid || "";
    switchSection("history");
  }

  function clearHistoryUserFilter() {
    _histUserId = "";
    _histUserLabel = "";
    loadHistory();
  }

  function setHistoryAction(act, btn) {
    _histAction = act || "all";
    document.querySelectorAll("#admin-hist-filters .history-filter-btn").forEach((el) => {
      el.classList.remove("active");
    });
    if (btn) btn.classList.add("active");
    loadHistory();
  }

  function onHistorySearch(val) {
    _histQuery = String(val || "").trim();
    clearTimeout(_histTimer);
    _histTimer = setTimeout(loadHistory, 260);
  }

  async function toggleRole(uid, newRole, email) {
    const promoting = newRole === "admin";
    const ok = await _confirmDialog({
      title: promoting ? "⬆️ Promote to Admin" : "⬇️ Demote to Standard User",
      icon: promoting ? "⭐" : "👤",
      message: promoting
        ? "Grant full Admin Portal access to this account?"
        : "Remove Admin privileges and revert this account to Standard User?",
      detail: email || uid,
      confirmText: promoting ? "Make Admin" : "Demote User",
      danger: !promoting,
    });
    if (!ok) return;
    try {
      await _api(`/api/admin/users/${encodeURIComponent(uid)}/role`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ role: newRole }),
      });
      _notify(`Updated role for ${email || uid} to ${newRole}.`, "success");
      refreshAll();
    } catch (err) {
      _notify(err.message, "error");
    }
  }

  async function toggleSuspend(uid, suspendFlag, email) {
    const ok = await _confirmDialog({
      title: suspendFlag ? "🚫 Suspend Account" : "✅ Reactivate Account",
      icon: suspendFlag ? "🚫" : "✅",
      message: suspendFlag
        ? "Suspend this account and immediately revoke all of its active browser sessions?"
        : "Restore login and StegoScan access for this suspended account?",
      detail: email || uid,
      confirmText: suspendFlag ? "Suspend Account" : "Activate Account",
      danger: !!suspendFlag,
    });
    if (!ok) return;
    try {
      await _api(`/api/admin/users/${encodeURIComponent(uid)}/status`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ suspended: !!suspendFlag }),
      });
      _notify(`${suspendFlag ? "Suspended" : "Reactivated"} ${email || uid}.`, "success");
      refreshAll();
    } catch (err) {
      _notify(err.message, "error");
    }
  }

  async function revokeSessions(uid, email) {
    const ok = await _confirmDialog({
      title: "🔌 Revoke Active Sessions",
      icon: "🔌",
      message: "Force sign-out all open browser tabs currently logged into this account?",
      detail: email || uid,
      confirmText: "Revoke All Tabs",
      danger: true,
    });
    if (!ok) return;
    try {
      const res = await _api(`/api/admin/users/${encodeURIComponent(uid)}/revoke-sessions`, {
        method: "POST",
      });
      _notify(`Revoked ${res.revoked_count || 0} active tab session(s) for ${email || uid}.`, "success");
      refreshAll();
    } catch (err) {
      _notify(err.message, "error");
    }
  }

  async function deleteUser(uid, email) {
    const ok = await _confirmDialog({
      title: "🗑 Permanent User Deletion",
      icon: "🗑️",
      message:
        "Permanently delete this user, all of their lifetime history records, Supabase cloud files, and active sessions? This cannot be undone.",
      detail: email || uid,
      confirmText: "Delete Permanently",
      danger: true,
    });
    if (!ok) return;
    try {
      const res = await _api(`/api/admin/users/${encodeURIComponent(uid)}`, {
        method: "DELETE",
      });
      if (_histUserId === uid) {
        _histUserId = "";
        _histUserLabel = "";
      }
      _notify(
        `Deleted ${email || uid} (${res.deleted_history || 0} history rows, ${res.deleted_cloud_files || 0} cloud files).`,
        "success"
      );
      refreshAll();
    } catch (err) {
      _notify(err.message, "error");
    }
  }

  async function downloadHistory(itemId) {
    try {
      const res = await _api(`/api/admin/history/${encodeURIComponent(itemId)}/download`);
      const a = document.createElement("a");
      a.href = res.download_url;
      a.download = res.filename || "stegoscan_image.png";
      a.rel = "noopener noreferrer";
      document.body.appendChild(a);
      a.click();
      a.remove();
    } catch (err) {
      _notify(err.message, "error");
    }
  }

  async function openInTool(itemId, targetTab) {
    try {
      const res = await _api(`/api/admin/history/${encodeURIComponent(itemId)}/download`);
      const url = res.fetch_url || res.download_url;
      if (root.StegoHistory && typeof root.StegoHistory.openRemoteInTool === "function") {
        await root.StegoHistory.openRemoteInTool(url, res.filename || "image.png", targetTab);
      } else {
        throw new Error("Tool loader helper unavailable.");
      }
    } catch (err) {
      _notify(err.message, "error");
    }
  }

  async function deleteHistory(itemId) {
    const ok = await _confirmDialog({
      title: "🗑 Delete Cloud History Entry",
      icon: "🗑️",
      message: "Delete this operation record and its stored image from Supabase Cloud Storage?",
      confirmText: "Delete Entry",
      danger: true,
    });
    if (!ok) return;
    try {
      await _api(`/api/admin/history/${encodeURIComponent(itemId)}`, {
        method: "DELETE",
      });
      _notify("History item and cloud object deleted.", "success");
      await Promise.all([loadOverview(), loadHistory()]);
    } catch (err) {
      _notify(err.message, "error");
    }
  }

  async function cleanupStale() {
    const ok = await _confirmDialog({
      title: "🧹 Purge Stale Tokens",
      icon: "🧹",
      message: "Remove all unverified pending sign-up OTPs and one-time OAuth handoff records from MongoDB?",
      confirmText: "Purge Stale Records",
      danger: true,
    });
    if (!ok) return;
    try {
      const res = await _api("/api/admin/cleanup", { method: "POST" });
      _notify(
        `Cleaned ${res.purged_pending_otps || 0} pending OTP(s) and ${res.purged_handoffs || 0} handoff token(s).`,
        "success"
      );
      loadOverview();
    } catch (err) {
      _notify(err.message, "error");
    }
  }

  root.StegoAdmin = {
    onTabOpened,
    refreshAll,
    switchSection,
    onUserSearch,
    onUserRoleFilter,
    inspectUserHistory,
    clearHistoryUserFilter,
    setHistoryAction,
    onHistorySearch,
    toggleRole,
    toggleSuspend,
    revokeSessions,
    deleteUser,
    downloadHistory,
    openInTool,
    deleteHistory,
    cleanupStale,
  };
})(window);
