/* UI interactions, file pickers, comparison slider, tab reset, and modal handlers */

const ALLOWED_IMAGE_EXTS = new Set(['png', 'jpg', 'jpeg', 'webp', 'bmp']);
const LOSSLESS_EXTS = new Set(['png', 'bmp', 'webp']);
const PNG_ONLY_EXTS = LOSSLESS_EXTS;

function getDeviceUploadProfile() {
  const mem = typeof navigator.deviceMemory === "number" ? navigator.deviceMemory : 0;
  const cores = typeof navigator.hardwareConcurrency === "number" ? navigator.hardwareConcurrency : 4;
  const isMobile =
    /Mobi|Android|iPhone|iPad|iPod/i.test(navigator.userAgent || "") ||
    (window.innerWidth <= 768 && ("ontouchstart" in window || navigator.maxTouchPoints > 0));

  if (isMobile || (mem > 0 && mem <= 4) || cores <= 2) {
    return {
      fastMB: 25,
      fastMP: 16,
      tierLabel: mem > 0 ? `Mobile / ${mem} GB RAM` : "Compact Device",
    };
  }
  if (mem >= 8 && !isMobile) {
    return {
      fastMB: 100,
      fastMP: 50,
      tierLabel: `Workstation (${mem} GB+ RAM)`,
    };
  }
  return {
    fastMB: 50,
    fastMP: 32,
    tierLabel: mem > 0 ? `Desktop (${mem} GB RAM)` : "Standard Desktop",
  };
}

function updateDeviceCapPill() {
  const el = document.getElementById("device-cap-pill");
  if (!el) return;
  const p = getDeviceUploadProfile();
  el.textContent = `Fast ≤ ${p.fastMB} MB · Override Ready`;
  el.title = `Detected ${p.tierLabel} (max ${p.fastMP} MP fast path). Larger images prompt for optional override.`;
}
if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", updateDeviceCapPill);
} else {
  updateDeviceCapPill();
}

function showFormatErrorToast(msg) {
  let toast = document.getElementById('format-error-toast');
  if (!toast) {
    toast = document.createElement('div');
    toast.id = 'format-error-toast';
    document.body.appendChild(toast);
  }
  toast.textContent = msg;
  toast.classList.add('show');
  clearTimeout(toast._hideTimer);
  toast._hideTimer = setTimeout(() => toast.classList.remove('show'), 4500);
}

function validateImageFile(input, errId, allowedExts, customMsg) {
  if (errId) hideErr(errId);
  const file = input.files[0];
  if (!file) return true;

  const exts = allowedExts || ALLOWED_IMAGE_EXTS;
  const ext = file.name.split('.').pop().toLowerCase();
  if (!exts.has(ext)) {
    const friendly = ext ? ext.toUpperCase() : 'Unknown';
    const msg = customMsg
      ? customMsg.replace('{ext}', friendly)
      : `\u274c Unsupported format: ${friendly} \u2014 please select a PNG, JPG, WEBP, or BMP image.`;
    showFormatErrorToast(msg);
    input.value = '';
    return false;
  }
  return true;
}

function toggleMobileDropdown() {
  const dd = document.getElementById("mobile-tool-dropdown");
  if (dd) dd.classList.toggle("open");
}

function selectMobileTool(name, icon, label) {
  const iconEl = document.getElementById("mobile-dropdown-selected-icon");
  const textEl = document.getElementById("mobile-dropdown-selected-text");
  if (iconEl) iconEl.textContent = icon;
  if (textEl) textEl.textContent = label;

  document.querySelectorAll(".custom-dropdown-option").forEach((opt) => opt.classList.remove("active"));
  const activeOpt = document.getElementById("opt-" + name);
  if (activeOpt) activeOpt.classList.add("active");

  const dd = document.getElementById("mobile-tool-dropdown");
  if (dd) dd.classList.remove("open");

  switchTab(name, null);
}

document.addEventListener("click", (e) => {
  const dd = document.getElementById("mobile-tool-dropdown");
  if (dd && !dd.contains(e.target)) {
    dd.classList.remove("open");
  }
});

function _revokeAndClearImg(imgId) {
  const img = document.getElementById(imgId);
  if (!img) return;
  if (img.src && img.src.startsWith("blob:")) {
    try { URL.revokeObjectURL(img.src); } catch (_) {}
  }
  img.src = "";
}

function clearAllTabsState() {
  // Cancel any active extract typing animation
  if (typeof cancelExtractTyping === "function") {
    cancelExtractTyping();
  }

  // 1. Clear Embed Tab
  clearSelectedImage("embed-file", "embed-prev", "embed-prev-wrap");
  const capInfo = document.getElementById("capacity-info");
  if (capInfo) {
    capInfo.style.display = "none";
    capInfo.innerHTML = "";
  }
  resetEmbedForm();
  _revokeAndClearImg("embed-orig");
  _revokeAndClearImg("embed-stego");
  _revokeAndClearImg("stego-slider-orig");
  _revokeAndClearImg("stego-slider-stego");
  if (typeof stegoB64 !== "undefined") stegoB64 = null;
  if (typeof stegoBlobUrl !== "undefined" && stegoBlobUrl) {
    if (stegoBlobUrl.startsWith("blob:")) {
      try { URL.revokeObjectURL(stegoBlobUrl); } catch (_) {}
    }
    stegoBlobUrl = null;
  }
  const dlBtn = document.getElementById("dl-btn");
  if (dlBtn) dlBtn.onclick = null;

  // 2. Clear Extract Tab
  clearSelectedImage("extract-file", "extract-prev", "extract-prev-wrap");
  const extPass = document.getElementById("extract-password");
  if (extPass) extPass.value = "";
  const extMsg = document.getElementById("extract-msg");
  if (extMsg) extMsg.textContent = "";
  const copyExtBtn = document.getElementById("copy-extract-btn");
  if (copyExtBtn) copyExtBtn.style.display = "none";
  const extDlBtn = document.getElementById("extract-download");
  if (extDlBtn) {
    extDlBtn.style.display = "none";
    extDlBtn.onclick = null;
  }

  // 3. Clear Detect Tab
  clearSelectedImage("detect-file", "detect-prev", "detect-prev-wrap");
  const detectWarn = document.getElementById("detect-warning");
  if (detectWarn) {
    detectWarn.style.display = "none";
    detectWarn.textContent = "";
  }
  if (typeof currentBitplanes !== "undefined") currentBitplanes = null;
  _revokeAndClearImg("lsb-img");
  const ring = document.getElementById("score-ring");
  if (ring) ring.style.strokeDashoffset = 175.9;
  const scoreNum = document.getElementById("score-num");
  if (scoreNum) scoreNum.textContent = "0";
  const reasonsList = document.getElementById("reasons-list");
  if (reasonsList) reasonsList.innerHTML = "";
  const summaryBox = document.getElementById("executive-summary-text");
  if (summaryBox) summaryBox.textContent = "—";

  resetResults();
}

function switchTab(name, btn) {
  const targetPanel = document.getElementById("panel-" + name);
  const isAlreadyActive = targetPanel && targetPanel.classList.contains("active");

  if (!isAlreadyActive) {
    clearAllTabsState();
  }

  document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
  document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));

  if (btn && btn.classList.contains("tab-btn")) {
    btn.classList.add("active");
  } else {
    const targetBtn = document.querySelector(`.tab-btn[onclick*="'${name}'"]`);
    if (targetBtn) targetBtn.classList.add("active");
  }

  if (targetPanel) targetPanel.classList.add("active");

  const labels = {
    embed: { icon: "🔒", label: "Embed Secret Message" },
    extract: { icon: "🔍", label: "Extract Secret Payload" },
    detect: { icon: "📊", label: "Detect Steganography" },
    history: { icon: "🕒", label: "Lifetime History" },
    admin: { icon: "🛡️", label: "Admin Portal" }
  };
  if (labels[name]) {
    const iconEl = document.getElementById("mobile-dropdown-selected-icon");
    const textEl = document.getElementById("mobile-dropdown-selected-text");
    if (iconEl) iconEl.textContent = labels[name].icon;
    if (textEl) textEl.textContent = labels[name].label;

    document.querySelectorAll(".custom-dropdown-option").forEach((opt) => opt.classList.remove("active"));
    const activeOpt = document.getElementById("opt-" + name);
    if (activeOpt) activeOpt.classList.add("active");
  }

  if (name === "history" && window.StegoHistory && typeof window.StegoHistory.onTabOpened === "function") {
    window.StegoHistory.onTabOpened();
  }
  if (name === "admin" && window.StegoAdmin && typeof window.StegoAdmin.onTabOpened === "function") {
    window.StegoAdmin.onTabOpened();
  }
}

function previewImage(input, id, overrideNote = null) {
  const file = input.files[0];
  if (!file) return;

  if (!file.type.startsWith("image/")) {
    showToast("Please select a valid image file");
    input.value = "";
    return;
  }

  const sizeMb = (file.size / (1024 * 1024)).toFixed(2);
  showToast(
    overrideNote
      ? `⚡ Override active: ${file.name} (${sizeMb} MB)`
      : `✓ ${file.name} selected (${sizeMb} MB)`
  );

  const el = document.getElementById(id);
  const wrap = document.getElementById(id + "-wrap");
  if (el.src && el.src.startsWith("blob:")) {
    try { URL.revokeObjectURL(el.src); } catch (_) {}
  }
  el.src = URL.createObjectURL(file);
  el.style.display = "block";
  if (wrap) wrap.style.display = "inline-block";
}

function showThresholdOverrideModal({ file, fileMb, width, height, mp, rawRamMb, profile }) {
  return new Promise((resolve) => {
    const modal = document.getElementById("threshold-modal");
    const details = document.getElementById("threshold-modal-details");
    const proceedBtn = document.getElementById("threshold-proceed-btn");
    const cancelBtn = document.getElementById("threshold-cancel-btn");
    const closeBtn = document.getElementById("threshold-close-btn");
    if (!modal || !details || !proceedBtn || !cancelBtn) {
      resolve(true);
      return;
    }

    details.innerHTML =
      `<strong>File:</strong> ${file.name} (${fileMb.toFixed(1)} MB)<br>` +
      `<strong>Resolution:</strong> ${width.toLocaleString()}×${height.toLocaleString()} px (${mp.toFixed(1)} MP · ~${rawRamMb.toFixed(0)} MB raw RGBA in RAM)<br>` +
      `<strong>Device Fast Threshold:</strong> ≤ ${profile.fastMB} MB &amp; ≤ ${profile.fastMP} MP (<em>${profile.tierLabel}</em>)<br><br>` +
      `Everything runs locally inside your browser (never uploaded to Vercel), so you can proceed anyway — though large pixel arrays may take longer on device memory.`;

    let settled = false;
    const cleanup = (accepted) => {
      if (settled) return;
      settled = true;
      proceedBtn.onclick = null;
      cancelBtn.onclick = null;
      if (closeBtn) closeBtn.onclick = null;
      modal.onclick = null;
      document.removeEventListener("keydown", onEsc);
      closeModal("threshold-modal");
      resolve(accepted);
    };
    const onEsc = (ev) => {
      if (ev.key === "Escape") cleanup(false);
    };

    proceedBtn.onclick = () => cleanup(true);
    cancelBtn.onclick = () => cleanup(false);
    if (closeBtn) closeBtn.onclick = () => cleanup(false);
    modal.onclick = (ev) => {
      if (ev.target === modal) cleanup(false);
    };
    document.addEventListener("keydown", onEsc);
    openModal("threshold-modal");
  });
}

async function handleImageSelection(input, { errId, previewId, allowedExts, customMsg, showCapacity }) {
  if (!validateImageFile(input, errId, allowedExts, customMsg)) return;
  const file = input.files && input.files[0];
  if (!file) return;

  const profile = getDeviceUploadProfile();
  const fileMb = file.size / (1024 * 1024);

  // Measure decoded dimensions before running worker so high-MP compressed PNGs are also guarded
  const dims = await new Promise((resolve) => {
    const tmpImg = new Image();
    const url = URL.createObjectURL(file);
    tmpImg.onload = () => {
      const w = tmpImg.naturalWidth || tmpImg.width || 0;
      const h = tmpImg.naturalHeight || tmpImg.height || 0;
      URL.revokeObjectURL(url);
      resolve({ w, h });
    };
    tmpImg.onerror = () => {
      URL.revokeObjectURL(url);
      resolve({ w: 0, h: 0 });
    };
    tmpImg.src = url;
  });

  const mp = (dims.w * dims.h) / 1e6;
  const rawRamMb = (dims.w * dims.h * 4) / (1024 * 1024);
  const exceeds = fileMb > profile.fastMB || (mp > 0 && mp > profile.fastMP);

  let usedOverride = false;
  if (exceeds) {
    const approved = await showThresholdOverrideModal({
      file,
      fileMb,
      width: dims.w,
      height: dims.h,
      mp,
      rawRamMb,
      profile,
    });
    if (!approved) {
      input.value = "";
      return;
    }
    usedOverride = true;
  }

  resetResults();
  previewImage(input, previewId, usedOverride ? { fileMb, mp } : null);
  if (showCapacity && dims.w > 0 && dims.h > 0) {
    showImageCapacityDimensions(dims.w, dims.h, usedOverride, fileMb, mp, profile);
  } else if (showCapacity) {
    showImageCapacity(input);
  }
}

function copyExtractedText() {
  const text = document.getElementById("extract-msg").textContent;
  navigator.clipboard.writeText(text);
  showToast("Copied to clipboard");
}

function clearSelectedImage(inputId, imgId, wrapId) {
  const input = document.getElementById(inputId);
  const img = document.getElementById(imgId);
  const wrap = document.getElementById(wrapId);

  if (input) input.value = "";
  if (img) {
    if (img.src && img.src.startsWith("blob:")) {
      try { URL.revokeObjectURL(img.src); } catch (_) {}
    }
    img.src = "";
    img.style.display = "none";
  }
  if (wrap) wrap.style.display = "none";
}

function resetResults() {
  document.querySelectorAll(".result-box").forEach((box) => box.classList.remove("visible"));
  document.querySelectorAll(".err").forEach((err) => {
    err.style.display = "none";
    err.textContent = "";
  });

  const success = document.getElementById("embed-success");
  if (success) {
    success.style.display = "none";
    success.textContent = "";
  }

  const btnMeta = document.getElementById("tab-btn-metadata");
  if (btnMeta) btnMeta.style.display = "none";
  if (typeof toggleDetectView === "function") {
    toggleDetectView("overview");
  }
}

function resetEmbedForm() {
  resetResults();
  const msg = document.getElementById("embed-msg");
  const pw = document.getElementById("embed-password");
  const warn = document.getElementById("embed-pass-warn");
  const sf = document.getElementById("secret-file");
  const si = document.getElementById("secret-image");

  if (msg) msg.value = "";
  if (pw) pw.value = "";
  if (warn) warn.style.display = "none";
  if (sf) sf.value = "";
  if (si) si.value = "";

  const sfPicker = document.getElementById("secret-file-picker");
  const sfName = document.getElementById("secret-file-name");
  if (sfPicker) sfPicker.classList.remove("active");
  if (sfName) sfName.textContent = "Choose any file to hide inside the image";

  const siPicker = document.getElementById("secret-image-picker");
  const siName = document.getElementById("secret-image-name");
  if (siPicker) siPicker.classList.remove("active");
  if (siName) siName.textContent = "Choose an image file to hide inside the cover image";

  const hfi = document.getElementById("hidden-file-info");
  const hii = document.getElementById("hidden-image-info");
  const hiw = document.getElementById("hidden-image-wrap");
  if (hfi) { hfi.style.display = "none"; hfi.innerHTML = ""; }
  if (hii) { hii.style.display = "none"; hii.innerHTML = ""; }
  if (hiw) hiw.style.display = "none";
  _revokeAndClearImg("hidden-image-preview");

  if (typeof selectHideType === "function") {
    selectHideType("text", "Text message");
  }
  selectedPayloadMB = 0;
}

function toggleHideType() {
  const type = document.getElementById("hide-type").value;
  document.getElementById("hide-text-block").style.display = type === "text" ? "block" : "none";
  document.getElementById("hide-file-block").style.display = type === "file" ? "block" : "none";
  document.getElementById("hide-image-block").style.display = type === "image" ? "block" : "none";
}

function toggleCustomSelect() {
  document.getElementById("hide-type-select").classList.toggle("open");
}

function selectHideType(value, label) {
  document.getElementById("hide-type").value = value;
  document.getElementById("hide-type-selected").textContent = label;

  document.querySelectorAll("#hide-type-menu .custom-select-option").forEach((option) => {
    option.classList.remove("active");
    if (option.dataset.value === value) option.classList.add("active");
  });

  document.getElementById("hide-type-select").classList.remove("open");
  toggleHideType();
}

function showHiddenFile(input) {
  const file = input.files[0];
  const box = document.getElementById("hidden-file-info");
  if (!file) {
    box.style.display = "none";
    return;
  }
  const mb = file.size / (1024 * 1024);
  selectedPayloadMB = mb;
  box.style.display = "block";
  box.innerHTML = `📄 ${file.name}<br>Raw Size: ${mb >= 0.1 ? mb.toFixed(2) + " MB" : (file.size / 1024).toFixed(1) + " KB"} (compressed automatically with zlib)`;
}

function showHiddenImage(input) {
  const file = input.files[0];
  if (!file) return;
  const mb = file.size / (1024 * 1024);
  selectedPayloadMB = mb;
  document.getElementById("hidden-image-info").style.display = "block";
  document.getElementById("hidden-image-info").innerHTML = `🖼️ ${file.name}<br>Raw Size: ${mb >= 0.1 ? mb.toFixed(2) + " MB" : (file.size / 1024).toFixed(1) + " KB"}`;

  const preview = document.getElementById("hidden-image-preview");
  if (preview.src && preview.src.startsWith("blob:")) {
    try { URL.revokeObjectURL(preview.src); } catch (_) {}
  }
  preview.src = URL.createObjectURL(file);
  document.getElementById("hidden-image-wrap").style.display = "block";
}

function updatePickedFile(input, pickerId, textId, defaultText) {
  const picker = document.getElementById(pickerId);
  const text = document.getElementById(textId);
  if (input.files && input.files[0]) {
    picker.classList.add("active");
    text.textContent = input.files[0].name;
  } else {
    picker.classList.remove("active");
    text.textContent = defaultText;
  }
}

function showErr(id, msg) {
  const el = document.getElementById(id);
  el.textContent = "⚠ " + msg;
  el.style.display = "block";
}

function hideErr(id) {
  document.getElementById(id).style.display = "none";
}

function animateCount(el, target, decimals = 0, duration = 800) {
  let start = null;
  const step = (ts) => {
    if (!start) start = ts;
    const p = Math.min((ts - start) / duration, 1);
    const ease = 1 - Math.pow(1 - p, 3);
    const val = ease * target;
    el.textContent = decimals ? val.toFixed(decimals) : Math.round(val).toLocaleString();
    if (p < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

document.querySelectorAll(".dropzone").forEach((dz) => {
  dz.addEventListener("dragover", (e) => {
    e.preventDefault();
    dz.classList.add("over");
  });
  dz.addEventListener("dragleave", () => dz.classList.remove("over"));
  dz.addEventListener("drop", (e) => {
    e.preventDefault();
    dz.classList.remove("over");
  });
});

(() => {
  const warn = document.getElementById("embed-pass-warn");
  const inp = document.getElementById("embed-password");
  if (!warn || !inp) return;
  inp.addEventListener("input", (e) => {
    warn.style.display = e.target.value ? "block" : "none";
  });
})();

function setupComparisonSlider() {
  const container = document.getElementById("stego-slider-container");
  const overlay = document.getElementById("stego-slider-overlay");
  const handle = document.getElementById("stego-slider-handle");

  if (!container || !overlay || !handle) return;

  let isDragging = false;
  const moveSlider = (clientX) => {
    const rect = container.getBoundingClientRect();
    let x = clientX - rect.left;
    x = Math.max(0, Math.min(x, rect.width));
    const pct = (x / rect.width) * 100;
    overlay.style.width = pct + "%";
    handle.style.left = pct + "%";
  };

  handle.addEventListener("mousedown", () => (isDragging = true));
  window.addEventListener("mouseup", () => (isDragging = false));
  window.addEventListener("mousemove", (e) => {
    if (isDragging) moveSlider(e.clientX);
  });

  handle.addEventListener("touchstart", () => (isDragging = true));
  window.addEventListener("touchend", () => (isDragging = false));
  window.addEventListener("touchmove", (e) => {
    if (isDragging && e.touches[0]) moveSlider(e.touches[0].clientX);
  });
}

function updateClock() {
  const clock = document.getElementById("live-clock");
  if (!clock) return;
  const now = new Date();
  clock.textContent = now.toLocaleTimeString("en-IN", { hour12: false });
}

setInterval(updateClock, 1000);
updateClock();
document.addEventListener("DOMContentLoaded", setupComparisonSlider);

function openModal(modalId) {
  const modal = document.getElementById(modalId);
  if (modal) {
    modal.classList.add("active");
    document.body.style.overflow = "hidden";
  }
}

function closeModal(modalId) {
  const modal = document.getElementById(modalId);
  if (modal) {
    modal.classList.remove("active");
    document.body.style.overflow = "";
  }
}

function closeModalOnOverlay(e, modalId) {
  if (e.target.classList.contains("modal-overlay")) {
    closeModal(modalId);
  }
}

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    document.querySelectorAll(".modal-overlay.active").forEach((m) => {
      m.classList.remove("active");
    });
    document.body.style.overflow = "";
  }
});

function clearHiddenImage() {
  const si = document.getElementById("secret-image");
  const picker = document.getElementById("secret-image-picker");
  const nameEl = document.getElementById("secret-image-name");
  const wrap = document.getElementById("hidden-image-wrap");
  const info = document.getElementById("hidden-image-info");
  if (si) si.value = "";
  if (picker) picker.classList.remove("active");
  if (nameEl) nameEl.textContent = "Choose an image file to hide inside the cover image";
  if (wrap) wrap.style.display = "none";
  if (info) { info.style.display = "none"; info.innerHTML = ""; }
  _revokeAndClearImg("hidden-image-preview");
  selectedPayloadMB = 0;
}

function showImageCapacityDimensions(width, height, isOverride = false, fileMb = 0, mp = 0, profile = null) {
  const cap1BitMB = ((width * height * 3) / 8) / (1024 * 1024);
  const cap4BitMB = cap1BitMB * 4;
  const box = document.getElementById("capacity-info");
  if (!box) return;
  box.style.display = "block";
  const overrideTag = isOverride && profile
    ? ` <span style="color:#f59e0b;font-weight:700;">[⚡ Override: ${fileMb.toFixed(1)} MB / ${mp.toFixed(1)} MP &gt; ${profile.fastMB} MB limit]</span>`
    : "";
  box.innerHTML = `ⓘ <strong>Image Specs:</strong> ${width}×${height} px | 1-bit Invisible: ~${cap1BitMB.toFixed(2)} MB · Max (4-bit): ~${cap4BitMB.toFixed(2)} MB${overrideTag}`;
}

function showImageCapacity(input) {
  const file = input.files[0];
  if (!file) return;

  const img = new Image();
  const objUrl = URL.createObjectURL(file);
  img.onload = function () {
    showImageCapacityDimensions(img.width, img.height);
    URL.revokeObjectURL(objUrl);
  };
  img.src = objUrl;
}

function showToast(message) {
  const toast = document.getElementById("toast");
  toast.textContent = message;
  toast.classList.add("show");
  setTimeout(() => {
    toast.classList.remove("show");
  }, 2000);
}

/**
 * Top notification banner with 3.5s auto-dismiss, close button, and 4-direction drag/swipe.
 * variant: "success" | "warn" | "danger"
 */
function showActionBanner(title, message, variant = "success", durationMs = 3500) {
  let wrap = document.getElementById("action-banner-wrap");
  if (!wrap) {
    wrap = document.createElement("div");
    wrap.id = "action-banner-wrap";
    document.body.appendChild(wrap);
  }
  wrap.innerHTML = "";

  const icons = { success: "✅", warn: "⚠️", danger: "🚨" };
  const banner = document.createElement("div");
  banner.className = `action-banner ${variant}`;

  const iconEl = document.createElement("div");
  iconEl.className = "action-banner-icon";
  iconEl.textContent = icons[variant] || "ℹ️";

  const bodyEl = document.createElement("div");
  bodyEl.className = "action-banner-body";

  const titleEl = document.createElement("div");
  titleEl.className = "action-banner-title";
  titleEl.textContent = title;

  const msgEl = document.createElement("div");
  msgEl.className = "action-banner-msg";
  msgEl.textContent = message;

  const hintEl = document.createElement("div");
  hintEl.className = "action-banner-hint";
  hintEl.textContent = "Drag any direction or click ✕ to dismiss";

  bodyEl.append(titleEl, msgEl, hintEl);

  const closeBtn = document.createElement("button");
  closeBtn.type = "button";
  closeBtn.className = "notify-close-btn";
  closeBtn.setAttribute("aria-label", "Close notification");
  closeBtn.textContent = "✕";

  const progWrap = document.createElement("div");
  progWrap.className = "action-banner-progress";
  const progBar = document.createElement("div");
  progBar.className = "action-banner-bar";
  progWrap.appendChild(progBar);

  banner.append(iconEl, bodyEl, closeBtn, progWrap);
  wrap.appendChild(banner);

  let dismissed = false;
  let remaining = durationMs;
  let timerStart = 0;
  let autoTimer = null;
  let isDragging = false;
  let startX = 0;
  let startY = 0;
  let curX = 0;
  let curY = 0;

  function dismissBanner(tx = 0, ty = -28) {
    if (dismissed) return;
    dismissed = true;
    clearTimeout(autoTimer);
    banner.classList.remove("dragging");
    banner.style.transition = "transform 0.24s cubic-bezier(0.22, 1, 0.36, 1), opacity 0.22s ease";
    banner.style.transform = `translate3d(${tx}px, ${ty}px, 0) scale(0.95)`;
    banner.style.opacity = "0";
    setTimeout(() => {
      if (banner.parentNode) banner.remove();
    }, 240);
  }

  function startTimer() {
    if (dismissed) return;
    clearTimeout(autoTimer);
    timerStart = performance.now();
    progBar.style.transition = `transform ${remaining}ms linear`;
    progBar.style.transform = "scaleX(0)";
    autoTimer = setTimeout(() => dismissBanner(0, -28), remaining);
  }

  function pauseTimer() {
    if (dismissed) return;
    clearTimeout(autoTimer);
    const elapsed = performance.now() - timerStart;
    remaining = Math.max(200, remaining - elapsed);
    const frac = Math.max(0, Math.min(1, remaining / durationMs));
    progBar.style.transition = "none";
    progBar.style.transform = `scaleX(${frac})`;
  }

  closeBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    dismissBanner(0, -28);
  });

  banner.addEventListener("pointerenter", () => {
    if (!isDragging) pauseTimer();
  });
  banner.addEventListener("pointerleave", () => {
    if (!isDragging) startTimer();
  });

  banner.addEventListener("pointerdown", (e) => {
    if (e.target.closest(".notify-close-btn")) return;
    isDragging = true;
    startX = e.clientX;
    startY = e.clientY;
    curX = 0;
    curY = 0;
    pauseTimer();
    banner.classList.add("dragging");
    try { banner.setPointerCapture(e.pointerId); } catch (_) {}
  });

  banner.addEventListener("pointermove", (e) => {
    if (!isDragging || dismissed) return;
    curX = e.clientX - startX;
    curY = e.clientY - startY;
    const dist = Math.hypot(curX, curY);
    banner.style.transform = `translate3d(${curX}px, ${curY}px, 0)`;
    banner.style.opacity = String(Math.max(0.25, 1 - dist / 200));
  });

  function endDrag(e) {
    if (!isDragging || dismissed) return;
    isDragging = false;
    banner.classList.remove("dragging");
    try { banner.releasePointerCapture(e.pointerId); } catch (_) {}

    // Swipe threshold: horizontal (>= 70px) or vertical (>= 42px)
    if (Math.abs(curX) >= 70 || Math.abs(curY) >= 42) {
      const throwX = Math.abs(curX) >= 20 ? Math.sign(curX) * Math.max(220, Math.abs(curX) * 2.5) : curX * 2;
      const throwY = Math.abs(curY) >= 20 ? Math.sign(curY) * Math.max(150, Math.abs(curY) * 2.5) : curY * 2;
      dismissBanner(throwX, throwY);
    } else {
      banner.style.transition = "transform 0.25s cubic-bezier(0.34, 1.56, 0.64, 1), opacity 0.2s ease";
      banner.style.transform = "translate3d(0, 0, 0)";
      banner.style.opacity = "1";
      startTimer();
    }
  }

  banner.addEventListener("pointerup", endDrag);
  banner.addEventListener("pointercancel", endDrag);

  requestAnimationFrame(() => {
    banner.classList.add("show");
    progBar.style.transform = "scaleX(1)";
    requestAnimationFrame(() => startTimer());
  });
}

// ─── Drag & Drop Engine ──────────────────────────────────────────────────────
const DROPZONE_CONFIGS = [
  {
    zoneId:   "embed-drop",
    inputId:  "embed-file",
    errId:    "embed-err",
    allowedExts: ALLOWED_IMAGE_EXTS,
    customMsg: null,
    onDrop: (input) => handleImageSelection(input, {
      errId: "embed-err",
      previewId: "embed-prev",
      allowedExts: ALLOWED_IMAGE_EXTS,
      customMsg: null,
      showCapacity: true
    })
  },
  {
    zoneId:   "extract-drop",
    inputId:  "extract-file",
    errId:    "extract-err",
    allowedExts: PNG_ONLY_EXTS,
    customMsg: "❌ Extract requires a lossless image (PNG/BMP/WEBP) — {ext} files use lossy compression that destroys hidden data.",
    onDrop: (input) => handleImageSelection(input, {
      errId: "extract-err",
      previewId: "extract-prev",
      allowedExts: PNG_ONLY_EXTS,
      customMsg: "❌ Extract requires a lossless image (PNG/BMP/WEBP) — {ext} files use lossy compression that destroys hidden data.",
      showCapacity: false
    })
  },
  {
    zoneId:   "detect-drop",
    inputId:  "detect-file",
    errId:    "detect-err",
    allowedExts: ALLOWED_IMAGE_EXTS,
    customMsg: null,
    onDrop: (input) => handleImageSelection(input, {
      errId: "detect-err",
      previewId: "detect-prev",
      allowedExts: ALLOWED_IMAGE_EXTS,
      customMsg: null,
      showCapacity: false
    })
  }
];

function initDropzones() {
  DROPZONE_CONFIGS.forEach(({ zoneId, inputId, onDrop }) => {
    const zone  = document.getElementById(zoneId);
    const input = document.getElementById(inputId);
    if (!zone || !input) return;

    zone.addEventListener("dragover", (e) => {
      e.preventDefault();
      e.stopPropagation();
      zone.classList.add("over");
    });

    zone.addEventListener("dragenter", (e) => {
      e.preventDefault();
      e.stopPropagation();
      zone.classList.add("over");
    });

    zone.addEventListener("dragleave", (e) => {
      if (!zone.contains(e.relatedTarget)) {
        zone.classList.remove("over");
      }
    });

    zone.addEventListener("drop", (e) => {
      e.preventDefault();
      e.stopPropagation();
      zone.classList.remove("over");

      const files = e.dataTransfer.files;
      if (!files || files.length === 0) return;

      const dt = new DataTransfer();
      dt.items.add(files[0]);
      input.files = dt.files;

      onDrop(input);
    });
  });
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", initDropzones);
} else {
  initDropzones();
}
