/* Steganalysis forensic detection & UI report rendering */

let currentBitplanes = null;

function toggleDetectView(mode) {
  const btnOverview = document.getElementById("tab-btn-overview");
  const btnAdvanced = document.getElementById("tab-btn-advanced");
  const btnMetadata = document.getElementById("tab-btn-metadata");

  const viewOverview = document.getElementById("view-detect-overview");
  const viewAdvanced = document.getElementById("view-detect-advanced");
  const viewMetadata = document.getElementById("view-detect-metadata");

  const tabs = [
    { mode: "overview", btn: btnOverview, view: viewOverview },
    { mode: "advanced", btn: btnAdvanced, view: viewAdvanced },
    { mode: "metadata", btn: btnMetadata, view: viewMetadata }
  ];

  tabs.forEach((t) => {
    if (!t.btn || !t.view) return;
    if (t.mode === mode) {
      t.btn.style.borderColor = "var(--accent)";
      t.btn.style.background = "var(--bg2)";
      t.btn.style.color = "#fff";
      t.btn.classList.add("active");
      t.view.style.display = "block";
    } else {
      t.btn.style.borderColor = "var(--border)";
      t.btn.style.background = "var(--bg1)";
      t.btn.style.color = "var(--text2)";
      t.btn.classList.remove("active");
      t.view.style.display = "none";
    }
  });
}

function switchBitplane(channel, btn) {
  if (!currentBitplanes) return;
  document.querySelectorAll(".bitplane-tab-btn").forEach((b) => b.classList.remove("active"));
  if (btn) btn.classList.add("active");

  const lsbImg = document.getElementById("lsb-img");
  if (channel in currentBitplanes) {
    lsbImg.src = "data:image/png;base64," + currentBitplanes[channel];
  }
}

async function runDetect() {
  const file = document.getElementById("detect-file").files[0];
  hideErr("detect-err");
  document.getElementById("detect-result").classList.remove("visible");

  if (!file) return showErr("detect-err", "Please select an image to analyse.");

  const btn = document.getElementById("detect-btn");
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = '<div class="spinner"></div><span>Analyzing in browser...</span>';
  }

  try {
    const data = await window.StegoWorkerBridge.runClientDetect({ imageFile: file });
    if (data.error) {
      showErr("detect-err", data.error);
      if (typeof showActionBanner === "function") {
        showActionBanner("Analysis Failed", data.error, "danger", 3800);
      }
      return;
    }

    const warningBox = document.getElementById("detect-warning");
    if (data.warning) {
      warningBox.style.display = "block";
      warningBox.textContent = "⚠ " + data.warning;
    } else {
      warningBox.style.display = "none";
    }

    document.getElementById("detect-result").classList.add("visible");
    
    // Always default to Overview mode on new scan
    toggleDetectView("overview");

    // Verdict summary banner
    const banner = document.getElementById("verdict-banner");
    const icon = document.getElementById("verdict-icon");
    const title = document.getElementById("verdict-title");
    const sub = document.getElementById("verdict-sub");
    const sigType = data.sig_type || "StegoScan Payload";

    if (data.score >= 60) {
      banner.style.background = "rgba(239,68,68,0.08)";
      banner.style.borderColor = "rgba(239,68,68,0.3)";
      banner.style.color = "var(--red)";
      icon.textContent = "🚨";
      title.textContent = "Strong Indicators of Hidden Data";
      sub.textContent = data.signature_detected
        ? `Verified ${sigType} header identified in image LSB plane.`
        : "Multiple forensic signals (RS, Sample Pairs Analysis, Weighted Stego, Structural & PoV) confirm hidden steganographic payload.";
    } else if (data.score >= 35) {
      banner.style.background = "rgba(245,158,11,0.08)";
      banner.style.borderColor = "rgba(245,158,11,0.3)";
      banner.style.color = "var(--amber)";
      icon.textContent = "⚠️";
      title.textContent = "Possible Hidden Data";
      sub.textContent = "Some statistical anomalies detected. The image exhibits mild LSB distribution shifts.";
    } else {
      banner.style.background = "rgba(0,229,160,0.08)";
      banner.style.borderColor = "rgba(0,229,160,0.3)";
      banner.style.color = "var(--green)";
      icon.textContent = "✅";
      title.textContent = "Image Appears Clean";
      sub.textContent = "No significant LSB statistical anomalies or RS steganography signals detected.";
    }

    // Risk score gauge & SVG ring
    const ring = document.getElementById("score-ring");
    const scoreNum = document.getElementById("score-num");
    const scoreLabel = document.getElementById("score-label");
    const circumference = 175.9;
    const score = data.score || 0;
    const strokeColor = score >= 60 ? "var(--red)" : score >= 35 ? "var(--amber)" : "var(--green)";
    ring.style.stroke = strokeColor;
    scoreLabel.style.color = strokeColor;
    scoreLabel.textContent = score >= 60 ? "High Risk" : score >= 35 ? "Medium Risk" : "Low Risk";
    setTimeout(() => {
      ring.style.strokeDashoffset = circumference - (score / 100) * circumference;
      animateCount(scoreNum, score, 0, 1200);
    }, 200);

    // Forensic findings list
    const reasonsList = document.getElementById("reasons-list");
    reasonsList.innerHTML = "";
    if (data.reasons && data.reasons.length > 0) {
      data.reasons.forEach((r, i) => {
        const d = document.createElement("div");
        d.style.cssText = "display:flex;align-items:flex-start;gap:7px;opacity:0;animation:fade-up 0.4s ease both;";
        d.style.animationDelay = i * 0.1 + "s";
        d.innerHTML = `<span style="color:var(--amber);flex-shrink:0;margin-top:1px;">›</span><span>${r}</span>`;
        reasonsList.appendChild(d);
      });
    } else {
      reasonsList.innerHTML = '<span style="color:var(--text3);">No statistical anomalies detected</span>';
    }

    // Executive Plain-English Summary Text
    const summaryBox = document.getElementById("executive-summary-text");
    const sizeNote = (data.payload_meta && data.payload_meta.exact_size_bytes)
      ? `${data.payload_meta.exact_size_bytes.toLocaleString()} bytes`
      : `~${data.rs_estimated_kb} KB`;
    if (summaryBox) {
      if (score >= 60) {
        summaryBox.innerHTML = `
          <strong>Verdict:</strong> 🔴 <span style="color: var(--red); font-weight:700;">Secret Hidden Payload Detected (${sizeNote})</span><br>
          <strong>Explanation:</strong> StegoScan identified artificial pixel alterations consistent with hidden data embedding. Natural camera photos, AI art, and clean graphics do not exhibit this structural or statistical shift.
        `;
      } else if (score >= 35) {
        summaryBox.innerHTML = `
          <strong>Verdict:</strong> 🟡 <span style="color: var(--amber); font-weight:700;">Suspicious Pixel Anomalies (${sizeNote})</span><br>
          <strong>Explanation:</strong> Mild LSB distribution shifts corroborated across multiple detectors. Could indicate low-density scattered steganography.
        `;
      } else {
        summaryBox.innerHTML = `
          <strong>Verdict:</strong> 🟢 <span style="color: var(--green); font-weight:700;">Clean & Natural Image</span><br>
          <strong>Explanation:</strong> Pixel distributions align with natural camera, AI-generated, or unmodified digital imagery. No steganographic payloads or LSB anomalies were found.
        `;
      }
    }

    // Spatial region LSB variance
    setTimeout(() => {
      document.getElementById("region-start").textContent = data.region_start.toFixed(4);
      document.getElementById("region-end").textContent = data.region_end.toFixed(4);
      document.getElementById("region-diff").textContent = data.region_difference.toFixed(4);
      document.getElementById("region-diff-pct").textContent = data.region_difference.toFixed(4);

      const regionBadge = document.getElementById("region-badge");
      const regionGauge = document.getElementById("region-gauge");
      const diff = data.region_difference;

      if (data.signature_detected) {
        regionBadge.textContent = "⚠ Signature Verified";
        regionBadge.style.cssText =
          "background:rgba(239,68,68,0.15);color:var(--red);font-size:10px;font-weight:700;padding:4px 12px;border-radius:12px;font-family:var(--mono);";
        regionGauge.style.background = "var(--red)";
        regionGauge.style.width = "100%";
      } else if (diff > 0.02) {
        regionBadge.textContent = "⚠ Pattern Found";
        regionBadge.style.cssText =
          "background:rgba(239,68,68,0.15);color:var(--red);font-size:10px;font-weight:700;padding:4px 12px;border-radius:12px;font-family:var(--mono);";
        regionGauge.style.background = "var(--red)";
        regionGauge.style.width = Math.min((diff / 0.04) * 100, 100) + "%";
      } else if (diff > 0.01) {
        regionBadge.textContent = "~ Variation";
        regionBadge.style.cssText =
          "background:rgba(245,158,11,0.15);color:var(--amber);font-size:10px;font-weight:700;padding:4px 12px;border-radius:12px;font-family:var(--mono);";
        regionGauge.style.background = "var(--amber)";
        regionGauge.style.width = Math.min((diff / 0.04) * 100, 100) + "%";
      } else {
        regionBadge.textContent = "✓ Stable";
        regionBadge.style.cssText =
          "background:rgba(0,229,160,0.15);color:var(--green);font-size:10px;font-weight:700;padding:4px 12px;border-radius:12px;font-family:var(--mono);";
        regionGauge.style.background = "var(--green)";
        regionGauge.style.width = Math.min((diff / 0.04) * 100, 100) + "%";
      }
    }, 300);

    setTimeout(() => {
      document.querySelectorAll(".metric-bar").forEach((b) => (b.style.transform = "scaleX(1)"));
    }, 400);

    // Supporting metrics values
    setTimeout(() => {
      document.getElementById("sv-balance").textContent = (data.balance_ratio * 100).toFixed(2) + "%";
      document.getElementById("sv-entropy").textContent = data.lsb_entropy.toFixed(4);
      const chiRatioStr = data.chi_ratio !== undefined ? ` (χ²/df=${data.chi_ratio})` : "";
      document.getElementById("sv-chip").textContent = (data.chi_p < 0.0001 ? "<0.0001" : data.chi_p.toFixed(4)) + chiRatioStr;

      const rsRatioEl = document.getElementById("sv-rs-ratio");
      const rsKbEl = document.getElementById("sv-rs-kb");
      const estRatio = data.est_payload_ratio !== undefined ? data.est_payload_ratio : data.rs_payload_ratio;
      if (rsRatioEl) rsRatioEl.textContent = (estRatio * 100).toFixed(1) + "%";
      if (rsKbEl) {
        const spaPct = ((data.spa_payload_ratio || 0) * 100).toFixed(1);
        const wsPct = ((data.ws_payload_ratio || 0) * 100).toFixed(1);
        const rsPct = ((data.rs_payload_ratio || 0) * 100).toFixed(1);
        rsKbEl.textContent = `RS ${rsPct}% · SPA ${spaPct}% · WS ${wsPct}% (~${data.rs_estimated_kb} KB)`;
      }
    }, 450);

    // Bitplane images (R, G, B, RGB)
    currentBitplanes = data.bitplanes || { red: data.lsb_plane };
    document.getElementById("lsb-img").src = "data:image/png;base64," + currentBitplanes.red;

    document.querySelectorAll(".bitplane-tab-btn").forEach((b, idx) => {
      if (idx === 0) b.classList.add("active");
      else b.classList.remove("active");
    });

    document.getElementById("ls-total").textContent = data.total.toLocaleString();
    document.getElementById("ls-ones").textContent = data.ones.toLocaleString();
    document.getElementById("ls-zeros").textContent = data.zeros.toLocaleString();
    const ratioPct = (data.lsb_ratio * 100).toFixed(1);
    document.getElementById("ls-ratio").textContent = ratioPct + "%";

    // Written summary report
    const spaPct = ((data.spa_payload_ratio || 0) * 100).toFixed(1);
    const wsPct = ((data.ws_payload_ratio || 0) * 100).toFixed(1);
    const flatPct = ((data.flat_anomaly_ratio || 0) * 100).toFixed(1);
    document.getElementById("explain-box").innerHTML = `
<strong>Steganalysis Forensic Report:</strong><br>
The risk assessment uses a consensus ensemble combining <strong>RS Steganalysis</strong>, <strong>Sample Pairs Analysis (SPA)</strong>, 
<strong>Weighted Stego (WS)</strong>, <strong>Structural Sequential & Sliding PoV</strong>, and <strong>Flat-Tone Anomaly Detection</strong>.
<br><br>
• Signature Status: ${data.signature_detected ? "Verified Magic Header Signature (" + sigType + ")" : "No Magic Signature Header"}<br>
• Ensemble Payload Estimates — RS: ${(data.rs_payload_ratio * 100).toFixed(1)}% | SPA: ${spaPct}% | WS: ${wsPct}% (~${data.rs_estimated_kb} KB)<br>
• Sequential / Structural Probe: ${data.sequential_detected ? "Detected" : "None"} | Flat-Tone LSB Noise: ${flatPct}%<br>
• Regional Difference: ${data.region_difference.toFixed(4)} | LSB Entropy: ${data.lsb_entropy.toFixed(4)} (${ratioPct}% ones)<br>
• Chi-Square PoV: p = ${data.chi_p < 0.0001 ? "<0.0001" : data.chi_p.toFixed(4)} (χ²/df = ${data.chi_ratio !== undefined ? data.chi_ratio : "—"})
<br><br>
<em>Result interpretation: Clean camera/AI/web images require multi-estimator consensus before flagging, preventing sensor noise false positives.</em>
`;

    // 📦 Payload Metadata Sub-Tab Handling (Shown ONLY when stego payload is detected)
    const isStego = data.signature_detected || data.suspected || data.score >= 35;
    const btnMeta = document.getElementById("tab-btn-metadata");

    if (isStego) {
      if (btnMeta) btnMeta.style.display = "inline-flex";

      const pm = data.payload_meta || {};
      const pmEnc = document.getElementById("pm-encryption");
      const pmType = document.getElementById("pm-content-type");
      const pmSize = document.getElementById("pm-size");
      const pmCapPct = document.getElementById("pm-capacity-pct");
      const pmSig = document.getElementById("pm-signature");
      const pmHeaderBadge = document.getElementById("meta-header-badge");
      const pmDetailsBox = document.getElementById("pm-details-box");

      if (pmEnc) pmEnc.textContent = pm.encryption || (data.signature_detected ? "Verified Signature" : "Headerless Steganography");
      if (pmType) pmType.textContent = pm.content_type || "Raw LSB Stego Data";

      const sizeKb = pm.exact_size_bytes
        ? (pm.exact_size_bytes / 1024).toFixed(1) + " KB (" + pm.exact_size_bytes.toLocaleString() + " bytes)"
        : "est. ~" + data.rs_estimated_kb + " KB";
      if (pmSize) pmSize.textContent = sizeKb;

      const capRatio = data.est_payload_ratio !== undefined ? data.est_payload_ratio : (data.rs_payload_ratio || 0);
      const capPctStr = (capRatio * 100).toFixed(1);
      if (pmCapPct) pmCapPct.textContent = `~${capPctStr}% of cover capacity used`;

      if (pmSig) pmSig.textContent = data.signature_detected ? (pm.header_magic || data.sig_type || "StegoScan Protocol") : (data.sequential_detected ? "Headerless Sequential LSB" : "Headerless / Scattered Stego");

      if (pmHeaderBadge) {
        if (data.signature_detected) {
          pmHeaderBadge.textContent = "✓ Header Signature Verified";
          pmHeaderBadge.style.cssText = "padding: 4px 12px; border-radius: 20px; font-size: 11px; font-weight: 700; font-family: var(--mono); background: rgba(0, 229, 160, 0.15); color: var(--green);";
        } else {
          pmHeaderBadge.textContent = "⚠ Headerless Stego Payload";
          pmHeaderBadge.style.cssText = "padding: 4px 12px; border-radius: 20px; font-size: 11px; font-weight: 700; font-family: var(--mono); background: rgba(245, 158, 11, 0.15); color: var(--amber);";
        }
      }

      if (pmDetailsBox) {
        if (data.signature_detected) {
          if (pm.is_encrypted) {
            const magicLabel = pm.header_magic || "PWS3";
            const cipherLabel = (magicLabel === "PWS3" || magicLabel === "PWS2") ? "AES-256-GCM authenticated encryption" : "Legacy HMAC-SHA256 CTR authenticated encryption";
            const depthNote = pm.bit_depth && pm.bit_depth > 1 ? ` (${pm.bit_depth}-bit LSB)` : "";
            pmDetailsBox.innerHTML = `
              <strong>Payload Analysis Summary:</strong><br>
              • <strong>Encryption:</strong> Payload is protected with ${cipherLabel}${depthNote}.<br>
              • <strong>Security Guarantee:</strong> Without entering the correct password in the Extract tab, the payload content type (Text, File, or Image) remains cryptographically unreadable.<br>
              • <strong>Header Magic:</strong> Verified <code style="color:var(--accent);">${magicLabel}</code> StegoScan header prefix.<br>
              • <strong>Exact Package Size:</strong> ${sizeKb}
            `;
          } else {
            const magicLabel = pm.header_magic || "STG2";
            const depthNote = pm.bit_depth && pm.bit_depth > 1 ? ` (${pm.bit_depth}-bit LSB)` : "";
            pmDetailsBox.innerHTML = `
              <strong>Payload Analysis Summary:</strong><br>
              • <strong>Encryption:</strong> Unencrypted plain text / file package${depthNote}.<br>
              • <strong>Header Magic:</strong> Verified <code style="color:var(--green);">${magicLabel}</code> StegoScan header prefix.<br>
              • <strong>Decoded Format:</strong> <strong>${pm.content_type}</strong><br>
              • <strong>Exact Package Size:</strong> ${sizeKb}
            `;
          }
        } else {
          pmDetailsBox.innerHTML = `
            <strong>Payload Analysis Summary:</strong><br>
            • <strong>Format:</strong> ${pm.content_type || "Headerless or external steganography tool"}.<br>
            • <strong>Forensic Indicators:</strong> Confirmed via multi-estimator consensus (RS, SPA, WS, Structural Head Probe, and Flat-Tone checks).<br>
            • <strong>Estimated Volume:</strong> ${sizeKb} (~${capPctStr}% of cover image capacity).
          `;
        }
      }
    } else {
      // Clean image: hide Payload Metadata tab completely and force Overview tab
      if (btnMeta) btnMeta.style.display = "none";
      toggleDetectView("overview");
    }
    if (typeof showActionBanner === "function") {
      if (score >= 60) {
        showActionBanner("Hidden Data Detected", `Risk Score: ${score}/100 · Strong steganographic indicators found.`, "danger", 3800);
      } else if (score >= 35) {
        showActionBanner("Suspicious Anomalies", `Risk Score: ${score}/100 · Possible hidden LSB payload.`, "warn", 3800);
      } else {
        showActionBanner("Image Appears Clean", `Risk Score: ${score}/100 · No hidden payload detected.`, "success", 3500);
      }
    }

    if (window.StegoHistory && typeof window.StegoHistory.saveRecord === "function") {
      const prevImg = document.getElementById("detect-prev");
      window.StegoHistory.saveRecord({
        action: "detect",
        blobOrFile: file,
        filename: file.name,
        width: data.width || (prevImg ? prevImg.naturalWidth : 0),
        height: data.height || (prevImg ? prevImg.naturalHeight : 0),
        details: {
          score: data.score,
          status: data.status,
          est_payload_ratio: data.est_payload_ratio,
          rs_payload_ratio: data.rs_payload_ratio,
          spa_payload_ratio: data.spa_payload_ratio,
          ws_payload_ratio: data.ws_payload_ratio,
          flat_anomaly_ratio: data.flat_anomaly_ratio,
          signature_detected: data.signature_detected,
          sig_type: data.sig_type,
          sequential_detected: data.sequential_detected,
          reasons: data.reasons || [],
        },
      });
    }
  } catch (e) {
    const errMsg = e && e.message ? e.message : "Client forensic analysis error.";
    showErr("detect-err", errMsg);
    if (typeof showActionBanner === "function") {
      showActionBanner("Analysis Error", errMsg, "danger", 3500);
    }
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.innerHTML = "<span>📊</span><span>Run full analysis</span>";
    }
  }
}
