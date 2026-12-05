/* Client-side Payload extraction & decryption handler (Option C Web Worker) */

let _extractTypingTimer = null;

function cancelExtractTyping() {
  if (_extractTypingTimer) {
    clearTimeout(_extractTypingTimer);
    _extractTypingTimer = null;
  }
}

async function runExtract() {
  const file = document.getElementById("extract-file").files[0];
  const password = document.getElementById("extract-password").value;
  const btn = document.getElementById("extract-btn");

  cancelExtractTyping();
  hideErr("extract-err");
  document.getElementById("copy-extract-btn").style.display = "none";
  document.getElementById("extract-result").classList.remove("visible");

  if (!file) return showErr("extract-err", "Please select a stego image.");

  btn.disabled = true;
  btn.innerHTML = '<div class="spinner"></div><span>Extracting in browser...</span>';

  try {
    const data = await window.StegoWorkerBridge.runClientExtract({
      imageFile: file,
      password,
    });

    const badge = document.getElementById("extract-badge");
    const msgEl = document.getElementById("extract-msg");
    const resultBox = document.getElementById("extract-result");
    const downloadBtn = document.getElementById("extract-download");

    if (data.found && data.type && data.type !== "text" && data.fileBuffer) {
      const filename = data.name || "hidden_file";
      const blob = new Blob([data.fileBuffer], { type: data.mime || "application/octet-stream" });

      badge.textContent = "Hidden File Found";
      badge.className = "badge badge-success";
      msgEl.textContent = "Filename : " + filename + "\n\nClick the button below to download.";
      downloadBtn.style.display = "block";

      downloadBtn.onclick = () => {
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = filename;
        a.click();
        URL.revokeObjectURL(url);
      };

      resultBox.classList.add("visible");
      if (typeof showActionBanner === "function") {
        showActionBanner("Hidden File Recovered", `Extracted "${filename}" locally — ready to download.`, "success", 3500);
      }
      if (window.StegoHistory && typeof window.StegoHistory.saveRecord === "function") {
        const prevImg = document.getElementById("extract-prev");
        window.StegoHistory.saveRecord({
          action: "extract",
          blobOrFile: file,
          filename: file.name,
          outputFilename: filename,
          width: data.width || (prevImg ? prevImg.naturalWidth : 0),
          height: data.height || (prevImg ? prevImg.naturalHeight : 0),
          details: {
            found: true,
            payload_type: data.type,
            recovered_name: filename,
            password_protected: Boolean(password),
          },
        });
      }
      return;
    }

    downloadBtn.style.display = "none";
    downloadBtn.onclick = null;

    if (data.password_incorrect) {
      badge.textContent = "Incorrect password";
      badge.className = "badge badge-danger";
      msgEl.textContent = "The password you entered is incorrect.";
      if (typeof showActionBanner === "function") {
        showActionBanner("Incorrect Password", "AES-256-GCM decryption failed — check your password.", "danger", 3500);
      }
    } else if (data.password_required) {
      badge.textContent = "Password required";
      badge.className = "badge badge-warn";
      msgEl.textContent = "This payload is password protected.";
      if (typeof showActionBanner === "function") {
        showActionBanner("Password Required", "Enter the AES-256-GCM decryption password to recover data.", "warn", 3500);
      }
    } else if (!data.found || !data.message) {
      badge.textContent = "No message found";
      badge.className = "badge badge-warn";
      msgEl.textContent = "(No hidden message detected in this image)";
      if (typeof showActionBanner === "function") {
        showActionBanner("No Payload Found", "No embedded StegoScan message was found in this image.", "warn", 3500);
      }
    } else {
      badge.textContent = "Message recovered";
      badge.className = "badge badge-success";
      document.getElementById("copy-extract-btn").style.display = "inline-flex";
      if (typeof showActionBanner === "function") {
        showActionBanner("Message Extracted", `Recovered hidden message (${data.message.length.toLocaleString()} chars).`, "success", 3500);
      }

      msgEl.textContent = "";
      const chars = data.message.split("");
      let i = 0;
      const type = () => {
        if (i < chars.length) {
          msgEl.textContent += chars[i++];
          _extractTypingTimer = setTimeout(type, 14);
        } else {
          _extractTypingTimer = null;
        }
      };
      type();
    }

    resultBox.classList.add("visible");

    if (window.StegoHistory && typeof window.StegoHistory.saveRecord === "function") {
      const prevImg = document.getElementById("extract-prev");
      window.StegoHistory.saveRecord({
        action: "extract",
        blobOrFile: file,
        filename: file.name,
        width: data.width || (prevImg ? prevImg.naturalWidth : 0),
        height: data.height || (prevImg ? prevImg.naturalHeight : 0),
        details: {
          found: Boolean(data.found),
          payload_type: data.found ? (data.type || "text") : "none",
          password_protected: Boolean(data.password_required || data.password_incorrect || password),
          message_length: data.message ? data.message.length : 0,
        },
      });
    }
  } catch (e) {
    const errMsg = e && e.message ? e.message : "Client extraction error.";
    showErr("extract-err", errMsg);
    if (typeof showActionBanner === "function") {
      showActionBanner("Extraction Error", errMsg, "danger", 3800);
    }
  } finally {
    btn.disabled = false;
    btn.innerHTML = "<span>🔍</span><span>Extract message</span>";
  }
}
