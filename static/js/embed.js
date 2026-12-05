/* Client-side Embed execution & result slider rendering (Option C Web Worker) */

let stegoB64 = null;
let stegoBlobUrl = null;

async function runEmbed() {
  const coverImage = document.getElementById("embed-file").files[0];
  const hideType = document.getElementById("hide-type").value;
  const message = document.getElementById("embed-msg").value.trim();
  const password = document.getElementById("embed-password").value;

  const hiddenFile = document.getElementById("secret-file").files[0];
  const hiddenImage = document.getElementById("secret-image").files[0];

  const btn = document.getElementById("embed-btn");
  const optimizeBox = document.getElementById("embed-success");
  hideErr("embed-err");
  document.getElementById("embed-result").classList.remove("visible");

  if (!coverImage) return showErr("embed-err", "Please select a cover image.");
  if (hideType === "text" && !message) return showErr("embed-err", "Please enter a message.");
  if (hideType === "file" && !hiddenFile) return showErr("embed-err", "Please choose a file to hide.");
  if (hideType === "image" && !hiddenImage) return showErr("embed-err", "Please choose an image to hide.");

  btn.disabled = true;
  btn.innerHTML = '<div class="spinner"></div><span>Embedding in browser...</span>';

  try {
    optimizeBox.style.display = "block";
    optimizeBox.textContent = "Compressing & encrypting locally in your browser (zero upload)...";
    await new Promise((resolve) => setTimeout(resolve, 40));

    const data = await window.StegoWorkerBridge.runClientEmbed({
      coverFile: coverImage,
      payloadType: hideType,
      message,
      secretFile: hideType === "file" ? hiddenFile : hiddenImage,
      password,
    });

    const bpc = data.bit_depth || 1;
    const bpcDesc =
      bpc === 1
        ? "1-bit LSB encoding — max ±1 pixel change (invisible)"
        : bpc === 2
        ? "2-bit LSB encoding — extended 2x capacity (±3 px)"
        : "4-bit LSB encoding — maximum 4x capacity (±15 px)";

    optimizeBox.style.display = "block";
    optimizeBox.textContent = `✓ Embedding completed locally (${bpc}-bit LSB).`;

    if (stegoBlobUrl && stegoBlobUrl.startsWith("blob:")) {
      try { URL.revokeObjectURL(stegoBlobUrl); } catch (_) {}
    }
    const pngBlob = new Blob([data.pngBuffer], { type: "image/png" });
    stegoBlobUrl = URL.createObjectURL(pngBlob);
    stegoB64 = stegoBlobUrl;

    const coverUrl = URL.createObjectURL(coverImage);

    document.getElementById("embed-orig").src = coverUrl;
    document.getElementById("embed-stego").src = stegoBlobUrl;

    const sliderOrig = document.getElementById("stego-slider-orig");
    const sliderStego = document.getElementById("stego-slider-stego");
    if (sliderOrig && sliderStego) {
      sliderOrig.src = coverUrl;
      sliderStego.src = stegoBlobUrl;
    }

    const pct = ((data.bits_used / data.capacity) * 100).toFixed(2);
    document.getElementById("cap-label").textContent =
      `Capacity used (${bpc}-bit LSB): ${pct}% (${data.bits_used.toLocaleString()} of ${data.capacity.toLocaleString()} bits)`;
    document.getElementById("cap-fill").style.width = Math.max(pct, 0.5) + "%";

    document.getElementById("meta-bits").textContent = data.bits_used.toLocaleString();
    document.getElementById("meta-cap").textContent = data.capacity.toLocaleString();
    const metaBpc = document.getElementById("meta-bpc");
    if (metaBpc) metaBpc.textContent = bpcDesc;

    document.getElementById("embed-result").classList.add("visible");

    if (typeof showActionBanner === "function") {
      showActionBanner(
        "Embedding Complete",
        `Secret ${hideType} embedded locally using ${bpc}-bit LSB (${pct}% capacity used).`,
        "success",
        3500
      );
    }

    document.getElementById("dl-btn").onclick = () => {
      const a = document.createElement("a");
      a.href = stegoBlobUrl;
      a.download = "secure_stego_image.png";
      a.click();
    };

    if (window.StegoHistory && typeof window.StegoHistory.saveRecord === "function") {
      const secretFileObj = hideType === "file" ? hiddenFile : hideType === "image" ? hiddenImage : null;
      window.StegoHistory.saveRecord({
        action: "embed",
        blobOrFile: pngBlob,
        filename: coverImage.name,
        outputFilename: "secure_stego_image.png",
        width: data.new_size ? data.new_size[0] : 0,
        height: data.new_size ? data.new_size[1] : 0,
        details: {
          payload_type: hideType,
          secret_name: secretFileObj ? secretFileObj.name : "message.txt",
          bit_depth: bpc,
          bits_used: data.bits_used,
          capacity: data.capacity,
          capacity_pct: pct,
          password_protected: Boolean(password),
        },
      });
    }
  } catch (e) {
    optimizeBox.style.display = "none";
    const errMsg = e && e.message ? e.message : "Client embedding failed.";
    showErr("embed-err", errMsg);
    if (typeof showActionBanner === "function") {
      showActionBanner("Embedding Failed", errMsg, "danger", 3800);
    }
  } finally {
    btn.disabled = false;
    btn.innerHTML = "<span>🔒</span><span>Embed into image</span>";
  }
}
