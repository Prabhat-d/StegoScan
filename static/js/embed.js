/* Embed form submission & result slider rendering */

let stegoB64 = null;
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
  btn.innerHTML = '<div class="spinner"></div><span>Embedding...</span>';

  const form = new FormData();
  form.append("image", coverImage);
  form.append("password", password);
  form.append("payload_type", hideType);

  if (hideType === "text") form.append("message", message);
  if (hideType === "file") form.append("hidden_file", hiddenFile);
  if (hideType === "image") form.append("hidden_image", hiddenImage);

  try {
    optimizeBox.style.display = "block";
    optimizeBox.textContent = "Compressing & embedding secret payload into image LSBs...";
    await new Promise((resolve) => setTimeout(resolve, 80));

    const res = await fetch("/embed", {
      method: "POST",
      body: form,
    });

    const data = await res.json();
    if (data.error) {
      optimizeBox.style.display = "none";
      showErr("embed-err", data.error);
      if (typeof showActionBanner === "function") {
        showActionBanner("Embedding Failed", data.error, "danger", 3800);
      }
      return;
    }

    const bpc = data.bit_depth || 1;
    const bpcDesc =
      bpc === 1
        ? "1-bit LSB encoding — max ±1 pixel change (invisible)"
        : bpc === 2
        ? "2-bit LSB encoding — extended 2x capacity (±3 px)"
        : "4-bit LSB encoding — maximum 4x capacity (±15 px)";

    optimizeBox.style.display = "block";
    optimizeBox.textContent = `✓ Embedding completed successfully (${bpc}-bit LSB).`;
    stegoB64 = data.stego;

    const coverUrl = URL.createObjectURL(coverImage);
    const stegoUrl = "data:image/png;base64," + data.stego;

    document.getElementById("embed-orig").src = coverUrl;
    document.getElementById("embed-stego").src = stegoUrl;

    const sliderOrig = document.getElementById("stego-slider-orig");
    const sliderStego = document.getElementById("stego-slider-stego");
    if (sliderOrig && sliderStego) {
      sliderOrig.src = coverUrl;
      sliderStego.src = stegoUrl;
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
        `Secret ${hideType} embedded using ${bpc}-bit LSB (${pct}% capacity used).`,
        "success",
        3500
      );
    }

    document.getElementById("dl-btn").onclick = () => {
      const a = document.createElement("a");
      a.href = stegoUrl;
      a.download = "secure_stego_image.png";
      a.click();
    };
  } catch (e) {
    optimizeBox.style.display = "none";
    showErr("embed-err", "Server error.");
  } finally {
    btn.disabled = false;
    btn.innerHTML = "<span>🔒</span><span>Embed into image</span>";
  }
}
