/* Web Worker RPC bridge for client-side Option C processing (Embed, Extract, Detect).
 * Keeps UI responsive while processing large images up to and beyond device thresholds.
 */
(function (root) {
  "use strict";

  let _worker = null;
  let _nextId = 1;
  const _pending = new Map();

  function getWorker() {
    if (_worker) return _worker;
    if (typeof Worker === "undefined") {
      throw new Error("Web Workers are not supported in this browser.");
    }
    _worker = new Worker("/static/js/client/worker.js?v=1.2");
    _worker.onmessage = function (e) {
      const { id, ok, result, error } = e.data || {};
      const entry = _pending.get(id);
      if (!entry) return;
      _pending.delete(id);
      if (ok) entry.resolve(result);
      else entry.reject(new Error(error || "Worker processing failed."));
    };
    _worker.onerror = function (err) {
      const msg = (err && err.message) || "Background worker crashed (image may exceed browser RAM).";
      for (const [, entry] of _pending.entries()) {
        entry.reject(new Error(msg));
      }
      _pending.clear();
      _worker = null;
    };
    return _worker;
  }

  function callWorker(action, payload, transferables = []) {
    return new Promise((resolve, reject) => {
      try {
        const w = getWorker();
        const id = _nextId++;
        _pending.set(id, { resolve, reject });
        w.postMessage({ id, action, payload }, transferables);
      } catch (err) {
        reject(err);
      }
    });
  }

  function fileExt(name) {
    return name && name.includes(".") ? name.split(".").pop().toLowerCase() : "";
  }

  async function runClientEmbed({ coverFile, payloadType, message, secretFile, password }) {
    const ext = fileExt(coverFile.name);
    if (ext === "tif" || ext === "tiff") {
      throw new Error("TIFF decoding is not natively supported by browser decoders. Please convert cover to PNG, WEBP, JPG, or BMP.");
    }
    const coverBuffer = await coverFile.arrayBuffer();
    const transfer = [coverBuffer];

    const payload = {
      coverBuffer,
      coverName: coverFile.name,
      payloadType,
      password: password || "",
      message: message || "",
      secretName: "message.txt",
      secretMime: "text/plain",
      secretBuffer: null,
    };

    if (payloadType !== "text" && secretFile) {
      const secBuf = await secretFile.arrayBuffer();
      payload.secretBuffer = secBuf;
      payload.secretName = secretFile.name || (payloadType === "image" ? "hidden_image.png" : "hidden_file");
      payload.secretMime = secretFile.type || (payloadType === "image" ? "image/png" : "application/octet-stream");
      transfer.push(secBuf);
    }

    return callWorker("embed", payload, transfer);
  }

  async function runClientExtract({ imageFile, password }) {
    const ext = fileExt(imageFile.name);
    if (ext === "jpg" || ext === "jpeg") {
      throw new Error("Lossy JPEG images cannot retain spatial LSB hidden payloads. Please upload a PNG, BMP, or lossless WEBP stego image.");
    }
    if (ext === "tif" || ext === "tiff") {
      throw new Error("TIFF decoding is not natively supported in-browser. Please use a lossless PNG/BMP/WEBP stego image.");
    }
    const imageBuffer = await imageFile.arrayBuffer();
    return callWorker(
      "extract",
      { imageBuffer, filename: imageFile.name, password: password || "" },
      [imageBuffer]
    );
  }

  async function runClientDetect({ imageFile }) {
    const ext = fileExt(imageFile.name);
    if (ext === "tif" || ext === "tiff") {
      throw new Error("TIFF decoding is not natively supported in-browser. Please convert to PNG, JPG, WEBP, or BMP for analysis.");
    }
    const imageBuffer = await imageFile.arrayBuffer();
    return callWorker(
      "detect",
      { imageBuffer, filename: imageFile.name, ext },
      [imageBuffer]
    );
  }

  root.StegoWorkerBridge = {
    runClientEmbed,
    runClientExtract,
    runClientDetect,
  };
})(window);
