/* Background Web Worker for StegoScan Option C (Embed, Extract, Detect).
 * Keeps UI animation, timers, and banners completely responsive even on huge images.
 */
/* global importScripts, StegoPngCodec, StegoLsbEngine, StegoForensics */
importScripts(
  "/static/vendor/pako.min.js",
  "/static/js/client/png_codec.js?v=1.0",
  "/static/js/client/crypto_wire.js?v=1.0",
  "/static/js/client/lsb_engine.js?v=1.0",
  "/static/js/client/forensics.js?v=1.2"
);

self.onmessage = async function (e) {
  const { id, action, payload } = e.data;
  try {
    if (action === "embed") {
      const coverBytes = new Uint8Array(payload.coverBuffer);
      const decoded = await StegoPngCodec.decodeImageFileToRgb(coverBytes, payload.coverName);

      let dataBytes;
      if (payload.payloadType === "text") {
        dataBytes = new TextEncoder().encode(payload.message || "");
      } else {
        dataBytes = new Uint8Array(payload.secretBuffer);
      }

      const res = await StegoLsbEngine.embedPayloadInRgb(
        decoded.rgb,
        decoded.width,
        decoded.height,
        {
          type: payload.payloadType,
          name: payload.secretName || "message.txt",
          mime: payload.secretMime || "application/octet-stream",
          rawBytes: dataBytes,
        },
        payload.password || ""
      );

      const pngBytes = StegoPngCodec.encodeRgbToPng(res.stegoRgb, res.width, res.height, 3);
      self.postMessage(
        {
          id,
          ok: true,
          result: {
            pngBuffer: pngBytes.buffer,
            bits_used: res.bits_used,
            capacity: res.capacity,
            bit_depth: res.bit_depth,
            optimized: res.optimized,
            original_size: res.original_size,
            new_size: res.new_size,
          },
        },
        [pngBytes.buffer]
      );
      return;
    }

    if (action === "extract") {
      const imgBytes = new Uint8Array(payload.imageBuffer);
      const decoded = await StegoPngCodec.decodeImageFileToRgb(imgBytes, payload.filename);
      const res = await StegoLsbEngine.extractPayloadFromRgb(decoded.rgb, payload.password || "");

      if (!res.found) {
        self.postMessage({ id, ok: true, result: { found: false, message: null, width: decoded.width, height: decoded.height } });
        return;
      }
      if (res.password_required || res.password_incorrect) {
        self.postMessage({ id, ok: true, result: { ...res, width: decoded.width, height: decoded.height } });
        return;
      }

      const p = res.payload;
      if (p.type === "text") {
        self.postMessage({ id, ok: true, result: { found: true, type: "text", message: p.data, width: decoded.width, height: decoded.height } });
        return;
      }

      const raw = p.rawBytes instanceof Uint8Array ? p.rawBytes : new Uint8Array(p.rawBytes);
      const copy = new Uint8Array(raw.length);
      copy.set(raw);
      self.postMessage(
        {
          id,
          ok: true,
          result: {
            found: true,
            type: p.type,
            name: p.name || "hidden_file",
            mime: p.mime || "application/octet-stream",
            width: decoded.width,
            height: decoded.height,
            fileBuffer: copy.buffer,
          },
        },
        [copy.buffer]
      );
      return;
    }

    if (action === "detect") {
      const imgBytes = new Uint8Array(payload.imageBuffer);
      const isLossyDct =
        (imgBytes.length >= 2 && imgBytes[0] === 0xff && imgBytes[1] === 0xd8) ||
        (imgBytes.length >= 16 &&
          imgBytes[0] === 0x52 && imgBytes[1] === 0x49 && imgBytes[2] === 0x46 && imgBytes[3] === 0x46 &&
          imgBytes[8] === 0x57 && imgBytes[9] === 0x45 && imgBytes[10] === 0x42 && imgBytes[11] === 0x50 &&
          imgBytes[12] === 0x56 && imgBytes[13] === 0x50 && imgBytes[14] === 0x38 && imgBytes[15] === 0x20);
      const decoded = await StegoPngCodec.decodeImageFileToRgb(imgBytes, payload.filename);
      const report = StegoForensics.runForensicAnalysis(
        decoded.rgb,
        decoded.width,
        decoded.height,
        payload.ext || "",
        isLossyDct
      );
      self.postMessage({ id, ok: true, result: report });
      return;
    }

    throw new Error(`Unknown worker action: ${action}`);
  } catch (err) {
    self.postMessage({
      id,
      ok: false,
      error: err && err.message ? err.message : String(err),
    });
  }
};
