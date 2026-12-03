/* Adaptive 1-bit / 2-bit / 4-bit LSB engine matching core/stego_engine.py & routes/.
 */
(function (root) {
  "use strict";

  const KNOWN_MAGICS = ["STG2", "PWS3", "STGO", "PWS1", "PWS2"];

  function getCrypto() {
    if (root.StegoCrypto) return root.StegoCrypto;
    if (typeof require === "function") return require("./crypto_wire.js");
    throw new Error("StegoCrypto not loaded.");
  }

  function getCodec() {
    if (root.StegoPngCodec) return root.StegoPngCodec;
    if (typeof require === "function") return require("./png_codec.js");
    throw new Error("StegoPngCodec not loaded.");
  }

  /**
   * Convert raw payload bytes into 32-bit big-endian bit-length-prefixed uint8 bit array (0/1).
   */
  function bytesToBitArray(payload) {
    const bitLen = payload.length * 8;
    const total = 32 + bitLen;
    const bits = new Uint8Array(total);
    for (let i = 0; i < 32; i++) {
      bits[i] = (bitLen >>> (31 - i)) & 1;
    }
    let pos = 32;
    for (let j = 0; j < payload.length; j++) {
      const byte = payload[j];
      bits[pos++] = (byte >>> 7) & 1;
      bits[pos++] = (byte >>> 6) & 1;
      bits[pos++] = (byte >>> 5) & 1;
      bits[pos++] = (byte >>> 4) & 1;
      bits[pos++] = (byte >>> 3) & 1;
      bits[pos++] = (byte >>> 2) & 1;
      bits[pos++] = (byte >>> 1) & 1;
      bits[pos++] = byte & 1;
    }
    return bits;
  }

  /**
   * Embed bitsVec (length divisible by bpc) into flat RGB Uint8Array in-place using 1, 2, or 4 LSBs/channel.
   */
  function embedLsbBits(flat, bitsVec, bpc = 1) {
    const nElems = Math.floor(bitsVec.length / bpc);
    if (bpc === 1) {
      for (let i = 0; i < nElems; i++) {
        flat[i] = (flat[i] & 0xfe) | bitsVec[i];
      }
    } else if (bpc === 2) {
      let bi = 0;
      for (let i = 0; i < nElems; i++) {
        const val = (bitsVec[bi] << 1) | bitsVec[bi + 1];
        bi += 2;
        flat[i] = (flat[i] & 0xfc) | val;
      }
    } else if (bpc === 4) {
      let bi = 0;
      for (let i = 0; i < nElems; i++) {
        const val =
          (bitsVec[bi] << 3) |
          (bitsVec[bi + 1] << 2) |
          (bitsVec[bi + 2] << 1) |
          bitsVec[bi + 3];
        bi += 4;
        flat[i] = (flat[i] & 0xf0) | val;
      }
    } else {
      throw new Error(`Unsupported bits per channel: ${bpc}`);
    }
    return flat;
  }

  /**
   * Extract numBits starting at element offset startElem using bpc (1, 2, or 4) bits per channel.
   */
  function extractLsbBytes(flat, startElem, numBits, bpc = 1) {
    const nBytes = Math.floor(numBits / 8);
    const out = new Uint8Array(nBytes);
    const mask = (1 << bpc) - 1;
    let elemIdx = startElem;
    let curByte = 0;
    let bitFill = 0;
    let outIdx = 0;
    const totalElems = Math.floor(numBits / bpc);

    for (let i = 0; i < totalElems; i++) {
      const val = flat[elemIdx++] & mask;
      if (bpc === 1) {
        curByte = (curByte << 1) | val;
        bitFill += 1;
      } else {
        curByte = (curByte << bpc) | val;
        bitFill += bpc;
      }
      if (bitFill === 8) {
        out[outIdx++] = curByte;
        curByte = 0;
        bitFill = 0;
      }
    }
    return out;
  }

  function optimizeCoverIfSafe(rgb, width, height, totalBitsNeeded) {
    const codec = getCodec();
    const payloadMb = totalBitsNeeded / 8 / (1024 * 1024);
    let maxSide;
    if (payloadMb < 0.5) maxSide = 1800;
    else if (payloadMb < 2.0) maxSide = 2500;
    else maxSide = Math.max(width, height);

    if (Math.max(width, height) > maxSide) {
      const scale = maxSide / Math.max(width, height);
      const candW = Math.max(1, Math.round(width * scale));
      const candH = Math.max(1, Math.round(height * scale));
      const cand1BitCap = candW * candH * 3;
      if (cand1BitCap >= totalBitsNeeded * 1.15) {
        const resized = codec.resizeRgbBilinear(rgb, width, height, maxSide);
        return { rgb: resized.rgb, width: resized.width, height: resized.height, optimized: true };
      }
    }
    return { rgb: new Uint8Array(rgb), width, height, optimized: false };
  }

  /**
   * Full client-side embed pipeline matching routes/embed_routes.py.
   */
  async function embedPayloadInRgb(rgb, width, height, payloadObj, password = "") {
    const crypto = getCrypto();
    const binaryPayload = await crypto.encodeBinaryPayload(
      payloadObj.type || "text",
      payloadObj.name || "message.txt",
      payloadObj.mime || "application/octet-stream",
      payloadObj.rawBytes,
      password
    );

    const bitsVec = bytesToBitArray(binaryPayload);
    const totalBitsNeeded = bitsVec.length;

    const prepared = optimizeCoverIfSafe(rgb, width, height, totalBitsNeeded);
    const flat = prepared.rgb;

    let selectedBpc = null;
    for (const bpc of [1, 2, 4]) {
      if (totalBitsNeeded <= flat.length * bpc) {
        selectedBpc = bpc;
        break;
      }
    }

    if (selectedBpc === null) {
      const max1Mb = (flat.length / 8) / (1024 * 1024);
      const max4Mb = ((flat.length * 4) / 8) / (1024 * 1024);
      const reqMb = (totalBitsNeeded / 8) / (1024 * 1024);
      throw new Error(
        `Compressed hidden data requires ${reqMb.toFixed(2)} MB, exceeding even 4-bit max LSB capacity. ` +
          `This cover image holds up to ${max1Mb.toFixed(2)} MB (1-bit invisible) or ${max4Mb.toFixed(2)} MB (4-bit max). ` +
          `Please use a higher-resolution cover image or a smaller file.`
      );
    }

    embedLsbBits(flat, bitsVec, selectedBpc);

    return {
      stegoRgb: flat,
      width: prepared.width,
      height: prepared.height,
      bit_depth: selectedBpc,
      bits_used: totalBitsNeeded,
      capacity: flat.length * selectedBpc,
      optimized: prepared.optimized,
      original_size: [width, height],
      new_size: [prepared.width, prepared.height],
    };
  }

  function bytesToAsciiPrefix(bytes) {
    return String.fromCharCode(bytes[0], bytes[1], bytes[2], bytes[3]);
  }

  /**
   * Full client-side extract pipeline matching routes/extract_routes.py.
   */
  async function extractPayloadFromRgb(flat, password = "") {
    const crypto = getCrypto();
    let payloadBytes = null;

    for (const bpc of [1, 2, 4]) {
      const headElems = 32 / bpc;
      const magicElems = 32 / bpc;
      if (flat.length < headElems + magicElems) continue;

      const lb = extractLsbBytes(flat, 0, 32, bpc);
      const bitLength =
        (((lb[0] << 24) >>> 0) | (lb[1] << 16) | (lb[2] << 8) | lb[3]) >>> 0;

      const maxBits = (flat.length - headElems) * bpc;
      if (bitLength < 32 || bitLength > maxBits || bitLength % 8 !== 0) continue;

      const magic = extractLsbBytes(flat, headElems, 32, bpc);
      const magicStr = bytesToAsciiPrefix(magic);
      if (KNOWN_MAGICS.includes(magicStr) || magic[0] === 0x7b) {
        payloadBytes = extractLsbBytes(flat, headElems, bitLength, bpc);
        break;
      }
    }

    if (!payloadBytes) {
      return { found: false, message: null };
    }

    try {
      const msg = await crypto.decodePayload(payloadBytes, password);
      return { found: true, payload: msg };
    } catch (err) {
      const code = err && err.message ? err.message : String(err);
      if (code === "PASSWORD_REQUIRED") return { found: true, password_required: true };
      if (code === "PASSWORD_INCORRECT") return { found: true, password_incorrect: true };
      return { found: false, message: null };
    }
  }

  const api = {
    bytesToBitArray,
    embedLsbBits,
    extractLsbBytes,
    embedPayloadInRgb,
    extractPayloadFromRgb,
  };

  root.StegoLsbEngine = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof self !== "undefined" ? self : globalThis);
