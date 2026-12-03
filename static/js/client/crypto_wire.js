/* Wire-compatible Web Crypto + zlib binary envelope engine for StegoScan Option C.
 * Produces and decodes byte-for-byte identical STG2 / PWS3 payloads with core/security.py,
 * while also decoding legacy PWS2 (AES-GCM JSON), PWS1 (HMAC-CTR JSON), STGO, and raw JSON.
 */
(function (root) {
  "use strict";

  const textEncoder = new TextEncoder();
  const textDecoder = new TextDecoder("utf-8", { fatal: true });
  const textDecoderLossy = new TextDecoder("utf-8", { fatal: false });

  const MAGIC_STGO = textEncoder.encode("STGO");
  const MAGIC_PWS1 = textEncoder.encode("PWS1");
  const MAGIC_PWS2 = textEncoder.encode("PWS2");
  const MAGIC_STG2 = textEncoder.encode("STG2");
  const MAGIC_PWS3 = textEncoder.encode("PWS3");

  function getSubtle() {
    const c = (typeof root !== "undefined" && root.crypto) || globalThis.crypto;
    if (!c || !c.subtle) {
      throw new Error("Web Crypto API (crypto.subtle) requires HTTPS or localhost.");
    }
    return c;
  }

  function getPako() {
    if (typeof root !== "undefined" && root.pako) return root.pako;
    if (typeof pako !== "undefined") return pako;
    if (typeof require === "function") return require("../../vendor/pako.min.js");
    throw new Error("pako zlib library is not loaded.");
  }

  function startsWith(bytes, magic) {
    if (!bytes || bytes.length < magic.length) return false;
    for (let i = 0; i < magic.length; i++) {
      if (bytes[i] !== magic[i]) return false;
    }
    return true;
  }

  function concatBytes(...arrays) {
    let total = 0;
    for (const a of arrays) total += a.length;
    const out = new Uint8Array(total);
    let off = 0;
    for (const a of arrays) {
      out.set(a, off);
      off += a.length;
    }
    return out;
  }

  function constantTimeEqual(a, b) {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
  }

  /**
   * Derive 256-bit key via PBKDF2-HMAC-SHA256 (200,000 iterations), matching core/security.py.
   */
  async function deriveKeyBits(password, salt) {
    const { subtle } = getSubtle();
    const baseKey = await subtle.importKey(
      "raw",
      textEncoder.encode(password),
      { name: "PBKDF2" },
      false,
      ["deriveBits"]
    );
    const bits = await subtle.deriveBits(
      { name: "PBKDF2", salt, iterations: 200000, hash: "SHA-256" },
      baseKey,
      256
    );
    return new Uint8Array(bits);
  }

  async function legacyKeystreamFromKey(rawKeyBytes, salt, length) {
    const { subtle } = getSubtle();
    const hmacKey = await subtle.importKey(
      "raw",
      rawKeyBytes,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"]
    );
    const out = new Uint8Array(length);
    const input = new Uint8Array(salt.length + 4);
    input.set(salt, 0);
    let offset = 0;
    let counter = 0;
    while (offset < length) {
      input[salt.length] = (counter >>> 24) & 0xff;
      input[salt.length + 1] = (counter >>> 16) & 0xff;
      input[salt.length + 2] = (counter >>> 8) & 0xff;
      input[salt.length + 3] = counter & 0xff;
      const block = new Uint8Array(await subtle.sign("HMAC", hmacKey, input));
      const take = Math.min(block.length, length - offset);
      out.set(block.subarray(0, take), offset);
      offset += take;
      counter++;
    }
    return out;
  }

  /**
   * Pack payload metadata & raw bytes into compact optionally zlib-compressed binary envelope.
   */
  function packEnvelope(payloadType, name, mime, dataBytes) {
    const metaStr = JSON.stringify({ type: payloadType, name, mime });
    const metaBytes = textEncoder.encode(metaStr);
    const rawBody = new Uint8Array(2 + metaBytes.length + dataBytes.length);
    rawBody[0] = (metaBytes.length >>> 8) & 0xff;
    rawBody[1] = metaBytes.length & 0xff;
    rawBody.set(metaBytes, 2);
    rawBody.set(dataBytes, 2 + metaBytes.length);

    const compBody = getPako().deflate(rawBody, { level: 6 });
    if (compBody.length < rawBody.length) {
      const out = new Uint8Array(1 + compBody.length);
      out[0] = 1;
      out.set(compBody, 1);
      return out;
    }
    const out = new Uint8Array(1 + rawBody.length);
    out[0] = 0;
    out.set(rawBody, 1);
    return out;
  }

  /**
   * Unpack STG2/PWS3 binary envelope into { type, name, mime, data|rawBytes }.
   */
  function unpackEnvelope(envelope) {
    if (!envelope || envelope.length < 4) {
      throw new Error("INVALID_PAYLOAD");
    }
    const flag = envelope[0];
    const body = flag === 1 ? getPako().inflate(envelope.subarray(1)) : envelope.subarray(1);
    if (body.length < 2) throw new Error("INVALID_PAYLOAD");

    const metaLen = (body[0] << 8) | body[1];
    if (body.length < 2 + metaLen) throw new Error("INVALID_PAYLOAD");

    const meta = JSON.parse(textDecoder.decode(body.subarray(2, 2 + metaLen)));
    const rawData = body.subarray(2 + metaLen);
    const ptype = meta.type || "text";
    const out = {
      type: ptype,
      name: meta.name || "hidden_file",
      mime: meta.mime || "application/octet-stream",
    };
    if (ptype === "text") {
      out.data = textDecoder.decode(rawData);
    } else {
      out.rawBytes = rawData;
    }
    return out;
  }

  /**
   * Encode payload into STG2 (plaintext) or PWS3 (AES-256-GCM AEAD + AAD).
   */
  async function encodeBinaryPayload(payloadType, name, mime, dataBytes, password = "") {
    const envelope = packEnvelope(payloadType, name, mime, dataBytes);
    if (password) {
      const cryptoObj = getSubtle();
      const salt = cryptoObj.getRandomValues(new Uint8Array(16));
      const nonce = cryptoObj.getRandomValues(new Uint8Array(12));
      const rawKey = await deriveKeyBits(password, salt);
      const aesKey = await cryptoObj.subtle.importKey(
        "raw",
        rawKey,
        { name: "AES-GCM" },
        false,
        ["encrypt"]
      );
      const ciphertext = new Uint8Array(
        await cryptoObj.subtle.encrypt(
          { name: "AES-GCM", iv: nonce, additionalData: MAGIC_PWS3, tagLength: 128 },
          aesKey,
          envelope
        )
      );
      return concatBytes(MAGIC_PWS3, salt, nonce, ciphertext);
    }
    return concatBytes(MAGIC_STG2, envelope);
  }

  /**
   * Decode STG2, PWS3 (AES-256-GCM), or legacy STGO / PWS1 / PWS2 / raw JSON payloads.
   */
  async function decodePayload(payload, password = "") {
    const cryptoObj = getSubtle();

    if (startsWith(payload, MAGIC_PWS3)) {
      if (!password) throw new Error("PASSWORD_REQUIRED");
      if (payload.length < 48) throw new Error("PASSWORD_INCORRECT");
      const salt = payload.subarray(4, 20);
      const nonce = payload.subarray(20, 32);
      const ciphertext = payload.subarray(32);
      const rawKey = await deriveKeyBits(password, salt);
      let envelope;
      try {
        const aesKey = await cryptoObj.subtle.importKey(
          "raw",
          rawKey,
          { name: "AES-GCM" },
          false,
          ["decrypt"]
        );
        envelope = new Uint8Array(
          await cryptoObj.subtle.decrypt(
            { name: "AES-GCM", iv: nonce, additionalData: MAGIC_PWS3, tagLength: 128 },
            aesKey,
            ciphertext
          )
        );
      } catch (_) {
        throw new Error("PASSWORD_INCORRECT");
      }
      return unpackEnvelope(envelope);
    }

    if (startsWith(payload, MAGIC_STG2)) {
      try {
        return unpackEnvelope(payload.subarray(4));
      } catch (_) {
        throw new Error("INVALID_PAYLOAD");
      }
    }

    let rawJsonBytes;
    if (startsWith(payload, MAGIC_PWS2)) {
      if (!password) throw new Error("PASSWORD_REQUIRED");
      if (payload.length < 48) throw new Error("PASSWORD_INCORRECT");
      const salt = payload.subarray(4, 20);
      const nonce = payload.subarray(20, 32);
      const ciphertext = payload.subarray(32);
      const rawKey = await deriveKeyBits(password, salt);
      try {
        const aesKey = await cryptoObj.subtle.importKey(
          "raw",
          rawKey,
          { name: "AES-GCM" },
          false,
          ["decrypt"]
        );
        rawJsonBytes = new Uint8Array(
          await cryptoObj.subtle.decrypt(
            { name: "AES-GCM", iv: nonce, additionalData: MAGIC_PWS2, tagLength: 128 },
            aesKey,
            ciphertext
          )
        );
      } catch (_) {
        throw new Error("PASSWORD_INCORRECT");
      }
    } else if (startsWith(payload, MAGIC_PWS1)) {
      if (!password) throw new Error("PASSWORD_REQUIRED");
      if (payload.length < 52) throw new Error("PASSWORD_INCORRECT");
      const salt = payload.subarray(4, 20);
      const ciphertext = payload.subarray(20);
      const rawKey = await deriveKeyBits(password, salt);
      const ks = await legacyKeystreamFromKey(rawKey, salt, ciphertext.length);
      const plain = new Uint8Array(ciphertext.length);
      for (let i = 0; i < ciphertext.length; i++) plain[i] = ciphertext[i] ^ ks[i];
      const mac = plain.subarray(0, 32);
      const body = plain.subarray(32);
      const hmacKey = await cryptoObj.subtle.importKey(
        "raw",
        rawKey,
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"]
      );
      const expectedMac = new Uint8Array(await cryptoObj.subtle.sign("HMAC", hmacKey, body));
      if (!constantTimeEqual(mac, expectedMac)) {
        throw new Error("PASSWORD_INCORRECT");
      }
      rawJsonBytes = body;
    } else if (startsWith(payload, MAGIC_STGO)) {
      rawJsonBytes = payload.subarray(4);
    } else {
      rawJsonBytes = payload;
    }

    try {
      const obj = JSON.parse(textDecoder.decode(rawJsonBytes));
      if (obj && obj.type && obj.type !== "text" && obj.data && !obj.rawBytes) {
        // Legacy base64 file/image inside JSON
        const binStr = typeof atob === "function"
          ? atob(obj.data)
          : Buffer.from(obj.data, "base64").toString("binary");
        const arr = new Uint8Array(binStr.length);
        for (let i = 0; i < binStr.length; i++) arr[i] = binStr.charCodeAt(i);
        obj.rawBytes = arr;
      }
      return obj;
    } catch (_) {
      throw new Error("INVALID_PAYLOAD");
    }
  }

  const api = {
    MAGIC_STGO,
    MAGIC_PWS1,
    MAGIC_PWS2,
    MAGIC_STG2,
    MAGIC_PWS3,
    deriveKeyBits,
    packEnvelope,
    unpackEnvelope,
    encodeBinaryPayload,
    decodePayload,
    textEncoder,
    textDecoderLossy,
  };

  root.StegoCrypto = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof self !== "undefined" ? self : globalThis);
