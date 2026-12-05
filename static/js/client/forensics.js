/* Multi-Estimator Forensic Consensus Engine in JavaScript (1:1 port of core/steganalysis.py & routes/detect_routes.py).
 */
(function (root) {
  "use strict";

  const textDecoderStrict = new TextDecoder("utf-8", { fatal: true });
  const textDecoderLossy = new TextDecoder("utf-8", { fatal: false });

  function getLsb() {
    if (root.StegoLsbEngine) return root.StegoLsbEngine;
    if (typeof require === "function") return require("./lsb_engine.js");
    throw new Error("StegoLsbEngine not loaded.");
  }

  function getPako() {
    if (typeof root !== "undefined" && root.pako) return root.pako;
    if (typeof pako !== "undefined") return pako;
    if (typeof require === "function") return require("../../vendor/pako.min.js");
    throw new Error("pako not loaded.");
  }

  function getCodec() {
    if (root.StegoPngCodec) return root.StegoPngCodec;
    if (typeof require === "function") return require("./png_codec.js");
    return null;
  }

  // Lanczos approximation for ln(Gamma(z)) accurate to ~15 digits
  const LGAMMA_COEF = [
    676.5203681218851, -1259.1392167224028, 771.3234287776531,
    -176.6150291621406, 12.507343278686905, -0.13857109526572012,
    9.984369578019572e-6, 1.5056327351493116e-7,
  ];
  function lgamma(z) {
    if (z < 0.5) {
      return Math.log(Math.PI / Math.sin(Math.PI * z)) - lgamma(1 - z);
    }
    let x = 0.9999999999998099;
    const zm1 = z - 1;
    for (let i = 0; i < LGAMMA_COEF.length; i++) {
      x += LGAMMA_COEF[i] / (zm1 + i + 1);
    }
    const t = zm1 + LGAMMA_COEF.length - 0.5;
    return 0.5 * Math.log(2 * Math.PI) + (zm1 + 0.5) * Math.log(t) - t + Math.log(x);
  }

  function gammaincc(a, x) {
    if (x <= 0.0 || a <= 0.0) return 1.0;
    const gln = lgamma(a);
    if (x < a + 1.0) {
      let ap = a;
      let sum = 1.0 / a;
      let delta = sum;
      for (let i = 0; i < 300; i++) {
        ap += 1.0;
        delta *= x / ap;
        sum += delta;
        if (Math.abs(delta) < Math.abs(sum) * 1e-14) break;
      }
      const pVal = sum * Math.exp(-x + a * Math.log(x) - gln);
      return Math.max(0.0, Math.min(1.0, 1.0 - pVal));
    }
    let b = x + 1.0 - a;
    let c = 1.0 / 1e-30;
    let d = 1.0 / b;
    let h = d;
    for (let i = 1; i < 300; i++) {
      const an = -i * (i - a);
      b += 2.0;
      d = an * d + b;
      if (Math.abs(d) < 1e-30) d = 1e-30;
      c = b + an / c;
      if (Math.abs(c) < 1e-30) c = 1e-30;
      d = 1.0 / d;
      const delta = d * c;
      h *= delta;
      if (Math.abs(delta - 1.0) < 1e-14) break;
    }
    const qVal = Math.exp(-x + a * Math.log(x) - gln) * h;
    return Math.max(0.0, Math.min(1.0, qVal));
  }

  /**
   * Extract contiguous Top, Middle, Bottom horizontal bands (up to 360k pixels) preserving 1:1 adjacency.
   */
  function contiguousSample(rgb, width, height, targetPixels = 360000) {
    if (width * height <= targetPixels) {
      return { rgb, width, height };
    }
    const nw = width > 900 ? 900 : width;
    const x0 = width > 900 ? Math.floor((width - 900) / 2) : 0;
    const rowsNeeded = Math.max(60, Math.min(height, Math.floor(targetPixels / nw)));
    const band = Math.max(20, Math.floor(rowsNeeded / 3));

    const midY = Math.max(0, Math.floor(height / 2) - Math.floor(band / 2));
    const botY = Math.max(0, height - band);
    const botH = height - botY;
    const nh = band + band + botH;
    const out = new Uint8Array(nw * nh * 3);

    function copyBand(srcStartY, bandRows, dstStartRow) {
      for (let r = 0; r < bandRows; r++) {
        const sOff = ((srcStartY + r) * width + x0) * 3;
        const dOff = (dstStartRow + r) * nw * 3;
        out.set(rgb.subarray(sOff, sOff + nw * 3), dOff);
      }
    }

    copyBand(0, band, 0);
    copyBand(midY, band, band);
    copyBand(botY, botH, band * 2);
    return { rgb: out, width: nw, height: nh };
  }

  function readU32BE(b, o) {
    return (((b[o] << 24) >>> 0) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
  }

  function probeSignature(flat) {
    const lsb = getLsb();
    let signatureDetected = false;
    let sigType = "";
    const meta = {
      encryption: "No Signature Header",
      is_encrypted: false,
      content_type: "Raw Image Data / Unknown Format",
      exact_size_bytes: null,
      filename: null,
      header_magic: null,
      bit_depth: 1,
    };

    if (flat.length < 64) {
      return { signatureDetected, sigType, meta };
    }

    for (const bpc of [1, 2, 4]) {
      const headElems = 32 / bpc;
      const magicElems = 32 / bpc;
      if (flat.length < headElems + magicElems) continue;
      try {
        const lenBytes = lsb.extractLsbBytes(flat, 0, 32, bpc);
        const pLen = readU32BE(lenBytes, 0);
        const maxBits = (flat.length - headElems) * bpc;
        if (!(pLen >= 32 && pLen <= maxBits && pLen % 8 === 0)) continue;

        const magicBytes = lsb.extractLsbBytes(flat, headElems, 32, bpc);
        const magic = String.fromCharCode(magicBytes[0], magicBytes[1], magicBytes[2], magicBytes[3]);
        if (!["STG2", "PWS3", "STGO", "PWS1", "PWS2"].includes(magic)) continue;

        const nBytes = Math.floor(pLen / 8);
        meta.bit_depth = bpc;
        meta.exact_size_bytes = nBytes;

        if (magic === "STG2" || magic === "STGO") {
          signatureDetected = true;
          sigType = `Unencrypted StegoScan Payload (${bpc}-bit LSB)`;
          meta.encryption = "Unencrypted (Plaintext)";
          meta.is_encrypted = false;
          meta.header_magic = magic;

          const sampleBits = Math.min(pLen, 2048 * 8);
          const pb = lsb.extractLsbBytes(flat, headElems, sampleBits, bpc);
          try {
            let obj = null;
            if (magic === "STG2") {
              const flag = pb[4];
              const body = flag === 1 ? getPako().inflate(pb.subarray(5)) : pb.subarray(5);
              const mlen = (body[0] << 8) | body[1];
              obj = JSON.parse(textDecoderLossy.decode(body.subarray(2, 2 + mlen)));
            } else {
              const rawJson = textDecoderLossy.decode(pb.subarray(4));
              if (pLen <= 1024 * 8) {
                obj = JSON.parse(rawJson);
              } else {
                const mt = rawJson.match(/"type"\s*:\s*"([^"]+)"/);
                const mn = rawJson.match(/"(?:name|filename)"\s*:\s*"([^"]+)"/);
                obj = { type: mt ? mt[1] : "file", name: mn ? mn[1] : null };
              }
            }
            const t = (obj && obj.type) || "text";
            let fname = (obj && (obj.name || obj.filename)) || null;
            if (t === "text") {
              meta.content_type = "Text Message";
            } else if (t === "file") {
              fname = fname || "hidden_file";
              meta.content_type = `Document / File (${fname})`;
              meta.filename = fname;
            } else if (t === "image") {
              fname = fname || "hidden_image.png";
              meta.content_type = `Hidden Image (${fname})`;
              meta.filename = fname;
            }
          } catch (_) {
            meta.content_type = "Unencrypted Data Package";
          }
          return { signatureDetected, sigType, meta };
        }

        if (magic === "PWS3" || magic === "PWS2" || magic === "PWS1") {
          signatureDetected = true;
          const isAes = magic === "PWS3" || magic === "PWS2";
          sigType = `Password-Protected StegoScan Payload (${bpc}-bit LSB)`;
          meta.encryption = isAes ? "Password Protected (AES-256-GCM)" : "Password Protected (Legacy HMAC-CTR)";
          meta.is_encrypted = true;
          meta.header_magic = magic;
          meta.content_type = "Encrypted Package (Password Required to Decrypt Type)";
          return { signatureDetected, sigType, meta };
        }
      } catch (_) {
        continue;
      }
    }
    return { signatureDetected, sigType, meta };
  }

  function packBitsSlice(flat, start, count) {
    const nBytes = Math.floor(count / 8);
    const out = new Uint8Array(nBytes);
    for (let i = 0; i < nBytes; i++) {
      const o = start + i * 8;
      out[i] =
        ((flat[o] & 1) << 7) |
        ((flat[o + 1] & 1) << 6) |
        ((flat[o + 2] & 1) << 5) |
        ((flat[o + 3] & 1) << 4) |
        ((flat[o + 4] & 1) << 3) |
        ((flat[o + 5] & 1) << 2) |
        ((flat[o + 6] & 1) << 1) |
        (flat[o + 7] & 1);
    }
    return out;
  }

  function startsWithBytes(buf, sig) {
    if (buf.length < sig.length) return false;
    for (let i = 0; i < sig.length; i++) if (buf[i] !== sig[i]) return false;
    return true;
  }

  function structuralHeadProbe(rawFlat) {
    if (rawFlat.length < 128) return { hit: false, msg: "", meta: {} };

    let zeroCount = 0;
    for (let i = 0; i < 32; i++) if (rawFlat[i] === 0) zeroCount++;
    const headZerosFrac = zeroCount / 32;

    const lenBytes = packBitsSlice(rawFlat, 0, 32);
    const pLen = readU32BE(lenBytes, 0);
    let leadingZeros = 0;
    for (let i = 0; i < 32; i++) {
      if ((rawFlat[i] & 1) === 0) leadingZeros++;
      else break;
    }

    if (pLen >= 32 && pLen <= rawFlat.length - 32 && pLen % 8 === 0) {
      const nBytes = Math.floor(pLen / 8);
      const sampleBits = Math.min(pLen, 8192 * 8);
      const pb = packBitsSlice(rawFlat, 32, sampleBits);
      const uniq = new Set();
      const lim = Math.min(pb.length, 256);
      for (let i = 0; i < lim; i++) uniq.add(pb[i]);

      if (uniq.size >= 4) {
        try {
          const txt = textDecoderStrict.decode(pb);
          let printableCnt = 0;
          for (let i = 0; i < txt.length; i++) {
            const code = txt.charCodeAt(i);
            if ((code >= 32 && code !== 127) || code === 9 || code === 10 || code === 13) printableCnt++;
          }
          const printable = printableCnt / txt.length;
          if (nBytes >= 8 && printable >= 0.92 && (leadingZeros >= 10 || txt.startsWith("{"))) {
            return { hit: true, msg: "Sequential UTF-8 / Structured LSB Payload", meta: { bytes: nBytes, type: "Text / Structured Data" } };
          }
          let allAsciiPrint = true;
          for (let i = 0; i < txt.length; i++) {
            const c = txt.charCodeAt(i);
            if (c < 32 || c > 126) { allAsciiPrint = false; break; }
          }
          if (nBytes >= 4 && nBytes < 8 && allAsciiPrint && leadingZeros >= 22 && headZerosFrac < 0.8) {
            return { hit: true, msg: "Sequential Short ASCII LSB Payload", meta: { bytes: nBytes, type: "Short ASCII Message" } };
          }
        } catch (_) {}

        if (
          startsWithBytes(pb, [0x25, 0x50, 0x44, 0x46]) || // %PDF
          startsWithBytes(pb, [0x50, 0x4b, 0x03, 0x04]) || // PK..
          startsWithBytes(pb, [0x89, 0x50, 0x4e, 0x47]) || // .PNG
          startsWithBytes(pb, [0x1f, 0x8b, 0x08]) ||       // gzip
          startsWithBytes(pb, [0x78, 0x9c])                // zlib
        ) {
          return { hit: true, msg: "Sequential Embedded File Signature", meta: { bytes: nBytes, type: "Embedded Binary File" } };
        }

        if (leadingZeros >= 14 && headZerosFrac < 0.5 && nBytes >= 24) {
          const hist = new Int32Array(256);
          for (let i = 0; i < pb.length; i++) hist[pb[i]]++;
          let byteEnt = 0;
          for (let i = 0; i < 256; i++) {
            if (hist[i] > 0) {
              const p = hist[i] / pb.length;
              byteEnt -= p * Math.log2(p);
            }
          }
          let transCnt = 0;
          for (let i = 1; i < sampleBits; i++) {
            if ((rawFlat[32 + i] & 1) !== (rawFlat[31 + i] & 1)) transCnt++;
          }
          const trans = sampleBits > 1 ? transCnt / (sampleBits - 1) : 0;
          if (byteEnt >= 4.5 && trans >= 0.35 && trans <= 0.65) {
            return { hit: true, msg: "Sequential Encrypted / High-Entropy LSB Payload", meta: { bytes: nBytes, type: "Encrypted / Compressed Binary" } };
          }
        }
      }
    }

    // Raw headerless printable ASCII stream at bit 0
    if (rawFlat.length >= 512) {
      const headBytes = packBitsSlice(rawFlat, 0, 512);
      const nullIdx = headBytes.indexOf(0);
      const isOkAscii = (arr) => {
        const u = new Set();
        for (let i = 0; i < arr.length; i++) {
          const b = arr[i];
          if (!((b >= 32 && b <= 126) || b === 9 || b === 10 || b === 13)) return 0;
          u.add(b);
        }
        return u.size;
      };
      if (nullIdx >= 8 && nullIdx <= 64) {
        const cand = headBytes.subarray(0, nullIdx);
        if (isOkAscii(cand) >= 4) {
          return { hit: true, msg: "Raw Headerless ASCII LSB Stream (Null-Terminated)", meta: { bytes: cand.length, type: "Raw ASCII Text" } };
        }
      } else {
        const cand = headBytes.subarray(0, 24);
        if (isOkAscii(cand) >= 6) {
          return { hit: true, msg: "Raw Headerless ASCII LSB Stream", meta: { bytes: cand.length, type: "Raw ASCII Text" } };
        }
      }
    }

    return { hit: false, msg: "", meta: {} };
  }

  function chiPairAnalysis(flat, start = 0, end = flat.length) {
    const counts = new Float64Array(256);
    for (let i = start; i < end; i++) counts[flat[i]]++;
    let df = 0;
    let stat = 0;
    for (let k = 0; k < 256; k += 2) {
      const c0 = counts[k];
      const c1 = counts[k + 1];
      const tot = c0 + c1;
      if (tot >= 10) {
        df++;
        const d = c0 - c1;
        stat += (d * d) / tot;
      }
    }
    if (df < 8) return { stat: 0.0, p: 0.0, ratio: 999.0 };
    const pExact = gammaincc(df / 2.0, stat / 2.0);
    return { stat, p: pExact, ratio: stat / df };
  }

  function ws1dHead(seq) {
    const n = seq.length;
    if (n < 256) return [0.0, false];
    let smCount = 0;
    const total = n - 2;
    for (let i = 1; i < n - 1; i++) {
      const c = seq[i], lt = seq[i - 1], rt = seq[i + 1];
      const vmin = Math.min(c, lt, rt);
      const vmax = Math.max(c, lt, rt);
      const ptp = vmax - vmin;
      if (vmin > 1 && vmax < 254 && ptp > 0 && ptp <= 40) smCount++;
    }
    if (smCount < 100 || smCount / total < 0.05) return [0.0, false];
    let num = 0.0, den = 0.0;
    for (let i = 1; i < n - 1; i++) {
      const c = seq[i], lt = seq[i - 1], rt = seq[i + 1];
      const vmin = Math.min(c, lt, rt);
      const vmax = Math.max(c, lt, rt);
      const ptp = vmax - vmin;
      if (vmin > 1 && vmax < 254 && ptp > 0 && ptp <= 40) {
        const pred = 0.5 * (lt + rt);
        const flipped = c ^ 1;
        const vari = 0.5 * ((lt - pred) * (lt - pred) + (rt - pred) * (rt - pred));
        const w = 1.0 / (5.0 + vari);
        const cf = c - flipped;
        num += w * cf * (c - pred);
        den += w * cf * cf;
      }
    }
    if (den < 1e-6) return [0.0, false];
    const beta = num / den;
    return [Math.max(0.0, Math.min(1.0, 2.0 * beta)), true];
  }

  function spa1dHead(seq) {
    const n = seq.length;
    if (n < 512) return [0.0, false];
    let nat = 0;
    const pairs = n - 1;
    let P = 0, Z = 0, W = 0, X = 0, Y = 0;
    for (let i = 0; i < pairs; i++) {
      const u = seq[i], v = seq[i + 1];
      const d = Math.abs(u - v);
      if (u > 1 && u < 254 && v > 1 && v < 254) {
        if (d > 0 && d <= 30) nat++;
        if (d <= 40) {
          P++;
          if (u === v) Z++;
          else if ((u >> 1) === (v >> 1)) W++;
          const vEven = (v & 1) === 0;
          if ((vEven && u < v) || (!vEven && u > v)) X++;
          else if ((vEven && u > v) || (!vEven && u < v)) Y++;
        }
      }
    }
    if (nat < 150 || nat / pairs < 0.05 || P < 200) return [0.0, false];
    const a = 0.5 * (W + Z);
    const b = 2.0 * X - P;
    const c = Y - X;
    if (Math.abs(a) < 1e-10) return [0.0, false];
    const disc = b * b - 4.0 * a * c;
    if (disc < 0) return [0.0, false];
    const sq = Math.sqrt(disc);
    const r1 = (-b + sq) / (2.0 * a);
    const r2 = (-b - sq) / (2.0 * a);
    const valid = [r1, r2].filter((r) => r >= -0.25 && r <= 1.35);
    if (valid.length === 0) return [0.0, false];
    const best = valid.length === 2 ? (Math.abs(valid[0]) < Math.abs(valid[1]) ? valid[0] : valid[1]) : valid[0];
    return [Math.max(0.0, Math.min(1.0, best)), true];
  }

  function slidingWindowChiAnalysis(rawFlat, windowSize = 4096) {
    if (rawFlat.length < windowSize * 4) return { hit: false, headChi: 0.0, tailChi: 0.0 };

    const nTriplets = Math.floor(rawFlat.length / 3);
    const nPixHead = Math.min(nTriplets, 1365);

    // Branch 1: Solid/flat-top sequential LSB cliff (where df < 6 gives chi ratio >= 900)
    if (nPixHead >= 512) {
      let headTot = 0, headDirty = 0;
      let tailTot = 0, tailDirty = 0;
      const tailStartPx = Math.floor(nTriplets * 0.65);
      for (let ch = 0; ch < 3; ch++) {
        const nb = Math.floor(nPixHead / 64);
        for (let blk = 0; blk < nb; blk++) {
          const base = blk * 64;
          const msb0 = rawFlat[base * 3 + ch] >> 1;
          let sameMsb = true;
          let tr = 0;
          let prevLsb = rawFlat[base * 3 + ch] & 1;
          for (let j = 1; j < 64; j++) {
            const val = rawFlat[(base + j) * 3 + ch];
            if ((val >> 1) !== msb0) { sameMsb = false; break; }
            const curLsb = val & 1;
            if (curLsb !== prevLsb) tr++;
            prevLsb = curLsb;
          }
          if (sameMsb) {
            headTot++;
            if (tr >= 18 && tr <= 46) headDirty++;
          }
        }
        const tLen = Math.min(nTriplets - tailStartPx, 4096);
        const nbt = Math.floor(tLen / 64);
        for (let blk = 0; blk < nbt; blk++) {
          const base = tailStartPx + blk * 64;
          const msb0 = rawFlat[base * 3 + ch] >> 1;
          let sameMsb = true;
          let tr = 0;
          let prevLsb = rawFlat[base * 3 + ch] & 1;
          for (let j = 1; j < 64; j++) {
            const val = rawFlat[(base + j) * 3 + ch];
            if ((val >> 1) !== msb0) { sameMsb = false; break; }
            const curLsb = val & 1;
            if (curLsb !== prevLsb) tr++;
            prevLsb = curLsb;
          }
          if (sameMsb) {
            tailTot++;
            if (tr >= 3 && tr <= 48) tailDirty++;
          }
        }
      }
      if (headTot >= 12 && headDirty / headTot >= 0.70) {
        if (tailTot < 8 || tailDirty / tailTot <= 0.15) {
          return { hit: true, headChi: 1.0, tailChi: 99.0 };
        }
      }
    }

    // Branch 2: Offset-0 Chi-Square PoV cliff + head spatial LSB disruption confirmation
    const w0Res = chiPairAnalysis(rawFlat, 0, windowSize);
    if (w0Res.ratio >= 900 || w0Res.ratio > 1.38 || w0Res.p < 0.03) {
      return { hit: false, headChi: w0Res.ratio < 900 ? w0Res.ratio : 0.0, tailChi: 0.0 };
    }
    const tailStart = Math.max(windowSize * 4, Math.floor(rawFlat.length * 0.75));
    const tailEnd = Math.min(rawFlat.length, tailStart + windowSize * 4);
    const tailRes = chiPairAnalysis(rawFlat, tailStart, tailEnd);
    if (tailRes.ratio >= 900 || tailRes.ratio < 2.5 || tailRes.ratio / Math.max(w0Res.ratio, 0.1) < 2.4) {
      return { hit: false, headChi: w0Res.ratio, tailChi: tailRes.ratio };
    }

    const headEsts = [];
    const chBuf = new Uint8Array(nPixHead);
    for (let c = 0; c < 3; c++) {
      for (let i = 0, p = c; i < nPixHead; i++, p += 3) chBuf[i] = rawFlat[p];
      const [wv, wok] = ws1dHead(chBuf);
      const [sv, sok] = spa1dHead(chBuf);
      if (wok && sok) headEsts.push(0.5 * (wv + sv));
      else if (wok) headEsts.push(wv);
      else if (sok) headEsts.push(sv);
    }

    const nb = Math.floor(windowSize / 64);
    let headFlatTot = 0, headFlatDirty = 0;
    for (let blk = 0; blk < nb; blk++) {
      const base = blk * 64;
      const msb0 = rawFlat[base] >> 1;
      let sameMsb = true;
      let tr = 0;
      let prevLsb = rawFlat[base] & 1;
      for (let j = 1; j < 64; j++) {
        const val = rawFlat[base + j];
        if ((val >> 1) !== msb0) { sameMsb = false; break; }
        const curLsb = val & 1;
        if (curLsb !== prevLsb) tr++;
        prevLsb = curLsb;
      }
      if (sameMsb) {
        headFlatTot++;
        if (tr >= 15 && tr <= 48) headFlatDirty++;
      }
    }

    let estOk = false;
    if (headEsts.length >= 2) {
      const sorted = [...headEsts].sort((a, b) => a - b);
      const med = sorted.length % 2 === 1 ? sorted[(sorted.length - 1) >> 1] : 0.5 * (sorted[sorted.length / 2 - 1] + sorted[sorted.length / 2]);
      estOk = med >= 0.45;
    } else if (headEsts.length === 1) {
      estOk = headEsts[0] >= 0.55;
    }
    const flatHeadOk = headFlatTot >= 4 && headFlatDirty / headFlatTot >= 0.50;
    return { hit: estOk || flatHeadOk, headChi: w0Res.ratio, tailChi: tailRes.ratio };
  }

  function extractChannel(rgb, chIdx) {
    const n = Math.floor(rgb.length / 3);
    const ch = new Uint8Array(n);
    for (let i = 0, p = chIdx; i < n; i++, p += 3) ch[i] = rgb[p];
    return ch;
  }

  function lsbBalance(ch) {
    let ones = 0;
    for (let i = 0; i < ch.length; i++) ones += ch[i] & 1;
    const total = ch.length;
    return { ratio: total ? ones / total : 0, ones, zeros: total - ones };
  }

  function lsbEntropy(ch) {
    let ones = 0;
    for (let i = 0; i < ch.length; i++) ones += ch[i] & 1;
    const p1 = ch.length ? ones / ch.length : 0;
    const p0 = 1.0 - p1;
    let ent = 0;
    if (p0 > 0) ent -= p0 * Math.log2(p0);
    if (p1 > 0) ent -= p1 * Math.log2(p1);
    return ent;
  }

  function regionLsbStatistics(ch, parts = 20) {
    const n = ch.length;
    const section = Math.floor(n / parts);
    if (section === 0) {
      return [lsbBalance(ch).ratio];
    }
    const ratios = [];
    for (let i = 0; i < parts; i++) {
      const s = i * section;
      const e = i === parts - 1 ? n : (i + 1) * section;
      let ones = 0;
      for (let j = s; j < e; j++) ones += ch[j] & 1;
      ratios.push(ones / (e - s));
    }
    return ratios;
  }

  function calRegionDifference(ch) {
    const ratios = regionLsbStatistics(ch, 20);
    if (ratios.length < 2) return { ratios, avgDiff: 0 };
    let sum = 0;
    for (let i = 0; i < ratios.length - 1; i++) sum += Math.abs(ratios[i] - ratios[i + 1]);
    return { ratios, avgDiff: sum / (ratios.length - 1) };
  }

  function rsSteganalysis(ch) {
    const n = ch.length;
    if (n < 400) return [0.0, false];
    const numGroups = Math.floor(n / 4);

    // Filter out 0/1 and 254/255 boundaries and collect f_orig <= 120
    const g0 = [], g1 = [], g2 = [], g3 = [];
    let totalValidBound = 0;
    let validTexCount = 0;
    for (let i = 0; i < numGroups * 4; i += 4) {
      const a = ch[i], b = ch[i + 1], c = ch[i + 2], d = ch[i + 3];
      if (a > 1 && a < 254 && b > 1 && b < 254 && c > 1 && c < 254 && d > 1 && d < 254) {
        totalValidBound++;
        const fOrig = Math.abs(b - a) + Math.abs(c - b) + Math.abs(d - c);
        if (fOrig <= 120) {
          if (fOrig > 0) validTexCount++;
          g0.push(a); g1.push(b); g2.push(c); g3.push(d);
        }
      }
    }
    if (totalValidBound < 400) return [0.0, false];
    if (validTexCount / totalValidBound < 0.05 || validTexCount < 500) return [0.0, false];

    const m = g0.length;
    const F1 = (x) => ((x & 1) === 0 ? x + 1 : x - 1);
    const Fn1 = (x) => ((x & 1) === 1 ? x + 1 : x - 1);

    let rm = 0, sm = 0, rnm = 0, snm = 0;
    let rmInv = 0, smInv = 0, rnmInv = 0, snmInv = 0;

    for (let i = 0; i < m; i++) {
      const a = g0[i], b = g1[i], c = g2[i], d = g3[i];
      const f0 = Math.abs(b - a) + Math.abs(c - b) + Math.abs(d - c);

      const bf1 = F1(b), cf1 = F1(c);
      const fm = Math.abs(bf1 - a) + Math.abs(cf1 - bf1) + Math.abs(d - cf1);
      if (fm > f0) rm++; else if (fm < f0) sm++;

      const bfn = Fn1(b), cfn = Fn1(c);
      const fnm = Math.abs(bfn - a) + Math.abs(cfn - bfn) + Math.abs(d - cfn);
      if (fnm > f0) rnm++; else if (fnm < f0) snm++;

      const ai = F1(a), bi = bf1, ci = cf1, di = F1(d);
      const fi0 = Math.abs(bi - ai) + Math.abs(ci - bi) + Math.abs(di - ci);

      const bi_m = F1(bi), ci_m = F1(ci);
      const fim = Math.abs(bi_m - ai) + Math.abs(ci_m - bi_m) + Math.abs(di - ci_m);
      if (fim > fi0) rmInv++; else if (fim < fi0) smInv++;

      const bi_n = Fn1(bi), ci_n = Fn1(ci);
      const finm = Math.abs(bi_n - ai) + Math.abs(ci_n - bi_n) + Math.abs(di - ci_n);
      if (finm > fi0) rnmInv++; else if (finm < fi0) snmInv++;
    }

    const d0 = (rm - sm) / m;
    const d0n = (rnm - snm) / m;
    const d1 = (rmInv - smInv) / m;
    const d1n = (rnmInv - snmInv) / m;

    const a = 2.0 * (d1 + d0);
    const b = (d0n - d1n) - d1 - 3.0 * d0;
    const c = d0 - d0n;

    let x = 0.0;
    if (Math.abs(a) < 1e-10) {
      x = Math.abs(b) < 1e-10 ? 0.0 : -c / b;
    } else {
      const disc = b * b - 4.0 * a * c;
      if (disc >= 0) {
        const sq = Math.sqrt(disc);
        const r1 = (-b + sq) / (2.0 * a);
        const r2 = (-b - sq) / (2.0 * a);
        x = Math.abs(r1) < Math.abs(r2) ? r1 : r2;
      }
    }
    if (Math.abs(x - 0.5) < 1e-6) return [0.0, true];
    const ratio = x / (x - 0.5);
    return [Math.max(0.0, Math.min(1.0, ratio)), true];
  }

  function samplePairsAnalysis(ch, w, h) {
    let natCount = 0;
    let totalPairs = 0;
    let P = 0, Z = 0, W = 0, X = 0, Y = 0;

    for (let row = 0; row < h; row++) {
      const rowBase = row * w;
      for (let col = 0; col < w - 1; col++) {
        totalPairs++;
        const u = ch[rowBase + col];
        const v = ch[rowBase + col + 1];
        if (u > 1 && u < 254 && v > 1 && v < 254) {
          const d = Math.abs(u - v);
          if (d > 0 && d <= 30) natCount++;
          if (d <= 40) {
            P++;
            if (u === v) Z++;
            else if ((u >> 1) === (v >> 1)) W++;
            if (((v & 1) === 0 && u < v) || ((v & 1) === 1 && u > v)) X++;
            if (((v & 1) === 0 && u > v) || ((v & 1) === 1 && u < v)) Y++;
          }
        }
      }
    }

    if (totalPairs === 0 || natCount / totalPairs < 0.03 || P < 500) {
      return [0.0, false];
    }

    const a = 0.5 * (W + Z);
    const b = 2.0 * X - P;
    const c = Y - X;
    if (Math.abs(a) < 1e-10) return [0.0, true];
    const disc = b * b - 4.0 * a * c;
    if (disc < 0) return [0.0, true];

    const sq = Math.sqrt(disc);
    const r1 = (-b + sq) / (2.0 * a);
    const r2 = (-b - sq) / (2.0 * a);
    const valid = [r1, r2].filter((r) => r >= -0.25 && r <= 1.05);
    if (valid.length === 0) return [0.0, true];
    const best = Math.abs(valid[0]) < Math.abs(valid[valid.length - 1]) ? valid[0] : valid[valid.length - 1];
    return [Math.max(0.0, Math.min(1.0, best)), true];
  }

  function weightedStegoAnalysis(ch, w, h) {
    if (h < 4 || w < 4) return [0.0, false];
    const innerTotal = (h - 2) * (w - 2);
    let smoothCount = 0;
    let num = 0.0;
    let den = 0.0;

    for (let y = 1; y < h - 1; y++) {
      const rUp = (y - 1) * w;
      const rCur = y * w;
      const rDn = (y + 1) * w;
      for (let x = 1; x < w - 1; x++) {
        const c = ch[rCur + x];
        const up = ch[rUp + x];
        const dn = ch[rDn + x];
        const lt = ch[rCur + x - 1];
        const rt = ch[rCur + x + 1];

        if (
          c > 1 && c < 254 &&
          up > 1 && up < 254 &&
          dn > 1 && dn < 254 &&
          lt > 1 && lt < 254 &&
          rt > 1 && rt < 254
        ) {
          const mn = Math.min(c, up, dn, lt, rt);
          const mx = Math.max(c, up, dn, lt, rt);
          const ptp = mx - mn;
          if (ptp > 0 && ptp <= 40) {
            smoothCount++;
            const pred = 0.25 * (up + dn + lt + rt);
            const fl = c ^ 1;
            const vr = 0.25 * ((up - pred) ** 2 + (dn - pred) ** 2 + (lt - pred) ** 2 + (rt - pred) ** 2);
            const wt = 1.0 / (5.0 + vr);
            const diffCF = c - fl;
            num += wt * diffCF * (c - pred);
            den += wt * diffCF * diffCF;
          }
        }
      }
    }

    if (smoothCount < 1500 || smoothCount / innerTotal < 0.03) return [0.0, false];
    const beta = num / (den + 1e-10);
    return [Math.max(0.0, Math.min(1.0, 2.0 * beta)), true];
  }

  function medianAdjacentGrad(ch, w, h) {
    // Histograms of abs diffs in 0..255 give exact O(N) median without sorting huge arrays!
    const hist = new Uint32Array(256);
    let total = 0;
    for (let y = 0; y < h; y++) {
      const row = y * w;
      for (let x = 0; x < w - 1; x++) {
        hist[Math.abs(ch[row + x + 1] - ch[row + x])]++;
        total++;
      }
    }
    if (total === 0) return 0;
    const mid = total >> 1;
    let acc = 0;
    for (let v = 0; v < 256; v++) {
      acc += hist[v];
      if (acc > mid) return v;
    }
    return 0;
  }

  function flatRegionLsbAnomaly(rgb) {
    let totalBlocks = 0;
    let totalConst = 0;
    let totalDirty = 0;

    for (let c = 0; c < 3; c++) {
      const ch = extractChannel(rgb, c);
      const nWin = Math.min(Math.floor(ch.length / 64), 10000);
      if (nWin < 10) continue;
      totalBlocks += nWin;

      for (let wIdx = 0; wIdx < nWin; wIdx++) {
        const base = wIdx * 64;
        const firstMsb = ch[base] >> 1;
        let isConst = true;
        for (let k = 1; k < 64; k++) {
          if ((ch[base + k] >> 1) !== firstMsb) {
            isConst = false;
            break;
          }
        }
        if (!isConst) continue;
        totalConst++;
        let trans = 0;
        let prev = ch[base] & 1;
        for (let k = 1; k < 64; k++) {
          const cur = ch[base + k] & 1;
          if (cur !== prev) trans++;
          prev = cur;
        }
        if (trans >= 3 && trans <= 42) totalDirty++;
      }
    }

    if (totalBlocks === 0 || totalConst < 50 || totalConst / totalBlocks < 0.15) {
      return { ratio: 0.0, dirty: 0, constBlocks: totalConst };
    }
    return { ratio: totalDirty / totalConst, dirty: totalDirty, constBlocks: totalConst };
  }

  function buildBitplanesB64(rgb, width, height, maxWidth = 800) {
    const codec = getCodec();
    if (!codec) {
      return { red: "", green: "", blue: "", combined: "" };
    }
    const scaled = codec.resizeRgbNearest(rgb, width, height, maxWidth);
    const sw = scaled.width;
    const sh = scaled.height;
    const srgb = scaled.rgb;
    const nPx = sw * sh;

    const rGray = new Uint8Array(nPx);
    const gGray = new Uint8Array(nPx);
    const bGray = new Uint8Array(nPx);
    const combRgb = new Uint8Array(nPx * 3);

    for (let i = 0; i < nPx; i++) {
      const j = i * 3;
      const rv = (srgb[j] & 1) * 255;
      const gv = (srgb[j + 1] & 1) * 255;
      const bv = (srgb[j + 2] & 1) * 255;
      rGray[i] = rv;
      gGray[i] = gv;
      bGray[i] = bv;
      combRgb[j] = rv;
      combRgb[j + 1] = gv;
      combRgb[j + 2] = bv;
    }

    return {
      red: codec.bytesToBase64(codec.encodeGrayToPng(rGray, sw, sh)),
      green: codec.bytesToBase64(codec.encodeGrayToPng(gGray, sw, sh)),
      blue: codec.bytesToBase64(codec.encodeGrayToPng(bGray, sw, sh)),
      combined: codec.bytesToBase64(codec.encodeRgbToPng(combRgb, sw, sh, 1)),
    };
  }

  /**
   * Full forensic detection pipeline mirroring routes/detect_routes.py.
   */
  function runForensicAnalysis(rgb, width, height, ext = "", isLossyDct = false) {
    const isLossy = Boolean(isLossyDct || ext === "jpg" || ext === "jpeg");
    let warning = "";
    if (isLossy) {
      warning =
        "Note: Lossy JPEG/WebP compression destroys spatial LSB payloads during encoding. Structural payloads and extreme anomalies are still scanned.";
    }

    // 1. Native-resolution head probes
    const sigRes = probeSignature(rgb);
    const seqRes = structuralHeadProbe(rgb);
    const cliffRes = !isLossy ? slidingWindowChiAnalysis(rgb) : { hit: false, headChi: 0.0, tailChi: 0.0 };

    // 2. Contiguous spatial sample (preserving 1:1 adjacent pixels)
    const sample = contiguousSample(rgb, width, height, 360000);
    const cw = sample.width;
    const ch = sample.height;
    const calcRgb = sample.rgb;
    const R = extractChannel(calcRgb, 0);
    const G = extractChannel(calcRgb, 1);
    const B = extractChannel(calcRgb, 2);

    const balR = lsbBalance(R);
    const balG = lsbBalance(G);
    const balB = lsbBalance(B);
    const balanceRatio = (balR.ratio + balG.ratio + balB.ratio) / 3.0;

    const regR = calRegionDifference(R);
    const regG = calRegionDifference(G);
    const regB = calRegionDifference(B);
    const regionStart = (regR.ratios[0] + regG.ratios[0] + regB.ratios[0]) / 3.0;
    const regionEnd =
      (regR.ratios[regR.ratios.length - 1] +
        regG.ratios[regG.ratios.length - 1] +
        regB.ratios[regB.ratios.length - 1]) /
      3.0;
    const regionDifference = Math.max(
      regR.avgDiff,
      regG.avgDiff,
      regB.avgDiff,
      (regR.avgDiff + regG.avgDiff + regB.avgDiff) / 3.0
    );

    const entropyAvg = (lsbEntropy(R) + lsbEntropy(G) + lsbEntropy(B)) / 3.0;

    // 3. Corrected Pearson Chi-Square PoV
    let bestChi = chiPairAnalysis(R);
    for (const arr of [G, B, calcRgb]) {
      const cRes = chiPairAnalysis(arr);
      if (cRes.p > bestChi.p) bestChi = cRes;
    }

    // 5. Flat-Region / Document / Screenshot LSB Anomaly Check
    const flatRes = flatRegionLsbAnomaly(calcRgb);
    let zeroCount = 0;
    let zeroTotal = 0;
    for (const chArr of [R, G, B]) {
      for (let y = 0; y < ch; y++) {
        const rowOff = y * cw;
        for (let x = 0; x < cw - 1; x++) {
          if (chArr[rowOff + x] === chArr[rowOff + x + 1]) zeroCount++;
        }
        zeroTotal += Math.max(0, cw - 1);
      }
    }
    const zeroFrac = zeroTotal > 0 ? zeroCount / zeroTotal : 0.0;
    const nTotalPx = width * height;

    // 4. Multi-Estimator Statistical Ensemble (RS + SPA + WS) per channel
    const channelAgreements = [];
    const rsVals = [], spaVals = [], wsVals = [];
    for (const chArr of [R, G, B]) {
      const gradMed = medianAdjacentGrad(chArr, cw, ch);
      const thresh = gradMed >= 5.0 ? 0.080 : 0.045;

      const [rv, rf] = rsSteganalysis(chArr);
      const [sv, sf] = samplePairsAnalysis(chArr, cw, ch);
      const [wv, wf] = weightedStegoAnalysis(chArr, cw, ch);

      rsVals.push(rf ? rv : 0.0);
      spaVals.push(sf ? sv : 0.0);
      wsVals.push(wf ? wv : 0.0);

      if (isLossy) {
        if (rf && sf && wf && Math.min(rv, sv, wv) >= 0.20) {
          const sorted3 = [rv, sv, wv].sort((a, b) => a - b);
          const medC = sorted3[1];
          const chScore = Math.min(100, Math.floor(45 + medC * 140));
          channelAgreements.push([chScore, medC, gradMed]);
        }
        continue;
      }

      if ((zeroFrac >= 0.45 || gradMed === 0.0) && flatRes.constBlocks >= 50 && flatRes.ratio < 0.14) {
        continue;
      }

      if (nTotalPx < 50000 && !(rf && sf && wf && Math.min(rv, sv, wv) >= 0.08)) {
        continue;
      }

      const active = [];
      if (rf) active.push(rv);
      if (sf) active.push(sv);
      if (wf) active.push(wv);

      if (active.length >= 2) {
        const aboveT = active.filter((v) => v >= thresh).length;
        if (aboveT >= 2) {
          const desc = [...active].sort((a, b) => b - a);
          if (desc[0] > 0.50 && desc[1] < 0.08 && (desc.length < 3 || desc[2] < 0.05)) {
            continue;
          }
          const sorted = [...active].sort((a, b) => a - b);
          const medC =
            sorted.length % 2 === 1
              ? sorted[(sorted.length - 1) >> 1]
              : 0.5 * (sorted[sorted.length / 2 - 1] + sorted[sorted.length / 2]);
          const chScore = Math.min(100, Math.floor(45 + medC * 140));
          channelAgreements.push([chScore, medC, gradMed]);
        }
      }
    }

    if (channelAgreements.length === 1 && channelAgreements[0][2] >= 5.0 && channelAgreements[0][1] < 0.16) {
      channelAgreements.length = 0;
    }

    const rsMax = Math.max(0, ...rsVals);
    const spaMax = Math.max(0, ...spaVals);
    const wsMax = Math.max(0, ...wsVals);

    // 6. Score & Reasons Aggregation
    let score = 0;
    const reasons = [];
    let estPayloadRatio = 0.0;

    if (channelAgreements.length > 0) {
      let best = channelAgreements[0];
      for (const pair of channelAgreements) if (pair[0] > best[0]) best = pair;
      score = Math.max(score, best[0]);
      estPayloadRatio = Math.max(estPayloadRatio, best[1]);
      const estKbStat = ((rgb.length / 8.0) * best[1]) / 1024.0;
      reasons.push(
        `Multi-estimator consensus (RS: ${(rsMax * 100).toFixed(1)}%, SPA: ${(spaMax * 100).toFixed(1)}%, WS: ${(wsMax * 100).toFixed(1)}%): ` +
          `hidden payload estimated at ~${(best[1] * 100).toFixed(1)}% of capacity (~${estKbStat.toFixed(1)} KB)`
      );
    }

    if (!isLossy && flatRes.ratio >= 0.14 && flatRes.dirty >= 25) {
      score = Math.max(score, 85);
      estPayloadRatio = Math.max(estPayloadRatio, Math.min(1.0, flatRes.ratio * 0.25));
      reasons.push(
        `Flat-tone LSB corruption detected in ${flatRes.dirty.toLocaleString()} of ${flatRes.constBlocks.toLocaleString()} uniform blocks ` +
          `(${(flatRes.ratio * 100).toFixed(1)}% affected)`
      );
    }

    if (seqRes.hit) {
      score = Math.max(score, 95);
      const seqBytes = seqRes.meta.bytes || 0;
      if (seqBytes) {
        estPayloadRatio = Math.max(estPayloadRatio, Math.min(1.0, (seqBytes * 8) / Math.max(1, rgb.length)));
      }
      reasons.push(`Structural sequential LSB header detected: ${seqRes.msg} (~${seqBytes.toLocaleString()} bytes)`);
    }

    if (cliffRes.hit) {
      score = Math.max(score, 80);
      estPayloadRatio = Math.max(estPayloadRatio, 0.02);
      reasons.push(
        `Sliding-window Chi-Square PoV cliff detected (head χ²/df=${cliffRes.headChi.toFixed(2)} vs tail ${cliffRes.tailChi.toFixed(2)})`
      );
    }

    const hasPrimarySignal = score >= 35;
    if (hasPrimarySignal) {
      if (bestChi.p >= 0.15 && bestChi.ratio <= 1.25) {
        score = Math.min(100, score + 10);
        reasons.push(`Chi-Square PoV confirms LSB parity equalization (χ²/df = ${bestChi.ratio.toFixed(2)}, p = ${bestChi.p.toFixed(4)})`);
      }
      if (regionDifference > 0.018) {
        score = Math.min(100, score + 10);
        reasons.push(`Localized sequential LSB variance detected across slices (diff: ${regionDifference.toFixed(4)})`);
      }
      if (entropyAvg >= 0.995 && Math.abs(balanceRatio - 0.5) < 0.005) {
        reasons.push(`Near-maximum LSB entropy (${entropyAvg.toFixed(4)}) with 50:50 parity distribution`);
      }
    }

    const payloadMeta = sigRes.meta;
    if (sigRes.signatureDetected) {
      score = 100;
      reasons.unshift(`Pinpoint Steganography Signature Found: Verified ${sigRes.sigType}`);
      if (payloadMeta.exact_size_bytes) {
        estPayloadRatio = Math.max(
          estPayloadRatio,
          Math.min(1.0, (payloadMeta.exact_size_bytes * 8) / Math.max(1, rgb.length))
        );
      }
    }

    if (!sigRes.signatureDetected && score >= 35) {
      if (seqRes.hit) {
        payloadMeta.encryption = "External / Headerless Sequential LSB";
        payloadMeta.content_type = seqRes.meta.type || "Headerless Sequential Data";
        payloadMeta.exact_size_bytes = seqRes.meta.bytes;
      } else if (!isLossy && flatRes.ratio >= 0.14 && flatRes.dirty >= 25) {
        payloadMeta.encryption = "Headerless / PRNG Scattered LSB";
        payloadMeta.content_type = "Hidden LSB Stream in Flat/Graphic Image";
      } else {
        payloadMeta.encryption = "External or PRNG-Scattered LSB Stream";
        payloadMeta.content_type = "Distributed Steganographic Payload";
      }
    }

    if (estPayloadRatio === 0.0 && !hasPrimarySignal) {
      const medArr = [rsMax, spaMax, wsMax].sort((a, b) => a - b);
      estPayloadRatio = medArr[1];
    }

    const rsEstimatedKb = ((rgb.length / 8.0) * estPayloadRatio) / 1024.0;
    score = Math.max(0, Math.min(100, Math.round(score)));

    let status;
    if (score >= 60) status = "Strong Indicators of Hidden Data";
    else if (score >= 35) status = "Possible Hidden Data";
    else status = "No Strong Indicators of Hidden Data";

    let totalOnes = 0;
    for (let i = 0; i < calcRgb.length; i++) totalOnes += calcRgb[i] & 1;
    const totalBits = calcRgb.length;
    const ratio = totalBits ? Number((totalOnes / totalBits).toFixed(4)) : 0.0;
    const bitplanes = buildBitplanesB64(calcRgb, cw, ch, 800);

    return {
      chi_stat: Number(bestChi.stat.toFixed(2)),
      p_value: Number(bestChi.p.toFixed(6)),
      chi_ratio: Number(bestChi.ratio.toFixed(3)),
      lsb_ratio: ratio,
      ones: totalOnes,
      zeros: totalBits - totalOnes,
      total: totalBits,
      suspected: score >= 35,
      chi_p: Number(bestChi.p.toFixed(6)),
      chi_detected: Boolean((bestChi.p >= 0.15 && bestChi.ratio <= 1.25) || cliffRes.hit),
      lsb_plane: bitplanes.red,
      bitplanes,
      confidence: score,
      status,
      score,
      reasons,
      signature_detected: sigRes.signatureDetected,
      sig_type: sigRes.sigType,
      payload_meta: payloadMeta,
      rs_payload_ratio: Number(rsMax.toFixed(4)),
      spa_payload_ratio: Number(spaMax.toFixed(4)),
      ws_payload_ratio: Number(wsMax.toFixed(4)),
      flat_anomaly_ratio: Number(flatRes.ratio.toFixed(4)),
      sequential_detected: Boolean(seqRes.hit || cliffRes.hit),
      est_payload_ratio: Number(estPayloadRatio.toFixed(4)),
      rs_estimated_kb: Number(rsEstimatedKb.toFixed(2)),
      region_start: Number(regionStart.toFixed(6)),
      region_end: Number(regionEnd.toFixed(6)),
      region_difference: Number(regionDifference.toFixed(6)),
      balance_ratio: Number(balanceRatio.toFixed(4)),
      lsb_entropy: Number(entropyAvg.toFixed(4)),
      width,
      height,
      warning,
    };
  }

  const api = {
    gammaincc,
    contiguousSample,
    probeSignature,
    structuralHeadProbe,
    chiPairAnalysis,
    slidingWindowChiAnalysis,
    rsSteganalysis,
    samplePairsAnalysis,
    weightedStegoAnalysis,
    flatRegionLsbAnomaly,
    runForensicAnalysis,
  };

  root.StegoForensics = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof self !== "undefined" ? self : globalThis);
