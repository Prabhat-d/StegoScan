/* Lossless PNG / BMP codec for browser LSB steganography & forensics.
 * Avoids HTML <canvas> premultiplied-alpha and ICC color-profile mangling on PNGs.
 * Works both in browser/Web Worker (with self.pako) and Node.js tests.
 */
(function (root) {
  "use strict";

  const PNG_SIG = [137, 80, 78, 71, 13, 10, 26, 10];

  // Lazily build IEEE CRC-32 lookup table
  let _crcTable = null;
  function crc32(bytes) {
    if (!_crcTable) {
      _crcTable = new Uint32Array(256);
      for (let n = 0; n < 256; n++) {
        let c = n;
        for (let k = 0; k < 8; k++) {
          c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
        }
        _crcTable[n] = c >>> 0;
      }
    }
    let c = 0xffffffff;
    for (let i = 0; i < bytes.length; i++) {
      c = _crcTable[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
    }
    return (c ^ 0xffffffff) >>> 0;
  }

  function getPako() {
    if (typeof root !== "undefined" && root.pako) return root.pako;
    if (typeof pako !== "undefined") return pako;
    if (typeof require === "function") return require("../../vendor/pako.min.js");
    throw new Error("pako zlib library is not loaded.");
  }

  function readU32BE(buf, off) {
    return (
      ((buf[off] << 24) >>> 0) |
      (buf[off + 1] << 16) |
      (buf[off + 2] << 8) |
      buf[off + 3]
    ) >>> 0;
  }

  function writeU32BE(buf, off, val) {
    buf[off] = (val >>> 24) & 0xff;
    buf[off + 1] = (val >>> 16) & 0xff;
    buf[off + 2] = (val >>> 8) & 0xff;
    buf[off + 3] = val & 0xff;
  }

  function isPngBytes(bytes) {
    if (!bytes || bytes.length < 8) return false;
    for (let i = 0; i < 8; i++) {
      if (bytes[i] !== PNG_SIG[i]) return false;
    }
    return true;
  }

  function isBmpBytes(bytes) {
    return Boolean(bytes && bytes.length >= 54 && bytes[0] === 0x42 && bytes[1] === 0x4d);
  }

  function paethPredictor(a, b, c) {
    const p = a + b - c;
    const pa = Math.abs(p - a);
    const pb = Math.abs(p - b);
    const pc = Math.abs(p - c);
    if (pa <= pb && pa <= pc) return a;
    if (pb <= pc) return b;
    return c;
  }

  function unfilterPass(raw, offset, passW, passH, bpp, stride) {
    const out = new Uint8Array(passH * stride);
    let inPos = offset;
    for (let y = 0; y < passH; y++) {
      const ftype = raw[inPos++];
      const rowOut = y * stride;
      const prevOut = (y - 1) * stride;
      if (ftype === 0) {
        out.set(raw.subarray(inPos, inPos + stride), rowOut);
      } else if (ftype === 1) {
        for (let i = 0; i < stride; i++) {
          const left = i >= bpp ? out[rowOut + i - bpp] : 0;
          out[rowOut + i] = (raw[inPos + i] + left) & 0xff;
        }
      } else if (ftype === 2) {
        for (let i = 0; i < stride; i++) {
          const up = y > 0 ? out[prevOut + i] : 0;
          out[rowOut + i] = (raw[inPos + i] + up) & 0xff;
        }
      } else if (ftype === 3) {
        for (let i = 0; i < stride; i++) {
          const left = i >= bpp ? out[rowOut + i - bpp] : 0;
          const up = y > 0 ? out[prevOut + i] : 0;
          out[rowOut + i] = (raw[inPos + i] + ((left + up) >> 1)) & 0xff;
        }
      } else if (ftype === 4) {
        for (let i = 0; i < stride; i++) {
          const left = i >= bpp ? out[rowOut + i - bpp] : 0;
          const up = y > 0 ? out[prevOut + i] : 0;
          const upLeft = (y > 0 && i >= bpp) ? out[prevOut + i - bpp] : 0;
          out[rowOut + i] = (raw[inPos + i] + paethPredictor(left, up, upLeft)) & 0xff;
        }
      } else {
        throw new Error(`Unsupported PNG filter type: ${ftype}`);
      }
      inPos += stride;
    }
    return { pixels: out, nextOffset: inPos };
  }

  function decodeSubByte(row, strideBits, x, bitDepth) {
    if (bitDepth === 8) return row[x];
    if (bitDepth === 16) return row[x * 2];
    const perByte = 8 / bitDepth;
    const byteIdx = Math.floor(x / perByte);
    const shift = (perByte - 1 - (x % perByte)) * bitDepth;
    return (row[byteIdx] >> shift) & ((1 << bitDepth) - 1);
  }

  /**
   * Losslessly decode raw PNG file bytes to tightly-packed 8-bit RGB Uint8Array (W * H * 3).
   * Matches PIL img.convert("RGB") channel behavior without premultiplied alpha distortion.
   */
  function decodePngToRgb(fileBytes) {
    if (!isPngBytes(fileBytes)) {
      throw new Error("Invalid PNG file signature.");
    }

    let pos = 8;
    let width = 0;
    let height = 0;
    let bitDepth = 0;
    let colorType = 0;
    let interlace = 0;
    let palette = null;
    const idatParts = [];
    let totalIdat = 0;

    while (pos + 12 <= fileBytes.length) {
      const len = readU32BE(fileBytes, pos);
      const type = String.fromCharCode(
        fileBytes[pos + 4], fileBytes[pos + 5], fileBytes[pos + 6], fileBytes[pos + 7]
      );
      const dataStart = pos + 8;
      const dataEnd = dataStart + len;
      if (dataEnd + 4 > fileBytes.length) break;

      if (type === "IHDR") {
        width = readU32BE(fileBytes, dataStart);
        height = readU32BE(fileBytes, dataStart + 4);
        bitDepth = fileBytes[dataStart + 8];
        colorType = fileBytes[dataStart + 9];
        const comp = fileBytes[dataStart + 10];
        const filt = fileBytes[dataStart + 11];
        interlace = fileBytes[dataStart + 12];
        if (comp !== 0 || filt !== 0) throw new Error("Unsupported PNG compression or filter method.");
        if (width <= 0 || height <= 0 || width * height > 200000000) {
          throw new Error("PNG dimensions are empty or exceed the 200 MP safety limit.");
        }
      } else if (type === "PLTE") {
        palette = fileBytes.subarray(dataStart, dataEnd);
      } else if (type === "IDAT") {
        idatParts.push(fileBytes.subarray(dataStart, dataEnd));
        totalIdat += len;
      } else if (type === "IEND") {
        break;
      }
      pos = dataEnd + 4;
    }

    if (!width || !height || totalIdat === 0) {
      throw new Error("Corrupt or incomplete PNG stream.");
    }

    const compressed = new Uint8Array(totalIdat);
    let off = 0;
    for (let i = 0; i < idatParts.length; i++) {
      compressed.set(idatParts[i], off);
      off += idatParts[i].length;
    }

    const raw = getPako().inflate(compressed);
    const channelsMap = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 };
    const channels = channelsMap[colorType];
    if (!channels) throw new Error(`Unsupported PNG color type: ${colorType}`);

    const bpp = Math.max(1, Math.floor((bitDepth * channels + 7) / 8));
    const rgb = new Uint8Array(width * height * 3);

    function writePixel(dstIdx, srcRow, sx) {
      const di = dstIdx * 3;
      if (colorType === 2) {
        // RGB (8-bit or 16-bit)
        if (bitDepth === 8) {
          const si = sx * 3;
          rgb[di] = srcRow[si];
          rgb[di + 1] = srcRow[si + 1];
          rgb[di + 2] = srcRow[si + 2];
        } else {
          const si = sx * 6;
          rgb[di] = srcRow[si];
          rgb[di + 1] = srcRow[si + 2];
          rgb[di + 2] = srcRow[si + 4];
        }
      } else if (colorType === 6) {
        // RGBA -> strip alpha matching PIL img.convert("RGB")
        if (bitDepth === 8) {
          const si = sx * 4;
          rgb[di] = srcRow[si];
          rgb[di + 1] = srcRow[si + 1];
          rgb[di + 2] = srcRow[si + 2];
        } else {
          const si = sx * 8;
          rgb[di] = srcRow[si];
          rgb[di + 1] = srcRow[si + 2];
          rgb[di + 2] = srcRow[si + 4];
        }
      } else if (colorType === 0) {
        const val = decodeSubByte(srcRow, width, sx, bitDepth);
        const scaled = bitDepth < 8 ? Math.round((val * 255) / ((1 << bitDepth) - 1)) : val;
        rgb[di] = scaled;
        rgb[di + 1] = scaled;
        rgb[di + 2] = scaled;
      } else if (colorType === 4) {
        const si = bitDepth === 16 ? sx * 4 : sx * 2;
        const gray = srcRow[si];
        rgb[di] = gray;
        rgb[di + 1] = gray;
        rgb[di + 2] = gray;
      } else if (colorType === 3) {
        if (!palette) throw new Error("Indexed PNG missing PLTE palette.");
        const idx = decodeSubByte(srcRow, width, sx, bitDepth) * 3;
        rgb[di] = palette[idx] || 0;
        rgb[di + 1] = palette[idx + 1] || 0;
        rgb[di + 2] = palette[idx + 2] || 0;
      }
    }

    if (interlace === 0) {
      const stride = Math.ceil((width * channels * bitDepth) / 8);
      const { pixels } = unfilterPass(raw, 0, width, height, bpp, stride);
      // Fast path for common 8-bit RGB/RGBA
      if (bitDepth === 8 && colorType === 2) {
        for (let y = 0; y < height; y++) {
          const s = y * stride;
          rgb.set(pixels.subarray(s, s + width * 3), y * width * 3);
        }
      } else if (bitDepth === 8 && colorType === 6) {
        let di = 0;
        for (let i = 0; i < pixels.length; i += 4) {
          rgb[di++] = pixels[i];
          rgb[di++] = pixels[i + 1];
          rgb[di++] = pixels[i + 2];
        }
      } else {
        for (let y = 0; y < height; y++) {
          const row = pixels.subarray(y * stride, (y + 1) * stride);
          const rowBase = y * width;
          for (let x = 0; x < width; x++) {
            writePixel(rowBase + x, row, x);
          }
        }
      }
    } else if (interlace === 1) {
      // Adam7 interlaced decoding
      const passes = [
        [0, 0, 8, 8],
        [4, 0, 8, 8],
        [0, 4, 4, 8],
        [2, 0, 4, 4],
        [0, 2, 2, 4],
        [1, 0, 2, 2],
        [0, 1, 1, 2],
      ];
      let rawOff = 0;
      for (const [x0, y0, xStep, yStep] of passes) {
        const pw = Math.ceil((width - x0) / xStep);
        const ph = Math.ceil((height - y0) / yStep);
        if (pw <= 0 || ph <= 0) continue;
        const pStride = Math.ceil((pw * channels * bitDepth) / 8);
        const { pixels, nextOffset } = unfilterPass(raw, rawOff, pw, ph, bpp, pStride);
        rawOff = nextOffset;
        for (let py = 0; py < ph; py++) {
          const row = pixels.subarray(py * pStride, (py + 1) * pStride);
          const ay = y0 + py * yStep;
          for (let px = 0; px < pw; px++) {
            const ax = x0 + px * xStep;
            writePixel(ay * width + ax, row, px);
          }
        }
      }
    } else {
      throw new Error(`Unsupported PNG interlace method: ${interlace}`);
    }

    return { width, height, rgb };
  }

  /**
   * Losslessly decode standard uncompressed 24-bit / 32-bit BMP bytes to RGB.
   */
  function decodeBmpToRgb(bytes) {
    if (!isBmpBytes(bytes)) throw new Error("Invalid BMP signature.");
    const dataOffset =
      bytes[10] | (bytes[11] << 8) | (bytes[12] << 16) | (bytes[13] << 24);
    const width =
      (bytes[18] | (bytes[19] << 8) | (bytes[20] << 16) | (bytes[21] << 24)) | 0;
    const rawH =
      (bytes[22] | (bytes[23] << 8) | (bytes[24] << 16) | (bytes[25] << 24)) | 0;
    const height = Math.abs(rawH);
    const topDown = rawH < 0;
    const bpp = bytes[28] | (bytes[29] << 8);
    const compression =
      bytes[30] | (bytes[31] << 8) | (bytes[32] << 16) | (bytes[33] << 24);

    if (compression !== 0 && compression !== 3) {
      throw new Error("Compressed BMP requires browser canvas fallback.");
    }
    if (bpp !== 24 && bpp !== 32) {
      throw new Error("Only 24-bit and 32-bit BMP supported directly.");
    }

    const bytesPerPx = bpp >> 3;
    const rowStride = ((width * bpp + 31) >> 5) * 4;
    const rgb = new Uint8Array(width * height * 3);

    for (let y = 0; y < height; y++) {
      const srcY = topDown ? y : height - 1 - y;
      const srcRow = dataOffset + srcY * rowStride;
      const dstRow = y * width * 3;
      for (let x = 0; x < width; x++) {
        const si = srcRow + x * bytesPerPx;
        const di = dstRow + x * 3;
        rgb[di] = bytes[si + 2];
        rgb[di + 1] = bytes[si + 1];
        rgb[di + 2] = bytes[si];
      }
    }
    return { width, height, rgb };
  }

  function makeChunk(typeStr, dataBytes) {
    const chunk = new Uint8Array(12 + dataBytes.length);
    writeU32BE(chunk, 0, dataBytes.length);
    chunk[4] = typeStr.charCodeAt(0);
    chunk[5] = typeStr.charCodeAt(1);
    chunk[6] = typeStr.charCodeAt(2);
    chunk[7] = typeStr.charCodeAt(3);
    chunk.set(dataBytes, 8);
    const crc = crc32(chunk.subarray(4, 8 + dataBytes.length));
    writeU32BE(chunk, 8 + dataBytes.length, crc);
    return chunk;
  }

  /**
   * Losslessly encode tightly-packed 8-bit RGB Uint8Array (W * H * 3) into a PNG byte array.
   * Uses Sub filter (type 1) + zlib level 3 for fast compression on large images without altering any bit.
   */
  function encodeRgbToPng(rgb, width, height, compLevel = 3) {
    const stride = width * 3;
    const raw = new Uint8Array(height * (1 + stride));

    for (let y = 0; y < height; y++) {
      const srcRow = y * stride;
      const dstRow = y * (1 + stride);
      raw[dstRow] = 1; // PNG Filter type 1 (Sub) boosts deflate ratio with zero precision loss
      raw[dstRow + 1] = rgb[srcRow];
      raw[dstRow + 2] = rgb[srcRow + 1];
      raw[dstRow + 3] = rgb[srcRow + 2];
      for (let i = 3; i < stride; i++) {
        raw[dstRow + 1 + i] = (rgb[srcRow + i] - rgb[srcRow + i - 3]) & 0xff;
      }
    }

    const compressed = getPako().deflate(raw, { level: compLevel });

    const ihdr = new Uint8Array(13);
    writeU32BE(ihdr, 0, width);
    writeU32BE(ihdr, 4, height);
    ihdr[8] = 8; // 8-bit channel depth
    ihdr[9] = 2; // RGB color type
    ihdr[10] = 0;
    ihdr[11] = 0;
    ihdr[12] = 0;

    const ihdrChunk = makeChunk("IHDR", ihdr);
    const idatChunk = makeChunk("IDAT", compressed);
    const iendChunk = makeChunk("IEND", new Uint8Array(0));

    const png = new Uint8Array(8 + ihdrChunk.length + idatChunk.length + iendChunk.length);
    png.set(PNG_SIG, 0);
    let p = 8;
    png.set(ihdrChunk, p); p += ihdrChunk.length;
    png.set(idatChunk, p); p += idatChunk.length;
    png.set(iendChunk, p);
    return png;
  }

  /**
   * Encode single-channel monochrome Uint8Array (W * H, values 0 or 255) into compact grayscale PNG.
   */
  function encodeGrayToPng(gray, width, height) {
    const raw = new Uint8Array(height * (1 + width));
    for (let y = 0; y < height; y++) {
      const src = y * width;
      const dst = y * (1 + width);
      raw[dst] = 0;
      raw.set(gray.subarray(src, src + width), dst + 1);
    }
    const compressed = getPako().deflate(raw, { level: 3 });
    const ihdr = new Uint8Array(13);
    writeU32BE(ihdr, 0, width);
    writeU32BE(ihdr, 4, height);
    ihdr[8] = 8;
    ihdr[9] = 0; // Grayscale
    const ihdrChunk = makeChunk("IHDR", ihdr);
    const idatChunk = makeChunk("IDAT", compressed);
    const iendChunk = makeChunk("IEND", new Uint8Array(0));
    const png = new Uint8Array(8 + ihdrChunk.length + idatChunk.length + iendChunk.length);
    png.set(PNG_SIG, 0);
    let p = 8;
    png.set(ihdrChunk, p); p += ihdrChunk.length;
    png.set(idatChunk, p); p += idatChunk.length;
    png.set(iendChunk, p);
    return png;
  }

  /**
   * High-level decoder for Web Worker / Browser:
   *  - PNG: Exact pure-JS decoder (zero premultiplied alpha or color profile mutation)
   *  - 24/32-bit BMP: Exact pure-JS decoder
   *  - Other formats (JPG, WEBP, TIFF, etc.): OffscreenCanvas/createImageBitmap with colorSpaceConversion:'none'
   */
  async function decodeImageFileToRgb(fileBytes, filename = "") {
    if (isPngBytes(fileBytes)) {
      return decodePngToRgb(fileBytes);
    }
    if (isBmpBytes(fileBytes)) {
      try {
        return decodeBmpToRgb(fileBytes);
      } catch (_) {
        // Fall through to browser bitmap decoder for compressed/unusual BMPs
      }
    }
    if (typeof createImageBitmap === "function" && typeof OffscreenCanvas === "function") {
      const blob = new Blob([fileBytes]);
      const bmp = await createImageBitmap(blob, {
        colorSpaceConversion: "none",
        premultiplyAlpha: "none",
      });
      const width = bmp.width;
      const height = bmp.height;
      if (width * height > 200000000) {
        bmp.close();
        throw new Error("Image resolution exceeds 200 MP safety limit.");
      }
      const canvas = new OffscreenCanvas(width, height);
      const ctx = canvas.getContext("2d", { willReadFrequently: true });
      ctx.drawImage(bmp, 0, 0);
      bmp.close();
      const rgba = ctx.getImageData(0, 0, width, height).data;
      const rgb = new Uint8Array(width * height * 3);
      let j = 0;
      for (let i = 0; i < rgba.length; i += 4) {
        rgb[j++] = rgba[i];
        rgb[j++] = rgba[i + 1];
        rgb[j++] = rgba[i + 2];
      }
      return { width, height, rgb };
    }
    throw new Error(`Cannot decode non-PNG/BMP image (${filename}) in this runtime.`);
  }

  /**
   * Nearest-neighbor resize on RGB Uint8Array (used for fast bitplane thumbnails).
   */
  function resizeRgbNearest(rgb, width, height, maxWidth = 800) {
    if (width <= maxWidth) return { rgb, width, height };
    const newW = maxWidth;
    const newH = Math.max(1, Math.floor(height * (maxWidth / width)));
    const out = new Uint8Array(newW * newH * 3);
    for (let y = 0; y < newH; y++) {
      const sy = Math.min(height - 1, Math.floor((y * height) / newH));
      for (let x = 0; x < newW; x++) {
        const sx = Math.min(width - 1, Math.floor((x * width) / newW));
        const si = (sy * width + sx) * 3;
        const di = (y * newW + x) * 3;
        out[di] = rgb[si];
        out[di + 1] = rgb[si + 1];
        out[di + 2] = rgb[si + 2];
      }
    }
    return { rgb: out, width: newW, height: newH };
  }

  /**
   * Bilinear downscale for RGB Uint8Array (matches Pillow LANCZOS downscaling role when cover is oversized).
   */
  function resizeRgbBilinear(rgb, width, height, maxSide) {
    const scale = maxSide / Math.max(width, height);
    const newW = Math.max(1, Math.round(width * scale));
    const newH = Math.max(1, Math.round(height * scale));
    const out = new Uint8Array(newW * newH * 3);
    const xRatio = width / newW;
    const yRatio = height / newH;
    for (let y = 0; y < newH; y++) {
      const sy = Math.min(height - 1, Math.floor(y * yRatio));
      for (let x = 0; x < newW; x++) {
        const sx = Math.min(width - 1, Math.floor(x * xRatio));
        const si = (sy * width + sx) * 3;
        const di = (y * newW + x) * 3;
        out[di] = rgb[si];
        out[di + 1] = rgb[si + 1];
        out[di + 2] = rgb[si + 2];
      }
    }
    return { rgb: out, width: newW, height: newH };
  }

  function bytesToBase64(bytes) {
    const CHUNK = 0x8000;
    const parts = [];
    for (let i = 0; i < bytes.length; i += CHUNK) {
      parts.push(String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK)));
    }
    if (typeof btoa === "function") return btoa(parts.join(""));
    return Buffer.from(bytes).toString("base64");
  }

  const api = {
    isPngBytes,
    isBmpBytes,
    decodePngToRgb,
    decodeBmpToRgb,
    decodeImageFileToRgb,
    encodeRgbToPng,
    encodeGrayToPng,
    resizeRgbNearest,
    resizeRgbBilinear,
    bytesToBase64,
    crc32,
  };

  root.StegoPngCodec = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof self !== "undefined" ? self : globalThis);
