import io
import re
import json
import zlib
import math
import base64
import numpy as np
from PIL import Image
from core.security import MAGIC_STGO, MAGIC_PWS1, MAGIC_PWS2, MAGIC_STG2, MAGIC_PWS3
from core.stego_engine import extract_lsb_bytes


def _gammaincc(a: float, x: float) -> float:
    """Regularized upper incomplete gamma function Q(a, x) for Chi-Square p-value."""
    if x <= 0.0 or a <= 0.0:
        return 1.0
    gln = math.lgamma(a)
    if x < a + 1.0:
        ap = a
        summ = 1.0 / a
        delta = summ
        for _ in range(300):
            ap += 1.0
            delta *= x / ap
            summ += delta
            if abs(delta) < abs(summ) * 1e-14:
                break
        p_val = summ * math.exp(-x + a * math.log(x) - gln)
        return max(0.0, min(1.0, 1.0 - p_val))
    b = x + 1.0 - a
    c = 1.0 / 1e-30
    d = 1.0 / b
    h = d
    for i in range(1, 300):
        an = -i * (i - a)
        b += 2.0
        d = an * d + b
        if abs(d) < 1e-30:
            d = 1e-30
        c = b + an / c
        if abs(c) < 1e-30:
            c = 1e-30
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < 1e-14:
            break
    q_val = math.exp(-x + a * math.log(x) - gln) * h
    return max(0.0, min(1.0, q_val))


def contiguous_sample(arr: np.ndarray, target_pixels: int = 360000) -> np.ndarray:
    """
    Sample contiguous horizontal bands (Top, Middle, Bottom) without stride-skipping.
    Preserves true 1:1 adjacent pixel correlation required by RS, SPA, WS, and Chi-Square.
    """
    h, w = arr.shape[:2]
    if h * w <= target_pixels:
        return arr
    if w > 900:
        x0 = (w - 900) // 2
        arr_w = arr[:, x0:x0 + 900]
    else:
        arr_w = arr
    nw = arr_w.shape[1]
    rows_needed = max(60, min(h, target_pixels // nw))
    band = max(20, rows_needed // 3)
    top = arr_w[:band]
    mid_y = max(0, h // 2 - band // 2)
    mid = arr_w[mid_y:mid_y + band]
    bot = arr_w[max(0, h - band):]
    return np.vstack([top, mid, bot])


def probe_signature(flat: np.ndarray):
    """
    Check for StegoScan payload headers (STG2 / PWS3 / STGO / PWS1 / PWS2) across 1-, 2-, and 4-bit LSBs.
    Unpacks only the first 64 bits per bit-depth before inspecting payload metadata.
    """
    signature_detected = False
    sig_type = ""
    meta = {
        "encryption": "No Signature Header",
        "is_encrypted": False,
        "content_type": "Raw Image Data / Unknown Format",
        "exact_size_bytes": None,
        "filename": None,
        "header_magic": None,
        "bit_depth": 1,
    }

    if flat.size < 64:
        return signature_detected, sig_type, meta

    for bpc in (1, 2, 4):
        head_elems = 32 // bpc
        magic_elems = 32 // bpc
        if flat.size < head_elems + magic_elems:
            continue
        try:
            len_bytes = extract_lsb_bytes(flat, 0, 32, bpc)
            p_len = int.from_bytes(len_bytes, "big")
            max_bits = (flat.size - head_elems) * bpc
            if not (32 <= p_len <= max_bits and p_len % 8 == 0):
                continue

            magic = extract_lsb_bytes(flat, head_elems, 32, bpc)
            if magic not in (MAGIC_STG2, MAGIC_PWS3, MAGIC_STGO, MAGIC_PWS1, MAGIC_PWS2):
                continue

            n_bytes = p_len // 8
            meta["bit_depth"] = bpc
            meta["exact_size_bytes"] = n_bytes

            if magic in (MAGIC_STG2, MAGIC_STGO):
                signature_detected = True
                sig_type = f"Unencrypted StegoScan Payload ({bpc}-bit LSB)"
                meta["encryption"] = "Unencrypted (Plaintext)"
                meta["is_encrypted"] = False
                meta["header_magic"] = magic.decode("ascii")

                sample_bits = min(p_len, 2048 * 8)
                pb = extract_lsb_bytes(flat, head_elems, sample_bits, bpc)
                try:
                    if magic == MAGIC_STG2:
                        flag = pb[4]
                        body = zlib.decompressobj().decompress(pb[5:], max_length=1024) if flag == 1 else pb[5:]
                        mlen = int.from_bytes(body[:2], "big")
                        obj = json.loads(body[2:2 + mlen].decode("utf-8", errors="ignore"))
                        t = obj.get("type", "text")
                        fname = obj.get("name") or obj.get("filename")
                    else:
                        raw_json = pb[len(MAGIC_STGO):].decode("utf-8", errors="ignore")
                        if p_len <= 1024 * 8:
                            obj = json.loads(raw_json)
                            t = obj.get("type", "text")
                            fname = obj.get("name") or obj.get("filename")
                        else:
                            m_type = re.search(r'"type"\s*:\s*"([^"]+)"', raw_json)
                            m_name = re.search(r'"(?:name|filename)"\s*:\s*"([^"]+)"', raw_json)
                            t = m_type.group(1) if m_type else "file"
                            fname = m_name.group(1) if m_name else None

                    if t == "text":
                        meta["content_type"] = "Text Message"
                    elif t == "file":
                        fname = fname or "hidden_file"
                        meta["content_type"] = f"Document / File ({fname})"
                        meta["filename"] = fname
                    elif t == "image":
                        fname = fname or "hidden_image.png"
                        meta["content_type"] = f"Hidden Image ({fname})"
                        meta["filename"] = fname
                except Exception:
                    meta["content_type"] = "Unencrypted Data Package"
                return signature_detected, sig_type, meta

            if magic in (MAGIC_PWS3, MAGIC_PWS2, MAGIC_PWS1):
                signature_detected = True
                is_aes = magic in (MAGIC_PWS3, MAGIC_PWS2)
                sig_type = f"Password-Protected StegoScan Payload ({bpc}-bit LSB)"
                meta["encryption"] = (
                    "Password Protected (AES-256-GCM)" if is_aes
                    else "Password Protected (Legacy HMAC-CTR)"
                )
                meta["is_encrypted"] = True
                meta["header_magic"] = magic.decode("ascii")
                meta["content_type"] = "Encrypted Package (Password Required to Decrypt Type)"
                return signature_detected, sig_type, meta
        except Exception:
            continue

    return signature_detected, sig_type, meta


def structural_head_probe(raw_flat: np.ndarray):
    """
    Detect sequential LSB payloads independently of StegoScan magic signatures:
      1) 32-bit length header pointing to valid UTF-8/JSON, file signatures, or high-entropy binary.
      2) Raw headerless printable ASCII / null-terminated string starting at bit 0.
    """
    if raw_flat.size < 128:
        return False, "", {}

    head_zeros_frac = float(np.mean(raw_flat[:32] == 0))
    bits32 = raw_flat[:32] & 1
    p_len = int.from_bytes(np.packbits(bits32).tobytes(), "big")
    leading_zeros = 0
    for b in bits32:
        if b == 0:
            leading_zeros += 1
        else:
            break

    if 32 <= p_len <= raw_flat.size - 32 and p_len % 8 == 0:
        n_bytes = p_len // 8
        sample_bits = min(p_len, 8192 * 8)
        p_bits = raw_flat[32:32 + sample_bits] & 1
        pb = np.packbits(p_bits).tobytes()

        if len(set(pb[:min(len(pb), 256)])) >= 4:
            # 1a. Printable UTF-8 / JSON payload
            try:
                txt = pb.decode("utf-8")
                printable = sum(1 for ch in txt if ch.isprintable() or ch in "\r\n\t") / len(txt)
                if n_bytes >= 8 and printable >= 0.92 and (leading_zeros >= 10 or txt.startswith("{")):
                    return True, "Sequential UTF-8 / Structured LSB Payload", {"bytes": n_bytes, "type": "Text / Structured Data"}
                if 4 <= n_bytes < 8 and all(32 <= ord(ch) <= 126 for ch in txt) and leading_zeros >= 22 and head_zeros_frac < 0.8:
                    return True, "Sequential Short ASCII LSB Payload", {"bytes": n_bytes, "type": "Short ASCII Message"}
            except UnicodeDecodeError:
                pass

            # 1b. Known embedded file signatures
            if pb.startswith((b"%PDF", b"PK\x03\x04", b"\x89PNG", b"\x1f\x8b\x08", b"\x78\x9c")):
                return True, "Sequential Embedded File Signature", {"bytes": n_bytes, "type": "Embedded Binary File"}

            # 1c. High-entropy encrypted / compressed binary payload (without requiring magic prefix)
            if leading_zeros >= 14 and head_zeros_frac < 0.5 and n_bytes >= 24:
                arr_b = np.frombuffer(pb, dtype=np.uint8)
                hist = np.bincount(arr_b, minlength=256)
                probs = hist[hist > 0] / len(arr_b)
                byte_ent = float(-np.sum(probs * np.log2(probs)))
                trans = float(np.mean(p_bits[1:] != p_bits[:-1])) if len(p_bits) > 1 else 0.0
                if byte_ent >= 4.5 and 0.35 <= trans <= 0.65:
                    return True, "Sequential Encrypted / High-Entropy LSB Payload", {"bytes": n_bytes, "type": "Encrypted / Compressed Binary"}

    # 2. Raw headerless ASCII stream at bit 0 (e.g., naive LSB encoders without 32-bit length)
    head_bytes = np.packbits(raw_flat[:512] & 1).tobytes()
    null_idx = head_bytes.find(b"\x00")
    if 8 <= null_idx <= 64:
        cand = head_bytes[:null_idx]
        if all(32 <= b <= 126 or b in (9, 10, 13) for b in cand) and len(set(cand)) >= 4:
            return True, "Raw Headerless ASCII LSB Stream (Null-Terminated)", {"bytes": len(cand), "type": "Raw ASCII Text"}
    else:
        cand = head_bytes[:24]
        if all(32 <= b <= 126 or b in (9, 10, 13) for b in cand) and len(set(cand)) >= 6:
            return True, "Raw Headerless ASCII LSB Stream", {"bytes": len(cand), "type": "Raw ASCII Text"}

    return False, "", {}


def chi_pair_analysis(flat: np.ndarray):
    """
    Corrected Pearson Chi-Square Pairs-of-Values (PoV) analysis.
    Uses exact degrees of freedom (df = active pairs with total >= 10).
    Returns (chi2_stat, p_exact, chi2_per_df).
    """
    counts = np.bincount(flat, minlength=256).astype(np.float64)
    c0 = counts[0::2]
    c1 = counts[1::2]
    tot = c0 + c1
    valid = tot >= 10
    df = int(np.sum(valid))
    if df < 8:
        return 0.0, 0.0, 999.0
    stat = float(np.sum(((c0[valid] - c1[valid]) ** 2) / tot[valid]))
    p_exact = _gammaincc(df / 2.0, stat / 2.0)
    return stat, float(p_exact), float(stat / df)


def _ws_1d_head(seq: np.ndarray):
    """1D Weighted Stego estimator on a sequential head strip."""
    if seq.size < 256:
        return 0.0, False
    img = seq.astype(np.float64)
    lt, c, rt = img[:-2], img[1:-1], img[2:]
    pred = 0.5 * (lt + rt)
    flipped = (c.astype(np.int32) ^ 1).astype(np.float64)
    vmin = np.minimum(c, np.minimum(lt, rt))
    vmax = np.maximum(c, np.maximum(lt, rt))
    ptp = vmax - vmin
    sm = (vmin > 1) & (vmax < 254) & (ptp > 0) & (ptp <= 40)
    if int(np.sum(sm)) < 100 or float(np.mean(sm)) < 0.05:
        return 0.0, False
    var = 0.5 * ((lt - pred) ** 2 + (rt - pred) ** 2)
    w = 1.0 / (5.0 + var)
    wm, cm, fm, pm = w[sm], c[sm], flipped[sm], pred[sm]
    den = float(np.sum(wm * ((cm - fm) ** 2)))
    if den < 1e-6:
        return 0.0, False
    beta = float(np.sum(wm * (cm - fm) * (cm - pm))) / den
    return float(np.clip(2.0 * beta, 0.0, 1.0)), True


def _spa_1d_head(seq: np.ndarray):
    """1D Sample Pairs Analysis estimator on a sequential head strip."""
    if seq.size < 512:
        return 0.0, False
    u = seq[:-1].astype(np.int32)
    v = seq[1:].astype(np.int32)
    diff = np.abs(u - v)
    nat = (diff > 0) & (diff <= 30) & (u > 1) & (u < 254) & (v > 1) & (v < 254)
    if int(np.sum(nat)) < 150 or float(np.mean(nat)) < 0.05:
        return 0.0, False
    mask = (u > 1) & (u < 254) & (v > 1) & (v < 254) & (diff <= 40)
    u, v = u[mask], v[mask]
    if u.size < 200:
        return 0.0, False
    P = float(u.size)
    Z = float(np.sum(u == v))
    W = float(np.sum(((u >> 1) == (v >> 1)) & (u != v)))
    X = float(np.sum(((v % 2 == 0) & (u < v)) | ((v % 2 == 1) & (u > v))))
    Y = float(np.sum(((v % 2 == 0) & (u > v)) | ((v % 2 == 1) & (u < v))))
    a = 0.5 * (W + Z)
    b = 2.0 * X - P
    c = Y - X
    if abs(a) < 1e-10:
        return 0.0, False
    disc = b * b - 4.0 * a * c
    if disc < 0:
        return 0.0, False
    r1 = (-b + np.sqrt(disc)) / (2.0 * a)
    r2 = (-b - np.sqrt(disc)) / (2.0 * a)
    valid = [r for r in (r1, r2) if -0.25 <= r <= 1.35]
    if not valid:
        return 0.0, False
    return float(np.clip(min(valid, key=abs), 0.0, 1.0)), True


def sliding_window_chi_analysis(arr_or_flat: np.ndarray, window_size: int = 4096, max_windows: int = 16):
    """
    Westfeld-style progressive scanline check comparing byte-0 head against image tail,
    confirmed by local 1D WS/SPA LSB-pair disruption or flat-top transition scrambling
    so natural blurry sky/bokeh never triggers a false cliff.
    """
    raw_flat = arr_or_flat.reshape(-1)
    if raw_flat.size < window_size * 4:
        return False, 0.0, 0.0

    n_triplets = raw_flat.size // 3
    pix_view = raw_flat[:n_triplets * 3].reshape(n_triplets, 3)

    # Branch 1: Solid/flat-top sequential LSB cliff (where df < 6 makes PoV Chi return 999)
    n_pix_head = min(n_triplets, 1365)
    if n_pix_head >= 512:
        head_tot, head_dirty = 0, 0
        tail_tot, tail_dirty = 0, 0
        tail_start_px = int(n_triplets * 0.65)
        for c in range(3):
            ch_flat = pix_view[:, c]
            h_seg = ch_flat[:n_pix_head]
            nb = len(h_seg) // 64
            if nb >= 4:
                msb = (h_seg[:nb * 64] >> 1).reshape(nb, 64)
                lsb = (h_seg[:nb * 64] & 1).reshape(nb, 64)
                cm = np.all(msb == msb[:, :1], axis=1)
                head_tot += int(np.sum(cm))
                if np.any(cm):
                    tr = np.sum(lsb[cm][:, 1:] != lsb[cm][:, :-1], axis=1)
                    head_dirty += int(np.sum((tr >= 18) & (tr <= 46)))
            t_seg = ch_flat[tail_start_px:min(len(ch_flat), tail_start_px + 4096)]
            nbt = len(t_seg) // 64
            if nbt >= 4:
                msb_t = (t_seg[:nbt * 64] >> 1).reshape(nbt, 64)
                lsb_t = (t_seg[:nbt * 64] & 1).reshape(nbt, 64)
                cmt = np.all(msb_t == msb_t[:, :1], axis=1)
                tail_tot += int(np.sum(cmt))
                if np.any(cmt):
                    trt = np.sum(lsb_t[cmt][:, 1:] != lsb_t[cmt][:, :-1], axis=1)
                    tail_dirty += int(np.sum((trt >= 3) & (trt <= 48)))
        if head_tot >= 12 and (head_dirty / head_tot) >= 0.70:
            if tail_tot < 8 or (tail_dirty / tail_tot) <= 0.15:
                return True, 1.0, 99.0

    # Branch 2: Offset-0 Chi-Square PoV cliff + head spatial LSB disruption confirmation
    _, p0, r0 = chi_pair_analysis(raw_flat[:window_size])
    if r0 >= 900 or r0 > 1.38 or p0 < 0.03:
        return False, float(r0 if r0 < 900 else 0.0), 0.0

    tail_start = max(window_size * 4, int(raw_flat.size * 0.75))
    tail_chunk = raw_flat[tail_start:min(raw_flat.size, tail_start + window_size * 4)]
    _, _, tail_ratio = chi_pair_analysis(tail_chunk)

    if tail_ratio >= 900 or tail_ratio < 2.5 or (tail_ratio / max(r0, 0.1)) < 2.4:
        return False, float(r0), float(tail_ratio)

    head_ests = []
    for c in range(3):
        sub = pix_view[:n_pix_head, c]
        wv, wok = _ws_1d_head(sub)
        sv, sok = _spa_1d_head(sub)
        if wok and sok:
            head_ests.append(0.5 * (wv + sv))
        elif wok:
            head_ests.append(wv)
        elif sok:
            head_ests.append(sv)

    head_blocks = raw_flat[:window_size]
    nb = len(head_blocks) // 64
    hb_msb = (head_blocks[:nb * 64] >> 1).reshape(nb, 64)
    hb_lsb = (head_blocks[:nb * 64] & 1).reshape(nb, 64)
    c_mask = np.all(hb_msb == hb_msb[:, :1], axis=1)
    head_flat_dirty = 0
    head_flat_tot = int(np.sum(c_mask))
    if head_flat_tot >= 4:
        tr = np.sum(hb_lsb[c_mask][:, 1:] != hb_lsb[c_mask][:, :-1], axis=1)
        head_flat_dirty = int(np.sum((tr >= 15) & (tr <= 48)))

    est_ok = (len(head_ests) >= 2 and float(np.median(head_ests)) >= 0.45) or (len(head_ests) == 1 and head_ests[0] >= 0.55)
    flat_head_ok = (head_flat_tot >= 4 and (head_flat_dirty / head_flat_tot) >= 0.50)
    return bool(est_ok or flat_head_ok), float(r0), float(tail_ratio)


def lsb_balance(channel: np.ndarray):
    """Evaluate 0/1 bit ratio in LSB plane."""
    bits = channel & 1
    ones = int(np.sum(bits))
    total = int(bits.size)
    ratio = ones / total if total else 0.0
    return {"ratio": float(ratio), "ones": ones, "zeros": int(total - ones)}


def lsb_entropy(channel: np.ndarray):
    """Shannon entropy of LSB layer (max entropy = 1.0 bit/pixel)."""
    bits = (channel & 1).flatten()
    p1 = float(np.mean(bits))
    p0 = 1.0 - p1
    entropy = 0.0
    if p0 > 0:
        entropy -= p0 * np.log2(p0)
    if p1 > 0:
        entropy -= p1 * np.log2(p1)
    return float(entropy)


def region_lsb_statistics(channel: np.ndarray, parts: int = 10):
    bits = (channel & 1).flatten()
    section = len(bits) // parts
    if section == 0:
        return [float(np.mean(bits))] if bits.size else [0.0]
    ratios = []
    for i in range(parts):
        start = i * section
        end = len(bits) if i == parts - 1 else (i + 1) * section
        ratios.append(float(np.mean(bits[start:end])))
    return ratios


def cal_region_difference(channel: np.ndarray):
    """Measure localized variance across 20 spatial image slices."""
    ratios = region_lsb_statistics(channel, parts=20)
    diffs = [abs(ratios[i] - ratios[i + 1]) for i in range(len(ratios) - 1)]
    avg_diff = float(np.mean(diffs)) if diffs else 0.0
    return ratios, avg_diff


def rs_steganalysis(channel: np.ndarray):
    """
    Fridrich RS Steganalysis with boundary and synthetic flat-graphic guards.
    Solves quadratic intersection using exact root x = -p / (2*(1-p)) => p = x / (x - 0.5).
    Returns (estimated_payload_ratio, is_applicable).
    """
    flat = channel.flatten().astype(np.int32)
    n = len(flat)
    if n < 400:
        return 0.0, False

    num_groups = n // 4
    groups = flat[:num_groups * 4].reshape(-1, 4)

    # Exclude 0/255 boundaries where F_-1 clipping breaks mask symmetry
    groups = groups[np.all((groups > 1) & (groups < 254), axis=1)]
    if len(groups) < 400:
        return 0.0, False

    def f(g):
        return np.abs(g[:, 1] - g[:, 0]) + np.abs(g[:, 2] - g[:, 1]) + np.abs(g[:, 3] - g[:, 2])

    f_orig = f(groups)
    valid_tex = (f_orig > 0) & (f_orig <= 120)
    if np.mean(valid_tex) < 0.05 or np.sum(valid_tex) < 500:
        return 0.0, False

    # Keep natural continuous range while removing sharp graphic/font jumps
    keep = f_orig <= 120
    groups = groups[keep]
    f_orig = f_orig[keep]

    def F1(x):
        return np.where(x % 2 == 0, x + 1, x - 1)

    def F_neg1(x):
        return np.where(x % 2 == 1, x + 1, x - 1)

    def apply_mask(g, m):
        res = g.copy()
        for i in range(4):
            if m[i] == 1:
                res[:, i] = F1(g[:, i])
            elif m[i] == -1:
                res[:, i] = F_neg1(g[:, i])
        return res

    mask = (0, 1, 1, 0)
    neg_mask = (0, -1, -1, 0)

    f_M = f(apply_mask(groups, mask))
    f_negM = f(apply_mask(groups, neg_mask))
    d0 = float(np.mean(f_M > f_orig) - np.mean(f_M < f_orig))
    d0_neg = float(np.mean(f_negM > f_orig) - np.mean(f_negM < f_orig))

    groups_inv = F1(groups)
    f_orig_inv = f(groups_inv)
    f_M_inv = f(apply_mask(groups_inv, mask))
    f_negM_inv = f(apply_mask(groups_inv, neg_mask))
    d1 = float(np.mean(f_M_inv > f_orig_inv) - np.mean(f_M_inv < f_orig_inv))
    d1_neg = float(np.mean(f_negM_inv > f_orig_inv) - np.mean(f_negM_inv < f_orig_inv))

    a = 2.0 * (d1 + d0)
    b = (d0_neg - d1_neg) - d1 - 3.0 * d0
    c = d0 - d0_neg

    if abs(a) < 1e-10:
        x = 0.0 if abs(b) < 1e-10 else -c / b
    else:
        disc = b * b - 4.0 * a * c
        if disc < 0:
            x = 0.0
        else:
            r1 = (-b + np.sqrt(disc)) / (2.0 * a)
            r2 = (-b - np.sqrt(disc)) / (2.0 * a)
            x = r1 if abs(r1) < abs(r2) else r2

    if abs(x - 0.5) < 1e-6:
        return 0.0, True
    est_ratio = x / (x - 0.5)
    return float(np.clip(est_ratio, 0.0, 1.0)), True


def sample_pairs_analysis(channel: np.ndarray):
    """
    Dumitrescu, Wu, Wang (2003) Sample Pairs Analysis (SPA).
    Evaluates adjacent pixel value transitions with boundary and sharp-edge guards.
    Returns (estimated_payload_ratio, is_applicable).
    """
    u = channel[:, :-1].flatten().astype(np.int32)
    v = channel[:, 1:].flatten().astype(np.int32)
    diff = np.abs(u - v)
    nat_mask = (diff > 0) & (diff <= 30) & (u > 1) & (u < 254) & (v > 1) & (v < 254)
    if np.mean(nat_mask) < 0.03:
        return 0.0, False

    mask = (u > 1) & (u < 254) & (v > 1) & (v < 254) & (diff <= 40)
    u, v = u[mask], v[mask]
    if len(u) < 500:
        return 0.0, False

    P = float(len(u))
    Z = float(np.sum(u == v))
    W = float(np.sum(((u >> 1) == (v >> 1)) & (u != v)))
    X = float(np.sum(((v % 2 == 0) & (u < v)) | ((v % 2 == 1) & (u > v))))
    Y = float(np.sum(((v % 2 == 0) & (u > v)) | ((v % 2 == 1) & (u < v))))

    a = 0.5 * (W + Z)
    b = 2.0 * X - P
    c = Y - X
    if abs(a) < 1e-10:
        return 0.0, True
    disc = b * b - 4.0 * a * c
    if disc < 0:
        return 0.0, True

    r1 = (-b + np.sqrt(disc)) / (2.0 * a)
    r2 = (-b - np.sqrt(disc)) / (2.0 * a)
    valid = [r for r in (r1, r2) if -0.25 <= r <= 1.05]
    if not valid:
        return 0.0, True
    return float(np.clip(min(valid, key=abs), 0.0, 1.0)), True


def weighted_stego_analysis(channel: np.ndarray):
    """
    Fridrich & Goljan (2004) Weighted Stego-Image (WS) estimator.
    Evaluates local 4-neighbor linear prediction residual weighted by local variance.
    Returns (estimated_payload_ratio, is_applicable).
    """
    if channel.shape[0] < 4 or channel.shape[1] < 4:
        return 0.0, False
    img = channel.astype(np.float64)
    n_up, n_dn = img[:-2, 1:-1], img[2:, 1:-1]
    n_lt, n_rt = img[1:-1, :-2], img[1:-1, 2:]
    center = img[1:-1, 1:-1]
    pred = 0.25 * (n_up + n_dn + n_lt + n_rt)
    flipped = (center.astype(np.int32) ^ 1).astype(np.float64)

    all_vals = np.stack([center, n_up, n_dn, n_lt, n_rt], axis=0)
    non_sat = np.all((all_vals > 1) & (all_vals < 254), axis=0)
    ptp = np.max(all_vals, axis=0) - np.min(all_vals, axis=0)
    smooth_mask = non_sat & (ptp > 0) & (ptp <= 40)

    if np.sum(smooth_mask) < 1500 or np.mean(smooth_mask) < 0.03:
        return 0.0, False

    var = 0.25 * ((n_up - pred) ** 2 + (n_dn - pred) ** 2 + (n_lt - pred) ** 2 + (n_rt - pred) ** 2)
    w = 1.0 / (5.0 + var)
    w_m = w[smooth_mask]
    c_m = center[smooth_mask]
    f_m = flipped[smooth_mask]
    p_m = pred[smooth_mask]
    beta = np.sum(w_m * (c_m - f_m) * (c_m - p_m)) / (np.sum(w_m * ((c_m - f_m) ** 2)) + 1e-10)
    return float(np.clip(2.0 * beta, 0.0, 1.0)), True


def flat_region_lsb_anomaly(arr: np.ndarray):
    """
    Detect LSB stego noise inside predominantly flat / synthetic / document images
    where constant upper-7-bit runs (pixel >> 1) exhibit random LSB bit transitions.
    """
    total_blocks = 0
    total_const = 0
    total_dirty = 0
    for c in range(3):
        ch = arr[:, :, c].flatten()
        n_win = min(len(ch) // 64, 10000)
        if n_win < 10:
            continue
        total_blocks += n_win
        b_msb = (ch[:n_win * 64] >> 1).reshape(n_win, 64)
        b_lsb = (ch[:n_win * 64] & 1).reshape(n_win, 64)
        const_msb = np.all(b_msb == b_msb[:, :1], axis=1)
        n_c = int(np.sum(const_msb))
        if n_c == 0:
            continue
        total_const += n_c
        sub_lsb = b_lsb[const_msb]
        trans = np.sum(sub_lsb[:, 1:] != sub_lsb[:, :-1], axis=1)
        # Smooth ramps have <= 1 transition; periodic dithering has > 42 transitions;
        # random LSB embedding has 3..42 transitions.
        dirty = int(np.sum((trans >= 3) & (trans <= 42)))
        total_dirty += dirty

    if total_blocks == 0 or total_const < 50 or (total_const / total_blocks) < 0.15:
        return 0.0, 0, total_const
    return float(total_dirty / total_const), total_dirty, total_const


def lsb_plane_b64(channel: np.ndarray, max_width: int = 800):
    """Isolate bitplane 0 (LSB) into a visual monochrome PNG base64 string."""
    img = Image.fromarray(((channel & 1) * 255).astype(np.uint8))
    if img.width > max_width:
        h = max(1, int(img.height * (max_width / img.width)))
        img = img.resize((max_width, h), Image.NEAREST)
    buf = io.BytesIO()
    img.save(buf, format='PNG')
    return base64.b64encode(buf.getvalue()).decode()


def get_bitplanes_b64(arr: np.ndarray, max_width: int = 800):
    """Generate LSB bitplane visualizations for R, G, B channels and combined RGB."""
    R, G, B = arr[:, :, 0], arr[:, :, 1], arr[:, :, 2]
    lsb_r = lsb_plane_b64(R, max_width)
    lsb_g = lsb_plane_b64(G, max_width)
    lsb_b = lsb_plane_b64(B, max_width)

    comb = np.zeros_like(arr)
    comb[:, :, 0] = (R & 1) * 255
    comb[:, :, 1] = (G & 1) * 255
    comb[:, :, 2] = (B & 1) * 255
    img_comb = Image.fromarray(comb.astype(np.uint8))
    if img_comb.width > max_width:
        h = max(1, int(img_comb.height * (max_width / img_comb.width)))
        img_comb = img_comb.resize((max_width, h), Image.NEAREST)
    buf = io.BytesIO()
    img_comb.save(buf, format='PNG')
    lsb_comb = base64.b64encode(buf.getvalue()).decode()

    return {
        "red": lsb_r,
        "green": lsb_g,
        "blue": lsb_b,
        "combined": lsb_comb,
    }
