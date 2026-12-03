import os
import gc
import numpy as np
from flask import Blueprint, request, jsonify
from PIL import Image, ImageOps
from core.steganalysis import (
    contiguous_sample,
    probe_signature,
    structural_head_probe,
    chi_pair_analysis,
    sliding_window_chi_analysis,
    lsb_balance,
    lsb_entropy,
    cal_region_difference,
    rs_steganalysis,
    sample_pairs_analysis,
    weighted_stego_analysis,
    flat_region_lsb_anomaly,
    get_bitplanes_b64,
)

detect_bp = Blueprint('detect_bp', __name__)

ALLOWED_FORMATS = {'png', 'jpg', 'jpeg', 'webp', 'bmp', 'tiff', 'tif'}
MAX_UPLOAD_MB = int(os.environ.get("MAX_UPLOAD_MB", 100))
MAX_FILE_SIZE_BYTES = MAX_UPLOAD_MB * 1024 * 1024


@detect_bp.route('/detect', methods=['POST'])
def detect():
    try:
        file = request.files['image']

        file.seek(0, 2)
        size_bytes = file.tell()
        file.seek(0)
        if size_bytes > MAX_FILE_SIZE_BYTES:
            size_mb = round(size_bytes / (1024 * 1024), 1)
            return jsonify({'error': f'File size ({size_mb} MB) exceeds the {MAX_UPLOAD_MB} MB limit. Please upload a smaller image.'}), 400

        filename = file.filename or ''
        ext = filename.rsplit('.', 1)[-1].lower() if '.' in filename else ''
        if ext not in ALLOWED_FORMATS:
            friendly = ext.upper() if ext else 'Unknown'
            return jsonify({'error': f'Unsupported file format: {friendly}. Please upload a PNG, JPG, WEBP, or BMP image.'}), 400

        file.seek(0)
        hdr = file.read(16)
        file.seek(0)
        is_lossy_dct = (hdr[:2] == b'\xff\xd8') or (
            hdr[:4] == b'RIFF' and hdr[8:12] == b'WEBP' and hdr[12:16] == b'VP8 '
        )

        try:
            img = Image.open(file)
            img.verify()
            file.seek(0)
            img = Image.open(file)
        except Exception:
            return jsonify({'error': 'Could not read the image. The file may be corrupt or not a valid image.'}), 400

        if (img.format or '').upper() == 'JPEG':
            is_lossy_dct = True

        img = ImageOps.exif_transpose(img)
        img_rgb = img.convert("RGB")
        arr = np.array(img_rgb)

        raw_flat = arr.flatten()
        warning = ""
        if ext in {'jpg', 'jpeg'} or is_lossy_dct:
            warning = "Note: Lossy JPEG/WebP compression destroys spatial LSB payloads during encoding. Structural payloads and extreme anomalies are still scanned."

        # 1. Native-Resolution Head Probes (never strided!)
        signature_detected, sig_type, payload_meta = probe_signature(raw_flat)
        seq_hit, seq_msg, seq_meta = structural_head_probe(raw_flat)
        if not is_lossy_dct:
            cliff_hit, cliff_head_chi, cliff_tail_chi = sliding_window_chi_analysis(arr)
        else:
            cliff_hit, cliff_head_chi, cliff_tail_chi = False, 0.0, 0.0

        # 2. Contiguous Spatial Sampling (preserves 1:1 adjacent pixels for RS, SPA, WS, Chi-Square)
        calc_arr = contiguous_sample(arr, target_pixels=360000)
        calc_flat = calc_arr.flatten()
        R, G, B = calc_arr[:, :, 0], calc_arr[:, :, 1], calc_arr[:, :, 2]

        balance_r = lsb_balance(R)
        balance_g = lsb_balance(G)
        balance_b = lsb_balance(B)
        balance_ratio = (balance_r["ratio"] + balance_g["ratio"] + balance_b["ratio"]) / 3.0

        region_r, diff_r = cal_region_difference(R)
        region_g, diff_g = cal_region_difference(G)
        region_b, diff_b = cal_region_difference(B)

        region_start = (region_r[0] + region_g[0] + region_b[0]) / 3.0
        region_end = (region_r[-1] + region_g[-1] + region_b[-1]) / 3.0
        region_difference = float(max(diff_r, diff_g, diff_b, (diff_r + diff_g + diff_b) / 3.0))

        entropy_r = lsb_entropy(R)
        entropy_g = lsb_entropy(G)
        entropy_b = lsb_entropy(B)
        entropy_avg = (entropy_r + entropy_g + entropy_b) / 3.0

        # 3. Corrected Pearson Chi-Square PoV Analysis
        chi_results = [chi_pair_analysis(ch.flatten()) for ch in (R, G, B)]
        chi_stat, chi_p, chi_ratio = max(chi_results, key=lambda x: x[1])
        chi_stat_comb, chi_p_comb, chi_ratio_comb = chi_pair_analysis(calc_flat)
        if chi_p_comb > chi_p:
            chi_stat, chi_p, chi_ratio = chi_stat_comb, chi_p_comb, chi_ratio_comb

        # 5. Flat-Region / Document / Screenshot LSB Anomaly Check
        flat_ratio, flat_dirty, flat_const = flat_region_lsb_anomaly(calc_arr)
        zero_frac = float(np.mean([np.mean(ch[:, 1:] == ch[:, :-1]) for ch in (R, G, B)]))
        n_total_px = int(arr.shape[0] * arr.shape[1])

        # 4. Multi-Estimator Statistical Ensemble (RS + SPA + WS) with Per-Channel Consensus
        channel_agreements = []
        rs_vals, spa_vals, ws_vals = [], [], []
        for ch in (R, G, B):
            # Adaptive noise-floor calibration based on median adjacent pixel step
            grad_med = float(np.median(np.abs(ch[:, 1:].astype(np.int32) - ch[:, :-1].astype(np.int32))))
            thresh = 0.080 if grad_med >= 5.0 else 0.045

            rv, rf = rs_steganalysis(ch)
            sv, sf = sample_pairs_analysis(ch)
            wv, wf = weighted_stego_analysis(ch)

            rs_vals.append(rv if rf else 0.0)
            spa_vals.append(sv if sf else 0.0)
            ws_vals.append(wv if wf else 0.0)

            if is_lossy_dct:
                if rf and sf and wf and min(rv, sv, wv) >= 0.20:
                    med_c = float(np.median([rv, sv, wv]))
                    ch_score = int(min(100, 45 + med_c * 140))
                    channel_agreements.append((ch_score, med_c, grad_med))
                continue

            if (zero_frac >= 0.45 or grad_med == 0.0) and flat_const >= 50 and flat_ratio < 0.14:
                continue

            if n_total_px < 50000 and not (rf and sf and wf and min(rv, sv, wv) >= 0.08):
                continue

            active_c = [v for v, ok in ((rv, rf), (sv, sf), (wv, wf)) if ok]
            if len(active_c) >= 2:
                above_t = sum(1 for v in active_c if v >= thresh)
                if above_t >= 2:
                    s_act = sorted(active_c, reverse=True)
                    if s_act[0] > 0.50 and s_act[1] < 0.08 and (len(s_act) < 3 or s_act[2] < 0.05):
                        continue
                    med_c = float(np.median(active_c))
                    ch_score = int(min(100, 45 + med_c * 140))
                    channel_agreements.append((ch_score, med_c, grad_med))

        if len(channel_agreements) == 1 and channel_agreements[0][2] >= 5.0 and channel_agreements[0][1] < 0.16:
            channel_agreements = []

        rs_max = float(max(rs_vals)) if rs_vals else 0.0
        spa_max = float(max(spa_vals)) if spa_vals else 0.0
        ws_max = float(max(ws_vals)) if ws_vals else 0.0

        # 6. Ensemble Payload Ratio & Confidence Scoring
        score = 0
        reasons = []
        est_payload_ratio = 0.0

        if channel_agreements:
            best_sc, best_ratio, _ = max(channel_agreements, key=lambda x: x[0])
            score = max(score, best_sc)
            est_payload_ratio = max(est_payload_ratio, best_ratio)
            est_kb_stat = (arr.size / 8.0 * best_ratio) / 1024.0
            reasons.append(
                f"Multi-estimator consensus (RS: {rs_max*100:.1f}%, SPA: {spa_max*100:.1f}%, WS: {ws_max*100:.1f}%): "
                f"hidden payload estimated at ~{best_ratio*100:.1f}% of capacity (~{est_kb_stat:.1f} KB)"
            )

        if not is_lossy_dct and flat_ratio >= 0.14 and flat_dirty >= 25:
            score = max(score, 85)
            est_payload_ratio = max(est_payload_ratio, min(1.0, flat_ratio * 0.25))
            reasons.append(
                f"Flat-tone LSB corruption detected in {flat_dirty:,} of {flat_const:,} uniform blocks "
                f"({flat_ratio*100:.1f}% affected)"
            )

        if seq_hit:
            score = max(score, 95)
            seq_bytes = seq_meta.get("bytes", 0)
            if seq_bytes:
                est_payload_ratio = max(est_payload_ratio, min(1.0, (seq_bytes * 8) / max(1, raw_flat.size)))
            reasons.append(f"Structural sequential LSB header detected: {seq_msg} (~{seq_bytes:,} bytes)")

        if cliff_hit:
            score = max(score, 80)
            est_payload_ratio = max(est_payload_ratio, 0.02)
            reasons.append(
                f"Sliding-window Chi-Square PoV cliff detected (head χ²/df={cliff_head_chi:.2f} vs tail {cliff_tail_chi:.2f})"
            )

        # Corroborating diagnostics (only contribute when primary forensic signals already triggered)
        has_primary_signal = score >= 35
        if has_primary_signal:
            if chi_p >= 0.15 and chi_ratio <= 1.25:
                score = min(100, score + 10)
                reasons.append(f"Chi-Square PoV confirms LSB parity equalization (χ²/df = {chi_ratio:.2f}, p = {chi_p:.4f})")
            if region_difference > 0.018:
                score = min(100, score + 10)
                reasons.append(f"Localized sequential LSB variance detected across slices (diff: {region_difference:.4f})")
            if entropy_avg >= 0.995 and abs(balance_ratio - 0.5) < 0.005:
                reasons.append(f"Near-maximum LSB entropy ({entropy_avg:.4f}) with 50:50 parity distribution")

        # Verified StegoScan protocol header locks certainty to 100% and enriches metadata
        if signature_detected:
            score = 100
            reasons.insert(0, f"Pinpoint Steganography Signature Found: Verified {sig_type}")
            if payload_meta.get("exact_size_bytes"):
                est_payload_ratio = max(
                    est_payload_ratio,
                    min(1.0, (payload_meta["exact_size_bytes"] * 8) / max(1, raw_flat.size)),
                )

        if not signature_detected and score >= 35:
            if seq_hit:
                payload_meta["encryption"] = "External / Headerless Sequential LSB"
                payload_meta["content_type"] = seq_meta.get("type", "Headerless Sequential Data")
                payload_meta["exact_size_bytes"] = seq_meta.get("bytes")
            elif not is_lossy_dct and flat_ratio >= 0.14 and flat_dirty >= 25:
                payload_meta["encryption"] = "Headerless / PRNG Scattered LSB"
                payload_meta["content_type"] = "Hidden LSB Stream in Flat/Graphic Image"
            else:
                payload_meta["encryption"] = "External or PRNG-Scattered LSB Stream"
                payload_meta["content_type"] = "Distributed Steganographic Payload"

        if est_payload_ratio == 0.0 and not has_primary_signal:
            est_payload_ratio = float(np.median([rs_max, spa_max, ws_max]))

        rs_estimated_kb = float((arr.size / 8.0 * est_payload_ratio) / 1024.0)

        score = int(min(max(score, 0), 100))
        if score >= 60:
            status = "Strong Indicators of Hidden Data"
        elif score >= 35:
            status = "Possible Hidden Data"
        else:
            status = "No Strong Indicators of Hidden Data"

        lsb = calc_arr & 1
        ones = int(np.sum(lsb))
        total = int(lsb.size)
        ratio = round(ones / total, 4) if total else 0.0
        bitplanes = get_bitplanes_b64(calc_arr)

        return jsonify({
            'chi_stat': round(chi_stat, 2),
            'p_value': round(chi_p, 6),
            'chi_ratio': round(chi_ratio, 3),
            'lsb_ratio': ratio,
            'ones': ones,
            'zeros': total - ones,
            'total': total,
            'suspected': score >= 35,

            'chi_p': round(chi_p, 6),
            'chi_detected': bool((chi_p >= 0.15 and chi_ratio <= 1.25) or cliff_hit),
            'lsb_plane': bitplanes["red"],
            'bitplanes': bitplanes,
            'confidence': score,
            'status': status,
            'score': score,
            'reasons': reasons,
            'signature_detected': signature_detected,
            'sig_type': sig_type,
            'payload_meta': payload_meta,

            'rs_payload_ratio': round(rs_max, 4),
            'spa_payload_ratio': round(spa_max, 4),
            'ws_payload_ratio': round(ws_max, 4),
            'flat_anomaly_ratio': round(flat_ratio, 4),
            'sequential_detected': bool(seq_hit or cliff_hit),
            'est_payload_ratio': round(est_payload_ratio, 4),
            'rs_estimated_kb': round(rs_estimated_kb, 2),

            'region_start': round(region_start, 6),
            'region_end': round(region_end, 6),
            'region_difference': round(region_difference, 6),
            'balance_ratio': round(balance_ratio, 4),
            'lsb_entropy': round(entropy_avg, 4),
            'warning': warning,
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500
    finally:
        gc.collect()
