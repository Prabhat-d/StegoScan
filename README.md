# 🛡️ StegoScan - Advanced Steganography & Forensic Inspector

**StegoScan** is an end-to-end cybersecurity and steganalysis web platform built to embed, extract, and inspect hidden payloads in digital cover images using Least Significant Bit (LSB) steganography, authenticated AES-256-GCM encryption, and a multi-estimator forensic steganalysis ensemble.

---

## 🔗 Live Application Link

- 🌐 **Vercel Live Application**: [https://stegoscan-tau.vercel.app](https://stegoscan-tau.vercel.app)

---

## ⚡ Core Modules & Features

### 🔐 1. Payload Embedder (`/embed`)
- **Multi-Format Payloads**: Hide secret text messages, documents (`.pdf`, `.docx`, `.zip`), or hidden images inside PNG/JPG/WEBP/BMP/TIFF cover images.
- **Compact Zlib Binary Packing & Adaptive LSB Depth**: Eliminates Base64 overhead (`STG2` / `PWS3`), automatically compresses payloads with `zlib`, and seamlessly scales LSB depth (`1-bit`, `2-bit`, or `4-bit` per channel) to fit up to 4x more data inside cover images while preserving full resolution whenever needed.
- **Authenticated AES-256-GCM Encryption**: Optional password protection using PBKDF2-HMAC-SHA256 (200,000 iterations) and standard AES-256-GCM AEAD (`PWS3` protocol, with backward-compatible decryption for legacy `PWS2` / `PWS1` / `STGO` packages).
- **Adaptive Memory Safety**: Vectorized NumPy bit manipulation, 100 MB local upload cap (configurable via `MAX_UPLOAD_MB`), and explicit garbage collection (`gc.collect()`).

### 📥 2. Payload Extractor (`/extract`)
- **Auto Bit-Depth Recovery**: Automatically detects and extracts 1-bit, 2-bit, and 4-bit LSB payloads without extra user configuration.
- **Smart Payload Reconstruction**: Recovers plaintext messages, streams original embedded files with intact filenames/MIME types, or recovers hidden images.
- **Cryptographic Verification**: Verifies AES-256-GCM authentication tags (and legacy `PWS1` HMAC tags) and prompts for passwords when accessing encrypted packages.
- **Strict Format Checking**: Rejects lossy formats (`.jpg`/`.jpeg`) during extraction to prevent bit corruption.

### 🔬 3. Multi-Estimator Forensic Engine (`/detect`)
- **RS Steganalysis (Fridrich et al.)**: Boundary-guarded dual quadratic solver evaluating regular ($R_m$) vs singular ($S_m$) pixel group shifts.
- **Sample Pairs Analysis (SPA — Dumitrescu et al.)**: Finite-state transition matrix over adjacent pixel pairs for sensitive distributed payload estimation.
- **Weighted Stego-Image (WS — Fridrich & Goljan)**: Variance-weighted 4-neighbor linear predictor residual estimator.
- **Structural Head Probe & Sliding-Window PoV Chi-Square**: Inspects raw head bits and progressive scanline windows at 1:1 native resolution to catch tiny sequential payloads (even 1-word messages) without relying on magic signature strings.
- **Flat-Tone LSB Anomaly Detector**: Detects LSB corruption inside screenshots, documents, and UI graphics while excluding clean ramps and periodic dithering.
- **Low False-Positive Consensus**: Per-channel multi-estimator agreement + adaptive noise-floor calibration keeps clean camera clicks (including high-ISO noise), AI-generated art, web JPEGs, and UI screenshots accurately classified as clean.
- **📦 Payload Metadata Inspector**: Conditional sub-tab displaying encryption layer, decoded content type, exact byte size, and signature status.

---

## 🛠️ Tech Stack

- **Frontend**: HTML5, Vanilla CSS3 (Glassmorphism UI, Responsive Mobile Design), Client-Side JS, HTML5 Canvas.
- **Backend**: Python 3, Flask 3.x, NumPy, Pillow (PIL), Cryptography (AES-256-GCM).
- **Deployment**: Render WSGI (Gunicorn), Vercel Serverless (`@vercel/python`).

---

## 📁 Project Structure

```
StegoScan/
├── app.py                     # Main Flask Application & Blueprint Registry
├── vercel.json                # Vercel Serverless Deployment Configuration
├── requirements.txt           # Python Dependencies
├── README.md                  # Project Documentation
├── core/
│   ├── security.py            # AES-256-GCM (PWS3/PWS2), Zlib Packing & Legacy Compatibility
│   ├── steganalysis.py        # RS, SPA, WS, Chi-Square PoV, Flat-Tone & Head Probes
│   └── stego_engine.py        # Vectorized 1/2/4-bit LSB Engine & Cover Optimization
├── routes/
│   ├── embed_routes.py        # /embed Endpoint (Adaptive 1/2/4-bit LSB & Zlib Compression)
│   ├── extract_routes.py      # /extract Endpoint (Auto Bit-Depth & AES-GCM Verification)
│   └── detect_routes.py       # /detect Endpoint (Multi-Estimator Forensic Consensus)
├── templates/
│   └── index.html             # Main Forensic Dashboard Template
└── static/
    ├── css/                   # Modular Glassmorphism Stylesheets
    └── js/                    # Modular Client JS (detect.js, ui.js, embed.js, etc.)
```

---

## ⚙️ Local Installation & Setup

1. **Clone the repository**:
   ```bash
   git clone https://github.com/Prabhat-d/StegoScan.git
   cd StegoScan
   ```

2. **Install Python dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

3. **Run the local development server**:
   ```bash
   python app.py
   ```

4. **Access the application**:
   Open `http://localhost:5000` in your web browser.

---

## 👨‍💻 Developer Profile

Developed with ❤️ by **Prabhat Jhanji**  
- **Portfolio**: [https://prabhatjhanji.netlify.app](https://prabhatjhanji.netlify.app)  
- **GitHub**: [@Prabhat-d](https://github.com/Prabhat-d)  

---

## 🔐 License & Security Notice

Created for educational, security research, and digital forensics purposes. Steganography detection provides probabilistic forensic indicators based on statistical and structural signals.
