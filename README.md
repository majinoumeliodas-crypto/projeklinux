# Snort IDS Analyzer

Aplikasi Python berbasis CLI untuk mengotomatisasi proses analisis log Intrusion Detection System (IDS) menggunakan Snort. Aplikasi ini dibuat khusus untuk keperluan penelitian skripsi dengan arsitektur modular yang mempermudah ekspansi skenario pengujian.

## Fitur Utama

- **SSH Log Fetching**: Mengambil log otomatis dari VM Ubuntu yang menjalankan Snort menggunakan SSH.
- **Log Parsing**: Membaca log format `fast` (contoh: `.alert`) dan mengekstrak entitas penting menggunakan Regex.
- **Attack Analysis**: Mengkategorikan serangan, severity, dan tools berdasarkan signature (SID) yang di-mapping pada JSON.
- **Evaluation Engine**: Menghitung True Positive (TP), False Positive (FP), Accuracy, Precision, Recall, F1-Score (Confusion Matrix).
- **Reporting Generator**: Otomatis membuat laporan dalam format `.csv` dan `.xlsx`, serta menghasilkan grafik visualisasi (Bar & Pie Chart).

## Struktur Direktori

Proyek ini dibangun menggunakan Clean Architecture / Modular Structure:
- `src/main.py`: Entry point CLI.
- `src/config/`: Konfigurasi env dan variable global.
- `src/core/`: Dataclasses dan Models.
- `src/data/`: `database.py` (SQLite) dan `mappings.json` (Attack Library).
- `src/modules/`: Logika parser, analyzer, evaluator, dan reporter.
- `src/services/`: Logger dan SSH Client.
- `storage/`: Tempat penyimpanan database lokal, raw logs hasil download, dan laporan ekspor (Output).

## Prasyarat & Instalasi

1. Pastikan terinstall Python 3.13.
2. Clone atau buka repository ini.
3. Buat virtual environment dan install dependencies:

```bash
python -m venv venv
# Windows:
.\venv\Scripts\Activate.ps1
# Mac/Linux:
source venv/bin/activate

pip install -r requirements.txt
```

4. Konfigurasi Environment:
Copy file `.env.example` menjadi `.env` lalu sesuaikan credential SSH dan Path DB.

## Penggunaan

### 1. Mode Parsing Lokal (Tanpa SSH)

Jika Anda sudah memiliki file log Snort (misalnya `alert`) di komputer lokal:

```bash
# Ganti C:/path/to/alert dengan path ke file log Snort Anda
python src/main.py --local-log "C:/path/to/alert"
```

### 2. Mode Fetch SSH & Parsing

Jika Anda ingin program masuk ke VM Ubuntu via SSH, mendownload log terbaru secara otomatis, lalu memprosesnya:

```bash
python src/main.py --fetch
```

## Hasil (Output)

- Laporan CSV, Excel (.xlsx), dan Grafik visual (PNG) akan disimpan di direktori `storage/output/`.
- Log operasional aplikasi tersimpan di direktori `logs/app.log`.
- Database SQLite tersimpan di `storage/db/ids_analysis.db`.

## Mengembangkan Skenario Pengujian

Jika skenario skripsi Anda bertambah (misalnya dari 50 ke 90 skenario), Anda TIDAK PERLU mengubah kode program (`.py`). Anda hanya perlu menambahkan aturan baru (SID, nama kategori, tool, severity) di dalam file `src/data/mappings.json`.
