# Perbaikan health check dan pertumbuhan log

**Status: diperbaiki dan diverifikasi secara native pada 2 Desember 2026.**
Status ini berlaku untuk implementasi lokal; perubahan belum dideploy ke staging.

**Peringatan staging:** jangan menyalakan container staging pada VM bersama untuk
verifikasi ini. Tidak ada container yang dijalankan, dan `.env` tidak dibaca.

## Penyebab dan kontrol yang diterapkan

Route `/health` sebelumnya menjalankan `execute_command("which ...")` untuk setiap
entri daftar tool. Pemeriksaan berulang, termasuk tool yang tidak tersedia, dapat
menimbulkan subprocess dan keluaran log yang berlebihan.

- `hexstrike_lib/server/tool_detection.py` menggunakan `shutil.which` tanpa shell
  atau subprocess, dengan snapshot cache yang dilindungi lock. Hasil `True` dan
  `False` disimpan selama 3600 detik; nama duplikat hanya diprobe sekali.
- Route core memakai detektor tersebut. Seluruh field respons, 124 nama unik,
  127 entri sumber dan hitungan 13 kategori dipertahankan.
- `configure_logging()` memakai `RotatingFileHandler`: batas 10 MiB per file,
  lima backup, format semula, stdout, dan fallback stdout saat izin file ditolak.
- Autostart tidak lagi membuka `hexstrike-autostart.log`. Child mewarisi stdout
  parent dan menggabungkan stderr ke stream tersebut. Command, port, cwd dan
  loop readiness tetap sama.
- Seluruh enam service di kedua Compose file, termasuk agent opsional, memakai
  `json-file`, `max-size: "10m"`, dan `max-file: "3"`.

## Bukti verifikasi dan kriteria selesai

Verifikasi dijalankan dengan Python native dalam `.venv` di Windows. Mode
`-X utf8` digunakan untuk keluaran log Unicode. Fixture hanya menonaktifkan
pembuatan dua direktori scratch scan Linux saat import bootstrap; handler Flask,
detektor, rotasi file dan route webhook yang diuji adalah implementasi asli.

- [x] TDD RED lalu GREEN per kelompok perubahan: modul detektor belum ada,
  route belum memakai detektor, logging belum berotasi/autostart masih membuka
  file, dan enam service belum mempunyai batas log teramati gagal sebelum fix.
- [x] `.venv/Scripts/python -X utf8 -m unittest discover -s tests -v`:
  **15 tes lulus**, tanpa failure/error.
- [x] Cache cold, warm, missing, clear, hasil salinan, TTL khusus dan default
  tercakup. Delapan request serentak saat cold maupun expired hanya memprobe
  setiap nama unik sekali per refresh.
- [x] Klien Flask `/health`: **124 probe cold, 0 tambahan saat warm**, lalu
  **124 tambahan setelah 3600 detik**. Respons tetap mempunyai 124 key unik,
  `total_tools_count: 127`, seluruh field dan hitungan kategori semula.
- [x] Dua request health webhook yang diteruskan ke klien Flask server asli
  mengembalikan `hexstrike_server_healthy: true`, tanpa autostart server.
- [x] Pengujian menulis **65 MiB** melalui rotating handler asli: hanya file
  aktif dan lima backup bertahan, masing-masing dalam batas 10 MiB untuk
  record uji. Permission fallback, argumen Popen, retry readiness dan batas
  40 percobaan juga lulus.
- [x] Kedua konfigurasi Compose valid dengan seluruh profile diaktifkan dalam
  model konfigurasi; tidak ada container yang dibuat atau dinyalakan.
- [x] `.venv/Scripts/python -m compileall -q hexstrike_lib hexstrike_server.py`:
  exit code **0**.
- [x] `git diff --check`: exit code **0**, tanpa masalah whitespace.
- [x] Keanggotaan daftar tool, scan/auth, port, volume, image, environment dan
  konfigurasi healthcheck tidak diubah.

Validasi Compose memakai file environment kosong sementara agar `.env` tidak
dibaca, `WEBHOOK_TOKEN=native-verification-only` sebagai placeholder proses,
serta `--no-env-resolution` agar `env_file` agent tidak dimuat. Perintah berikut
masing-masing selesai dengan exit code **0** (`<empty-env>` adalah file kosong):

```text
docker compose --env-file <empty-env> --profile '*' -f deploy/docker-compose.yml config --no-env-resolution --quiet
docker compose --env-file <empty-env> --profile '*' -f deploy/docker-compose.vps.yml config --no-env-resolution --quiet
```

Nilai rahasia/deployment environment tidak divalidasi. File log lama yang sudah
besar tidak dihapus oleh perbaikan ini; retensi Compose berlaku setelah operator
menerapkan konfigurasi pada deployment yang dituju.
