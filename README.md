# SmartPTT Radioserver Status & Monitoring Client (Python)

Aplikasi sederhana berbasis Python murni (**tanpa library eksternal**, hanya standard library Python) untuk mengambil **respons status** dan **data monitoring/diagnostik real-time** dari SmartPTT Enterprise Radioserver (`net.tcp://<host>:8888/RS`).

## Ringkasan Protokol

Berdasarkan analisis capture `login.pcapng` dan `get_data_monitoring.pcapng`:

1. **Transport**: TCP port `8888` (`net.tcp://103.67.79.135:8888/RS`)
2. **Framing**: `.NET Message Framing Protocol (MC-NMF)` mode Duplex (`0x02`) dengan encoding `application/soap+msbinsession1` (`0x08`)
3. **Encoding**: `.NET Binary Format XML (MC-NBFX / MC-NBFSE)` dengan in-band string dictionary
4. **Session**: `WS-ReliableMessaging` (`CreateSequence`, `Sequence`, `SequenceAcknowledgement`, `AckRequested`)
5. **Layanan WCF (`IRadioService`)**:
   - `InitState`: autentikasi client & inisialisasi sesi
   - `SendMessage` / `ReceiveMessage`: pertukaran perintah & event JSON:
     - `server_objects:0/initialization_request`
     - `monitoring:0/initialization_request`
     - `monitoring:0/monitoring_request` (snapshot seluruh perangkat, status koneksi, alarm, RF, diagnostik)
     - `monitoring:0/diagnostic_data_request` (polling diagnostik live untuk repeater tertentu)

## Struktur File

- `smartptt_client.py` — Implementasi protokol WCF `net.tcp` + WS-RM + SmartPTT Monitoring API
- `app.py` — Aplikasi CLI untuk menampilkan status perangkat (tabel / JSON / live watch)
- `config.json` — Konfigurasi host, port, kredensial, dan `api_key`

## Cara Menjalankan

Pastikan menggunakan Python 3.8+.

### 1. Cek status semua perangkat (Tabel Ringkas + Detail RF/Diagnostik)
```bash
python app.py
```

### 2. Ambil respons status dalam format JSON (untuk integrasi API/script lain)
```bash
python app.py --json
```

### 3. Cek status 1 perangkat/repeater tertentu
```bash
python app.py --device dms:2@peers.1
```

### 4. Monitoring diagnostik real-time (seperti `get_data_monitoring.pcapng`)
```bash
python app.py --device dms:2@peers.1 --watch
```

Dengan batas durasi (misal 15 detik) atau output JSON streaming:
```bash
python app.py --device dms:2@peers.1 --watch --duration 15
python app.py --device dms:2@peers.1 --watch --json
```
