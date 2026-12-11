<p align="center">
  <img src="docs/banner.png" alt="Unidirectional Threat Detection — Inbound-Only Random Forest + Live SSE" width="100%" />
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-F97316?style=flat-square&labelColor=252A35" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Python-3.10%2B-FBBF24?style=flat-square&labelColor=252A35" alt="Python 3.10+" />
  <img src="https://img.shields.io/badge/ML-scikit--learn%20Random%20Forest-252A35?style=flat-square&labelColor=111318" alt="scikit-learn Random Forest" />
  <img src="https://img.shields.io/badge/Live%20UI-Flask%20%2B%20SSE-252A35?style=flat-square&labelColor=111318" alt="Flask and Server-Sent Events" />
</p>

## Overview

When automated traffic floods an email login endpoint, distinguishing human typos from **brute-force** or **credential-spray** attacks normally assumes full two-way visibility (login success/failure responses, outbound packet ratios). In passive network taps, DDoS scrubbers, or hardware **data diodes**, sensors often observe **only inbound traffic**.

This project detects malicious login bursts using **exclusively inbound behavioral features** extracted from sliding `60 s` per-IP windows (`attempts_in_window`, `unique_usernames_in_window`, interarrival timing stats, and request payload sizes)—never touching login outcome (`success`) or response-side (`Bwd_*`) fields—paired with a real-time **Flask + Server-Sent Events (SSE)** web monitoring console.

---

## Live Console Screenshot

<p align="center">
  <img src="docs/screenshots/dashboard_live.png" alt="Unidirectional Threat Detection Live SSE Console" width="100%" />
</p>

*Every event, confidence score, and feature row shown in the dashboard comes directly from `live_monitor.py` via `event_bus.py`—no synthetic or hardcoded UI numbers.*

---

## Key Features & Design Discipline

- **Strict Unidirectional Feature Set (`feature_extractor.py`):** Computes 7 inbound-only behavioral features per `source_ip` over `60 s` tumbling windows (offline training) and `60 s` rolling windows (live monitoring):
  - `attempts_in_window` & `unique_usernames_in_window`
  - `mean_interarrival_sec`, `std_interarrival_sec`, `min_interarrival_sec` (uses a `window_seconds` sentinel when `n = 1` so sparse human logins are not confused with `0.0 s` bursts)
  - `mean_payload_size` & `std_payload_size`
- **Self-Generated Traffic & Honest Benchmarking (`server.py`, `generate_dataset.py`, `train_model.py`):** Replaces static legacy benchmarks like CICIDS2017 (whose `Bwd_*` bidirectional features leaked answer-side signals) with simulated socket traffic (`normal_traffic.py`, `attack_traffic.py` supporting brute-force and distributed credential-spray modes).
- **Single-Engine Parity (`live_monitor.py` + `event_bus.py` + `app.py`):** Runs `live_monitor.py` as a background thread inside the Flask process so terminal logs and browser SSE events read directly from the exact same `classify_source()` verdict.
- **Allow-Listed Traffic Controls (`app.py`):** Dashboard simulation buttons trigger fixed subprocess commands (`normal_short`, `normal_long`, `attack_bruteforce`, `attack_spray`) with strict IP allowlists rather than accepting arbitrary shell strings.
- **Honest Pattern-Hint Separation:** The Random Forest is strictly a binary classifier (`NORMAL` vs `ATTACK`). Labels like `"Brute Force (pattern match)"` or `"Credential Spray (pattern match)"` come from an explicit threshold helper (`_pattern_hint()`) rather than pretending the binary model outputs multi-class labels.

---

## Verified Model Performance

Measured on `logs/windowed_features.csv` (**783 windows** extracted from **3,548 logged login attempts**: `601 NORMAL`, `182 ATTACK` [`153 ATTACK_SPRAY`, `29 ATTACK_BRUTEFORCE`]) with a stratified 75/25 split (`587 train` / `196 test`, 150 trees, `max_depth=12`, `class_weight="balanced"`):

| Metric | Value | Notes |
|---|---|---|
| **Accuracy** | `97.45%` (`191 / 196`) | Expectedly lower than leaky bidirectional benchmarks; reported verbatim |
| **Precision (`ATTACK`)** | `100.0%` (`41 / 41`) | `0` false-positive alerts across `150` normal test windows |
| **Recall (`ATTACK`)** | `89.13%` (`41 / 46`) | `5` attack windows missed (`confusion_matrix`: `[[150, 0], [5, 41]]`) |
| **F1 Score (`ATTACK`)** | `0.9425` | Balanced across minority attack windows |
| **Inference Latency** | `0.2182 ms / window` | Total `0.0428 s` across `196` test windows |

Top Random Forest feature importances (`feature_importance.csv`):
`mean_interarrival_sec` (`0.268`), `min_interarrival_sec` (`0.253`), `attempts_in_window` (`0.146`), `std_payload_size` (`0.108`), `unique_usernames_in_window` (`0.105`), `mean_payload_size` (`0.066`), `std_interarrival_sec` (`0.054`).

---

## Architecture

```mermaid
flowchart LR
    Sim["normal_traffic.py / attack_traffic.py (TCP Socket Client)"] --> Srv["server.py (Mock Login Sensor :9999)"]
    Srv -->|"Append inbound attempt"| CSV["logs/login_attempts.csv"]

    subgraph Offline["Offline Training Pipeline"]
      CSV --> FE["feature_extractor.py (60s tumbling windows)"]
      FE --> WinCSV["logs/windowed_features.csv"]
      WinCSV --> Train["train_model.py (Random Forest)"]
      Train --> Pkl["network_threat_model.pkl + network_features.pkl"]
    end

    subgraph Realtime["Live Monitoring (Single Flask Process)"]
      CSV --> Mon["live_monitor.py (Background thread tailing log)"]
      Pkl --> Mon
      Mon --> CLI["Terminal Alerts"]
      Mon -->|"publish()"| Bus["event_bus.py (Bounded deque + SSE queues)"]
      Bus -->|"SSE /api/stream"| UI["dashboard.html + dashboard.js"]
    end
```

### Why This Architecture

- **Why a single-process background thread inside `app.py`:** Running two separate processes tailing `logs/login_attempts.csv` risks divergent window buffers or out-of-sync counts. Hosting `live_monitor` inside `app.py` guarantees terminal logs and browser SSE telemetry reflect one shared classification stream.
- **Why allow-listed `ACTIONS` instead of freeform arguments:** Keeping simulation controls bound to `NORMAL_IP_CHOICES` and hardcoded CLI flags prevents the local dashboard from becoming a command-injection surface.

---

## Technology Stack

- **Language:** Python 3.10+
- **ML & Data Processing:** `scikit-learn`, `pandas`, `numpy`, `joblib`
- **Backend & Real-Time UI:** `Flask`, Server-Sent Events (`text/event-stream`), vanilla HTML / CSS / JavaScript (`templates/dashboard.html`, `static/css/dashboard.css`, `static/js/dashboard.js`)

---

## Installation & Usage

### 1. Clone and install dependencies

```bash
git clone https://github.com/Sujal-Sharma-Codes/unidirectional-threat-detection.git
cd unidirectional-threat-detection
python -m venv .venv
```

Activate `.venv` (`source .venv/bin/activate` on macOS/Linux or `.venv\Scripts\Activate.ps1` on Windows), then install packages:

```bash
pip install -r requirements.txt
```

### 2. Re-extract features and train the model locally

The repository ships with sample generated logs under `logs/`, while binary `.pkl` model artifacts are `.gitignore`d so you build a clean model locally in under 2 seconds:

```bash
python feature_extractor.py
python train_model.py
```

*(Optional) To regenerate fresh raw traffic from scratch: start `python server.py` in Terminal 1, then run `python generate_dataset.py` in Terminal 2 before running the two commands above.*

### 3. Launch the live dashboard

```bash
python app.py
```

(`python run.py` is an alias for `app.py`.) Open **http://127.0.0.1:5000** in your browser. Click **Start Monitoring**, then use **Normal Traffic**, **Simulate Brute Force**, or **Simulate Credential Spray** to watch real-time classifications stream over `/api/stream`.

---

## Project Structure

```text
unidirectional-threat-detection/
├── docs/
│   ├── banner.png
│   └── screenshots/dashboard_live.png
├── logs/
│   ├── login_attempts.csv       # Raw append-only inbound login attempts
│   └── windowed_features.csv    # Extracted 60s window feature vectors
├── static/
│   ├── css/dashboard.css
│   └── js/dashboard.js
├── templates/
│   └── dashboard.html
├── app.py                       # Flask server, SSE endpoints, subprocess actions
├── run.py                       # Convenience entrypoint aliasing app.py
├── server.py                    # Mock TCP mail-login logger (:9999)
├── normal_traffic.py            # Human login traffic simulator
├── attack_traffic.py            # Brute-force & credential-spray simulator
├── generate_dataset.py          # Multi-seed compressed dataset builder
├── feature_extractor.py         # 7 inbound-only sliding window features
├── train_model.py               # Random Forest training & evaluation script
├── live_monitor.py              # Rolling-window live classifier
├── event_bus.py                 # Thread-safe event buffer & SSE broadcaster
├── export_events.py             # Offline/batch event export utility
├── feature_importance.csv
├── requirements.txt
├── .gitignore
├── LICENSE
└── README.md
```

---

## Known Limitations

- **Simulation vs. Production Traffic:** Uses a simplified line-based TCP login exchange and self-generated IP pools—not full IMAP/SMTP protocol parsing or live PCAP ingestion.
- **Window Accumulation Lag:** Rolling `60 s` feature windows require sufficient attempts within an active burst window before the classifier transitions an IP to `ATTACK`.
- **Flask Development Server:** Binds strictly to `127.0.0.1:5000` for local demonstration and should not be exposed to untrusted public networks without a WSGI server, authentication, and TLS.
- **Startup TCP Probe Side Effect:** Checking whether `server.py` is already listening (`_probe_server_once()`) appends one harmless connection row to `logs/login_attempts.csv` at app boot because `server.py` logs every accepted socket connection.
- **Ephemeral In-Memory History:** `event_bus.py` holds the latest `1000` events in memory only; restarting `app.py` resets the dashboard table while leaving `logs/` untouched.

---

## Roadmap

- Add automated `pytest` unit tests covering `feature_extractor.py`, `_features_from_window()` parity with batch extraction, and `/api/status`.
- Add optional configurable sliding window size (`--window-sec`) and sub-window stride (`30 s` / `15 s`) to reduce detection latency on stealthy credential sprays.
- Add precision-recall threshold tuning experiments and cross-validation metrics inside `train_model.py`.

---

## License

Licensed under the [MIT License](LICENSE).
