# AI Threat Detection Framework

Rule-based detection (regex, IOC lists, numeric thresholds) combined with **Isolation Forest** anomaly scoring over normalized feature vectors. Ships with a SQLite database, REST API, and a small operator UI.

## Stack

- Python **3.11–3.13** recommended (3.14 may lack prebuilt wheels for all scientific stack builds).
- FastAPI, SQLAlchemy 2, Pydantic v2
- scikit-learn (Isolation Forest; model artifact under `data/models/`)

## Setup

```bash
cd ai-threat-detection
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

## Run

```bash
python run.py
```

- API: `http://127.0.0.1:8088/api/v1`
- OpenAPI: `http://127.0.0.1:8088/docs`
- Dashboard: `http://127.0.0.1:8088/`

Database file: `data/threats.db` (created on first run). Optional reference DDL: `schema.sql`.

## API sketch

| Method | Path | Purpose |
|--------|------|---------|
| `POST` | `/api/v1/events/ingest` | Submit `event_type` + JSON `payload`; optionally analyze immediately |
| `GET` | `/api/v1/events` | Recent events |
| `POST` | `/api/v1/events/{id}/analyze` | Re-run detection |
| `GET` | `/api/v1/rules` | List detection rules |
| `POST` | `/api/v1/rules` | Create a rule |
| `GET` | `/api/v1/alerts` | Alert queue |

Payload keys the feature extractor understands include `user`, `action`, `status`, `login_failed`, `source_ip`, `path`, `file_path`, `command_line`, `dst_port`, `bytes_in`, `off_hours`, `geo_risk`, `tls`, `scheme`, `failed_attempts`, and `raw`.

## Production notes

- Point `DATABASE_URL` in `.env` at PostgreSQL when you outgrow SQLite.
- Retrain or swap the Isolation Forest in `app/services/anomaly_model.py`; register versions in `model_registry`.
- Add authentication in front of the API before exposing beyond localhost.
