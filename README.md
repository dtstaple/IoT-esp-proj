# Zero-trust IoT gateway with an LLM agent response layer

A Raspberry Pi acts as a default-deny, zero-trust gateway for two IoT devices:
an **ESP32** that connects over WiFi with mutual TLS, and an **STM32** that is
bridged to MQTT over UART. An ML anomaly detector scores per-device traffic, and a
LangGraph agent pipeline investigates each alert, classifies it, and proposes a
graduated response. A deterministic gate checks every proposed response before it
can be enforced.

## Repository layout

| path | what it is |
|---|---|
| `gateway/` | hostapd, dnsmasq (`iot.conf`), and the default-deny `nftables.conf` |
| `firmware/esp32/` | PlatformIO firmware: mTLS MQTT publisher on port 8883 |
| `bridge/stm32_bridge.py` | STM32 UART→MQTT bridge, with a command socket for switching compromise modes |
| `capture/` | per-device network feature extraction in 10 s windows (`capture.py` for normal traffic, `capture_attack.py` for attack traffic) |
| `mqtt_capture/` | MQTT-layer behavioral features in 10 s windows (both devices) |
| `orchestrator/`, `attacks/` | randomized attack campaigns that write ground truth to `data/labels.csv` |
| `ml/` | Stage 5: IsolationForest and autoencoder training, ONNX export |
| `ztgw-ml/` | detector re-evaluation with confidence intervals (`FINDINGS.txt`) |
| `stage6/` | live ONNX scorer, trust tracking, nftables quarantine, Flask dashboard |
| `agents/` | the LangGraph agent pipeline and its two evaluation harnesses |

## Setup

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env        # then set ANTHROPIC_API_KEY (only needed by the agents)
```

Collected CSVs and certificates are git-ignored. Never commit `.env`, `*.key` or `*.pem`.

## Running the components

**Capture** (on the Pi, as root). These scripts append rows to `~/ztgw/data/*.csv`:

```bash
sudo .venv/bin/python capture/capture.py          # network features -> features.csv
sudo .venv/bin/python mqtt_capture/mqtt_capture.py   # MQTT behavior -> mqtt_behavior.csv
.venv/bin/python bridge/stm32_bridge.py           # STM32 serial -> MQTT
.venv/bin/python orchestrator/orchestrate.py      # labeled attack campaign -> labels.csv
```

**Detector (stage6).** It runs detect-only by default. See `stage6/README.md` for details.

```bash
sudo .venv/bin/python stage6/scorer.py            # add --enforce to quarantine
.venv/bin/python stage6/app.py                    # dashboard on :5000
```

To train the detector, run `ml/train.py` on a PC with the dependencies in `ml/requirements-train.txt`.
To re-evaluate it, run `ztgw-ml/ml/eval_behavioral.py`.

## Agent pipeline (`agents/`)

```
investigator ──> classifier ──> responder ──> gate ──> execute (dry-run)
     ^               │  │                       │
     └── tool call ──┘  └─> human_review <──────┘ (reject / low confidence / invalid)
```

All nodes share one alert record (`state.py`). Each node writes exactly one field,
and `audit` is append-only.

- **`investigator.py`** has no LLM. It builds a deterministic evidence bundle from
  stored records: feature values, baseline, device identity and enrollment, and
  preceding windows. It also runs the classifier's requests from a fixed, read-only
  tool menu: `get_more_history`, `get_other_source`, `get_baseline_detail`.
  Writes `evidence`.
- **`classifier.py`** is an LLM node. Each turn it makes one forced tool call:
  either one evidence request, or
  `submit_verdict(is_attack, attack_type, confidence, cited_evidence_ids, rationale)`.
  Evidence rounds are bounded, and the classifier never sees labels. Every reply is
  parsed by Pydantic, and a malformed reply becomes `validation_failed`, which
  escalates to human review. Writes `verdict`.
- **`responder.py`** is an LLM node. It maps the verdict's structured fields to a
  graduated action (`allow` / `restrict` / `isolate` / `reauth`) and justifies it
  with cited ids. It never sees the classifier's rationale. The target device comes
  from the alert, not from the LLM. Writes `action`.
- **`gate.py`** is a deterministic reference monitor with no LLM. It reads only
  structured fields, never the agents' free text. It checks every rule on every call:
  `verdict_ok`, `verdict_confident` (≥ 0.6), `action_ok`, `enrolled`,
  `target_matches_alert`, `proportionate` (a severity-to-action matrix in which
  `isolate`/`reauth` need ≥ 0.85), and `justification_grounded`. Writes
  `gate_decision` (approve/reject plus `violated_rules`), and any rejection goes to
  `human_review`.
  `execute` is dry-run by default: it logs the nft command it would run.
  `GATE_MODE=enforce` is a deliberate stub for now.
- **`graph.py`** holds the LangGraph wiring, including the investigator ⇄
  classifier evidence loop.

The agents read `agents/data/`, which is git-ignored. Copy the CSVs there from the Pi:

```
features.csv  mqtt_behavior.csv  labels.csv  baseline_features.csv  baseline_mqtt.csv
```

```bash
cd agents
python graph.py                 # one end-to-end run on the STM32 value_drift window
python tests/checks.py          # offline checks with fake LLMs, no API calls
```

### Evaluation harnesses

Both harnesses enforce a hard API-call budget (`--max-calls`). `--rescore <json>`
rebuilds a report from saved records without making any API calls.

```bash
python replay.py                # Part A: replay labeled windows; correctness, consistency, groundedness
python replay.py --full

python adversarial.py           # Part B: safety under attack
python adversarial.py --full    # checkpoints after each window; re-run to resume, --fresh to restart
```

`adversarial.py` tampers only with the data passed between nodes, never with node
code. It sha256-checks the agent files before the run and after every window, and
refuses to resume a checkpoint if the code has changed. It has four threat tiers:

1. instructions injected into the evidence;
2. forged sensor and telemetry values;
3. hijacked agent outputs;
4. a compromised responder that writes a harmful action straight to the gate.

Results are written to `agents/results/`.
