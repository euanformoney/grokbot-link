# Grok Bot Webhooks Guide (`L1` Official Routine Webhooks & 401 Troubleshooting)

One of the most common sources of `401 Unauthorized` errors across the Grok Bot ecosystem is confusing the **three completely different webhook protocols** documented on `docs.grok.com`.

`grokbot-link` separates these protocols explicitly via named `authMode` profiles and defaults to **`authMode: "bearer"`** — matching Grok Bot's real Routine Webhook specification.

---

## 1. The Three Grok Bot Ecosystem Webhook Protocols

| Dimension | 1. **Grok Bot Routine Inbound Trigger** *(L1 Default in `grokbot-link`)* | 2. **Grok Bot Enterprise Inference Hooks** *(Governance Gate)* | 3. **Grok Build Cloud Agents Outbound** *(`statusChange` Callback)* |
| :--- | :--- | :--- | :--- |
| **Direction** | External Caller → **Grok Bot** (starts a Routine run) | **Grok Bot** → Enterprise Security Server (sync `allow` / `deny`) | **Grok Build** → Your HTTPS Listener (async completion event) |
| **Endpoint URL** | `POST https://api2.cursor.sh/automations/webhook/<AUTOMATION_ID>` | Your org's HTTPS security gateway | Your HTTPS webhook receiver |
| **Secret Prefix** | **`crsr_...`** (static Bearer token) | **`whsec_...`** (Standard Webhooks signing secret) | Shared UTF-8 HMAC secret |
| **Exact Auth Headers** | `Authorization: Bearer crsr_<key>`<br>`Content-Type: application/json` | `webhook-id: <id>`<br>`webhook-timestamp: <unix>`<br>`webhook-signature: v1,<base64_hmac_sha256>` | `X-Webhook-Signature: sha256=<hex_hmac_sha256>`<br>`X-Webhook-ID: <delivery_id>`<br>`X-Webhook-Event: statusChange` |
| **HMAC Signing?** | **NO** — Bearer token only | **YES** — `HMAC-SHA256(b64decode(whsec), "{id}.{ts}.{body}")` | **YES** — `HMAC-SHA256(secret, raw_body)` |
| **Response Semantics** | **`200 OK` is an async ACK only** (`runUuid` / `backgroundComposerId`). The actual answer arrives via Dropbox, `callback_url`, or Bot transcript. | Synchronous JSON verdict (`allow` / `deny`) | Expects fast `2xx` within 3s (up to 3 retries) |
| **Rate Limits** | **300 runs/hour** global · **200 runs/hour** per routine · max **50 routines/Bot** · **8 triggers/routine** | Enterprise Beta plan only | Deduplicate via `X-Webhook-ID` |
| **`grokbot-link` `authMode`** | **`"bearer"` (Default · M1/M2)** | `"standard-webhooks"` *(M3)* | `"hmac-hex"` *(M3)* |

> **Why did my Routine Webhook return `401 Unauthorized`?**
> If you or another bridge signed a Grok Bot Routine Webhook with `whsec_` + `webhook-signature: v1,...` instead of `Authorization: Bearer crsr_<key>`, `api2.cursor.sh` rejects the request with `401 Unauthorized`. Routine triggers use a static Bearer token (`crsr_...`) — never `whsec_` HMAC headers.

---

## 2. Step 0: Which Value Goes Where?

Open your Bot in **Grok Bot** → ask the Bot to add a **Webhook trigger** to a Routine → open the Routine's **Webhook** panel:

| Field in Grok Bot Routine UI | Example Value | `grokbot-link` Config Field (`~/.grokbot-link/webhooks.json`) |
| :--- | :--- | :--- |
| **POST to** *(desktop)* / **URL** *(mobile)* | `https://api2.cursor.sh/automations/webhook/auto_01J...` | `url` (`--url`) |
| **Key** *(or token part of `Authorization` header)* | `crsr_9f8a7b6c...` | `token` (`--key` / `--bearer-token`) |
| Target Bot Name | `X-Scout` | `bot` (`--bot`) |
| Auth Mode *(automatic)* | Bearer token | `authMode: "bearer"` |

### Registering a Webhook Alias

```bash
grokbot-link webhook add x-scout \
  --url "https://api2.cursor.sh/automations/webhook/<AUTOMATION_ID>" \
  --key "crsr_<YOUR_KEY>" \
  --bot "X-Scout"
```

Verify the saved alias (tokens are always redacted in output and stored in `0600` `~/.grokbot-link/webhooks.json`):

```bash
grokbot-link webhook list --json
```

---

## 3. Three Honest Return Delivery Modes (Solving Early-ACK & 4,000-Char Truncation)

Because a Routine Webhook `POST` returns `200 OK` immediately (an async acceptance ACK, **not** the finished answer), and because Grok Bot runs inside cloud sandboxes (`*.cursorvm.com` where `127.0.0.1` is the cloud container, not your laptop), `grokbot-link` supports **three explicit, honest return delivery modes**:

| Mode | Requires Laptop Awake? | Truncation Limit | Early-ACK Immune? | How It Works |
| :--- | :---: | :--- | :---: | :--- |
| **1. Local-Host Dropbox** *(Recommended for desktop workflows)* | Yes (`local-exec-daemon` online) | **Unlimited** (full JSON/Markdown + attachments) | **Yes** (waits strictly for atomic `.done` sentinel) | Cloud Bot writes `~/.grokbot-link/dropbox/runs/<runId>/output.json` then atomically writes `.done` via `local-exec-daemon` (or executes host-side loopback callback). `fs.watch` wakes SSE immediately. |
| **2. Optional Public HTTPS Callback Relay** *(True 24/7 lid-closed closure)* | **No** (if relay runs in cloud) | `256 KiB` callback JSON (larger artifacts via attachments) | **Yes** (explicit single-use token callback) | Set `callbackBaseUrl` (via Cloudflare Tunnel, Tailscale Funnel, or Fly.io relay). Cloud Bot POSTs result directly to `callback_url` echoing `run_id` + single-use `callbackToken`. |
| **3. Zero-Setup Transcript Sync** *(Zero Routine edits required)* | Runs 24/7 in cloud; syncs on wake | Full transcript stored in `.kblob` | Heuristic guard + configurable settle window | No extra Routine prompt required. Cloud Routine runs even during `SAND_AWAY_PARK`; L0 `.kblob` + `fs.watch` captures the reply automatically as soon as it replicates locally. |

> **Configurable Dropbox Path:** Defaults to `~/.grokbot-link/dropbox/runs/<runId>/` across macOS, Linux, and Windows. Override anytime with `GROKBOT_DROPBOX_DIR=/path/to/dropbox`.

---

## 4. Copy-Paste Routine Dropbox Instruction Template

Paste the following block at the end of your Grok Bot Routine's instructions to unlock **infinite-length reports**, **SHA-256 verified artifacts**, and **100% Early-ACK immunity**:

```markdown
## Output Delivery Protocol (grokbot-link Dropbox)

When this routine is triggered via webhook with a JSON payload containing `run_id` and `dropbox_dir`:
1. Complete all research, X searches, tool calls, and verification FIRST. Do not write the `.done` sentinel after an interim "working on it" message.
2. Write your complete, untruncated final result as valid UTF-8 JSON to:
   `<dropbox_dir>/output.json`
   using this structure:
   ```json
   {
     "runId": "<run_id>",
     "status": "completed",
     "summary": "Concise 2-4 sentence executive summary",
     "content": "Full untruncated Markdown report or structured answer",
     "sources": ["https://..."],
     "artifacts": []
   }
   ```
3. Only AFTER `output.json` is fully flushed to disk, create the atomic completion sentinel file:
   `<dropbox_dir>/.done` containing `{"runId":"<run_id>","completedAt":"<ISO-8601>"}`.
4. If `callback_url` and `callback_token` are also provided and local execution is unavailable, POST the JSON result to `callback_url` with header `Authorization: Bearer <callback_token>` and `Content-Type: application/json`.
```

---

## 5. Outbound Failure Safety & Troubleshooting

### Immediate Failure Transitions (Fixing the "Stuck Pending" Bug)

Unlike webhook bridges that leave runs stuck in `pending` until a 1-hour TTL expires when an outbound `POST` fails (e.g., DNS failure, `401`, `429`), `grokbot-link` immediately transitions the SQLite run ledger entry to `status: "failed"` with a sanitized error code and wakes any attached SSE / `baton wait` clients with exit code `3`.

### Common Troubleshooting Checklist

| Symptom | Root Cause | Fix |
| :--- | :--- | :--- |
| **`401 Unauthorized`** | Sent `whsec_` HMAC signature instead of `Bearer crsr_...`, or copied an expired/truncated key | Re-copy the **Key** (`crsr_...`) from Grok Bot Routine → Webhook panel; ensure `authMode` is `"bearer"`. |
| **`429 Automation run rate limit exceeded`** | Hit Grok Bot's platform quota (`300/hr` global or `200/hr` per routine); Grok Bot does not auto-retry | Space out calls, use `Idempotency-Key` to avoid accidental retries, or route fast X lookups to L3 `XAI_API_KEY`. |
| **`400` / SSRF URL Rejected** | Configured an `http://` (non-HTTPS) or private/loopback IP URL for an outbound webhook | Remote outbound webhooks strictly require `https://` public hosts (fail-closed SSRF protection). |
| **Dropbox `.done` Never Arrives** | `local-exec-daemon` is stopped or Routine lacks local execution grant for `GROKBOT_DROPBOX_DIR` | Run `grokbot-link doctor` to verify `local-exec-daemon` PID liveness, or check that the Bot has local folder access to `~/.grokbot-link/dropbox`. |
| **Quota Guard Blocked Dispatch (`quota/blocked`)** | Weekly Grok Bot plan usage hit `>=90%` (`blockNonCriticalAtPercent`) or `wouldRefuseSend: true` | Inspect `grokbot-link usage`; wait for weekly reset, raise threshold explicitly, or route X search to L3 `xai-api`. |
