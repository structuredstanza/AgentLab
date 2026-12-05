# Noise governor

The noise governor delays proxied HTTP so a run does not hammer one origin. It is a per-host token bucket, in-flight cap and backoff deadline inside the gateway (`gateway/pace.go`, `Pacer`), applied once per exchange in `Transport.RoundTrip`. It is not a security boundary: a client or raw scanner that bypasses the proxy is not paced. The operator's `noise_profile` setting is the only switch that turns it on; a task's speed profile is guidance and never enables pacing by itself.

The profile is read from the `settings` table per run (`server/noise.go`, `storedNoiseProfile`). An unreadable or unknown stored value is treated as `off`: the conservative choice is to add no latency. A change is applied to the live gateway immediately and survives a restart because the setting is the source of truth.

## Profiles

| Profile | Sustained rate per host | Burst | In flight per host | Jitter | Backoff without usable `Retry-After` | Backoff cap |
|---|---|---|---|---|---|---|
| `off` (default) | none | - | - | - | - | - |
| `polite` | 5 req/s | 1 | 4 | up to 100 ms | 5 s | 60 s |
| `stealth` | 1 req/s | 1 | 1 | up to 500 ms | 10 s | 60 s |

The definitions are in `limits/noise.go` (`noiseProfiles`, `NoiseProfile`). Burst 1 means a strict pace with no opening volley, so a page's assets are spaced rather than fetched together.

## Request flow

```mermaid
flowchart LR
  A["Proxied request"] --> B["Gateway authorization"]
  B --> C{"noise_profile"}
  C -- "off" --> H["Send to origin"]
  C -- "polite or stealth" --> D["Wait for a host token and an in-flight slot"]
  D --> E["Wait out any Retry-After deadline"]
  E --> F["Add jitter, then send"]
  F --> H
  H --> I["Response headers"]
  I --> J["Release the in-flight slot"]
  J --> K{"429 or 503?"}
  K -- "yes" --> L["Set the host's not-before from Retry-After"]
  K -- "no" --> M["Continue"]
```

`Pacer.Acquire` is called after the gateway has authorized the destination and before the upstream request is sent. It waits for a token for the canonical host, for the in-flight cap, and for any `notBefore` backoff deadline. Once admitted it applies the profile's random jitter and returns a release function. A wait that ends because the request context is cancelled returns an error and the request is not sent; the recorder's own pacing, if any, is advisory, but this one is not.

Hosts are keyed by `limits.CanonicalHost`: lowercase, no scheme, credentials, path, port or trailing dot, with IPv6 brackets and alternate address spellings normalized. Two spellings of the same host therefore share one bucket.

After the response headers arrive, `ObserveResponse` handles 429 and 503. It parses `Retry-After` as delta-seconds or an HTTP date, clamps a positive delay to the profile's cap, ignores "retry now", and otherwise uses the profile's default. Later requests to that host wait out the deadline. Other status codes do not back off.

The in-flight slot is released when the response headers arrive, not when the body finishes. A long response body is therefore not counted against `MaxPerHost`; this is the documented shortcut in `Acquire`, and the reason the cap bounds connection concurrency rather than total response duration.

## API and setting

- `noise_profile` is a setting with values `off`, `polite`, `stealth`; default `off`. It is included in `GET /api/settings` and accepted by `PUT /api/settings` through the automation registry (`server/settings_automation.go`).
- `GET /api/noise` returns the effective profile and each known host's counters:

  ```json
  {
    "profile": "polite",
    "hosts": [
      {"host": "example.test", "inflight": 1, "sent": 42, "deferred": 7,
       "backoffs": 2, "not_before": "2026-12-05T10:00:05Z"}
    ]
  }
  ```

  The profile in this reply comes from the stored setting, so the report cannot drift from what a restart will enforce. `not_before` is the zero time when no backoff is pending.
- `PUT /api/noise` takes `{"profile":"off|polite|stealth"}`. Any other value is 400. It saves the setting, applies it to the live gateway and returns the same payload as `GET`. The body is limited to 4 KiB.

`deferred` counts requests that had to wait for a token, slot or backoff; `sent` counts admitted requests; `backoffs` counts observed 429/503 responses that set a deadline.

## Agent guidance

When a profile is on, the worker system prompt carries a code-owned block (`agent/noise_profile.go`, `NoiseProfileBlock`) naming the profile as an operator setting, not a target fact, and the per-host rate, in-flight limit and minimum spacing. It also maps the numbers onto tools that do not go through the proxy:

- `nmap -T3` (stealth `-T2`) with `--max-rate` and `--max-retries 2`;
- `nuclei -rl <rps> -c <conc>`, `httpx -rl <rps> -t <conc>`, `katana -rl <rps> -c <conc>`, `ffuf -rate <rps> -t <conc>`;
- `sqlmap --delay=<seconds> --threads=1`.

The block states that the gateway paces proxied HTTP but raw scanners are not paced, so these flags remain the brake. The block is empty for `off` and unknown profiles, so default prompts are byte-for-byte unchanged. It is appended outside the editable prompt body and is refreshed with the setting (`server/lessons.go`).

## Failure and edge behaviour

- An unknown stored profile is `off`, with one log line; `PUT` refuses an unknown value rather than silently pacing or ignoring it.
- Switching the profile off wakes requests blocked on the in-flight cap. A request already sleeping for a token, jitter or a backoff finishes that sleep (bounded by the profile's rate and backoff window) and then proceeds without further pacing. Host state and counters survive, and switching back on paces from the next request.
- A request whose context ends while waiting is not sent; the gateway returns a synthetic failure tagged `X-M1nervac0nsole-Gateway`.
- Only HTTP that reaches the gateway is paced. Direct-lane traffic, raw sockets, the research relay's non-HTTP protocols and imported HAR entries are outside the governor.
- The governor does not change scope, masking, TLS or capture; it only adds delay and an in-flight cap.

## File anchors

- `gateway/pace.go` - `Pacer`, `Acquire`, `ObserveResponse`, `SetNoiseProfile`.
- `gateway/roundtrip.go` - the single pacing point per exchange.
- `limits/noise.go` - profiles and `CanonicalHost`.
- `server/noise.go` - setting read, `GET/PUT /api/noise`.
- `agent/noise_profile.go` - the worker prompt block.
