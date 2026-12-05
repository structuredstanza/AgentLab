# Traffic tooling

Beyond recording, the traffic store supports HAR 1.2 import and export, replay of a recorded request, operator rewrite rules applied by the recorder, and a paged reader for WebSocket transcripts. These are operator tools: import and replay always run under a task's `netpolicy` session and never dial directly. The recording path itself is described in [The network boundary](system-reference.md#5-the-network-boundary) and [Browser traffic capture](features/browser-traffic-capture.md).

```mermaid
flowchart LR
  Live["Live tool traffic"] --> Recorder["Recording proxy"]
  HAR["HAR 1.2 document"] --> Import["POST /api/traffic/har/import"]
  Import --> Store[("Traffic index")]
  Recorder --> Store
  Store --> Export["GET /api/traffic/har/export"]
  Store --> Replay["POST /api/traffic/replay"]
  Replay --> Recorder
  Rules["Rewrite rules"] --> Recorder
  Recorder --> Gateway["Gateway"] --> Origin["Target"]
```

## HAR import

`POST /api/traffic/har/import?task_id=N` accepts a raw HAR 1.2 document (not multipart) up to 32 MiB; larger bodies are refused with 413. `task_id` is required and must be a task the caller can open a session for; otherwise the request is 403. Every entry's URL is parsed as absolute `http` or `https` and its destination is authorized against that task's policy before the exchange is stored (`AllowHost`), so a HAR file cannot be used to import another engagement's traffic.

`traffic.ImportHAR` (`traffic/har.go`) accepts at most 2,000 entries; a larger document is refused as invalid. Entries are validated individually: a missing `startedDateTime`, an invalid URL or method, a response status outside 0-999, or invalid headers fail that entry and are reported, and the rest still import. The total decoded request plus response body bytes is capped at 32 MiB; when the next entry would cross it, the import stops, marks `truncated`, skips the remaining entries, and records one error saying how many were skipped. At most 50 errors are echoed back.

Each imported exchange receives a deterministic id, `har-<sha256>`, derived from the timestamp in Unix seconds, method, canonical URL, status and the SHA-256 digests of both bodies. Re-importing the same file is idempotent: an already-stored id is skipped, not duplicated. An exported HAR carries the original stored id in `_m1nervac0nsoleExchangeId`, and a valid preserved id is kept on import, so an export-import round trip does not renumber native exchanges. URL userinfo is stripped before storage, and `_m1nervac0nsoleExchangeId` values must be 1-128 characters of letters, digits, `-`, `_` or `.`.

Imported traffic does not pass through capture rewrite rules; those run only on live forwarded requests. The response is `HARImportResult`: `imported`, `skipped`, `failed`, optional `truncated`, and `errors` entries with the entry index, a redacted URL and the reason.

## HAR export

`GET /api/traffic/har/export` exports selected exchanges with `ids=a,b` or everything matching the traffic page filters: `host`, `task_id`, `method`, `q` (query text), `body`, `path`, `status`, `resp_min`, `resp_max`, `sort` and `order`. The document is HAR 1.2 in stable chronological order (`ts ASC`, `id ASC`). The response is an attachment named `m1nervac0nsole-traffic.har`.

Limits are 1,000 entries, 20 MiB of raw header plus body bytes, and 31 MiB of marshaled JSON (which keeps the result below the 32 MiB import cap). Truncation is reported in the document's `_truncated` and `_truncatedReason` custom fields, in `_totalMatched`, and in response headers `X-M1nervac0nsole-HAR-Truncated`, `X-M1nervac0nsole-HAR-Truncated-Reason`, `X-M1nervac0nsole-HAR-Exported` and `X-M1nervac0nsole-HAR-Matched`. The reason is `max_entries` or `max_bytes`.

HAR 1.2 fields the store does not record use explicit unknown placeholders rather than fabricated measurements: `time` 0, `timings` -1, `headersSize` -1, empty cookie and query arrays, and an empty `redirectURL`. The stored request and response heads are parsed into HAR headers; a stored User-Agent is preserved. The exported URL has any userinfo redacted.

## Replay

`POST /api/traffic/replay` with `{"id":"<exchange id>","task_id":N}` sends one recorded request again. A task is mandatory: replay runs under that task's `netpolicy` session through the recording proxy and is refused if the destination is outside the task's scope. There is no direct fallback; without a recording gateway the endpoint answers 503.

`traffic.ReplayRecorded` (`traffic/replay.go`) refuses to begin unless the request body was stored in full; a preview-only body returns `ErrReplayPreview` instead of sending a truncated request. Before anything is sent it checks:

- the stored URL is absolute `http`/`https`, has a host and carries no userinfo;
- the stored method is a token and not `CONNECT`;
- at most 200 headers, each with a valid token name and no CR, LF or NUL;
- no `Upgrade` header, because an upgraded connection cannot be replayed as a request;
- a stored `Host` header, if present, equals the URL host;
- the request body is at most 8 MiB.

Hop-by-hop headers and headers named by `Connection` are dropped. A missing User-Agent is filled with the shared outbound identity, and `Host` is set from the URL. The client trusts the recorder CA plus the system roots, so a passthrough host is still verified, and it does not follow redirects: a 3xx is returned as the replay result with its `Location` header intact. The response body is read up to 2 MiB and a larger body is returned truncated. The reply carries `status`, ordered `headers`, `raw` (status line, headers and body), `duration_ms` and `truncated`.

Errors map to: no task or invalid body 400; destination outside scope or no task session 403; missing exchange 404; preview-only, oversized or otherwise invalid replay 400; missing recorder gateway or session 503; a transport failure 502.

## Rewrite rules

Rewrite rules edit requests before the recorder forwards them. They are global, operator-only, and stored in the traffic index; the proxy reads a published snapshot so adding or changing a rule does not require a restart. With no enabled rule the hook costs one atomic read and returns. A read failure while republishing keeps the previous snapshot (`ReloadRewriteRules`).

A rule (`traffic/rewrite.go`, `RewriteRule`) matches on any combination of:

| Matcher | Semantics |
|---|---|
| `match_host` | Case-insensitive exact match on the request host. |
| `match_path` | Substring of the URL path. |
| `match_header` | Case-insensitive substring of the formatted request headers. |

All non-empty matchers must match. Actions are `set_headers` (name/value pairs), `remove_headers` (names) and `body_find`/`body_replace` (byte-for-byte replace-all in the buffered request body). Validation refuses a rule with no action, an invalid header name, a control character in the name, a matcher or a set-header value, or `body_replace` without `body_find`. A name is required, at most 200 characters, with no CR, LF or NUL.

Rules are applied in snapshot order after the request body is buffered and before it is forwarded. When at least one rule applied, the stored response head carries an `X-M1nervac0nsole-Rewrite: <rule names>` line, so an edited exchange is never mistaken for what the target answered unchanged. `POST /api/traffic/rewrite-rules` always stores a new rule disabled, whatever the body says; enable it with `POST /api/traffic/rewrite-rules/{id}/toggle` (`{"enabled":true}`) or a later `PATCH`. `GET` lists every rule, enabled or not; `PATCH /{id}` replaces its fields; `DELETE /{id}` removes it.

## WebSocket and stream messages

A WebSocket exchange stores its transcript as JSONL: a meta header line, then one line per data frame and one close line per direction. `GET /api/traffic/messages?id=<exchange id>&direction=c2s|s2c&offset=0&limit=100` returns one page. `direction` empty returns both; any other value is 400. `offset` is clamped at 0, `limit` defaults to 100 and is capped at 1000. The meta row is always kept in a filtered set, and frame sequence numbers are those the recorder assigned, never renumbered. The result is `{"messages":[...],"total":N}`; a stored head that is not a WebSocket transcript is 404.

The read-only `traffic_messages` tool exposes the same paging to work agents (`traffic/stream_filter.go`, `messagesTool`) with the same defaults and cap. Use `traffic_search` first to find the exchange id. The transcript is read whole and then filtered in memory; this is the documented shortcut for very large single transcripts.

## Failure modes

| Symptom | Cause |
|---|---|
| 413 on import | Body over 32 MiB. |
| 400 `invalid HAR` | Not HAR 1.2, over 2,000 entries, or a malformed envelope. |
| Import result has `failed` entries | Per-entry validation or task-scope refusal; other entries still import. |
| Import result `truncated` | Decoded body byte cap reached; remaining entries were skipped. |
| Replay 400 `only a preview ... is stored` | The captured request body was not stored in full. |
| Replay 403 | No session for the task, or the destination is outside its scope. |
| Replay 503 | Traffic capture is disabled, so there is no recording gateway to send through. |
| Rewritten exchange | `X-M1nervac0nsole-Rewrite` in the stored response head names the rules that applied. |
| A rule seems inactive | New rules are created disabled; check its enabled state. |

## File anchors

- `traffic/har.go` - HAR 1.2 types, import validation, deterministic ids and export caps.
- `traffic/replay.go` - replay refusal rules, header rebuild and the one-shot client.
- `traffic/rewrite.go` - rule model, validation and the recorder hook.
- `traffic/stream_filter.go` - direction filter, paging and the `traffic_messages` tool.
- `server/traffic_har.go`, `server/traffic_replay.go`, `server/traffic_rewrite.go` - HTTP handlers and scope checks.
