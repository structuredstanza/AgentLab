# Secrets at rest

Credential columns are encrypted in PostgreSQL with AES-256-GCM under a key file that lives outside the database. The binary enables this at startup (`server.NewManager(..., server.WithSecrets())`); library tests that build a manager without the option keep plaintext in their throwaway database. The implementation is `db/secrets.go`; the key file is loaded, verified and used to encrypt legacy plaintext before the server accepts any request.

## What is encrypted

| Table | Column | AAD |
|---|---|---|
| `llm_profiles` | `api_key`, `proxy` (may carry `user:pass`) | `llm_profiles.api_key`, `llm_profiles.proxy` |
| `mcp_servers` | `env` (JSON) | `mcp_servers.env` |
| `task_credentials` | `password` | `task_credentials.password` |
| `notification_channels` | `config` (JSON) | `notification_channels.config` |
| `tools` | `exec` (JSON: headers, proxy, body, code, command) | `tools.exec`, user-created rows only (`system=false`) |
| `settings` | `value` for `brave_search_api_key`, `tavily_search_api_key`, `web_search_proxy`, `global_proxy` | `settings.<key>` |

Every other setting and column stays in clear. The column list is `secretColumns`; adding a credential column means adding it there so the startup verification and backfill see it.

## Stored format

A text column stores `enc:v1:<base64(nonce || ciphertext || tag)>`. A JSONB column stores a one-key envelope, `{"__m1nervac0nsole_enc":"enc:v1:..."}`, over the canonical JSON of the value. Each value gets a random nonce, and the AAD binds it to its column (or to the settings key), so ciphertext moved to another column fails authentication.

An empty value stays empty. An empty object or `null` in a JSON column stays as it is: there is nothing to hide. A JSON value with a top-level key named `__m1nervac0nsole_enc` is refused, because it would be indistinguishable from the envelope. Decryption failure is returned as an error; a sealed value is never handed back as ciphertext or as plaintext it could not authenticate (`decrypt`).

## Key lifecycle

```mermaid
flowchart TD
  A["Start with secrets enabled"] --> B{"Key file exists?"}
  B -- "yes" --> C["Parse 32 bytes, base64 or hex"]
  B -- "no" --> D{"Any enc:v1: rows in the database?"}
  D -- "yes" --> E["Refuse startup: restore the key or name another"]
  D -- "no" --> F["Generate 32 random bytes and write them 0600"]
  F --> C
  C --> G["Verify the key opens one sealed value per column"]
  G -- "fails" --> H["Refuse startup, naming the key path and column"]
  G -- "passes" --> I["Encrypt legacy plaintext once"]
  I --> J["Serve: seal on write, open on read"]
```

The key file is `M1NERVAC0NSOLE_SECRET_KEY_FILE` when set, otherwise `<data dir>/secret.key`. The data directory is `-data` (default `data/` next to the executable). The file is created with mode 0600, never overwritten (`O_EXCL`), and written as base64 with a trailing newline. Both base64 and hex encodings of 32 bytes are accepted.

Startup runs `DB.InitSecrets` under the same schema-migration advisory lock as the schema, so concurrent instances backfill once:

1. Read the key file, or generate one when it is missing and the database holds no ciphertext. If ciphertext exists and the file is missing, startup is refused with a message naming the file and the environment variable; a new key is never generated over encrypted data.
2. Verify the key against each secret column: read one `enc:v1:` value, decrypt it, and fail startup if it does not open. This is how a wrong key is caught by path instead of producing empty or broken credentials later.
3. Backfill every plaintext value once. Sealed values are skipped and each `UPDATE` matches the value it read, so the pass is idempotent and a concurrent write is not overwritten.

There is no rotation. Replacing the key means decrypting with the old key and re-encrypting with the new one outside the application; changing `secret.key` in place is read as a wrong key and refuses startup. Losing the key loses the encrypted LLM keys, proxies, task credentials, MCP environment, notification configuration, secret settings and custom tool commands. Back up the database and the key file together, and treat the key file as a credential.

## Server and child-process environment

`server/envseal.go` addresses a second exposure: the kernel keeps the environment block the process was executed with, so `/proc/<pid>/environ` shows the database DSN and API keys to anything that can read it. `SealProcessEnv` runs first in `main`, before any listener opens or child starts.

- The process re-executes once with `M1NERVAC0NSOLE_PG_DSN`, `M1NERVAC0NSOLE_ADMIN_PASSWORD`, `M1NERVAC0NSOLE_SETUP_TOKEN`, `M1NERVAC0NSOLE_LLM_API_KEY`, `M1NERVAC0NSOLE_LLM_PROXY`, `M1NERVAC0NSOLE_LLM_BASE_URL`, `M1NERVAC0NSOLE_NATIVE_PROXY_URL`, `ANTHROPIC_API_KEY` and `OPENAI_API_KEY` removed from the environment block. The values travel to the new image through an inherited pipe descriptor (`M1NERVAC0NSOLE_SEALED_FD`) and are restored in the Go environment there. A restore failure is fatal, because the server cannot run without its configuration.
- The handoff is capped at 16 KiB, well inside a Linux pipe buffer, so the write before `exec` cannot block. If the secrets exceed the cap, the server logs that it is not sealing and continues with the values still readable from `/proc/<pid>/environ`.
- The handoff is Linux-only (`envseal_linux.go`). On another platform the server logs that the environment is not sealed and continues.
- `ScrubSecretEnv` then removes the startup-only credentials from the Go environment itself: the database DSN, admin password and setup token. Child processes copy `os.Environ()` when spawned, so testing sessions no longer inherit them. The LLM provider variables are deliberately kept because `agent/profile_runtime.go` re-reads `agent.FromEnv` when the active profile changes and `direct_lane.go` re-reads the native-proxy URL per execution session; removing them would break the env-configured fallback and the direct lane.

## Failure modes

| Symptom | Cause | Behaviour |
|---|---|---|
| `secrets at rest: the database holds N encrypted secret(s) but the key file ... is missing` | Key file deleted, DSN points at another database, or the data directory changed | Startup refused; restore the file or set `M1NERVAC0NSOLE_SECRET_KEY_FILE`. No new key is generated. |
| `secret key ... does not open existing ... values` | Wrong key file, or a value was altered | Startup refused, naming the key path and column. |
| `secret key ... must be 32 bytes, base64 or hex encoded` | Malformed key file | Startup refused. |
| A credential read fails with `authentication failed (wrong key or altered value)` | Key or ciphertext changed while running | The read fails; the ciphertext is never used as a credential. |
| `/proc/<pid>/environ` still shows secrets | Non-Linux platform, handoff over 16 KiB, or `exec` failed | The server logs it and continues; the Go environment still scrubs the startup-only credentials before children are spawned. |

## File anchors

- `db/secrets.go` - columns, envelope, key loading, verification, backfill.
- `server/envseal.go`, `server/envseal_linux.go` - environment sealing and scrubbing.
- `server/manager.go` - `WithSecrets`, `InitSecrets` before any credential read.
- `cmd/m1nervac0nsole/main.go` - `SealProcessEnv` and the `WithSecrets` option.
