package db

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
)

// Secrets at rest: AES-256-GCM with a random nonce per value and AAD
// "<table>.<column>" ("settings.<key>" for the secret settings). A TEXT column
// stores "enc:v1:<base64(nonce||ciphertext)>"; a JSONB column stores
// {"__m1nervac0nsole_enc":"enc:v1:..."} over the canonical JSON. Empty values stay
// empty. A value that fails to decrypt is an error, never returned as-is.
//
// The key lives in a 0600 file under the data directory (or the file named by
// M1NERVAC0NSOLE_SECRET_KEY_FILE), never in the database. InitSecrets installs it
// per connection pool, verifies it against existing ciphertext, and encrypts
// legacy plaintext once; until then the store layer writes plaintext (the
// startup backfill catches those rows on the next start) and refuses to read
// ciphertext.
const (
	secretPrefix     = "enc:v1:"
	sealedJSONKey    = "__m1nervac0nsole_enc"
	secretKeyFile    = "secret.key"
	secretKeyFileEnv = "M1NERVAC0NSOLE_SECRET_KEY_FILE"
)

type secretColumn struct {
	table, col string
	json       bool
	setting    string // a settings row: its key; "" for a table column
	custom     bool   // tools: the user-created rows only; seeds rewrite built-ins in clear
}

func (c secretColumn) aad() string {
	if c.setting != "" {
		return "settings." + c.setting
	}
	return c.table + "." + c.col
}

// rowFilter limits a settings entry to its own row; the key is a code-owned
// constant from secretSettingKeys, never input.
func (c secretColumn) rowFilter() string {
	if c.setting != "" {
		return ` AND key='` + c.setting + `'`
	}
	if c.custom {
		return ` AND system=false`
	}
	return ""
}

// idCol names the row key: settings and tools rows are keyed by name, the rest by id.
func (c secretColumn) idCol() string {
	if c.setting != "" || c.custom {
		return "key"
	}
	return "id"
}

// valueExpr is the SQL text that holds the ciphertext, if any.
func (c secretColumn) valueExpr() string {
	if c.json {
		return c.col + "->>'" + sealedJSONKey + "'"
	}
	return c.col
}

var (
	colLLMKey      = secretColumn{"llm_profiles", "api_key", false, "", false}
	colLLMProxy    = secretColumn{"llm_profiles", "proxy", false, "", false} // may carry user:pass
	colMCPEnv      = secretColumn{"mcp_servers", "env", true, "", false}
	colCredPass    = secretColumn{"task_credentials", "password", false, "", false}
	colNotifConfig = secretColumn{"notification_channels", "config", true, "", false}
	// Custom tool execution specs (headers, proxy, body, code, command).
	colToolExec   = secretColumn{"tools", "exec", true, "", true}
	secretColumns = append([]secretColumn{colLLMKey, colLLMProxy, colMCPEnv, colCredPass, colNotifConfig, colToolExec}, secretSettingColumns()...)
)

// secretSettingKeys are the settings stored encrypted, AAD "settings.<key>".
// Every other setting stays in clear.
var secretSettingKeys = []string{"brave_search_api_key", "tavily_search_api_key", "web_search_proxy", "global_proxy"}

func secretSettingColumns() []secretColumn {
	out := make([]secretColumn, 0, len(secretSettingKeys))
	for _, k := range secretSettingKeys {
		out = append(out, secretColumn{"settings", "value", false, k, false})
	}
	return out
}

// secretSetting returns the secret column of a settings key, ok=false when the
// key is stored in clear.
func secretSetting(key string) (secretColumn, bool) {
	for _, c := range secretColumns {
		if c.setting != "" && c.setting == key {
			return c, true
		}
	}
	return secretColumn{}, false
}

// secretBox seals and opens secrets with one key.
type secretBox struct{ aead cipher.AEAD }

func newSecretBox(key []byte) (*secretBox, error) { // key: 32 bytes, see parseSecretKey
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	return &secretBox{aead: aead}, err
}

func isEncrypted(v string) bool { return strings.HasPrefix(v, secretPrefix) }

func (b *secretBox) encrypt(aad, plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return secretPrefix + base64.StdEncoding.EncodeToString(b.aead.Seal(nonce, nonce, []byte(plain), []byte(aad))), nil
}

func (b *secretBox) decrypt(aad, v string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(v, secretPrefix))
	n := b.aead.NonceSize()
	if err != nil || len(raw) < n {
		return "", fmt.Errorf("decrypt %s: malformed ciphertext", aad)
	}
	plain, err := b.aead.Open(nil, raw[:n], raw[n:], []byte(aad))
	if err != nil {
		return "", fmt.Errorf("decrypt %s: authentication failed (wrong key or altered value)", aad)
	}
	return string(plain), nil
}

// sealedJSON returns the ciphertext of a {"__m1nervac0nsole_enc":"enc:v1:..."} envelope.
func sealedJSON(raw string) (string, bool) {
	if !strings.Contains(raw, `"`+sealedJSONKey+`"`) {
		return "", false
	}
	var m map[string]json.RawMessage
	var s string
	if json.Unmarshal([]byte(raw), &m) != nil || len(m) != 1 || json.Unmarshal(m[sealedJSONKey], &s) != nil || !isEncrypted(s) {
		return "", false
	}
	return s, true
}

func isSealed(c secretColumn, v string) bool {
	if c.json {
		_, ok := sealedJSON(v)
		return ok
	}
	return isEncrypted(v)
}

// seal encrypts one column value. JSON is canonicalized first; an empty object
// or null stays as is, and a top-level key named like the envelope is refused.
func (b *secretBox) seal(c secretColumn, v string) (string, error) {
	if !c.json {
		return b.encrypt(c.aad(), v)
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(v)))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return "", fmt.Errorf("%s: invalid JSON", c.aad())
	}
	m, isObject := parsed.(map[string]any)
	if _, reserved := m[sealedJSONKey]; reserved {
		return "", fmt.Errorf("%s: key %q is reserved", c.aad(), sealedJSONKey)
	}
	if parsed == nil || (isObject && len(m) == 0) {
		return v, nil // {} or null: nothing to hide
	}
	canon, err := json.Marshal(parsed)
	if err != nil {
		return "", err
	}
	enc, err := b.encrypt(c.aad(), string(canon))
	if err != nil {
		return "", err
	}
	out, err := json.Marshal(map[string]string{sealedJSONKey: enc})
	return string(out), err
}

func (b *secretBox) open(c secretColumn, v string) (string, error) {
	if c.json {
		v, _ = sealedJSON(v)
	}
	return b.decrypt(c.aad(), v)
}

var errNoSecretKey = errors.New("secrets at rest: key not initialized")

// cipher, set once by InitSecrets before the server accepts requests.
type secretSlot = atomic.Pointer[secretBox]

// sealSecret encrypts a value before it is written to column c. Before
// InitSecrets runs the value is stored in clear; the startup backfill encrypts
// those rows, and a read of them later passes through.
func (d *DB) seal(c secretColumn, v string) (string, error) {
	if b := d.secret.Load(); b != nil {
		return b.seal(c, v)
	}
	return v, nil
}

// openSecret decrypts a value read from column c. A value that is not sealed is
// a legacy plaintext row (the startup backfill encrypts those) and passes
// through; a sealed value without a key is an error, never ciphertext.
func (d *DB) open(c secretColumn, v string) (string, error) {
	if !isSealed(c, v) {
		return v, nil
	}
	if b := d.secret.Load(); b != nil {
		return b.open(c, v)
	}
	return "", errNoSecretKey
}

func (d *DB) openString(c secretColumn, v *string) error {
	if v == nil || *v == "" {
		return nil
	}
	out, err := d.open(c, *v)
	if err != nil {
		return err
	}
	*v = out
	return nil
}

// openRaw decrypts a JSONB credential column value.
func (d *DB) openRaw(c secretColumn, v json.RawMessage) (json.RawMessage, error) {
	if len(v) == 0 {
		return v, nil
	}
	out, err := d.open(c, string(v))
	if err != nil {
		return nil, err
	}
	return json.RawMessage(out), nil
}

// parseSecretKey accepts 32 bytes encoded as base64 or hex.
func parseSecretKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if k, err := base64.StdEncoding.DecodeString(s); err == nil && len(k) == 32 {
		return k, nil
	}
	if k, err := hex.DecodeString(s); err == nil && len(k) == 32 {
		return k, nil
	}
	return nil, errors.New("must be 32 bytes, base64 or hex encoded")
}

// ParseSecretKey parses a 32-byte base64- or hex-encoded secret key.
func ParseSecretKey(s string) ([]byte, error) { return parseSecretKey(s) }

func secretKeyPath(keyDir string) string {
	if v := strings.TrimSpace(os.Getenv(secretKeyFileEnv)); v != "" {
		return v
	}
	return filepath.Join(keyDir, secretKeyFile)
}

// InitSecrets loads the key (M1NERVAC0NSOLE_SECRET_KEY_FILE, else
// keyDir/secret.key, else a new 0600 file refused while encrypted data exists),
// verifies it against existing ciphertext, and encrypts legacy plaintext under
// the schema advisory lock so concurrent instances backfill once.
func (d *DB) InitSecrets(keyDir string) error {
	ctx := context.Background()
	return withSchemaMigrationLock(ctx, d.DB, func(conn *sql.Conn) error {
		key, err := loadSecretKey(ctx, conn, keyDir)
		if err != nil {
			return err
		}
		box, err := newSecretBox(key)
		if err != nil {
			return err
		}
		// A key other than the one that sealed the data fails here, at startup.
		for _, c := range secretColumns {
			var v string
			err := conn.QueryRowContext(ctx, `SELECT `+c.valueExpr()+` FROM `+c.table+` WHERE `+c.valueExpr()+` LIKE 'enc:v1:%'`+c.rowFilter()+` LIMIT 1`).Scan(&v)
			if err == nil {
				_, err = box.decrypt(c.aad(), v)
			}
			if err != nil && err != sql.ErrNoRows {
				return fmt.Errorf("secret key %s does not open existing %s values: %w", secretKeyPath(keyDir), c.aad(), err)
			}
		}
		n, err := backfillSecrets(ctx, conn, box)
		if err != nil {
			return err
		}
		d.secret.Store(box)
		log.Printf("[secrets] at-rest encryption ready (key %s, backfilled %d plaintext value(s))", secretKeyPath(keyDir), n)
		return nil
	})
}

func loadSecretKey(ctx context.Context, conn *sql.Conn, keyDir string) ([]byte, error) {
	path := secretKeyPath(keyDir)
	if data, err := os.ReadFile(path); err == nil {
		k, perr := parseSecretKey(string(data))
		if perr != nil {
			return nil, fmt.Errorf("secret key %s %w", path, perr)
		}
		return k, nil
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read secret key %s: %w", path, err)
	}
	var parts []string
	for _, c := range secretColumns {
		parts = append(parts, `(SELECT count(*) FROM `+c.table+` WHERE `+c.valueExpr()+` LIKE 'enc:v1:%'`+c.rowFilter()+`)`)
	}
	var n int64
	if err := conn.QueryRowContext(ctx, `SELECT `+strings.Join(parts, "+")).Scan(&n); err != nil {
		return nil, err
	}
	if n > 0 {
		return nil, fmt.Errorf("the database holds %d encrypted secret(s) but the key file %s is missing: restore the key or set %s (refusing to generate a new key over encrypted data)", n, path, secretKeyFileEnv)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create secret key dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // never overwrite a key
	if err != nil {
		return nil, fmt.Errorf("write secret key %s: %w", path, err)
	}
	if _, err = f.WriteString(base64.StdEncoding.EncodeToString(key) + "\n"); err == nil {
		err = f.Close()
	}
	if err != nil {
		f.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("write secret key %s: %w", path, err)
	}
	log.Printf("[secrets] new secret key written to %s", path)
	return key, nil
}

// backfillSecrets encrypts every plaintext value once; sealed values are
// skipped, so it is idempotent. Each UPDATE matches the value it read, so a
// concurrent write is never overwritten.
func backfillSecrets(ctx context.Context, conn *sql.Conn, box *secretBox) (int, error) {
	total := 0
	for _, c := range secretColumns {
		var ids []any // int64 ids, or the settings key
		var olds, news []string
		rows, err := conn.QueryContext(ctx, `SELECT `+c.idCol()+`, `+c.col+`::text FROM `+c.table+` WHERE `+c.col+` IS NOT NULL`+c.rowFilter())
		if err != nil {
			return total, err
		}
		for rows.Next() {
			var id any
			var old string
			if err = rows.Scan(&id, &old); err != nil {
				break
			}
			if isSealed(c, old) {
				continue
			}
			nv, serr := box.seal(c, old)
			if serr != nil {
				err = fmt.Errorf("backfill %s id=%v: %w", c.aad(), id, serr)
				break
			}
			if isSealed(c, nv) { // empty values stay as they are
				ids, olds, news = append(ids, id), append(olds, old), append(news, nv)
			}
		}
		rows.Close()
		if err == nil {
			err = rows.Err()
		}
		if err != nil {
			return total, err
		}
		cast := ""
		if c.json {
			cast = "::jsonb"
		}
		for i, id := range ids {
			res, err := conn.ExecContext(ctx, `UPDATE `+c.table+` SET `+c.col+`=$1`+cast+` WHERE `+c.idCol()+`=$2 AND `+c.col+`::text=$3`, news[i], id, olds[i])
			if err != nil {
				return total, fmt.Errorf("backfill %s id=%v: %w", c.aad(), id, err)
			}
			if n, _ := res.RowsAffected(); n > 0 {
				total++
			}
		}
	}
	return total, nil
}
