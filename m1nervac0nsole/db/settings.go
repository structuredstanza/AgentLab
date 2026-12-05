package db

import "database/sql"

// Settings is a tiny key-value store for global app config the UI toggles at
// runtime (e.g. traffic_capture). Missing keys fall back to caller defaults.
// The credential-bearing keys in secretSettingKeys are encrypted at rest here,
// so callers go through GetSetting/SetSetting instead of the table directly.

// GetSetting returns the stored value and ok=false when the key is unset.
func (d *DB) GetSetting(key string) (value string, ok bool, err error) {
	err = d.QueryRow(`SELECT value FROM settings WHERE key=$1`, key).Scan(&value)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if c, secret := secretSetting(key); secret {
		if value, err = d.open(c, value); err != nil {
			return "", false, err
		}
	}
	return value, true, nil
}

// SetSetting upserts a setting value.
func (d *DB) SetSetting(key, value string) error {
	if c, secret := secretSetting(key); secret {
		var err error
		if value, err = d.seal(c, value); err != nil {
			return err
		}
	}
	_, err := d.Exec(`
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, key, value)
	return err
}

// InsertSettingIfAbsent writes the value only when the key does not exist yet; if it already exists, the value is left unchanged and
// returns inserted=false. Used for keys such as auth.password_hash that must be "set only once initially"
// Writes: if the decision is left to the caller's GetSetting check, a read error or a concurrent request (bcrypt takes tens of
// milliseconds) would get straight through, so the guarantee is placed on the database primary key constraint.
func (d *DB) InsertSettingIfAbsent(key, value string) (inserted bool, err error) {
	if c, secret := secretSetting(key); secret {
		if value, err = d.seal(c, value); err != nil {
			return false, err
		}
	}
	res, err := d.Exec(`
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO NOTHING`, key, value)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// GetBool returns the boolean setting, or def when unset/unparseable.
func (d *DB) GetBool(key string, def bool) bool {
	v, ok, err := d.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	return v == "true" || v == "1"
}

// SetBool stores a boolean setting as "true"/"false".
func (d *DB) SetBool(key string, val bool) error {
	if val {
		return d.SetSetting(key, "true")
	}
	return d.SetSetting(key, "false")
}
