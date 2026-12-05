package server

import (
	"encoding/json"
	"io"
	"log"
	"net/http"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/gateway"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/limits"
)

// settingNoiseProfile is the operator's gateway noise profile: off (default),
// polite or stealth. It is read per run, so a change applies to the next
// request without a restart. A task's speed_profile is guidance only and never
// turns pacing on by itself; only this setting does.
const settingNoiseProfile = "noise_profile"

// storedNoiseProfile reads the setting, defaulting to off. An unreadable or
// unknown value is off: the conservative choice is to add no latency.
func storedNoiseProfile(pg *db.DB) limits.NoiseProfile {
	off, _ := limits.NoiseProfileByName("off")
	if pg == nil {
		return off
	}
	v, ok, err := pg.GetSetting(settingNoiseProfile)
	if err != nil {
		log.Printf("[noise] read %s setting: %v", settingNoiseProfile, err)
		return off
	}
	if !ok {
		return off
	}
	p, valid := limits.NoiseProfileByName(v)
	if !valid {
		log.Printf("[noise] stored %s=%q is not off, polite or stealth; pacing off", settingNoiseProfile, v)
		return off
	}
	return p
}

// ApplyNoiseProfile reads the stored profile and applies it to the gateway. The
// parent calls it once at startup and putNoise calls it after a change.
func (m *Manager) ApplyNoiseProfile() {
	if m.gw == nil {
		return
	}
	m.gw.SetNoiseProfile(storedNoiseProfile(m.pg))
}

// getNoise reports the active profile and each known host's pacing counters.
func (s *Server) getNoise(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.noisePayload())
}

// putNoise sets the noise profile live. The setting is the source of truth, so
// a restart keeps the operator's choice.
func (s *Server) putNoise(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Profile string `json:"profile"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	p, ok := limits.NoiseProfileByName(body.Profile)
	if !ok {
		writeErr(w, http.StatusBadRequest, "profile must be one of off, polite, stealth")
		return
	}
	if s.m.pg != nil {
		if err := s.m.pg.SetSetting(settingNoiseProfile, p.Name); err != nil {
			writeErr(w, http.StatusInternalServerError, "could not save the noise profile")
			return
		}
	}
	if gw := s.m.Gateway(); gw != nil {
		gw.SetNoiseProfile(p)
	}
	writeJSON(w, 200, s.noisePayload())
}

// noisePayload renders the effective profile with per-host counters. The
// profile comes from the setting so the report cannot drift from what a restart
// will enforce.
func (s *Server) noisePayload() map[string]any {
	profile := storedNoiseProfile(s.m.pg)
	hosts := []gateway.PaceHost{}
	if gw := s.m.Gateway(); gw != nil {
		_, snap := gw.NoiseSnapshot()
		hosts = snap
	}
	return map[string]any{"profile": profile.Name, "hosts": hosts}
}
