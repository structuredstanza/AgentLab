//go:build linux

package server

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
)

const sealHelperEnv = "M1NERVAC0NSOLE_SEAL_TEST_HELPER"

// sealHelper is the server's start sequence in miniature: seal, scrub, then
// report what the kernel environment block and a child process see. It runs in
// the re-executed image, where SealProcessEnv restores the values from the handoff.
func sealHelper() {
	SealProcessEnv()
	proc, err := os.ReadFile("/proc/self/environ")
	if err != nil {
		fmt.Printf("SEAL error %v\n", err)
		return
	}
	fmt.Printf("SEAL proc %x\n", proc)
	for _, k := range secretEnv {
		v, ok := os.LookupEnv(k)
		fmt.Printf("SEAL value %s %t %x\n", k, ok, v)
	}
	ScrubSecretEnv()
	child, err := exec.Command("env").Output()
	if err != nil {
		fmt.Printf("SEAL error %v\n", err)
		return
	}
	fmt.Printf("SEAL child %x\n", child)
	fmt.Println("SEAL done")
}

// TestSealedEnvironmentHandoff starts the test binary with the secrets in its
// environment, as the server is started. The kernel environment block of the
// sealed image and the environment of a child must hold none of the secret
// names, and the values restored in the process must equal the originals,
// including empty and multi-line ones.
func TestSealedEnvironmentHandoff(t *testing.T) {
	if os.Getenv(sealHelperEnv) == "1" {
		sealHelper()
		return
	}
	want := map[string]string{
		"M1NERVAC0NSOLE_PG_DSN":           "postgres://u:p@db.internal/x?sslmode=disable\nsecond line\twith tab",
		"M1NERVAC0NSOLE_ADMIN_PASSWORD":   "p/ss w@rd?#%",
		"M1NERVAC0NSOLE_SETUP_TOKEN":      "",
		"M1NERVAC0NSOLE_NATIVE_PROXY_URL": "http://host.microsandbox.internal:8788",
		"ANTHROPIC_API_KEY":               "sk-ant-test",
		"OPENAI_API_KEY":                  "=leading-equals",
	}
	// The parent may already carry these names (a test DSN, an ambient key);
	// replace them so the restored value is unambiguous.
	var env []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if !isSecretName(name) {
			env = append(env, kv)
		}
	}
	for k, v := range want {
		env = append(env, k+"="+v)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestSealedEnvironmentHandoff$")
	cmd.Env = append(env, sealHelperEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sealed helper: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "SEAL done") {
		t.Fatalf("sealed helper did not finish:\n%s", out)
	}
	seen := map[string]bool{}
	var childRaw []byte
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "SEAL" {
			continue
		}
		switch fields[1] {
		case "proc", "child":
			raw, err := hex.DecodeString(fields[2])
			if err != nil {
				t.Fatalf("decode %s block: %v", fields[1], err)
			}
			names := secretEnv
			if fields[1] == "child" {
				names = scrubEnv
				childRaw = raw
			}
			for _, name := range names {
				if bytes.Contains(raw, []byte(name+"=")) {
					t.Errorf("%s still holds %s", fields[1], name)
				}
			}
		case "value":
			if len(fields) < 4 {
				continue
			}
			var raw []byte
			if len(fields) > 4 {
				var err error
				if raw, err = hex.DecodeString(fields[4]); err != nil {
					t.Fatalf("decode %s: %v", fields[2], err)
				}
			}
			wantVal, expected := want[fields[2]]
			if !expected {
				continue
			}
			seen[fields[2]] = true
			if fields[3] != "true" || string(raw) != wantVal {
				t.Errorf("restored %s = %q (set=%s), want %q", fields[2], raw, fields[3], wantVal)
			}
		}
	}
	for k := range want {
		if !seen[k] {
			t.Errorf("helper did not report %s", k)
		}
	}
	// A runtime-read variable must survive the scrub: direct_lane.go reads it per
	// execution session, and guest-start.py supplies it.
	if !bytes.Contains(childRaw, []byte("M1NERVAC0NSOLE_NATIVE_PROXY_URL=http://host.microsandbox.internal:8788")) {
		t.Error("ScrubSecretEnv removed M1NERVAC0NSOLE_NATIVE_PROXY_URL, which the direct lane reads at run time")
	}
}
