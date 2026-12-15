package kernel

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hemma/internal/config"
	"hemma/internal/render"
)

// accessControlPath is the access-control artifact the auth provider generates
// on the auth service's host (appbox in seedSharedFiles).
const accessControlPath = "appbox/authelia/data/config/hemma.access_control.generated.yml"

// seedSharedFiles builds a repo through the CLI whose generated output includes
// files shared by several services: the access-control artifact (two services
// with groups) and appbox's cloudflared config.yml (two tunnelled services).
func seedSharedFiles(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	mkdirs(t, dir, "resolver", "appbox")
	seed(t, dir)
	for _, args := range [][]string{
		{"defaults", "set", "tunnel-dir", "cloudflared"},
		{"add", "service", "authelia", "--fqdn", "auth.example.com", "--host", "appbox", "--backend", "authelia:9091"},
		{"defaults", "set", "auth-service", "authelia"},
		{"add", "service", "pihole", "--fqdn", "pihole.example.com", "--host", "appbox", "--backend", "pihole:80",
			"--auth-mode", "forward", "--auth-groups", "admins", "--tunnel"},
		{"add", "service", "grafana", "--fqdn", "grafana.example.com", "--host", "appbox", "--backend", "grafana:3000",
			"--auth-mode", "forward", "--auth-groups", "family", "--tunnel"},
	} {
		if code := Run(append([]string{"-C", dir}, args...)); code != 0 {
			t.Fatalf("%v: exit %d", args, code)
		}
	}
	for _, rel := range []string{accessControlPath, "appbox/cloudflared/config.yml"} {
		b, err := os.ReadFile(filepath.Join(dir, rel))
		if err != nil {
			t.Fatalf("fixture should generate %s: %v", rel, err)
		}
		if !strings.Contains(string(b), "grafana.example.com") {
			t.Fatalf("fixture %s should mention grafana before the change:\n%s", rel, b)
		}
	}
	return dir
}

// assertNoDrift fails when `hemma doctor` reports generated files out of sync —
// the state that makes `hemma apply` refuse.
func assertNoDrift(t *testing.T, dir, what string) {
	t.Helper()
	out := captureStdout(t, func() { Run([]string{"-C", dir, "doctor"}) })
	if strings.Contains(out, "out of sync") {
		t.Errorf("%s must not leave drift:\n%s", what, out)
	}
}

// assertNotMentioned fails when a generated shared file still carries the fqdn
// of a service that no longer generates anything. A file the plan no longer
// emits at all must be gone, which is checked by assertNoDrift.
func assertNotMentioned(t *testing.T, dir, rel, fqdn string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, rel))
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), fqdn) {
		t.Errorf("%s still mentions %s:\n%s", rel, fqdn, b)
	}
}

// Removing, disabling, or updating a service to disabled used to delete only
// the service's own files. Files built from every service (the access-control
// artifact, a host's cloudflared config.yml) kept the removed service until a
// `hemma doctor --fix`, so the next `apply` refused on drift and, until it was
// fixed, the auth provider kept a rule for a name that was no longer served.
func TestRemoveLikeCommands_RerenderSharedFiles(t *testing.T) {
	cases := []struct {
		name string
		run  func(t *testing.T, dir string) int
	}{
		{"remove service", func(t *testing.T, dir string) int {
			return Run([]string{"-C", dir, "remove", "service", "grafana"})
		}},
		{"disable service", func(t *testing.T, dir string) int {
			return Run([]string{"-C", dir, "disable", "service", "grafana"})
		}},
		{"update to disabled", func(t *testing.T, dir string) int {
			cfg, err := config.Load(filepath.Join(dir, configName))
			if err != nil {
				t.Fatal(err)
			}
			svc := cfg.Services["grafana"]
			svc.Disabled = true
			return persistUpdatedService(stdEnv(), dir, cfg, "grafana", svc)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := seedSharedFiles(t)
			var code int
			captureStdout(t, func() { code = tc.run(t, dir) })
			if code != 0 {
				t.Fatalf("exit %d", code)
			}
			assertNotMentioned(t, dir, accessControlPath, "grafana.example.com")
			assertNotMentioned(t, dir, "appbox/cloudflared/config.yml", "grafana.example.com")
			// The surviving service is still in both shared files: the
			// re-render must not drop what is still configured.
			for _, rel := range []string{accessControlPath, "appbox/cloudflared/config.yml"} {
				b, err := os.ReadFile(filepath.Join(dir, rel))
				if err != nil || !strings.Contains(string(b), "pihole.example.com") {
					t.Errorf("%s should still carry pihole (err=%v):\n%s", rel, err, b)
				}
			}
			assertNoDrift(t, dir, tc.name)
		})
	}
}

// When the removed service was the last one contributing to a shared file, the
// plan stops emitting that file altogether. An Incremental sync never deletes,
// so the remove itself has to clean it up.
func TestRemoveService_LastContributorDropsSharedFile(t *testing.T) {
	dir := seedSharedFiles(t)
	for _, name := range []string{"grafana", "pihole"} {
		captureStdout(t, func() {
			if code := Run([]string{"-C", dir, "remove", "service", name}); code != 0 {
				t.Fatalf("remove %s: exit %d", name, code)
			}
		})
	}
	assertNotMentioned(t, dir, "appbox/cloudflared/config.yml", "pihole.example.com")
	assertNotMentioned(t, dir, accessControlPath, "pihole.example.com")
	assertNoDrift(t, dir, "removing the last tunnelled and grouped service")
}

// Taking the auth_service itself out must NOT re-render the shared files: with
// no auth service, forward auth has no target, the (auth) snippet would become
// the empty stub on every host with no drift left, and the next `apply` would
// serve every forward-auth site ungated. The old snippet stays and the drift is
// reported, so `apply` keeps refusing until auth_service points somewhere real.
func TestRemoveLikeCommands_AuthServiceKeepsAuthSnippet(t *testing.T) {
	for _, verb := range []string{"remove", "disable"} {
		t.Run(verb, func(t *testing.T) {
			dir := seedSharedFiles(t)
			if err := os.WriteFile(filepath.Join(dir, "snip.caddy"),
				[]byte("forward_auth "+render.AuthServiceToken+" {\n\turi /api/authz/forward-auth\n}\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			captureStdout(t, func() {
				if code := Run([]string{"-C", dir, "defaults", "set", "auth-snippet", "snip.caddy"}); code != 0 {
					t.Fatalf("set auth-snippet: exit %d", code)
				}
			})
			snippet := filepath.Join(dir, "appbox", "caddy/data/hemma.auth.generated.caddy")
			before, err := os.ReadFile(snippet)
			if err != nil || !strings.Contains(string(before), "forward_auth authelia:9091") {
				t.Fatalf("fixture should render a real forward_auth (err=%v):\n%s", err, before)
			}

			var code int
			captureStdout(t, func() { code = Run([]string{"-C", dir, verb, "service", "authelia"}) })
			if code != 0 {
				t.Fatalf("%s authelia: exit %d", verb, code)
			}
			after, err := os.ReadFile(snippet)
			if err != nil {
				t.Fatal(err)
			}
			if string(after) != string(before) {
				t.Errorf("%s of the auth service must leave the auth snippet alone:\nbefore:\n%s\nafter:\n%s", verb, before, after)
			}
			out := captureStdout(t, func() { Run([]string{"-C", dir, "doctor"}) })
			if !strings.Contains(out, "out of sync") {
				t.Errorf("%s of the auth service should leave drift for apply to refuse on:\n%s", verb, out)
			}
		})
	}
}

// A remove is a Complete sync, like `doctor --fix` and the host/domain
// mutations: it also deletes another service's orphaned files (here: left
// behind by editing services.yaml by hand). Accepted on purpose — those files
// make `apply` refuse anyway, so the repo is left clean instead.
func TestRemoveService_CleansUpOtherOrphans(t *testing.T) {
	dir := seedSharedFiles(t)
	site := filepath.Join(dir, "appbox", "caddy", "data", "sites", "pihole.caddy")
	if _, err := os.Stat(site); err != nil {
		t.Fatalf("fixture should generate %s: %v", site, err)
	}

	// Drop pihole from services.yaml behind hemma's back: its files are now
	// orphans.
	cfg, err := config.Load(filepath.Join(dir, configName))
	if err != nil {
		t.Fatal(err)
	}
	delete(cfg.Services, "pihole")
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}

	captureStdout(t, func() {
		if code := Run([]string{"-C", dir, "remove", "service", "grafana"}); code != 0 {
			t.Fatalf("remove grafana: exit %d", code)
		}
	})
	if _, err := os.Stat(site); !os.IsNotExist(err) {
		t.Errorf("remove grafana should also clean up another service's orphaned file %s (err=%v)", site, err)
	}
	assertNoDrift(t, dir, "removing a service with another orphan in the repo")
}
