package main

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRouteListSet(t *testing.T) {
	var l routeList
	for _, v := range []string{"127.0.0.1:8080=https://a.example.com", " 127.0.0.1:8081 = https://b.example.com/base "} {
		if err := l.Set(v); err != nil {
			t.Fatalf("Set(%q): %v", v, err)
		}
	}
	if len(l) != 2 {
		t.Fatalf("collected %d routes, want 2", len(l))
	}
	if l[0].listen != "127.0.0.1:8080" || l[0].upstream != "https://a.example.com" {
		t.Errorf("first route = %+v", l[0])
	}
	if l[1].listen != "127.0.0.1:8081" || l[1].upstream != "https://b.example.com/base" {
		t.Errorf("second route = %+v", l[1])
	}
	if got, want := l.String(), "127.0.0.1:8080=https://a.example.com 127.0.0.1:8081=https://b.example.com/base"; got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}

	for _, v := range []string{"", "https://a.example.com", "=https://a.example.com", "127.0.0.1:8080="} {
		if err := l.Set(v); err == nil {
			t.Errorf("Set(%q) accepted a malformed route", v)
		}
	}
}

func TestBuildRoutes(t *testing.T) {
	t.Setenv("CF_ACCESS_CLIENT_ID", "default-id.access")
	t.Setenv("CF_ACCESS_CLIENT_SECRET", "default-secret")
	t.Setenv("B_ID", "b-id.access")
	t.Setenv("B_SECRET", "b-secret")

	routes, err := buildRoutes([]routeSpec{
		{listen: "127.0.0.1:8080", upstream: "a.example.com"},
		{listen: "127.0.0.1:8081", upstream: "https://b.example.com/base/", clientIDEnv: "B_ID", clientSecretEnv: "B_SECRET"},
		{listen: "127.0.0.1:8082", upstream: "https://c.example.com", clientID: "c-id", clientSecret: "c-secret"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 3 {
		t.Fatalf("built %d routes, want 3", len(routes))
	}
	if got := routes[0].upstream.String(); got != "https://a.example.com" {
		t.Errorf("route 1 upstream = %q", got)
	}
	if routes[0].clientID != "default-id.access" || routes[0].secret != "default-secret" {
		t.Errorf("route 1 credentials = %q/%q, want the default environment token", routes[0].clientID, routes[0].secret)
	}
	if got := routes[1].upstream.String(); got != "https://b.example.com/base" {
		t.Errorf("route 2 upstream = %q", got)
	}
	if routes[1].clientID != "b-id.access" || routes[1].secret != "b-secret" {
		t.Errorf("route 2 credentials = %q/%q, want the named environment token", routes[1].clientID, routes[1].secret)
	}
	if routes[2].clientID != "c-id" || routes[2].secret != "c-secret" {
		t.Errorf("route 3 credentials = %q/%q, want the literal token", routes[2].clientID, routes[2].secret)
	}

	bad := []struct {
		name  string
		specs []routeSpec
		want  string
	}{
		{"no routes", nil, "no routes"},
		{"empty listen", []routeSpec{{upstream: "a.example.com"}}, "listen address is empty"},
		{"listen without port", []routeSpec{{listen: "8080", upstream: "a.example.com"}}, "invalid listen address"},
		{"duplicate listen", []routeSpec{
			{listen: "127.0.0.1:8080", upstream: "a.example.com"},
			{listen: "127.0.0.1:8080", upstream: "b.example.com"},
		}, "already used by route 1"},
		{"bad upstream", []routeSpec{{listen: "127.0.0.1:8080", upstream: "ftp://a.example.com"}}, "scheme must be http or https"},
		{"literal and env", []routeSpec{
			{listen: "127.0.0.1:8080", upstream: "a.example.com", clientID: "x", clientIDEnv: "B_ID"},
		}, "both set"},
		{"named variable unset", []routeSpec{
			{listen: "127.0.0.1:8080", upstream: "a.example.com", clientIDEnv: "MISSING_ID"},
		}, "MISSING_ID is not set"},
		{"second route broken", []routeSpec{
			{listen: "127.0.0.1:8080", upstream: "a.example.com"},
			{listen: "127.0.0.1:8081", upstream: ""},
		}, "route 2"},
	}
	for _, c := range bad {
		t.Run(c.name, func(t *testing.T) {
			routes, err := buildRoutes(c.specs)
			if err == nil {
				t.Fatalf("buildRoutes returned %v, want an error", routes)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error = %v, want it to mention %q", err, c.want)
			}
		})
	}

	t.Setenv("CF_ACCESS_CLIENT_SECRET", "")
	if _, err := buildRoutes([]routeSpec{{listen: "127.0.0.1:8080", upstream: "a.example.com"}}); err == nil ||
		!strings.Contains(err.Error(), "CF_ACCESS_CLIENT_SECRET is not set") {
		t.Errorf("error = %v, want the missing default secret to be reported", err)
	}
}

// A token that was written into the _env field is used as it is: the name
// cannot be an environment variable, so there is nothing to look up.
func TestCredentialTakesAValueFromTheEnvField(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	routes, err := buildRoutes([]routeSpec{{
		listen:          "127.0.0.1:8080",
		upstream:        "a.example.com",
		clientIDEnv:     "1a2b3c4d5e6f7a8b.access",
		clientSecretEnv: secret,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if routes[0].clientID != "1a2b3c4d5e6f7a8b.access" {
		t.Errorf("client id = %q, want the value from client_id_env", routes[0].clientID)
	}
	if routes[0].secret != secret {
		t.Errorf("secret = %q, want the value from client_secret_env", routes[0].secret)
	}
}

// The environment wins over the value in the field: an existing variable is
// what was meant.
func TestCredentialPrefersTheEnvironment(t *testing.T) {
	t.Setenv("1a2b3c4d5e6f7a8b.access", "from-env.access")
	t.Setenv("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "from-env")

	routes, err := buildRoutes([]routeSpec{{
		listen:          "127.0.0.1:8080",
		upstream:        "a.example.com",
		clientIDEnv:     "1a2b3c4d5e6f7a8b.access",
		clientSecretEnv: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if routes[0].clientID != "from-env.access" || routes[0].secret != "from-env" {
		t.Errorf("credentials = %q/%q, want the ones from the environment", routes[0].clientID, routes[0].secret)
	}
}

func TestLoadConfig(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	specs, err := loadConfig(write("ok.json", `{
	  "routes": [
	    {"listen": "127.0.0.1:8080", "upstream": "https://a.example.com"},
	    {"listen": "127.0.0.1:8081", "upstream": "https://b.example.com",
	     "client_id_env": "B_ID", "client_secret_env": "B_SECRET"},
	    {"listen": "127.0.0.1:8082", "upstream": "https://c.example.com",
	     "client_id": "c-id", "client_secret": "c-secret"}
	  ]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(specs) != 3 {
		t.Fatalf("loaded %d routes, want 3", len(specs))
	}
	if specs[1].clientIDEnv != "B_ID" || specs[1].clientSecretEnv != "B_SECRET" {
		t.Errorf("route 2 = %+v, want the named environment token", specs[1])
	}
	if specs[2].clientID != "c-id" || specs[2].clientSecret != "c-secret" {
		t.Errorf("route 3 = %+v, want the literal token", specs[2])
	}

	bad := []struct {
		name, body, want string
	}{
		{"unknown-field", `{"routes":[{"listen":"127.0.0.1:8080","upstream":"a","clinet_id":"x"}]}`, "unknown field"},
		{"no-routes", `{"routes":[]}`, "no routes"},
		{"empty-object", `{}`, "no routes"},
		{"broken-json", `{"routes":`, "parse config"},
		{"trailing-content", `{"routes":[{"listen":"127.0.0.1:8080","upstream":"a"}]} {}`, "unexpected content"},
		{"wrong-type", `{"routes":"x"}`, "parse config"},
	}
	for _, c := range bad {
		t.Run(c.name, func(t *testing.T) {
			_, err := loadConfig(write(c.name+".json", c.body))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("loadConfig error = %v, want it to mention %q", err, c.want)
			}
		})
	}

	if _, err := loadConfig(filepath.Join(dir, "missing.json")); err == nil {
		t.Error("loadConfig accepted a missing file")
	}
}

func TestLoadConfigWarnsWhenSecretIsReadableByOthers(t *testing.T) {
	dir := t.TempDir()
	body := `{"routes":[{"listen":"127.0.0.1:8080","upstream":"https://a.example.com","client_id":"id","client_secret":"s"}]}`

	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	open := filepath.Join(dir, "open.json")
	if err := os.WriteFile(open, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(open); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "chmod 600") {
		t.Errorf("log = %q, want a warning about the file permissions", buf.String())
	}

	buf.Reset()
	locked := filepath.Join(dir, "locked.json")
	if err := os.WriteFile(locked, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(locked); err != nil {
		t.Fatal(err)
	}
	if buf.Len() != 0 {
		t.Errorf("log = %q, want no warning for a 0600 file", buf.String())
	}
}

func TestRunRejectsMixedForms(t *testing.T) {
	t.Setenv("CF_ACCESS_CLIENT_ID", "id")
	t.Setenv("CF_ACCESS_CLIENT_SECRET", "secret")
	t.Setenv("CFPROXY_UPSTREAM", "")
	t.Setenv("CFPROXY_LISTEN", "")

	var out bytes.Buffer
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"upstream with route", []string{"-upstream", "https://a.example.com", "-route", "127.0.0.1:8081=https://b.example.com"}, "cannot be combined"},
		{"listen with route", []string{"-listen", "127.0.0.1:9000", "-route", "127.0.0.1:8081=https://b.example.com"}, "cannot be combined"},
		{"nothing", nil, "is required"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := run(c.args, &out)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("run(%v) error = %v, want it to mention %q", c.args, err, c.want)
			}
		})
	}
}

// A config file and -route flags add up to one list of routes.
func TestRunCheckWithConfigAndRouteFlag(t *testing.T) {
	t.Setenv("CF_ACCESS_CLIENT_ID", testClientID)
	t.Setenv("CF_ACCESS_CLIENT_SECRET", testSecret)
	t.Setenv("CFPROXY_UPSTREAM", "")
	t.Setenv("CFPROXY_LISTEN", "")

	o := newOrigin(t)
	e := newEdge(t, o, "service-auth")
	cfg := filepath.Join(t.TempDir(), "routes.json")
	if err := os.WriteFile(cfg, []byte(`{"routes":[{"listen":"127.0.0.1:8080","upstream":"`+e.URL+`/api"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	err := run([]string{"-check", "-check-path", "/echo", "-config", cfg, "-route", "127.0.0.1:8081=" + e.URL + "/api"}, &out)
	if err != nil {
		t.Fatalf("run -check: %v\n%s", err, out.String())
	}
	text := out.String()
	if !strings.Contains(text, "== 127.0.0.1:8080 -> ") || !strings.Contains(text, "== 127.0.0.1:8081 -> ") {
		t.Errorf("output = %q, want a section per route", text)
	}
	if n := strings.Count(text, "Access accepted the service token"); n != 2 {
		t.Errorf("output has %d accepted verdicts, want 2:\n%s", n, text)
	}
}
