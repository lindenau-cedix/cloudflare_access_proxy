package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// route is one local port in front of one upstream, with the service token
// that gets it past the edge.
type route struct {
	listen   string
	upstream *url.URL
	clientID string
	secret   string
}

// settings apply to every route.
type settings struct {
	logRequests           bool
	responseHeaderTimeout time.Duration
}

// routeSpec is a route as the user wrote it, before validation.
type routeSpec struct {
	listen          string
	upstream        string
	clientID        string
	clientSecret    string
	clientIDEnv     string
	clientSecretEnv string
}

// routeList collects repeated -route flags.
type routeList []routeSpec

func (l *routeList) String() string {
	if l == nil {
		return ""
	}
	parts := make([]string, 0, len(*l))
	for _, s := range *l {
		parts = append(parts, s.listen+"="+s.upstream)
	}
	return strings.Join(parts, " ")
}

func (l *routeList) Set(v string) error {
	i := strings.Index(v, "=")
	if i <= 0 || i == len(v)-1 {
		return fmt.Errorf("want LISTEN=UPSTREAM, e.g. 127.0.0.1:8080=https://app.example.com, got %q", v)
	}
	*l = append(*l, routeSpec{listen: strings.TrimSpace(v[:i]), upstream: strings.TrimSpace(v[i+1:])})
	return nil
}

// buildRoutes validates what the user wrote and resolves the credentials.
func buildRoutes(specs []routeSpec) ([]route, error) {
	if len(specs) == 0 {
		return nil, errors.New("no routes configured")
	}
	routes := make([]route, 0, len(specs))
	seen := map[string]int{}
	for i, s := range specs {
		where := fmt.Sprintf("route %d", i+1)

		listen := strings.TrimSpace(s.listen)
		if listen == "" {
			return nil, fmt.Errorf("%s: listen address is empty", where)
		}
		if _, _, err := net.SplitHostPort(listen); err != nil {
			return nil, fmt.Errorf("%s: invalid listen address %q: %w", where, listen, err)
		}
		if first, dup := seen[listen]; dup {
			return nil, fmt.Errorf("%s: listen address %s is already used by route %d", where, listen, first)
		}
		seen[listen] = i + 1

		upstream, err := parseUpstream(s.upstream)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", where, err)
		}
		id, err := credential("client_id", s.clientID, "client_id_env", s.clientIDEnv, "CF_ACCESS_CLIENT_ID")
		if err != nil {
			return nil, fmt.Errorf("%s: %w", where, err)
		}
		secret, err := credential("client_secret", s.clientSecret, "client_secret_env", s.clientSecretEnv, "CF_ACCESS_CLIENT_SECRET")
		if err != nil {
			return nil, fmt.Errorf("%s: %w", where, err)
		}
		routes = append(routes, route{listen: listen, upstream: upstream, clientID: id, secret: secret})
	}
	return routes, nil
}

// An environment variable name is letters, digits and underscores. A Client
// ID (it ends in .access) and a Client Secret (a long hex string) are values,
// not names, so they never look like one.
var envNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// secretPattern matches a Client Secret: a long run of hex digits.
var secretPattern = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)

// credential takes a literal value, else the value of the named environment
// variable, else the value of the default variable.
//
// The name in an _env field is looked up in the environment first. If nothing
// is there and the name cannot be an environment variable name at all, it is
// the token itself that was written into the wrong field, and it is used as
// it is: a Client ID ending in .access or a hex secret are the two forms
// that turn up. A name that could be a variable stays an error, so a typo
// is reported instead of being sent to Cloudflare as a token.
func credential(literalName, literal, envName, envVar, fallback string) (string, error) {
	if literal != "" && envVar != "" {
		return "", fmt.Errorf("%s and %s are both set; use one", literalName, envName)
	}
	if literal != "" {
		return literal, nil
	}
	if envVar == "" {
		envVar = fallback
	}
	v := strings.TrimSpace(os.Getenv(envVar))
	if v != "" {
		return v, nil
	}
	if !envNamePattern.MatchString(envVar) || secretPattern.MatchString(envVar) {
		log.Printf("NOTE: %s holds a value, not the name of an environment variable; using it as the token", envName)
		return envVar, nil
	}
	return "", fmt.Errorf("%s is not set: export %s, or put the token in %s", envVar, envVar, literalName)
}

type fileConfig struct {
	Routes []fileRoute `json:"routes"`
}

type fileRoute struct {
	Listen          string `json:"listen"`
	Upstream        string `json:"upstream"`
	ClientID        string `json:"client_id"`
	ClientSecret    string `json:"client_secret"`
	ClientIDEnv     string `json:"client_id_env"`
	ClientSecretEnv string `json:"client_secret_env"`
}

// loadConfig reads routes from a JSON file:
//
//	{"routes": [
//	  {"listen": "127.0.0.1:8080", "upstream": "https://a.example.com"},
//	  {"listen": "127.0.0.1:8081", "upstream": "https://b.example.com",
//	   "client_id_env": "B_CLIENT_ID", "client_secret_env": "B_CLIENT_SECRET"}
//	]}
//
// A route without credentials of its own uses CF_ACCESS_CLIENT_ID and
// CF_ACCESS_CLIENT_SECRET. Unknown fields are rejected so a typo in a
// credential name does not pass silently.
func loadConfig(path string) ([]routeSpec, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var fc fileConfig
	if err := dec.Decode(&fc); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("parse config %s: unexpected content after the JSON object", path)
	}
	if len(fc.Routes) == 0 {
		return nil, fmt.Errorf("config %s has no routes", path)
	}

	specs := make([]routeSpec, 0, len(fc.Routes))
	literalSecret := false
	for _, fr := range fc.Routes {
		if fr.ClientSecret != "" {
			literalSecret = true
		}
		specs = append(specs, routeSpec{
			listen:          fr.Listen,
			upstream:        fr.Upstream,
			clientID:        fr.ClientID,
			clientSecret:    fr.ClientSecret,
			clientIDEnv:     fr.ClientIDEnv,
			clientSecretEnv: fr.ClientSecretEnv,
		})
	}
	if literalSecret {
		if info, err := os.Stat(path); err == nil && info.Mode().Perm()&0o077 != 0 {
			log.Printf("WARNING: %s holds a client secret and is readable by other users; chmod 600 it", path)
		}
	}
	return specs, nil
}
