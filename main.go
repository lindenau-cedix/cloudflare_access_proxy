// Command cfproxy exposes one or more services that sit behind Cloudflare
// Access on local ports.
//
// Every request the proxy forwards carries the Access service-token headers
// (CF-Access-Client-Id and CF-Access-Client-Secret), so whatever talks to a
// local port needs no authentication of its own.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
)

func main() {
	log.SetFlags(log.LstdFlags)
	log.SetPrefix("cfproxy: ")
	if err := run(os.Args[1:], os.Stdout); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		log.Fatal(err)
	}
}

func run(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("cfproxy", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage:\n"+
			"  cfproxy -upstream https://app.example.com [-listen 127.0.0.1:8080]\n"+
			"  cfproxy -route 127.0.0.1:8080=https://a.example.com -route 127.0.0.1:8081=https://b.example.com\n"+
			"  cfproxy -config routes.json\n\n")
		fmt.Fprintf(os.Stderr, "The Access service token comes from the environment, never from flags,\n"+
			"so it stays out of the process list:\n\n")
		fmt.Fprintf(os.Stderr, "  CF_ACCESS_CLIENT_ID\n  CF_ACCESS_CLIENT_SECRET\n\n")
		fmt.Fprintf(os.Stderr, "Flags:\n")
		fs.PrintDefaults()
	}
	var routeFlags routeList
	fs.Var(&routeFlags, "route", "local address and upstream as LISTEN=UPSTREAM; repeat for more servers")
	listen := fs.String("listen", envOr("CFPROXY_LISTEN", "127.0.0.1:8080"),
		"local address for -upstream; this port has no authentication")
	upstream := fs.String("upstream", envOr("CFPROXY_UPSTREAM", ""),
		"URL of the service behind Cloudflare Access, e.g. https://app.example.com")
	config := fs.String("config", "", "JSON file with routes; -route flags are added to its routes")
	logReqs := fs.Bool("log-requests", false, "log one line per proxied request")
	headerTimeout := fs.Duration("response-header-timeout", 0,
		"give up on an upstream request whose response headers take longer than this (0 = no limit)")
	check := fs.Bool("check", false,
		"send one request per route with the service token, report how it was answered, and exit")
	checkPath := fs.String("check-path", "/", "path used by -check")
	if err := fs.Parse(args); err != nil {
		return err
	}

	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	multi := len(routeFlags) > 0 || *config != ""
	single := set["upstream"] || set["listen"] || strings.TrimSpace(*upstream) != ""
	if multi && single {
		return errors.New("-upstream/-listen cannot be combined with -route/-config; pick one form")
	}

	var specs []routeSpec
	if multi {
		if *config != "" {
			fromFile, err := loadConfig(*config)
			if err != nil {
				return err
			}
			specs = append(specs, fromFile...)
		}
		specs = append(specs, routeFlags...)
	} else {
		if strings.TrimSpace(*upstream) == "" {
			fs.Usage()
			return errors.New("-upstream (or CFPROXY_UPSTREAM) is required")
		}
		specs = []routeSpec{{listen: *listen, upstream: *upstream}}
	}
	routes, err := buildRoutes(specs)
	if err != nil {
		return err
	}
	s := settings{logRequests: *logReqs, responseHeaderTimeout: *headerTimeout}
	if *check {
		return runChecks(routes, s, *checkPath, stdout)
	}
	return serve(routes, s)
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
