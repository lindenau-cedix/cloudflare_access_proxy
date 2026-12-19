package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

// running is one route that is listening.
type running struct {
	route route
	ln    net.Listener
	srv   *http.Server
	done  chan error
}

// start binds every route and serves it. If one cannot bind, nothing is left
// bound or serving.
func start(routes []route, s settings) ([]*running, error) {
	lns := make([]net.Listener, 0, len(routes))
	for _, r := range routes {
		ln, err := net.Listen("tcp", r.listen)
		if err != nil {
			for _, l := range lns {
				l.Close()
			}
			return nil, fmt.Errorf("listen for %s -> %s: %w", r.listen, r.upstream.Redacted(), err)
		}
		lns = append(lns, ln)
	}

	rs := make([]*running, 0, len(routes))
	for i, r := range routes {
		ln := lns[i]
		srv := &http.Server{
			Handler: newHandler(r, s),
			// No ReadTimeout or WriteTimeout: long uploads, long downloads and
			// open-ended streams must not be cut off by the proxy.
			ReadHeaderTimeout: 30 * time.Second,
			IdleTimeout:       120 * time.Second,
			ErrorLog:          log.New(os.Stderr, "cfproxy: http: ", log.LstdFlags),
		}
		if !isLoopback(ln.Addr()) {
			log.Printf("WARNING: %s is reachable from outside this host and has no authentication; "+
				"anyone who can reach it gets %s", ln.Addr(), r.upstream.Host)
		}
		log.Printf("http://%s -> %s (service token %s)", ln.Addr(), r.upstream.Redacted(), r.clientID)
		rn := &running{route: r, ln: ln, srv: srv, done: make(chan error, 1)}
		go func() { rn.done <- srv.Serve(ln) }()
		rs = append(rs, rn)
	}
	return rs, nil
}

// stop shuts every server down, waiting up to ten seconds for in-flight
// requests before closing what is left.
func stop(rs []*running) {
	if len(rs) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for _, rn := range rs {
		wg.Add(1)
		go func(rn *running) {
			defer wg.Done()
			if err := rn.srv.Shutdown(ctx); err != nil {
				log.Printf("closing the remaining connections on %s: %v", rn.ln.Addr(), err)
				rn.srv.Close()
			}
		}(rn)
	}
	wg.Wait()
}

func serve(routes []route, s settings) error {
	rs, err := start(routes, s)
	if err != nil {
		return err
	}
	ctx, stopSignal := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignal()

	first := make(chan error, len(rs))
	for _, rn := range rs {
		go func(rn *running) { first <- <-rn.done }(rn)
	}
	var serveErr error
	select {
	case err := <-first:
		if !errors.Is(err, http.ErrServerClosed) {
			serveErr = err
		}
	case <-ctx.Done():
	}
	log.Print("shutting down")
	stop(rs)
	return serveErr
}
