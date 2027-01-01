// secmon-server receives protocol v2 asset snapshots over direct mTLS
// (-ingress-listen), serves read-only API/UI/MCP (-read-listen), and exposes
// administrative mutations strictly via a local 0600 Unix domain socket
// (`secmon-server admin ...`) (D32, §7.4–§7.5).
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/joemalcolm/secmon/internal/api"
	"github.com/joemalcolm/secmon/internal/auth"
	"github.com/joemalcolm/secmon/internal/canary"
	"github.com/joemalcolm/secmon/internal/clock"
	"github.com/joemalcolm/secmon/internal/eol"
	"github.com/joemalcolm/secmon/internal/mcp"
	"github.com/joemalcolm/secmon/internal/output"
	"github.com/joemalcolm/secmon/internal/policy"
	"github.com/joemalcolm/secmon/internal/store"
	"github.com/joemalcolm/secmon/internal/vuln"
)

// serverVersion is overridden at release build time via -ldflags "-X main.serverVersion=...".
var serverVersion = "0.2.0-dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) >= 1 {
		switch args[0] {
		case "version":
			fmt.Fprintln(stdout, serverVersion)
			return 0
		case "admin":
			if err := runAdminCLI(args[1:], stdout, stderr); err != nil {
				fmt.Fprintf(stderr, "secmon-server admin: %v\n", err)
				return 1
			}
			return 0
		case "mcp":
			if err := runMCPStdio(args[1:], os.Stdin, stdout, stderr); err != nil {
				fmt.Fprintf(stderr, "secmon-server mcp: %v\n", err)
				return 1
			}
			return 0
		}
	}
	if err := runServer(args, stderr); err != nil {
		fmt.Fprintf(stderr, "secmon-server: %v\n", err)
		return 1
	}
	return 0
}

func runServer(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("secmon-server", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ingressListen := fs.String("ingress-listen", ":8443", "mTLS write-only reporter ingress address")
	readListen := fs.String("read-listen", "127.0.0.1:8080", "read-only API/UI/MCP listen address")
	adminSock := fs.String("admin-sock", "/var/run/secmon/admin.sock", "local 0600 Unix domain socket for admin CLI")
	dbPath := fs.String("db", "secmon.db", "SQLite database path")
	policyPath := fs.String("policy", "", "TOML policy file path (reloaded on SIGHUP)")
	tlsCertFile := fs.String("tls-cert", "", "server TLS certificate PEM for mTLS ingress")
	tlsKeyFile := fs.String("tls-key", "", "server TLS private key PEM for mTLS ingress")
	clientCAFile := fs.String("client-ca", "", "optional Mode 2 external CA PEM for client certificates")
	rejectWeakKeys := fs.Bool("reject-weak-keys", true, "reject Ed25519/P-256/RSA<3072 client keys on enrol, Mode 2, and rotation promotion (D35)")
	syslogUDP := fs.String("syslog-udp", "", "optional UDP syslog canary listener (e.g. 127.0.0.1:5514)")
	syslogTCP := fs.String("syslog-tcp", "", "optional TCP syslog canary listener (RFC 6587)")
	syslogTLS := fs.String("syslog-tls", "", "optional TLS syslog canary listener (RFC 5425)")
	axiomDataset := fs.String("axiom-dataset", "", "optional Axiom dataset for query-out canary polling")
	axiomBaseURL := fs.String("axiom-url", "", "optional Axiom API base URL")
	axiomPoll := fs.Duration("axiom-poll", time.Minute, "Axiom query-out canary poll interval")
	eolSync := fs.Duration("eol-sync", 0, "optional endoflife.date OS lifecycle sync interval (e.g. 24h)")
	eolBaseURL := fs.String("eol-url", eol.DefaultBaseURL, "OS lifecycle feed base URL")
	sourceURL := fs.String("source-url", "https://secmon.local", "CloudEvents source URI for events and outputs")
	sweepEvery := fs.Duration("sweep", 15*time.Second, "how often to evaluate derived state sweeps")
	gcEvery := fs.Duration("gc-every", time.Hour, "how often to run storage retention and list-ring GC")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *tlsCertFile == "" || *tlsKeyFile == "" {
		return fmt.Errorf("-tls-cert and -tls-key are required for direct mTLS ingress (§7.4)")
	}

	srvCert, err := tls.LoadX509KeyPair(*tlsCertFile, *tlsKeyFile)
	if err != nil {
		return fmt.Errorf("load server TLS keypair: %w", err)
	}
	var mode2 *auth.Mode2Config
	if *clientCAFile != "" {
		pemData, err := os.ReadFile(*clientCAFile)
		if err != nil {
			return fmt.Errorf("read client-ca: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemData) {
			return fmt.Errorf("client-ca %s: no valid certificates", *clientCAFile)
		}
		mode2 = &auth.Mode2Config{ClientCAs: pool}
	}

	st, err := store.Open(*dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	polMgr, err := policy.NewManager(*policyPath)
	if err != nil {
		return fmt.Errorf("load policy: %w", err)
	}

	clk := clock.Real{}
	earlyRing := canary.NewEarlyRing(clk, canary.DefaultRingSize, canary.DefaultRingTTL)
	st.SetEarlyCanaryLookup(earlyRing)
	canaryRec := canary.NewReceiver(st, earlyRing, clk)
	syslogSrv := canary.NewSyslogServer(canaryRec, clk)

	au := auth.NewAuthenticator(st, clk, mode2)
	au.RejectWeakKeys = *rejectWeakKeys
	gate := api.NewReporterGate(clk, 0, 0)
	advDB := vuln.NewAdvisoryDB()
	vulnEng := &vuln.Engine{Store: st, DB: advDB, Policy: polMgr, Clock: clk}
	vulnPool := vuln.NewPool(vulnEng, 4, 256, 10*time.Second)
	defer vulnPool.Close()

	ingestHandler := api.NewSnapshotIngestHandler(st, polMgr, clk, gate, func(res *store.IngestResult) {
		if res != nil && res.InventoryChanged {
			vulnPool.Enqueue(res.Subject, "package_change")
		}
	})

	ingressSrv := api.NewHTTPServer(*ingressListen, api.NewIngressMux(au, ingestHandler, canaryRec), auth.IngressTLSConfig(srvCert))
	readSrv := api.NewHTTPServer(*readListen, api.NewReadMux(st, polMgr, api.WithReadClock(clk), api.WithEventSourceURL(*sourceURL)), nil)

	adminLn, err := api.ListenAdminSocket(*adminSock)
	if err != nil {
		return fmt.Errorf("listen admin socket %s: %w", *adminSock, err)
	}
	defer adminLn.Close()
	adminSrv := api.NewHTTPServer("", api.NewAdminMux(st, polMgr, clk), nil)

	bgCtx, bgCancel := context.WithCancel(context.Background())
	defer bgCancel()

	if *syslogUDP != "" {
		pc, err := net.ListenPacket("udp", *syslogUDP)
		if err != nil {
			return fmt.Errorf("listen syslog-udp %s: %w", *syslogUDP, err)
		}
		defer pc.Close()
		go func() {
			log.Printf("syslog canary (UDP) listening on udp://%s", *syslogUDP)
			if err := syslogSrv.ServeUDP(pc); err != nil {
				log.Printf("syslog-udp: %v", err)
			}
		}()
	}
	if *syslogTCP != "" {
		ln, err := net.Listen("tcp", *syslogTCP)
		if err != nil {
			return fmt.Errorf("listen syslog-tcp %s: %w", *syslogTCP, err)
		}
		defer ln.Close()
		go func() {
			log.Printf("syslog canary (TCP RFC 6587) listening on tcp://%s", *syslogTCP)
			if err := syslogSrv.ServeTCP(bgCtx, ln, "syslog-tcp"); err != nil {
				log.Printf("syslog-tcp: %v", err)
			}
		}()
	}
	if *syslogTLS != "" {
		ln, err := net.Listen("tcp", *syslogTLS)
		if err != nil {
			return fmt.Errorf("listen syslog-tls %s: %w", *syslogTLS, err)
		}
		defer ln.Close()
		go func() {
			log.Printf("syslog canary (TLS RFC 5425) listening on tls://%s", *syslogTLS)
			tlsCfg := &tls.Config{
				MinVersion: tls.VersionTLS12,
				CurvePreferences: []tls.CurveID{
					tls.SecP384r1MLKEM1024,
					tls.X25519MLKEM768,
					tls.CurveP384,
					tls.CurveP521,
				},
				Certificates: []tls.Certificate{srvCert},
			}
			if err := syslogSrv.ServeTLS(bgCtx, ln, tlsCfg); err != nil {
				log.Printf("syslog-tls: %v", err)
			}
		}()
	}
	if *axiomDataset != "" {
		adapter, err := canary.NewAxiomAdapter(*axiomBaseURL, *axiomDataset, os.Getenv("SECMON_AXIOM_TOKEN"))
		if err != nil {
			return fmt.Errorf("axiom adapter: %w", err)
		}
		poller := &canary.Poller{Adapter: adapter, Receiver: canaryRec, Clock: clk, Lookback: 10 * time.Minute}
		go func() {
			t := time.NewTicker(*axiomPoll)
			defer t.Stop()
			for {
				select {
				case <-bgCtx.Done():
					return
				case <-t.C:
					if _, err := poller.PollOnce(bgCtx); err != nil {
						log.Printf("axiom canary poll: %v", err)
					}
				}
			}
		}()
	}

	if *eolSync > 0 {
		eolSyncer := eol.NewSyncer(st, clk)
		eolSyncer.BaseURL = *eolBaseURL
		go func() {
			if _, err := eolSyncer.SyncOnce(bgCtx); err != nil {
				log.Printf("eol initial sync: %v", err)
			}
			t := time.NewTicker(*eolSync)
			defer t.Stop()
			for {
				select {
				case <-bgCtx.Done():
					return
				case <-t.C:
					if _, err := eolSyncer.SyncOnce(bgCtx); err != nil {
						log.Printf("eol sync: %v", err)
					}
				}
			}
		}()
	}

	for _, outCfg := range polMgr.Current().Outputs {
		if outCfg.Type != "http_ndjson" || outCfg.URL == "" {
			continue
		}
		pusher := output.NewPusher(st, outCfg, *sourceURL, clk)
		go func(name string, p *output.Pusher) {
			log.Printf("output pusher %q started -> %s", name, p.Config.URL)
			if err := p.Run(bgCtx, 2*time.Second); err != nil && bgCtx.Err() == nil {
				log.Printf("output pusher %q stopped: %v", name, err)
			}
		}(outCfg.Name, pusher)
	}

	stopSweep := make(chan struct{})
	defer close(stopSweep)
	if *sweepEvery > 0 {
		go func() {
			t := time.NewTicker(*sweepEvery)
			defer t.Stop()
			for {
				select {
				case <-stopSweep:
					return
				case <-t.C:
					if err := st.Sweep(polMgr.Current(), clk.Now()); err != nil {
						log.Printf("sweep: %v", err)
					}
				}
			}
		}()
	}

	if *gcEvery > 0 {
		go func() {
			t := time.NewTicker(*gcEvery)
			defer t.Stop()
			for {
				select {
				case <-bgCtx.Done():
					return
				case <-t.C:
					stats, err := st.GC(store.DefaultGCConfig(), clk.Now())
					if err != nil {
						log.Printf("gc: %v", err)
					} else if stats.ListsDeleted > 0 || stats.SubjectsArchived > 0 || stats.StateRowsPruned > 0 || stats.EventsPruned > 0 {
						log.Printf("gc reclaimed: ring=%d lists=%d archived=%d pins=%d state=%d events=%d canaries=%d",
							stats.RingEvicted, stats.ListsDeleted, stats.SubjectsArchived, stats.PinsDeleted,
							stats.StateRowsPruned, stats.EventsPruned, stats.CanariesPruned)
					}
				}
			}
		}()
	}

	errCh := make(chan error, 3)
	go func() {
		log.Printf("reporter ingress (mTLS) listening on https://%s", *ingressListen)
		errCh <- ingressSrv.ListenAndServeTLS("", "")
	}()
	go func() {
		log.Printf("read & LLM plane listening on http://%s", *readListen)
		errCh <- readSrv.ListenAndServe()
	}()
	go func() {
		log.Printf("admin plane listening on unix://%s", *adminSock)
		errCh <- adminSrv.Serve(adminLn)
	}()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	for {
		select {
		case sig := <-sigCh:
			if sig == syscall.SIGHUP {
				if err := polMgr.Reload(); err != nil {
					log.Printf("SIGHUP policy reload failed (keeping previous policy): %v", err)
				} else {
					log.Printf("SIGHUP policy reloaded")
				}
				continue
			}
			_ = ingressSrv.Close()
			_ = readSrv.Close()
			_ = adminSrv.Close()
			return nil
		case err := <-errCh:
			_ = ingressSrv.Close()
			_ = readSrv.Close()
			_ = adminSrv.Close()
			return err
		}
	}
}

func runAdminCLI(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("admin", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sock := fs.String("sock", "/var/run/secmon/admin.sock", "admin Unix socket path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rest := fs.Args()
	if len(rest) == 0 {
		return fmt.Errorf("usage: secmon-server admin [-sock path] <enrol-token|read-token|revoke-pin|reclassify|reload-policy> [flags]")
	}
	ctx := context.Background()
	switch rest[0] {
	case "enrol-token":
		sfs := flag.NewFlagSet("enrol-token", flag.ContinueOnError)
		sfs.SetOutput(stderr)
		scope := sfs.String("scope", "", "asset.id exact or glob scope")
		reenrol := sfs.Bool("reenrol", false, "allow re-enrolling an already pinned reporter")
		kind := sfs.String("kind", "", "server-authoritative asset.kind")
		profile := sfs.String("profile", "", "server-authoritative asset.profile")
		lifecycle := sfs.String("lifecycle", "", "server-authoritative asset.lifecycle")
		group := sfs.String("group", "", "server-authoritative asset.group")
		tier := sfs.String("support-tier", "standard", "server-authoritative asset.support_tier")
		maxUses := sfs.Int("max-uses", 1, "maximum enrolment uses")
		maxActive := sfs.Int("max-active", 0, "maximum active subjects (for reusable tokens)")
		ttl := sfs.Int64("ttl", 3600, "token TTL in seconds")
		if err := sfs.Parse(rest[1:]); err != nil {
			return err
		}
		var resp api.AdminTokenResp
		if err := api.AdminCall(ctx, *sock, "/admin/enrol-token", api.AdminEnrolTokenReq{
			ScopePattern: *scope,
			IsReenrol:    *reenrol,
			Attrs: store.ClassificationAttrs{
				Kind: *kind, Profile: *profile, Lifecycle: *lifecycle, Group: *group, SupportTier: *tier,
			},
			MaxUses:           *maxUses,
			MaxActiveSubjects: *maxActive,
			TTLSeconds:        *ttl,
		}, &resp); err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(resp)

	case "read-token":
		sfs := flag.NewFlagSet("read-token", flag.ContinueOnError)
		sfs.SetOutput(stderr)
		name := sfs.String("name", "", "token label")
		group := sfs.String("group", "*", "group scope glob")
		if err := sfs.Parse(rest[1:]); err != nil {
			return err
		}
		var resp api.AdminTokenResp
		if err := api.AdminCall(ctx, *sock, "/admin/read-token", api.AdminReadTokenReq{
			Name:      *name,
			GroupGlob: *group,
		}, &resp); err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(resp)

	case "revoke-pin":
		if len(rest) != 2 {
			return fmt.Errorf("usage: revoke-pin <reporter-id>")
		}
		return api.AdminCall(ctx, *sock, "/admin/revoke-pin", api.AdminRevokePinReq{Reporter: rest[1]}, nil)

	case "reclassify":
		sfs := flag.NewFlagSet("reclassify", flag.ContinueOnError)
		sfs.SetOutput(stderr)
		subject := sfs.String("subject", "", "subject asset.id")
		kind := sfs.String("kind", "", "asset.kind")
		profile := sfs.String("profile", "", "asset.profile")
		lifecycle := sfs.String("lifecycle", "", "asset.lifecycle")
		group := sfs.String("group", "", "asset.group")
		tier := sfs.String("support-tier", "", "asset.support_tier")
		if err := sfs.Parse(rest[1:]); err != nil {
			return err
		}
		return api.AdminCall(ctx, *sock, "/admin/reclassify", api.AdminReclassifyReq{
			Subject: *subject,
			Attrs:   store.ClassificationAttrs{Kind: *kind, Profile: *profile, Lifecycle: *lifecycle, Group: *group, SupportTier: *tier},
		}, nil)

	case "reload-policy":
		return api.AdminCall(ctx, *sock, "/admin/reload-policy", nil, nil)

	default:
		return fmt.Errorf("unknown admin command %q", rest[0])
	}
}

func runMCPStdio(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "secmon.db", "SQLite database path")
	groupScope := fs.String("group", "*", "group scope glob for read-only MCP queries")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	srv := mcp.NewServer(st, clock.Real{})
	return srv.ServeStdio(context.Background(), *groupScope, stdin, stdout)
}
