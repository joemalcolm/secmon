// secmon-server receives asset snapshots, keeps their state as change points,
// derives events from the changes, and serves a small report.
package main

import (
	"crypto/subtle"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"time"

	"secmon/internal/proto"
)

const maxSnapshotBytes = 32 << 20

func main() {
	listen := flag.String("listen", "127.0.0.1:8080", "HTTP listen address")
	syslogAddr := flag.String("syslog", "127.0.0.1:5514", "UDP syslog listener for log canaries (empty to disable)")
	dbPath := flag.String("db", "secmon.db", "SQLite database path")
	token := flag.String("token", os.Getenv("SECMON_TOKEN"), "bearer token agents must present (or $SECMON_TOKEN)")
	defInterval := flag.Duration("default-interval", 5*time.Minute, "expected cadence for agents run once from cron")
	silentAfter := flag.Int64("silent-after", 3, "missed intervals before an asset counts as silent")
	canaryGrace := flag.Duration("canary-grace", 2*time.Minute, "how long a log canary may take to arrive")
	sweepEvery := flag.Duration("sweep", 15*time.Second, "how often to evaluate liveness and canaries")
	flag.Parse()

	st, err := OpenStore(*dbPath)
	if err != nil {
		log.Fatal(err)
	}
	if *token == "" {
		log.Printf("warning: no -token set; anyone who can reach %s can push snapshots", *listen)
	}

	go func() {
		cfg := SweepConfig{
			DefaultInterval: int64(defInterval.Seconds()),
			SilentAfter:     *silentAfter,
			CanaryGrace:     int64(canaryGrace.Seconds()),
		}
		for range time.Tick(*sweepEvery) {
			if err := st.Sweep(cfg, time.Now().Unix()); err != nil {
				log.Printf("sweep: %v", err)
			}
		}
	}()

	if *syslogAddr != "" {
		go func() { log.Fatal(listenSyslog(st, *syslogAddr)) }()
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/snapshot", auth(*token, ingestHandler(st)))
	mux.HandleFunc("POST /v1/canary", auth(*token, canaryHandler(st)))
	registerWeb(mux, st)

	log.Printf("listening on http://%s (db %s)", *listen, *dbPath)
	log.Fatal(http.ListenAndServe(*listen, mux))
}

func auth(token string, h http.HandlerFunc) http.HandlerFunc {
	want := []byte("Bearer " + token)
	return func(w http.ResponseWriter, r *http.Request) {
		if token != "" && subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), want) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		h(w, r)
	}
}

func ingestHandler(st *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var snap proto.Snapshot
		dec := json.NewDecoder(io.LimitReader(r.Body, maxSnapshotBytes))
		if err := dec.Decode(&snap); err != nil {
			http.Error(w, "bad snapshot: "+err.Error(), http.StatusBadRequest)
			return
		}
		if err := validate(&snap); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := st.Ingest(&snap, remoteHost(r.RemoteAddr), time.Now().Unix()); err != nil {
			log.Printf("ingest %s: %v", snap.AssetID, err)
			http.Error(w, "ingest failed", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func validate(s *proto.Snapshot) error {
	if s.Proto != proto.Version {
		return fmt.Errorf("unsupported proto %d", s.Proto)
	}
	if s.AssetID == "" || len(s.AssetID) > 256 || s.KV["asset.id"] != s.AssetID {
		return fmt.Errorf("asset_id missing, too long, or not matching kv asset.id")
	}
	for k := range s.KV {
		if !proto.ValidKey(k) {
			return fmt.Errorf("invalid key %q", k)
		}
		if len(k) > 4 && k[:4] == "srv." {
			return fmt.Errorf("key %q: srv.* is reserved for server-derived state", k)
		}
	}
	return nil
}

func canaryHandler(st *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Nonce string `json:"nonce"`
			Via   string `json:"via"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || !nonceRE.MatchString(req.Nonce) {
			http.Error(w, "want {\"nonce\": \"<32 hex>\"}", http.StatusBadRequest)
			return
		}
		if req.Via == "" {
			req.Via = "http:" + remoteHost(r.RemoteAddr)
		}
		if err := st.CanaryReceived(req.Nonce, req.Via, time.Now().Unix()); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

var (
	nonceRE       = regexp.MustCompile(`^[0-9a-f]{32}$`)
	canaryInLogRE = regexp.MustCompile(`secmon-canary.*nonce=([0-9a-f]{32})`)
)

// listenSyslog accepts RFC 3164/5424 syslog over UDP and records any log
// canary it sees. Point a host's syslog forwarding (or a log pipeline's
// output) here to close the loop.
func listenSyslog(st *Store, addr string) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	log.Printf("syslog canary listener on udp://%s", addr)
	buf := make([]byte, 64*1024)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return err
		}
		m := canaryInLogRE.FindSubmatch(buf[:n])
		if m == nil {
			continue
		}
		if err := st.CanaryReceived(string(m[1]), "syslog:"+remoteHost(from.String()), time.Now().Unix()); err != nil {
			log.Printf("canary: %v", err)
		}
	}
}

func remoteHost(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}
