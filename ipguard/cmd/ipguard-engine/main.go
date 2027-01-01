package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/moltskin/ai-browser/ipguard/internal/api"
	"github.com/moltskin/ai-browser/ipguard/internal/ipacceptance"
	"github.com/moltskin/ai-browser/ipguard/internal/store"
)

var Version = "source"

var errWorkerAPITemporary = errors.New("worker_api_temporarily_unavailable")

const (
	// shutdownGrace fits inside standard container/sidecar stop timeouts.
	shutdownGrace = 7 * time.Second

	// The lease was renewed at most one heartbeat before a run ends, so a finished
	// result can wait out a server restart for almost the whole lease.
	completionRetryWindow   = ipacceptance.LeaseDuration - time.Minute
	completionRetryInterval = 5 * time.Second
	minPollBackoff          = 3 * time.Second
	maxPollBackoff          = 15 * time.Second

	defaultWorkerConcurrency = 4
	quotaTimeout             = 5 * time.Second
)

func isStrictLoopbackListen(listen string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(listen))
	if err != nil {
		return false
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Unmap().IsLoopback()
}

// validateServerConfig enforces AdminToken presence and >=32-char minimum length,
// allowing unauthenticated admin mode ONLY when allowInsecure is explicitly enabled
// AND listen is bound to a strict loopback address (127.0.0.1, ::1, or localhost).
// It never echoes the token value in returned error messages.
func validateServerConfig(listen, adminToken string, allowInsecure bool) error {
	trimmed := strings.TrimSpace(adminToken)
	if !allowInsecure {
		if trimmed == "" {
			return errors.New("IPGUARD_ADMIN_TOKEN is required and must contain at least 32 characters")
		}
		if len(trimmed) < 32 {
			return errors.New("IPGUARD_ADMIN_TOKEN must contain at least 32 characters")
		}
		return nil
	}
	if !isStrictLoopbackListen(listen) {
		return errors.New("IPGUARD_ALLOW_INSECURE_ADMIN=true is only permitted when listening on a strict loopback address (127.0.0.1, ::1, or localhost)")
	}
	if trimmed != "" && len(trimmed) < 32 {
		return errors.New("IPGUARD_ADMIN_TOKEN must contain at least 32 characters when set")
	}
	return nil
}

// validateAPIToken checks the optional token of the test API. It must differ from
// the other tokens, because it is meant to be handed to outside systems.
func validateAPIToken(apiToken, adminToken, workerToken string) error {
	switch {
	case apiToken == "":
		return nil
	case len(apiToken) < 32:
		return errors.New("IPGUARD_API_TOKEN must contain at least 32 characters when set")
	case apiToken == adminToken || apiToken == workerToken:
		return errors.New("IPGUARD_API_TOKEN must differ from IPGUARD_ADMIN_TOKEN and IPGUARD_WORKER_TOKEN")
	}
	return nil
}

// rejectExampleSecrets refuses the publicly known values from .env.example.
func rejectExampleSecrets() error {
	for _, key := range []string{"IPGUARD_ADMIN_TOKEN", "IPGUARD_API_TOKEN", "IPGUARD_WORKER_TOKEN", "IPGUARD_ENCRYPTION_KEY", "IPGUARD_FINGERPRINT_KEY"} {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(os.Getenv(key))), "change-me") {
			return errors.New(key + " still has its example value; generate one with: openssl rand -hex 32")
		}
	}
	return nil
}

func parseDurationEnv(key string, fallback time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	if d, err := time.ParseDuration(raw); err == nil && d > 0 {
		return d
	}
	return fallback
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func nextPollBackoff(d time.Duration) time.Duration {
	if d < minPollBackoff {
		return minPollBackoff
	}
	d *= 2
	if d > maxPollBackoff {
		return maxPollBackoff
	}
	return d
}

func workerConcurrency(raw string) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 1 {
		return defaultWorkerConcurrency
	}
	return min(n, 32)
}

func buildRunnerFromEnv() (ipacceptance.Runner, error) {
	helper := os.Getenv("IPGUARD_BROWSER_HELPER")
	python := os.Getenv("IPGUARD_PYTHON")
	entryMaxConc := 4
	if raw := strings.TrimSpace(os.Getenv("IPGUARD_ENTRY_MAX_CONCURRENCY")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			entryMaxConc = n
		}
	}
	entryRPS := 20
	if raw := strings.TrimSpace(os.Getenv("IPGUARD_ENTRY_RPS")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			entryRPS = n
		}
	}
	runner := ipacceptance.Runner{
		IPAPIKey:             os.Getenv("IPGUARD_IP_API_PRO_KEY"),
		IPAPIIsKey:           os.Getenv("IPGUARD_IPAPI_IS_KEY"),
		ProxyCheckKey:        os.Getenv("IPGUARD_PROXYCHECK_KEY"),
		IPRiskKey:            os.Getenv("IPGUARD_IPRISK_KEY"),
		IPOKPauseReason:      os.Getenv("IPGUARD_IPOK_PAUSE_REASON"),
		AbuseIPDBKey:         os.Getenv("IPGUARD_ABUSEIPDB_KEY"),
		IPInfoToken:          os.Getenv("IPGUARD_IPINFO_TOKEN"),
		IP2LocationKey:       os.Getenv("IPGUARD_IP2LOCATION_KEY"),
		IPQSKey:              os.Getenv("IPGUARD_IPQS_KEY"),
		GreyNoiseKey:         os.Getenv("IPGUARD_GREYNOISE_KEY"),
		IpregistryKey:        os.Getenv("IPGUARD_IPREGISTRY_KEY"),
		IPDataKey:            os.Getenv("IPGUARD_IPDATA_KEY"),
		ScamalyticsKey:       os.Getenv("IPGUARD_SCAMALYTICS_KEY"),
		ScamalyticsUser:      os.Getenv("IPGUARD_SCAMALYTICS_USER"),
		OfflineStore:         ipacceptance.NewDefaultOfflineIntelStore(),
		EnableExtendedProbes: true,
		EnableIPv6LeakCheck:  strings.EqualFold(strings.TrimSpace(os.Getenv("IPGUARD_IPV6_LEAK_CHECK")), "true"),
		QuotaGuard:           ipacceptance.NewDefaultProviderQuotaGuard(),
		EntryLimiter:         ipacceptance.NewEntryLimiter(entryMaxConc, entryRPS),
	}
	if helper != "" {
		if !filepath.IsAbs(helper) {
			return ipacceptance.Runner{}, errors.New("browser helper must be an absolute path")
		}
		if python == "" {
			python = "python3"
		}
		runner.BrowserCommand = []string{python, helper}
	}
	if reputationHelper := os.Getenv("IPGUARD_IPRISK_BROWSER_HELPER"); reputationHelper != "" {
		if !filepath.IsAbs(reputationHelper) {
			return ipacceptance.Runner{}, errors.New("reputation browser helper must be an absolute path")
		}
		if python == "" {
			python = "python3"
		}
		runner.IPRiskBrowserCommand = []string{python, reputationHelper}
	}
	if reputationHelper := os.Getenv("IPGUARD_IPOK_BROWSER_HELPER"); reputationHelper != "" {
		if !filepath.IsAbs(reputationHelper) {
			return ipacceptance.Runner{}, errors.New("IPOK browser helper must be an absolute path")
		}
		if python == "" {
			python = "python3"
		}
		runner.IPOKBrowserCommand = []string{python, reputationHelper, "--provider", "ipok"}
	}
	return runner, nil
}

type client struct {
	base, token string
	http        *http.Client
}

func (c client) post(ctx context.Context, path string, body any, out any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/api/v1/ip-acceptance-worker"+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errWorkerAPITemporary
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= http.StatusInternalServerError {
		return errWorkerAPITemporary
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("worker_api_refused: HTTP %d", resp.StatusCode)
	}
	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err = json.NewDecoder(io.LimitReader(resp.Body, 128*1024)).Decode(&envelope); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
			return errWorkerAPITemporary
		}
		return errors.New("worker_api_invalid")
	}
	if out != nil {
		return json.Unmarshal(envelope.Data, out)
	}
	return nil
}

func (c client) AcquireProviderQuota(ctx context.Context, provider string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, quotaTimeout)
	defer cancel()
	var out struct {
		Allowed bool `json:"allowed"`
	}
	err := c.post(ctx, "/quota", map[string]any{"provider": provider}, &out)
	return out.Allowed, err
}

func (c client) StartProviderCooldown(ctx context.Context, provider string) error {
	ctx, cancel := context.WithTimeout(ctx, quotaTimeout)
	defer cancel()
	return c.post(ctx, "/quota", map[string]any{"provider": provider, "cooldown": true}, nil)
}

func (c client) keepLease(ctx context.Context, work *ipacceptance.Work, interval time.Duration) error {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	path := "/" + work.RunID + "/heartbeat"
	body := map[string]string{"lease": work.Lease}
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
			err := c.post(ctx, path, body, nil)
			if ctx.Err() != nil {
				return nil
			}
			if err != nil && !errors.Is(err, errWorkerAPITemporary) {
				return err
			}
		}
	}
}

func (c client) completeLease(ctx context.Context, runID string, body any, interval time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, completionRetryWindow)
	defer cancel()
	path := "/" + runID + "/complete"
	for {
		err := c.post(ctx, path, body, nil)
		if !errors.Is(err, errWorkerAPITemporary) {
			return err
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func runNextTask(ctx context.Context, c client, runner ipacceptance.Runner) (string, bool, bool) {
	if ctx.Err() != nil {
		return "", false, false
	}
	var work *ipacceptance.Work
	if err := c.post(ctx, "/claim", struct{}{}, &work); err != nil {
		log.Print("acceptance claim unavailable")
		return "", false, true
	}
	if work == nil {
		return "", false, true
	}
	runContext, cancel := context.WithTimeout(ctx, ipacceptance.RunTimeout)
	heartbeatDone := make(chan error, 1)
	go func() {
		err := c.keepLease(runContext, work, 30*time.Second)
		if err != nil {
			cancel()
		}
		heartbeatDone <- err
	}()
	result, artifacts := runner.Execute(runContext, *work)
	cancel()
	if err := <-heartbeatDone; err != nil {
		log.Print("acceptance heartbeat was refused")
		return "", true, true
	}
	completion := struct {
		Lease     string                  `json:"lease"`
		Result    ipacceptance.Result     `json:"result"`
		Artifacts []ipacceptance.Artifact `json:"artifacts"`
	}{work.Lease, result, artifacts}
	if ctx.Err() != nil {
		return "", true, false
	}
	if err := c.completeLease(ctx, work.RunID, completion, completionRetryInterval); err != nil {
		log.Printf("acceptance result was not confirmed: %v", err)
		return "", true, true
	}
	log.Print("acceptance task completed")
	return work.Profile, true, true
}

func runWorkerLoop(ctx context.Context, baseURL, workerToken string, runner ipacceptance.Runner, once bool) {
	c := client{
		base:  baseURL,
		token: workerToken,
		http: &http.Client{
			Timeout:       20 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	defer c.http.CloseIdleConnections()
	stopIdle := context.AfterFunc(ctx, c.http.CloseIdleConnections)
	defer stopIdle()
	if runner.QuotaGuard != nil {
		runner.QuotaGuard.Authority = c
	}
	workerConc := workerConcurrency(os.Getenv("IPGUARD_WORKER_CONCURRENCY"))
	loop := func() {
		backoff := minPollBackoff
		for {
			_, claimed, available := runNextTask(ctx, c, runner)
			if once || !available || ctx.Err() != nil {
				return
			}
			if claimed {
				backoff = minPollBackoff
				continue
			}
			timer := time.NewTimer(backoff)
			backoff = nextPollBackoff(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	}
	if once || workerConc == 1 {
		loop()
		return
	}
	var wg sync.WaitGroup
	wg.Add(workerConc)
	for i := 0; i < workerConc; i++ {
		go func() {
			defer wg.Done()
			loop()
		}()
	}
	wg.Wait()
}

func workerBaseURLForAddr(actualAddr string) string {
	host, port, err := net.SplitHostPort(actualAddr)
	if err != nil {
		return "http://" + actualAddr
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port)
}

func serveListener(ctx context.Context, listener net.Listener, handler http.Handler) error {
	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	failed := make(chan error, 1)
	go func() {
		err := server.Serve(listener)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		failed <- err
	}()
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	graceCtx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()
	if err := server.Shutdown(graceCtx); err != nil {
		return server.Close()
	}
	return <-failed
}

// serve binds listen and runs handler until ctx is cancelled.
func serve(ctx context.Context, listen string, handler http.Handler) error {
	listener, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	return serveListener(ctx, listener, handler)
}

func startServerAndWorker(ctx context.Context, mode, listen, dbPath string, once bool, readyOut io.Writer) error {
	adminToken := strings.TrimSpace(os.Getenv("IPGUARD_ADMIN_TOKEN"))
	workerToken := strings.TrimSpace(os.Getenv("IPGUARD_WORKER_TOKEN"))
	allowInsecure := strings.EqualFold(strings.TrimSpace(os.Getenv("IPGUARD_ALLOW_INSECURE_ADMIN")), "true")
	if err := validateServerConfig(listen, adminToken, allowInsecure); err != nil {
		return err
	}
	apiToken := strings.TrimSpace(os.Getenv("IPGUARD_API_TOKEN"))
	if err := validateAPIToken(apiToken, adminToken, workerToken); err != nil {
		return err
	}
	if err := rejectExampleSecrets(); err != nil {
		return err
	}
	var runner ipacceptance.Runner
	if mode == "both" {
		var err error
		runner, err = buildRunnerFromEnv()
		if err != nil {
			return err
		}
	}
	if allowInsecure && adminToken == "" {
		log.Printf("WARNING: IPGUARD_ALLOW_INSECURE_ADMIN=true active on %s — admin endpoints accept unauthenticated loopback requests!", listen)
	}

	if dir := filepath.Dir(dbPath); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create db dir: %w", err)
		}
	}
	db, err := store.Open(dbPath)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer func() { _ = db.Close() }()

	cipher, err := ipacceptance.NewAESGCMCipher(os.Getenv("IPGUARD_ENCRYPTION_KEY"))
	if err != nil {
		return fmt.Errorf("cipher: %w", err)
	}
	svc := ipacceptance.NewService(db)
	svc.Cipher = cipher
	svc.FingerprintKey = os.Getenv("IPGUARD_FINGERPRINT_KEY")
	if !svc.Available() {
		return errors.New("IPGUARD_WORKER_TOKEN (>=32 chars), IPGUARD_FINGERPRINT_KEY (>=32 chars) and IPGUARD_ENCRYPTION_KEY are required")
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	if strings.EqualFold(strings.TrimSpace(os.Getenv("IPGUARD_SCHEDULER_ENABLED")), "true") {
		l2Sample := 4
		if rawSample := strings.TrimSpace(os.Getenv("IPGUARD_L2_SAMPLE_SIZE")); rawSample != "" {
			if n, err := strconv.Atoi(rawSample); err == nil && n > 0 {
				l2Sample = n
			}
		}
		l3Sample := 3
		if rawSample := strings.TrimSpace(os.Getenv("IPGUARD_L3_SAMPLE_SIZE")); rawSample != "" {
			if n, err := strconv.Atoi(rawSample); err == nil && n > 0 {
				l3Sample = n
			}
		}
		svc.StartScheduler(runCtx, ipacceptance.SchedulerConfig{
			L1Interval:   parseDurationEnv("IPGUARD_L1_INTERVAL", 12*time.Hour),
			L2Interval:   parseDurationEnv("IPGUARD_L2_INTERVAL", 24*time.Hour),
			L3Interval:   parseDurationEnv("IPGUARD_L3_INTERVAL", 168*time.Hour),
			L2SampleSize: l2Sample,
			L3SampleSize: l3Sample,
		})
		log.Print("periodic L1/L2/L3 scheduler enabled")
	}

	svc.StartArtifactRetention(runCtx, parseDurationEnv("IPGUARD_ARTIFACT_RETENTION", 720*time.Hour))

	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(gin.Logger(), gin.Recovery())
	apiServer := &api.Server{
		Svc:                   svc,
		AdminToken:            adminToken,
		APIToken:              apiToken,
		AllowInsecureLoopback: allowInsecure && adminToken == "",
	}
	apiServer.Register(r)

	listener, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	actualAddr := listener.Addr().String()
	if readyOut != nil {
		_, _ = fmt.Fprintf(readyOut, "IPGUARD_READY listen=%s\n", actualAddr)
	}
	log.Printf("ipguard engine (%s) listening on %s (db=%s)", mode, actualAddr, dbPath)

	var workerWG sync.WaitGroup
	if mode == "both" {
		workerBase := workerBaseURLForAddr(actualAddr)
		workerWG.Add(1)
		go func() {
			defer workerWG.Done()
			runWorkerLoop(runCtx, workerBase, workerToken, runner, once)
		}()
	}

	serveErr := serveListener(runCtx, listener, r)
	cancelRun()
	workerWG.Wait()
	return serveErr
}

func runStandaloneWorker(ctx context.Context, once bool) error {
	base := strings.TrimRight(os.Getenv("IPGUARD_API_URL"), "/")
	if base == "" {
		base = "http://127.0.0.1:8080"
	}
	u, err := url.Parse(base)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return errors.New("invalid worker API URL")
	}
	token := strings.TrimSpace(os.Getenv("IPGUARD_WORKER_TOKEN"))
	if len(token) < 32 {
		return errors.New("worker token must contain at least 32 characters")
	}
	runner, err := buildRunnerFromEnv()
	if err != nil {
		return err
	}
	runWorkerLoop(ctx, base, token, runner, once)
	return nil
}

func main() {
	mode := flag.String("mode", "both", "engine mode: both|server|worker")
	listen := flag.String("listen", envOr("IPGUARD_LISTEN", "127.0.0.1:0"), "listen address")
	dbPath := flag.String("db", envOr("IPGUARD_DB_PATH", "data/ipguard.db"), "sqlite database path")
	version := flag.Bool("version", false, "Print the engine version")
	once := flag.Bool("once", false, "Claim at most one explicitly queued task and exit (worker/both)")
	flag.Parse()

	if *version {
		fmt.Println(Version)
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	switch strings.ToLower(strings.TrimSpace(*mode)) {
	case "both", "server":
		if err := startServerAndWorker(ctx, strings.ToLower(strings.TrimSpace(*mode)), *listen, *dbPath, *once, os.Stdout); err != nil {
			log.Fatal(err)
		}
	case "worker":
		if err := runStandaloneWorker(ctx, *once); err != nil {
			log.Fatal(err)
		}
	default:
		log.Fatalf("unsupported -mode %q (expected both|server|worker)", *mode)
	}
}
