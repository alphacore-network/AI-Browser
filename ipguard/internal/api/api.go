package api

import (
	"crypto/subtle"
	"encoding/csv"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/moltskin/ai-browser/ipguard/internal/ipacceptance"
)

// Server 提供 IP Inventory 管理 API 與 worker 租約 API。
type Server struct {
	Svc                   *ipacceptance.Service
	AdminToken            string
	APIToken              string // optional; opens only /api/v1/ip-tests and /mcp
	AllowInsecureLoopback bool
}

func (s *Server) Register(r *gin.Engine) {
	r.GET("/health", s.health)

	admin := r.Group("/api/v1/ip-inventory", s.adminAuth)
	{
		admin.GET("/info", s.info)
		admin.POST("/import", s.importItems)
		admin.POST("/import-csv", s.importCSV)
		admin.POST("/sync", s.syncItems)
		admin.GET("/candidates", s.candidates)
		admin.GET("/runs", s.listRuns)
		admin.POST("/runs", s.createRuns)
		admin.POST("/schedule/trigger", s.triggerSchedule)
		admin.GET("/runs/:run", s.getRun)
		admin.POST("/runs/:run/cancel", s.cancelRun)
		admin.POST("/runs/:run/decision", s.decideRun)
		admin.GET("/runs/:run/artifacts/:name", s.artifact)
		admin.GET("/batches/:batch", s.getBatch)
		admin.GET("/addresses/:address/history", s.history)
		admin.GET("/recent", s.recent)
	}

	tests := r.Group("/api/v1/ip-tests", s.testAuth)
	{
		tests.POST("", s.submitTest)
		tests.GET("", s.listTests)
		tests.GET("/:task", s.getTest)
	}
	r.Any("/mcp", s.testAuth, gin.WrapH(s.mcpHandler()))

	worker := r.Group("/api/v1/ip-acceptance-worker", s.workerAuth)
	{
		worker.POST("/claim", s.claim)
		worker.POST("/quota", s.providerQuota)
		worker.POST("/:run/heartbeat", s.heartbeat)
		worker.POST("/:run/complete", s.complete)
	}
}

func isLoopbackRemoteAddr(remote string) bool {
	host := strings.TrimSpace(remote)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(host))
	return err == nil && addr.Unmap().IsLoopback()
}

func bearerIs(c *gin.Context, token string) bool {
	given, found := strings.CutPrefix(c.GetHeader("Authorization"), "Bearer ")
	return found && subtle.ConstantTimeCompare([]byte(given), []byte(token)) == 1
}

func (s *Server) adminAuth(c *gin.Context) {
	if s.AdminToken == "" {
		if s.AllowInsecureLoopback && isLoopbackRemoteAddr(c.Request.RemoteAddr) {
			c.Next()
			return
		}
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "admin authorization required"})
		return
	}
	if !bearerIs(c, s.AdminToken) {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "admin authorization required"})
		return
	}
	c.Next()
}

func (s *Server) workerAuth(c *gin.Context) {
	header := c.GetHeader("Authorization")
	if !strings.HasPrefix(header, "Bearer ") || !s.Svc.Authenticate(strings.TrimPrefix(header, "Bearer ")) {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "worker authorization required"})
		return
	}
	c.Next()
}

func ok(c *gin.Context, status int, data any) {
	c.JSON(status, gin.H{"data": data})
}

func fail(c *gin.Context, err error) {
	switch {
	case errors.Is(err, ipacceptance.ErrInvalid):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, ipacceptance.ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, ipacceptance.ErrConflict):
		body := gin.H{"error": err.Error()}
		var conflict *ipacceptance.ConflictError
		if errors.As(err, &conflict) {
			body["skipped"] = conflict.Skipped
		}
		c.JSON(http.StatusConflict, body)
	case errors.Is(err, ipacceptance.ErrUnavailable):
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
	default:
		log.Printf("internal error: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal_error"})
	}
}

func (s *Server) health(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"status": "ok", "available": s.Svc.Available()})
}

func (s *Server) info(c *gin.Context) {
	ok(c, http.StatusOK, s.Svc.Info())
}

func (s *Server) importItems(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxInventoryUploadBytes)
	var input struct {
		Mode           string                    `json:"mode,omitempty"`
		Items          []ipacceptance.ImportItem `json:"items"`
		IdempotencyKey string                    `json:"idempotency_key"`
	}
	if err := c.ShouldBindJSON(&input); err != nil {
		fail(c, ipacceptance.ErrInvalid)
		return
	}
	if input.Mode == "import_only" {
		addresses, err := s.Svc.Import(c.Request.Context(), input.Items)
		if err != nil {
			fail(c, err)
			return
		}
		ok(c, http.StatusOK, gin.H{"imported": len(addresses), "addresses": addresses, "runs": []ipacceptance.Run{}})
		return
	}
	if input.IdempotencyKey == "" {
		fail(c, ipacceptance.ErrInvalid)
		return
	}
	batch, err := s.Svc.ImportAndCreate(c.Request.Context(), input.Items, input.IdempotencyKey, 1, input.Mode)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, http.StatusAccepted, batch)
}

const maxInventoryUploadBytes = 16 << 20 // 16 MiB

func (s *Server) importCSV(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxInventoryUploadBytes)
	mode := c.PostForm("mode")
	key := c.PostForm("idempotency_key")
	var reader io.Reader
	if file, _, err := c.Request.FormFile("file"); err == nil {
		defer file.Close()
		reader = file
	} else if body := c.PostForm("csv"); body != "" {
		reader = strings.NewReader(body)
	} else {
		fail(c, ipacceptance.ErrInvalid)
		return
	}
	items, err := ParseCSV(reader)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if mode == "import_only" {
		addresses, err := s.Svc.Import(c.Request.Context(), items)
		if err != nil {
			fail(c, err)
			return
		}
		ok(c, http.StatusOK, gin.H{"imported": len(addresses), "addresses": addresses, "runs": []ipacceptance.Run{}})
		return
	}
	if key == "" {
		key = "csv-" + time.Now().UTC().Format("20060102150405")
	}
	batch, err := s.Svc.ImportAndCreate(c.Request.Context(), items, key, 1, mode)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, http.StatusAccepted, batch)
}

func (s *Server) syncItems(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxInventoryUploadBytes)
	var req ipacceptance.SyncRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, ipacceptance.ErrInvalid)
		return
	}
	resp, err := s.Svc.Sync(c.Request.Context(), req, 1)
	if err != nil {
		if errors.Is(err, ipacceptance.ErrInvalid) && len(resp.Results) > 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error(), "data": resp})
			return
		}
		fail(c, err)
		return
	}
	ok(c, http.StatusOK, resp)
}

// pageQuery reads limit and offset; a malformed value is answered here.
func pageQuery(c *gin.Context, defaultLimit int) (limit, offset int, valid bool) {
	limit = defaultLimit
	var err error
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		if limit, err = strconv.Atoi(raw); err != nil || limit < 1 {
			fail(c, ipacceptance.ErrInvalid)
			return 0, 0, false
		}
	}
	if raw := strings.TrimSpace(c.Query("offset")); raw != "" {
		if offset, err = strconv.Atoi(raw); err != nil || offset < 0 {
			fail(c, ipacceptance.ErrInvalid)
			return 0, 0, false
		}
	}
	return limit, offset, true
}

func (s *Server) candidates(c *gin.Context) {
	limit, offset, valid := pageQuery(c, ipacceptance.DefaultCandidateLimit)
	if !valid {
		return
	}
	filter := ipacceptance.CandidateFilter{
		Limit:    limit,
		Offset:   offset,
		Batch:    c.Query("batch"),
		Supplier: c.Query("supplier"),
		Subnet:   c.Query("subnet"),
	}
	items, err := s.Svc.ListCandidates(c.Request.Context(), filter)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, http.StatusOK, items)
}

func (s *Server) triggerSchedule(c *gin.Context) {
	var req ipacceptance.ScheduleTriggerRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, ipacceptance.ErrInvalid)
		return
	}
	resp, err := s.Svc.TriggerSchedule(c.Request.Context(), req, 1)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, http.StatusAccepted, resp)
}

func (s *Server) createRuns(c *gin.Context) {
	var req ipacceptance.CreateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, ipacceptance.ErrInvalid)
		return
	}
	batch, err := s.Svc.Create(c.Request.Context(), req, 1)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, http.StatusAccepted, batch)
}

func (s *Server) listRuns(c *gin.Context) {
	limit, offset, valid := pageQuery(c, ipacceptance.DefaultRunPageSize)
	if !valid {
		return
	}
	page, err := s.Svc.RunSummaries(c.Request.Context(), limit, offset)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, http.StatusOK, page)
}

func (s *Server) getRun(c *gin.Context) {
	run, err := s.Svc.Run(c.Request.Context(), c.Param("run"))
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, http.StatusOK, run)
}

func (s *Server) cancelRun(c *gin.Context) {
	if err := s.Svc.Cancel(c.Request.Context(), c.Param("run")); err != nil {
		fail(c, err)
		return
	}
	ok(c, http.StatusOK, gin.H{"cancelled": true})
}

func (s *Server) decideRun(c *gin.Context) {
	var req ipacceptance.DecisionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, ipacceptance.ErrInvalid)
		return
	}
	d, err := s.Svc.Decide(c.Request.Context(), c.Param("run"), req, 1)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, http.StatusOK, d)
}

func (s *Server) artifact(c *gin.Context) {
	b, hash, err := s.Svc.Artifact(c.Request.Context(), c.Param("run"), c.Param("name"))
	if err != nil {
		fail(c, err)
		return
	}
	c.Header("Cache-Control", "private, no-store")
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("ETag", hash)
	c.Data(http.StatusOK, "image/png", b)
}

func (s *Server) getBatch(c *gin.Context) {
	batch, err := s.Svc.Batch(c.Request.Context(), c.Param("batch"))
	if err != nil {
		fail(c, err)
		return
	}
	switch c.Query("format") {
	case "csv":
		c.Header("Content-Type", "text/csv; charset=utf-8")
		c.Header("Content-Disposition", "attachment; filename=ip-acceptance.csv")
		writer := csv.NewWriter(c.Writer)
		_ = writer.Write([]string{"IP", "run_id", "status", "verdict", "check", "state", "reason", "checked_at"})
		for _, r := range batch.Runs {
			if r.Result == nil {
				_ = writer.Write([]string{r.Address, r.ID, r.Status, r.Verdict, "", "", "", ""})
				continue
			}
			for _, check := range r.Result.Checks {
				_ = writer.Write([]string{r.Address, r.ID, r.Status, r.Verdict, csvSafeCell(check.Name), csvSafeCell(check.State), csvSafeCell(check.Reason), check.CheckedAt.Format(time.RFC3339)})
			}
		}
		writer.Flush()
		return
	case "summary_csv":
		writeSummaryCSV(c, "ip-acceptance-summary.csv", batch.Runs)
		return
	}
	ok(c, http.StatusOK, batch)
}

func (s *Server) history(c *gin.Context) {
	runs, err := s.Svc.History(c.Request.Context(), c.Param("address"))
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, http.StatusOK, runs)
}

func (s *Server) recent(c *gin.Context) {
	runs, err := s.Svc.Recent(c.Request.Context(), nil)
	if err != nil {
		fail(c, err)
		return
	}
	if c.Query("format") == "summary_csv" {
		writeSummaryCSV(c, "ip-acceptance-recent-summary.csv", runs)
		return
	}
	ok(c, http.StatusOK, runs)
}

func (s *Server) claim(c *gin.Context) {
	work, err := s.Svc.Claim(c.Request.Context())
	if err != nil {
		fail(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	ok(c, http.StatusOK, work)
}

// providerQuota counts one request to an outside source, or starts its cooldown.
func (s *Server) providerQuota(c *gin.Context) {
	var req struct {
		Provider string `json:"provider"`
		Cooldown bool   `json:"cooldown"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.Provider == "" {
		fail(c, ipacceptance.ErrInvalid)
		return
	}
	allowed, err := false, error(nil)
	if req.Cooldown {
		err = s.Svc.StartProviderCooldown(c.Request.Context(), req.Provider)
	} else {
		allowed, err = s.Svc.AcquireProviderQuota(c.Request.Context(), req.Provider)
	}
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, http.StatusOK, gin.H{"allowed": allowed})
}

func (s *Server) heartbeat(c *gin.Context) {
	var req struct {
		Lease string `json:"lease"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, ipacceptance.ErrInvalid)
		return
	}
	if err := s.Svc.Heartbeat(c.Request.Context(), c.Param("run"), req.Lease); err != nil {
		fail(c, err)
		return
	}
	ok(c, http.StatusOK, gin.H{"renewed": true})
}

// maxCompletionBytes fits every allowed screenshot at its maximum encoded size.
const maxCompletionBytes = 40 << 20

func (s *Server) complete(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxCompletionBytes)
	var req struct {
		Lease     string                  `json:"lease"`
		Result    ipacceptance.Result     `json:"result"`
		Artifacts []ipacceptance.Artifact `json:"artifacts"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, ipacceptance.ErrInvalid)
		return
	}
	if err := s.Svc.Complete(c.Request.Context(), c.Param("run"), req.Lease, req.Result, req.Artifacts); err != nil {
		fail(c, err)
		return
	}
	ok(c, http.StatusOK, gin.H{"committed": true})
}
