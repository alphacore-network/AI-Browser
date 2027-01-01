package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/moltskin/ai-browser/ipguard/internal/ipacceptance"
)

const maxTestRequestBytes = 16 << 10

// testAuth accepts the API token, which opens only the test routes, or the admin token.
func (s *Server) testAuth(c *gin.Context) {
	if s.APIToken != "" && bearerIs(c, s.APIToken) {
		c.Next()
		return
	}
	s.adminAuth(c)
}

type testRequest struct {
	Proxy string `json:"proxy"`
	Mode  string `json:"mode"`
	Force bool   `json:"force"`
}

type submittedTest struct {
	TaskID  string `json:"task_id"`
	Status  string `json:"status"`
	Address string `json:"address"`
	Mode    string `json:"mode"`
	Reused  bool   `json:"reused"`
}

// proxyLinkError says what is wrong with a proxy link, without quoting it.
type proxyLinkError struct{ error }

func (e proxyLinkError) Error() string { return "proxy: " + e.error.Error() }

// startTest queues a test for the REST and the MCP endpoint.
func (s *Server) startTest(ctx context.Context, req testRequest) (submittedTest, error) {
	endpoint, err := ParseLink(req.Proxy)
	if err != nil {
		return submittedTest{}, proxyLinkError{err}
	}
	run, reused, err := s.Svc.SubmitTest(ctx, endpoint, req.Mode, req.Force)
	if err != nil {
		return submittedTest{}, err
	}
	report := ipacceptance.NewTestReport(run)
	return submittedTest{TaskID: report.TaskID, Status: report.Status, Address: report.Address, Mode: report.Mode, Reused: reused}, nil
}

func (s *Server) submitTest(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxTestRequestBytes)
	var input testRequest
	if err := c.ShouldBindJSON(&input); err != nil {
		fail(c, ipacceptance.ErrInvalid)
		return
	}
	test, err := s.startTest(c.Request.Context(), input)
	var link proxyLinkError
	switch {
	case errors.As(err, &link):
		c.JSON(http.StatusBadRequest, gin.H{"error": link.Error()})
	case errors.Is(err, ipacceptance.ErrProxyUnreachable):
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
	case err != nil:
		fail(c, err)
	default:
		ok(c, http.StatusAccepted, test)
	}
}

func (s *Server) getTest(c *gin.Context) {
	run, err := s.Svc.Run(c.Request.Context(), c.Param("task"))
	if err != nil {
		fail(c, err)
		return
	}
	if run.Status == "queued" || run.Status == "running" {
		c.Header("Retry-After", "5")
	}
	ok(c, http.StatusOK, ipacceptance.NewTestReport(run))
}

func (s *Server) listTests(c *gin.Context) {
	limit, offset, valid := pageQuery(c, ipacceptance.DefaultRunPageSize)
	if !valid {
		return
	}
	page, err := s.Svc.Tests(c.Request.Context(), c.Query("address"), limit, offset)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, http.StatusOK, page)
}
