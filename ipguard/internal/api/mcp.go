package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/moltskin/ai-browser/ipguard/internal/ipacceptance"
)

const (
	maxTestWaitSeconds = 25
	testPollInterval   = time.Second
	defaultTestList    = 20
)

const submitToolSchema = `{
  "type": "object",
  "properties": {
    "proxy": {"type": "string", "description": "Proxy to test: socks5h://user:pass@IP:port. http:// and https:// also work. The host must be a public IPv4 address; URL-encode special characters in the user name and password."},
    "mode": {"type": "string", "enum": ["overview", "full", "light", "public", "l1", "l2", "l3", "claude_api"], "default": "overview", "description": "overview: line quality plus IP attributes and reputation (iprisk, ipok). full: 100-point acceptance test with a real browser, several minutes. light: exit and Stripe reachability. public: public reputation sources only. l1: exit and latency. l2: line quality only. l3: IP attributes and reputation only. claude_api: Anthropic API reachability."},
    "force": {"type": "boolean", "default": false, "description": "Test again even if a recent result exists."}
  },
  "required": ["proxy"],
  "additionalProperties": false
}`

const getToolSchema = `{
  "type": "object",
  "properties": {
    "task_id": {"type": "string", "description": "Task ID from submit_proxy_test or list_proxy_tests."},
    "wait_seconds": {"type": "integer", "minimum": 0, "maximum": 25, "default": 0, "description": "Wait up to this long for the test to finish before answering."},
    "detail": {"type": "boolean", "default": false, "description": "Also return every single check with its evidence. Long."}
  },
  "required": ["task_id"],
  "additionalProperties": false
}`

const listToolSchema = `{
  "type": "object",
  "properties": {
    "address": {"type": "string", "description": "Only tests of this exit IPv4 address."},
    "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 20},
    "offset": {"type": "integer", "minimum": 0, "default": 0}
  },
  "additionalProperties": false
}`

// mcpHandler serves the test API as MCP tools. It keeps no sessions: every task
// lives in the database, so a restart loses nothing.
func (s *Server) mcpHandler() http.Handler {
	server := mcp.NewServer(&mcp.Implementation{Name: "ipguard", Title: "IPGuard proxy tests", Version: "1.0.0"}, &mcp.ServerOptions{
		Instructions: "Tests a proxy and reports its line quality and the attributes and reputation of its exit IP. " +
			"Call submit_proxy_test, then get_proxy_test with wait_seconds=25 until status is completed or cancelled. " +
			"An overview takes 10 seconds to several minutes, because iprisk looks up one new IP per minute.",
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
	})
	additive := false
	addTool(server, &mcp.Tool{
		Name:        "submit_proxy_test",
		Description: "Queue a test of one proxy and return its task_id. Reads the exit IP through the proxy first, which takes up to 25 seconds. reused=true means a running or recent test of the same proxy and mode is returned instead of a new one.",
		InputSchema: json.RawMessage(submitToolSchema),
		Annotations: &mcp.ToolAnnotations{DestructiveHint: &additive},
	}, s.submitTool)
	addTool(server, &mcp.Tool{
		Name:        "get_proxy_test",
		Description: "Read a test by task_id: verdict (pass, review or fail), latency, packet loss, DNS exit, IP attributes, iprisk and ipok scores, and every check that did not pass with its reason. No bandwidth is measured. While status is queued or running, call again with wait_seconds.",
		InputSchema: json.RawMessage(getToolSchema),
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, s.getTool)
	addTool(server, &mcp.Tool{
		Name:        "list_proxy_tests",
		Description: "List earlier tests, newest first, without their details. Covers tests submitted through these tools or the REST test API, not runs started by the operator.",
		InputSchema: json.RawMessage(listToolSchema),
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, s.listTool)

	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{
		Stateless: true, JSONResponse: true, MaxRequestBodyBytes: maxTestRequestBytes, PropagateRequestCancellation: true,
	})
	return http.NewCrossOriginProtection().Handler(handler)
}

// addTool decodes the arguments itself: the SDK's typed tools quote a rejected
// value in the error, and that value may hold the proxy password.
func addTool[In any](server *mcp.Server, tool *mcp.Tool, run func(context.Context, In) (any, error)) {
	server.AddTool(tool, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var in In
		if len(req.Params.Arguments) > 0 {
			decoder := json.NewDecoder(bytes.NewReader(req.Params.Arguments))
			decoder.DisallowUnknownFields()
			if decoder.Decode(&in) != nil {
				return toolError("the arguments do not match the input schema of " + tool.Name), nil
			}
		}
		out, err := run(ctx, in)
		if err != nil {
			return toolError(describeTestError(err)), nil
		}
		raw, err := json.Marshal(out)
		if err != nil {
			return nil, err
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(raw)}}}, nil
	})
}

func toolError(message string) *mcp.CallToolResult {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: message}}}
}

// describeTestError tells an agent what to do next, and never repeats its input.
func describeTestError(err error) string {
	var link proxyLinkError
	var conflict *ipacceptance.ConflictError
	switch {
	case errors.As(err, &link):
		return link.Error() + "; expected socks5h://user:pass@IP:port"
	case errors.Is(err, ipacceptance.ErrProxyUnreachable):
		return "the proxy did not connect or returned no public exit IP; check its address, port, user name and password"
	case errors.As(err, &conflict) && len(conflict.Skipped) > 0:
		skipped := conflict.Skipped[0]
		switch skipped.Reason {
		case ipacceptance.SkipRecentRun:
			return fmt.Sprintf("this proxy was already tested in this mode within the last 10 minutes; read task_id %s instead", skipped.RunID)
		case ipacceptance.SkipOtherRunActive:
			return fmt.Sprintf("another test of this exit IP is still active; wait for task_id %s", skipped.RunID)
		}
		return "the test cannot be queued: " + skipped.Reason
	case errors.Is(err, ipacceptance.ErrInvalid):
		return "invalid arguments: a proxy host and an address must be public IPv4 addresses, and mode, limit and offset must be within the input schema"
	case errors.Is(err, ipacceptance.ErrNotFound):
		return "no test has this task_id"
	case errors.Is(err, ipacceptance.ErrUnavailable):
		return "the test service is not configured; ask its operator"
	}
	log.Printf("mcp internal error: %v", err)
	return "internal error; try again later"
}

func (s *Server) submitTool(ctx context.Context, in testRequest) (any, error) {
	if in.Mode == "" {
		in.Mode = "overview"
	}
	return s.startTest(ctx, in)
}

type getTestInput struct {
	TaskID      string `json:"task_id"`
	WaitSeconds int    `json:"wait_seconds"`
	Detail      bool   `json:"detail"`
}

func (s *Server) getTool(ctx context.Context, in getTestInput) (any, error) {
	deadline := time.Now().Add(time.Duration(min(in.WaitSeconds, maxTestWaitSeconds)) * time.Second)
	for {
		run, err := s.Svc.Run(ctx, in.TaskID)
		if err != nil {
			return nil, err
		}
		if run.Status != "queued" && run.Status != "running" || !time.Now().Before(deadline) {
			return newToolReport(run, in.Detail), nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(testPollInterval):
		}
	}
}

type listTestsInput struct {
	Address string `json:"address"`
	Limit   int    `json:"limit"`
	Offset  int    `json:"offset"`
}

func (s *Server) listTool(ctx context.Context, in listTestsInput) (any, error) {
	if in.Limit == 0 {
		in.Limit = defaultTestList
	}
	page, err := s.Svc.Tests(ctx, in.Address, in.Limit, in.Offset)
	if err != nil {
		return nil, err
	}
	tasks := make([]toolTask, 0, len(page.Tasks))
	for _, report := range page.Tasks {
		tasks = append(tasks, newToolTask(report))
	}
	return map[string]any{"tasks": tasks, "total": page.Total}, nil
}

type toolTask struct {
	TaskID     string                    `json:"task_id"`
	Status     string                    `json:"status"`
	Verdict    string                    `json:"verdict"`
	Address    string                    `json:"address"`
	Mode       string                    `json:"mode"`
	Score      *float64                  `json:"score,omitempty"`
	CreatedAt  time.Time                 `json:"created_at"`
	FinishedAt *time.Time                `json:"finished_at,omitempty"`
	ValidUntil *time.Time                `json:"valid_until,omitempty"`
	Summary    *ipacceptance.TestSummary `json:"summary,omitempty"`
}

func newToolTask(r ipacceptance.TestReport) toolTask {
	return toolTask{
		TaskID: r.TaskID, Status: r.Status, Verdict: r.Verdict, Address: r.Address, Mode: r.Mode, Score: r.Score,
		CreatedAt: r.CreatedAt, FinishedAt: r.FinishedAt, ValidUntil: r.ValidUntil, Summary: r.Summary,
	}
}

type toolReport struct {
	toolTask
	Network         *ipacceptance.NetworkMetrics `json:"network,omitempty"`
	DNS             *ipacceptance.DNSObservation `json:"dns,omitempty"`
	Attributes      *ipacceptance.IPAttributes   `json:"ip_attributes,omitempty"`
	IPRisk          *toolReputation              `json:"iprisk,omitempty"`
	IPOK            *toolReputation              `json:"ipok,omitempty"`
	ConflictSources []string                     `json:"conflict_sources,omitempty"`
	Issues          []toolIssue                  `json:"issues,omitempty"`
	Result          *ipacceptance.Result         `json:"result,omitempty"`
}

type toolIssue struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Reason string `json:"reason"`
}

// toolReputation is one source's answer. Metric tells which way Score runs:
// "risk" is worse when higher, "cleanliness" is better when higher.
type toolReputation struct {
	State   string   `json:"state"`
	Reason  string   `json:"reason,omitempty"`
	Metric  string   `json:"metric,omitempty"`
	Score   *float64 `json:"score,omitempty"`
	Level   string   `json:"level,omitempty"`
	Proxy   *bool    `json:"proxy,omitempty"`
	Hosting *bool    `json:"hosting,omitempty"`
	VPN     *bool    `json:"vpn,omitempty"`
	Tor     *bool    `json:"tor,omitempty"`
	Abuser  *bool    `json:"abuser,omitempty"`
}

func newToolReport(run ipacceptance.Run, detail bool) toolReport {
	base := ipacceptance.NewTestReport(run)
	report := toolReport{toolTask: newToolTask(base)}
	if run.Result == nil {
		return report
	}
	report.Network, report.DNS, report.Attributes = run.Result.Network, run.Result.DNS, run.Result.Attributes
	report.ConflictSources = run.Result.ConflictSources
	for _, issue := range base.Issues {
		report.Issues = append(report.Issues, toolIssue{Name: issue.Name, State: issue.State, Reason: issue.Reason})
	}
	for _, c := range run.Result.Checks {
		switch c.Name {
		case "iprisk":
			report.IPRisk = newToolReputation(c)
		case "ipok":
			report.IPOK = newToolReputation(c)
		}
	}
	if detail {
		report.Result = run.Result
	}
	return report
}

func newToolReputation(c ipacceptance.Check) *toolReputation {
	out := &toolReputation{State: c.State, Reason: c.Reason, Proxy: c.Proxy, Hosting: c.Hosting, VPN: c.VPN, Tor: c.Tor, Abuser: c.Abuser}
	if c.Report != nil {
		out.Metric, out.Score, out.Level = c.Report.Metric, c.Report.Score, c.Report.Level
	}
	return out
}
