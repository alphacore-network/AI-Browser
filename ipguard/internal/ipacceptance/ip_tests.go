package ipacceptance

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/moltskin/ai-browser/ipguard/internal/pkg/httpclient"
)

// ErrProxyUnreachable means no public exit address could be read through a proxy.
var ErrProxyUnreachable = errors.New("IP_ACCEPTANCE_PROXY_UNREACHABLE")

const (
	// testKeyPrefix marks the batches created through the test API, so its
	// history does not list scheduled and manually started runs.
	testKeyPrefix     = "api-test:"
	exitDetectTimeout = 25 * time.Second
)

// TestReport is the outside view of one run. TaskID is the run ID.
type TestReport struct {
	TaskID     string       `json:"task_id"`
	Status     string       `json:"status"` // queued | running | completed | cancelled
	Verdict    string       `json:"verdict"`
	Address    string       `json:"address"`
	Mode       string       `json:"mode"`
	Profile    string       `json:"profile"`
	Score      *float64     `json:"score"`
	CreatedAt  time.Time    `json:"created_at"`
	StartedAt  *time.Time   `json:"started_at"`
	FinishedAt *time.Time   `json:"finished_at"`
	ValidUntil *time.Time   `json:"valid_until"`
	Summary    *TestSummary `json:"summary"`
	Issues     []TestIssue  `json:"issues"`
	Result     *Result      `json:"result,omitempty"`
}

type TestSummary struct {
	Total  int `json:"total"`
	Pass   int `json:"pass"`
	Review int `json:"review"`
	Fail   int `json:"fail"`
}

type TestIssue struct {
	Name     string `json:"name"`
	State    string `json:"state"`
	Reason   string `json:"reason"`
	Evidence string `json:"evidence,omitempty"`
}

type TestPage struct {
	Tasks []TestReport `json:"tasks"`
	Total int          `json:"total"`
}

// NewTestReport leaves out the candidate: its label may name the supplier account.
func NewTestReport(run Run) TestReport {
	report := TestReport{
		TaskID: run.ID, Status: run.Status, Verdict: run.Verdict, Address: run.Address, Mode: runMode(run), Profile: run.Profile,
		CreatedAt: run.CreatedAt, StartedAt: run.StartedAt, FinishedAt: run.FinishedAt, Issues: []TestIssue{}, Result: run.Result,
	}
	if run.Result == nil {
		return report
	}
	report.ValidUntil = run.Result.ValidUntil
	if run.Result.Assessment != nil {
		report.Score = run.Result.Assessment.Score
	}
	report.Summary = &TestSummary{Total: len(run.Result.Checks)}
	for _, c := range run.Result.Checks {
		switch c.State {
		case "pass":
			report.Summary.Pass++
			continue
		case "fail":
			report.Summary.Fail++
		default:
			report.Summary.Review++
		}
		report.Issues = append(report.Issues, TestIssue{Name: c.Name, State: c.State, Reason: c.Reason, Evidence: c.Evidence})
	}
	return report
}

func runMode(run Run) string {
	switch run.Tier {
	case "L1":
		return "l1"
	case "L2":
		return "l2"
	case "L3":
		return "l3"
	case "claude_api":
		return "claude_api"
	case "overview":
		return "overview"
	}
	switch run.Profile {
	case LightProfile:
		return "light"
	case PublicProfile:
		return "public"
	default:
		return "full"
	}
}

// exitThroughProxy reads the public address a proxy exits from.
func exitThroughProxy(ctx context.Context, p Endpoint) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, exitDetectTimeout)
	defer cancel()
	defer httpclient.EvictProxyClients(proxyURLForEndpoint(p))
	c := (&Runner{}).exit(ctx, Work{Endpoint: p}, "exit_before")
	if !PublicIP(c.ExitIP) {
		return "", ErrProxyUnreachable
	}
	return c.ExitIP, nil
}

// SubmitTest queues a test of one proxy. reused reports that the returned run
// already existed: it is still active, or finished within its reuse window.
func (s *Service) SubmitTest(ctx context.Context, p Endpoint, mode string, force bool) (run Run, reused bool, err error) {
	if !s.Available() {
		return Run{}, false, ErrUnavailable
	}
	if _, _, _, err := ResolveMode(mode, ""); err != nil {
		return Run{}, false, err
	}
	if p.Managed || p.Validate() != nil {
		return Run{}, false, ErrInvalid
	}
	// The exit is always measured: a wrong one would replace another candidate's proxy.
	detect := s.DetectExit
	if detect == nil {
		detect = exitThroughProxy
	}
	address, err := detect(ctx, p)
	if err != nil {
		return Run{}, false, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Run{}, false, err
	}
	defer func() { _ = tx.Rollback() }()
	known, err := s.loadCandidate(ctx, tx, address)
	switch {
	case errors.Is(err, ErrNotFound):
		known = Candidate{Label: "api", Batch: "api"}
	case err != nil && known.Address == "":
		return Run{}, false, err
	}
	// An import overwrites the label, supplier and batch, so carry them over, and
	// leave a candidate whose proxy is unchanged alone.
	next := Candidate{Address: address, CountryCode: known.CountryCode, ReplacementFor: known.ReplacementFor, Endpoint: p}
	if err != nil || s.fingerprint(next) != known.Fingerprint {
		if _, err := s.importTx(ctx, tx, []ImportItem{{
			Address: address, Label: known.Label, Supplier: known.Supplier, CountryCode: known.CountryCode,
			Batch: known.Batch, ReplacementFor: known.ReplacementFor, Endpoint: &p,
		}}); err != nil {
			return Run{}, false, err
		}
	}
	batch, err := s.createTx(ctx, tx, CreateRequest{
		Addresses: []string{address}, IdempotencyKey: testKeyPrefix + uuid.NewString(), Mode: mode, Force: force,
	}, 1)
	if err != nil {
		return Run{}, false, err
	}
	var id, createdBy string
	if err := tx.QueryRowContext(ctx, `SELECT r.id,r.batch_id FROM ip_batch_runs br JOIN ip_runs r ON r.id=br.run_id WHERE br.batch_id=?`, batch.ID).Scan(&id, &createdBy); err != nil {
		return Run{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return Run{}, false, err
	}
	run, err = s.Run(ctx, id)
	return run, createdBy != batch.ID, err
}

// Tests lists the runs submitted through the test API, newest first and without
// their full results. An empty address lists every address.
func (s *Service) Tests(ctx context.Context, address string, limit, offset int) (TestPage, error) {
	if limit < 1 || offset < 0 || address != "" && !PublicIP(address) {
		return TestPage{}, ErrInvalid
	}
	const where = `WHERE r.id IN (SELECT br.run_id FROM ip_batch_runs br JOIN ip_batches b ON b.id=br.batch_id
 WHERE b.idempotency_key LIKE '` + testKeyPrefix + `%') AND (?='' OR r.address=?)`
	page := TestPage{Tasks: []TestReport{}}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM ip_runs r `+where, address, address).Scan(&page.Total); err != nil {
		return TestPage{}, err
	}
	runs, err := s.listRuns(ctx, where+` ORDER BY r.created_at DESC,r.id DESC LIMIT ? OFFSET ?`, address, address, min(limit, MaxRunPageSize), offset)
	if err != nil {
		return TestPage{}, err
	}
	for _, run := range runs {
		report := NewTestReport(run)
		report.Result = nil
		page.Tasks = append(page.Tasks, report)
	}
	return page, nil
}
