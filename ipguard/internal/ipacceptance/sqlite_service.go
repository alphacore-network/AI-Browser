package ipacceptance

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Service 是 SQLite 版的 IP acceptance 服務，
// 移除 proxy 管理 / fleet inventory / public 查詢等子系統）。
type Service struct {
	Cipher             Cipher
	FingerprintKey     string
	db                 *sql.DB
	WorkerToken        string
	MaxConcurrentRuns  int
	BrowserConcurrency int
	L1Concurrency      int
	TierConcurrency    int
	// DetectExit replaces the live exit lookup of SubmitTest in tests.
	DetectExit func(context.Context, Endpoint) (string, error)
}

func parseOptionalPositiveEnv(key string) int {
	if raw := strings.TrimSpace(os.Getenv(key)); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			return n
		}
	}
	return 0
}

func (s *Service) maxConcurrentRuns() int {
	if s != nil && s.MaxConcurrentRuns > 0 {
		return s.MaxConcurrentRuns
	}
	return 0
}

func (s *Service) browserConcurrency() int {
	if s != nil && s.BrowserConcurrency > 0 {
		return s.BrowserConcurrency
	}
	if s != nil && s.MaxConcurrentRuns > 0 {
		return s.MaxConcurrentRuns
	}
	return 1
}

func (s *Service) l1Concurrency() int {
	if s != nil && s.L1Concurrency > 0 {
		return s.L1Concurrency
	}
	return 8
}

func (s *Service) tierConcurrency() int {
	if s != nil && s.TierConcurrency > 0 {
		return s.TierConcurrency
	}
	return 4
}

func NewService(db *sql.DB) *Service {
	return &Service{
		db:                 db,
		WorkerToken:        os.Getenv("IPGUARD_WORKER_TOKEN"),
		MaxConcurrentRuns:  parseOptionalPositiveEnv("IPGUARD_MAX_CONCURRENT_RUNS"),
		BrowserConcurrency: parseOptionalPositiveEnv("IPGUARD_BROWSER_CONCURRENCY"),
		L1Concurrency:      parseOptionalPositiveEnv("IPGUARD_L1_CONCURRENCY"),
		TierConcurrency:    parseOptionalPositiveEnv("IPGUARD_TIER_CONCURRENCY"),
	}
}

func (s *Service) Available() bool {
	return len(s.WorkerToken) >= 32 && s.Cipher != nil && len(s.FingerprintKey) >= 32
}

func (s *Service) Authenticate(token string) bool {
	return s.Available() && subtle.ConstantTimeCompare([]byte(token), []byte(s.WorkerToken)) == 1
}

// ---- SQLite 時間與掃描輔助 ----

// ts keeps all nine fractional digits: SQL compares these strings, and
// RFC3339Nano drops trailing zeros, which breaks ordering within a second.
func ts(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000000000Z07:00") }

func parseTS(raw string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, raw)
	return t.UTC()
}

func parseNullTS(v sql.NullString) *time.Time {
	if !v.Valid || v.String == "" {
		return nil
	}
	t := parseTS(v.String)
	return &t
}

func parseNullText(v sql.NullString) string {
	if !v.Valid {
		return ""
	}
	return v.String
}

// ---- 候選 ----

type querier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (s *Service) loadCandidate(ctx context.Context, q querier, address string) (Candidate, error) {
	var c Candidate
	var endpoint string
	var replacement sql.NullString
	err := q.QueryRowContext(ctx, `SELECT address,label,supplier,country_code,batch,replacement_for,external_id,business_line,revision,fingerprint,endpoint,share_when_passed,bridged_relay
 FROM ip_candidates WHERE address=?`, address).Scan(
		&c.Address, &c.Label, &c.Supplier, &c.CountryCode, &c.Batch, &replacement,
		&c.ExternalID, &c.BusinessLine, &c.Revision, &c.Fingerprint, &endpoint, &c.ShareWhenPassed, &c.BridgedRelay,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	if err != nil {
		return c, err
	}
	c.ReplacementFor = replacement.String
	plain, decryptErr := s.Cipher.Decrypt(endpoint)
	if decryptErr != nil {
		return c, ErrUnavailable
	}
	var sealed struct {
		Address  string
		Endpoint Endpoint
	}
	if err = json.Unmarshal([]byte(plain), &sealed); err != nil {
		return c, ErrInvalid
	}
	if sealed.Address != c.Address {
		return c, ErrInvalid
	}
	c.Endpoint = sealed.Endpoint
	if err = c.Endpoint.Validate(); err != nil {
		return c, err
	}
	return c, nil
}

func (s *Service) Import(ctx context.Context, items []ImportItem) ([]string, error) {
	if !s.Available() {
		return nil, ErrUnavailable
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	addresses, err := s.importTx(ctx, tx, items)
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return addresses, nil
}

func (s *Service) importTx(ctx context.Context, tx *sql.Tx, items []ImportItem) ([]string, error) {
	if !s.Available() {
		return nil, ErrUnavailable
	}
	if len(items) == 0 || len(items) > MaxImportBatch {
		return nil, ErrInvalid
	}
	seen := map[string]bool{}
	for _, i := range items {
		if i.Validate() != nil || seen[i.Address] || i.ProxyID != nil || i.ShareWhenPassed {
			return nil, ErrInvalid
		}
		seen[i.Address] = true
	}
	addresses := make([]string, 0, len(items))
	now := ts(time.Now())
	for _, i := range items {
		var p Endpoint
		if i.BridgedRelay && i.ManagedBridgePort > 0 {
			if !allowManagedLoopback() {
				return nil, ErrInvalid
			}
			p = Endpoint{
				Managed:  true,
				Protocol: "http",
				Host:     "127.0.0.1",
				Port:     i.ManagedBridgePort,
			}
		} else if i.Endpoint != nil {
			p = *i.Endpoint
		} else {
			return nil, ErrInvalid
		}
		if err := p.Validate(); err != nil {
			return nil, err
		}
		c := Candidate{Address: i.Address, CountryCode: i.CountryCode, ReplacementFor: i.ReplacementFor, Endpoint: p, BridgedRelay: i.BridgedRelay}
		fp := s.fingerprint(c)
		rawJSON, _ := json.Marshal(struct {
			Address  string
			Endpoint Endpoint
		}{i.Address, p})
		raw, cipherErr := s.Cipher.Encrypt(string(rawJSON))
		if cipherErr != nil {
			return nil, ErrUnavailable
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO ip_candidates(address,country_code,batch,replacement_for,endpoint,fingerprint,label,supplier,external_id,business_line,share_when_passed,bridged_relay,revision,updated_at)
 VALUES(?,?,?,NULLIF(?,''),?,?,?,?,?,?,?,?,1,?) ON CONFLICT(address) DO UPDATE SET
 country_code=excluded.country_code,batch=excluded.batch,replacement_for=excluded.replacement_for,
 endpoint=excluded.endpoint,label=excluded.label,supplier=excluded.supplier,
 external_id=CASE WHEN excluded.external_id<>'' THEN excluded.external_id ELSE ip_candidates.external_id END,
 business_line=CASE WHEN excluded.business_line<>'' THEN excluded.business_line ELSE ip_candidates.business_line END,
 share_when_passed=excluded.share_when_passed,
 bridged_relay=excluded.bridged_relay,
 revision=CASE WHEN ip_candidates.fingerprint=excluded.fingerprint THEN ip_candidates.revision ELSE ip_candidates.revision+1 END,
 fingerprint=excluded.fingerprint,updated_at=excluded.updated_at`,
			i.Address, i.CountryCode, i.Batch, i.ReplacementFor, raw, fp, i.Label, i.Supplier, i.ExternalID, i.BusinessLine, i.ShareWhenPassed, boolInt(i.BridgedRelay), now)
		if err != nil {
			return nil, err
		}
		_, err = tx.ExecContext(ctx, `UPDATE ip_runs SET status='cancelled',finished_at=?,lease_hash=NULL,lease_until=NULL
 WHERE address=? AND fingerprint<>? AND status IN('queued','running')`, now, i.Address, fp)
		if err != nil {
			return nil, err
		}
		addresses = append(addresses, i.Address)
	}
	return addresses, nil
}

type CandidateFilter struct {
	Limit    int
	Offset   int
	Batch    string
	Supplier string
	Subnet   string
}

func parseSubnetLikePrefix(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if strings.Contains(s, "/") {
		pfx, err := netip.ParsePrefix(s)
		if err != nil || !pfx.Addr().Is4() || pfx.Bits() != 24 {
			return "", ErrInvalid
		}
		b := pfx.Addr().As4()
		return fmt.Sprintf("%d.%d.%d.", b[0], b[1], b[2]), nil
	}
	s = strings.TrimSuffix(s, ".")
	parts := strings.Split(s, ".")
	if len(parts) == 4 && parts[3] == "0" {
		parts = parts[:3]
	}
	if len(parts) != 3 {
		return "", ErrInvalid
	}
	octets := make([]int, 3)
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return "", ErrInvalid
		}
		octets[i] = n
	}
	return fmt.Sprintf("%d.%d.%d.", octets[0], octets[1], octets[2]), nil
}

func (s *Service) ListCandidates(ctx context.Context, f CandidateFilter) ([]Candidate, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultCandidateLimit
	}
	if limit > MaxCandidateLimit {
		limit = MaxCandidateLimit
	}
	if f.Offset < 0 {
		return nil, ErrInvalid
	}
	var clauses []string
	var args []any
	if b := strings.TrimSpace(f.Batch); b != "" {
		if len(b) > 100 {
			return nil, ErrInvalid
		}
		clauses = append(clauses, "batch=?")
		args = append(args, b)
	}
	if sup := strings.TrimSpace(f.Supplier); sup != "" {
		if len(sup) > 100 {
			return nil, ErrInvalid
		}
		clauses = append(clauses, "supplier=?")
		args = append(args, sup)
	}
	if pfx, err := parseSubnetLikePrefix(f.Subnet); err != nil {
		return nil, err
	} else if pfx != "" {
		clauses = append(clauses, "address LIKE ?")
		args = append(args, pfx+"%")
	}

	query := `SELECT address,label,supplier,country_code,batch,COALESCE(replacement_for,''),external_id,business_line,revision,fingerprint,share_when_passed,bridged_relay FROM ip_candidates`
	if len(clauses) > 0 {
		query += " WHERE " + strings.Join(clauses, " AND ")
	}
	query += " ORDER BY updated_at DESC, address ASC LIMIT ? OFFSET ?"
	args = append(args, limit, f.Offset)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []Candidate{}
	for rows.Next() {
		var c Candidate
		if err = rows.Scan(&c.Address, &c.Label, &c.Supplier, &c.CountryCode, &c.Batch, &c.ReplacementFor, &c.ExternalID, &c.BusinessLine, &c.Revision, &c.Fingerprint, &c.ShareWhenPassed, &c.BridgedRelay); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Service) Candidates(ctx context.Context) ([]Candidate, error) {
	return s.ListCandidates(ctx, CandidateFilter{Limit: DefaultCandidateLimit})
}

// ---- 批次 ----

func (s *Service) Create(ctx context.Context, req CreateRequest, actor int64) (Batch, error) {
	if !s.Available() {
		return Batch{}, ErrUnavailable
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Batch{}, err
	}
	defer func() { _ = tx.Rollback() }()
	batch, err := s.createTx(ctx, tx, req, actor)
	if err != nil {
		return Batch{}, err
	}
	if err = tx.Commit(); err != nil {
		return Batch{}, err
	}
	return s.Batch(ctx, batch.ID)
}

func reuseWindow(profile string) time.Duration {
	switch profile {
	case L1Profile:
		return 12 * time.Hour
	case LightProfile, L2Profile, ClaudeAPIProfile, OverviewProfile:
		return 24 * time.Hour
	case L3Profile:
		return 7 * 24 * time.Hour
	default:
		return EvidenceMaxAge
	}
}

func createBatchRecord(ctx context.Context, tx *sql.Tx, key string, actor int64, request map[string]any) (string, bool, error) {
	raw, err := json.Marshal(request)
	if err != nil {
		return "", false, err
	}
	digest := sha256.Sum256(raw)
	requestHash := hex.EncodeToString(digest[:])
	id := uuid.NewString()
	_, err = tx.ExecContext(ctx, "INSERT INTO ip_batches(id,idempotency_key,request_hash,created_by,created_at) VALUES(?,?,?,?,?) ON CONFLICT(idempotency_key) DO NOTHING", id, key, requestHash, actor, ts(time.Now()))
	if err != nil {
		return "", false, err
	}
	var priorHash string
	if err := tx.QueryRowContext(ctx, "SELECT id,request_hash FROM ip_batches WHERE idempotency_key=?", key).Scan(&id, &priorHash); err != nil {
		return "", false, err
	}
	if priorHash != requestHash {
		return "", false, ErrConflict
	}
	var populated bool
	err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM ip_batch_runs WHERE batch_id=?)", id).Scan(&populated)
	return id, populated, err
}

func linkBatchRun(ctx context.Context, tx *sql.Tx, id, runID string) error {
	_, err := tx.ExecContext(ctx, "INSERT INTO ip_batch_runs(batch_id,run_id) VALUES(?,?) ON CONFLICT DO NOTHING", id, runID)
	return err
}

// saveSkipped keeps the skipped addresses, so a repeated request reports them too.
func saveSkipped(ctx context.Context, tx *sql.Tx, id string, skipped []SkippedAddress) error {
	if len(skipped) == 0 {
		return nil
	}
	raw, err := json.Marshal(skipped)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "UPDATE ip_batches SET skipped=? WHERE id=?", string(raw), id)
	return err
}

func (s *Service) createTx(ctx context.Context, tx *sql.Tx, req CreateRequest, actor int64) (Batch, error) {
	if !s.Available() {
		return Batch{}, ErrUnavailable
	}
	if len(req.Addresses) == 0 || len(req.Addresses) > MaxBatch || !identifierPattern.MatchString(req.IdempotencyKey) {
		return Batch{}, ErrInvalid
	}
	profile, tier, resolvedBL, modeErr := ResolveMode(req.Mode, req.BusinessLine)
	if modeErr != nil {
		return Batch{}, ErrInvalid
	}
	addresses := append([]string(nil), req.Addresses...)
	sort.Strings(addresses)
	for i, a := range addresses {
		if !PublicIP(a) || i > 0 && a == addresses[i-1] {
			return Batch{}, ErrInvalid
		}
	}
	request := map[string]any{"profile": profile, "addresses": addresses, "force": req.Force, "actor_id": actor}
	if tier != "" {
		request["tier"] = tier
	}
	if resolvedBL != "" {
		request["business_line"] = resolvedBL
	}
	id, populated, err := createBatchRecord(ctx, tx, req.IdempotencyKey, actor, request)
	if err != nil {
		return Batch{}, err
	}
	var skipped []SkippedAddress
	if !populated {
		now := time.Now()
		cutoff := ts(now.Add(-reuseWindow(profile)))
		recentCutoff := ts(now.Add(-10 * time.Minute))
		for _, a := range addresses {
			var exists bool
			if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM ip_candidates WHERE address=?)", a).Scan(&exists); err != nil {
				return Batch{}, err
			}
			if !exists {
				return Batch{}, ErrNotFound
			}
			c, err := s.loadCandidate(ctx, tx, a)
			if err != nil {
				return Batch{}, err
			}
			fp := s.fingerprint(c)
			if fp != c.Fingerprint {
				skipped = append(skipped, SkippedAddress{Address: a, Reason: SkipFingerprintMismatch})
				continue
			}
			runBL := resolvedBL
			if runBL == "" {
				runBL = c.BusinessLine
			}
			force := req.Force
			var runID, activeProfile, activeFP string
			e := tx.QueryRowContext(ctx, `SELECT id,profile,fingerprint FROM ip_runs WHERE address=? AND tier=? AND status IN('queued','running') LIMIT 1`, a, tier).Scan(&runID, &activeProfile, &activeFP)
			if e != nil && !errors.Is(e, sql.ErrNoRows) {
				return Batch{}, e
			}
			if e == nil {
				if activeProfile != profile || activeFP != fp {
					skipped = append(skipped, SkippedAddress{Address: a, Reason: SkipOtherRunActive, RunID: runID})
					continue
				}
			} else {
				// 重用：同 profile、同指紋與版本且已完成、未超過重用窗口。
				e = tx.QueryRowContext(ctx, `SELECT id FROM ip_runs WHERE address=? AND fingerprint=?
 AND profile=? AND revision=? AND ?=0 AND status='completed' AND finished_at>?
 ORDER BY created_at DESC, id DESC LIMIT 1`,
					a, fp, profile, c.Revision, boolInt(force), cutoff).Scan(&runID)
				if e != nil && !errors.Is(e, sql.ErrNoRows) {
					return Batch{}, e
				}
				if errors.Is(e, sql.ErrNoRows) {
					if !(force && isTierOrBusinessProfile(profile)) {
						var recent string
						e = tx.QueryRowContext(ctx, `SELECT id FROM ip_runs WHERE address=? AND fingerprint=? AND profile=? AND created_at>? ORDER BY created_at DESC LIMIT 1`, a, fp, profile, recentCutoff).Scan(&recent)
						if e == nil {
							skipped = append(skipped, SkippedAddress{Address: a, Reason: SkipRecentRun, RunID: recent})
							continue
						}
						if !errors.Is(e, sql.ErrNoRows) {
							return Batch{}, e
						}
					}
					runID = uuid.NewString()
					snapshot, _ := json.Marshal(c)
					if _, e = tx.ExecContext(ctx, `INSERT INTO ip_runs(id,batch_id,address,revision,fingerprint,profile,tier,business_line,candidate,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
						runID, id, a, c.Revision, fp, profile, tier, runBL, string(snapshot), ts(now)); e != nil {
						return Batch{}, e
					}
				}
			}
			if err = linkBatchRun(ctx, tx, id, runID); err != nil {
				return Batch{}, err
			}
		}
		if len(skipped) == len(addresses) {
			return Batch{}, &ConflictError{Skipped: skipped}
		}
		if err := saveSkipped(ctx, tx, id, skipped); err != nil {
			return Batch{}, err
		}
	}
	return Batch{ID: id}, nil
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

// ---- 查詢 ----

const runColumns = "id,batch_id,address,revision,fingerprint,profile,tier,business_line,status,verdict,created_at,started_at,finished_at,result,candidate,shared_exit_registered"

const joinedRunColumns = "r.id,r.batch_id,r.address,r.revision,r.fingerprint,r.profile,r.tier,r.business_line,r.status,r.verdict,r.created_at,r.started_at,r.finished_at,r.result,r.candidate,r.shared_exit_registered,c.address,c.revision,c.fingerprint,d.id,d.decision,d.actor_id,d.note,d.created_at"

type scanner interface{ Scan(...any) error }

func decodeScannedRun(r Run, createdAt string, startedAt, finishedAt, raw, snapshot sql.NullString) (Run, error) {
	r.CreatedAt = parseTS(createdAt)
	r.StartedAt = parseNullTS(startedAt)
	r.FinishedAt = parseNullTS(finishedAt)
	if snapshot.Valid && snapshot.String != "" {
		r.Candidate = &Candidate{}
		if err := json.Unmarshal([]byte(snapshot.String), r.Candidate); err != nil {
			return r, err
		}
	}
	if raw.Valid && raw.String != "" {
		r.Result = &Result{}
		if err := json.Unmarshal([]byte(raw.String), r.Result); err != nil {
			return r, err
		}
	}
	return assessedRun(r), nil
}

func scanRun(row scanner) (Run, error) {
	var r Run
	var raw, snapshot sql.NullString
	var createdAt string
	var startedAt, finishedAt sql.NullString
	err := row.Scan(&r.ID, &r.BatchID, &r.Address, &r.Revision, &r.fingerprint, &r.Profile, &r.Tier, &r.BusinessLine, &r.Status, &r.Verdict, &createdAt, &startedAt, &finishedAt, &raw, &snapshot, &r.SharedExitRegistered)
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	if err != nil {
		return r, err
	}
	return decodeScannedRun(r, createdAt, startedAt, finishedAt, raw, snapshot)
}

func scanJoinedRun(row scanner) (Run, error) {
	var r Run
	var raw, snapshot sql.NullString
	var createdAt string
	var startedAt, finishedAt sql.NullString
	var cAddr, cFP sql.NullString
	var cRev sql.NullInt64
	var dID, dDecision, dActor, dNote, dCreated sql.NullString
	err := row.Scan(
		&r.ID, &r.BatchID, &r.Address, &r.Revision, &r.fingerprint, &r.Profile, &r.Tier, &r.BusinessLine, &r.Status, &r.Verdict,
		&createdAt, &startedAt, &finishedAt, &raw, &snapshot, &r.SharedExitRegistered,
		&cAddr, &cRev, &cFP,
		&dID, &dDecision, &dActor, &dNote, &dCreated,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	if err != nil {
		return r, err
	}
	r, err = decodeScannedRun(r, createdAt, startedAt, finishedAt, raw, snapshot)
	if err != nil {
		return r, err
	}
	if cAddr.Valid && cAddr.String != "" {
		if r.Profile == PublicProfile || r.Profile == L3Profile {
			r.Current = r.Address == cAddr.String
		} else {
			r.Current = cRev.Valid && cRev.Int64 == r.Revision && cFP.Valid && cFP.String == r.fingerprint
		}
	}
	if dID.Valid && dID.String != "" {
		actorID, _ := strconv.ParseInt(dActor.String, 10, 64)
		r.Decision = &Decision{
			ID:        dID.String,
			Decision:  dDecision.String,
			ActorID:   actorID,
			Note:      dNote.String,
			CreatedAt: parseTS(dCreated.String),
		}
	}
	return r, nil
}

// assessedRun 以已儲存的觀測重新計算當下的 assessment 與 verdict（不改動持久化資料）。
func assessedRun(run Run) Run {
	if run.Result == nil {
		return run
	}
	result := *run.Result
	if result.Attributes != nil {
		result.Attributes = result.Attributes.Clone()
	} else if len(result.Checks) > 0 {
		result.Attributes = DeriveAttributesFromChecks(result.Checks)
	}
	country := ""
	if run.Candidate != nil {
		country = run.Candidate.CountryCode
	}
	if result.Tier == "" && run.Tier != "" {
		result.Tier = run.Tier
	}
	if result.BusinessLine == "" && run.BusinessLine != "" {
		result.BusinessLine = run.BusinessLine
	}
	switch {
	case run.Profile == Profile && run.Status == "completed" && run.FinishedAt != nil:
		assessment := AssessCompleted(result.Checks, run.Address, *run.FinishedAt)
		result.Assessment = &assessment
		run.Verdict = EvaluateCompleted(result, run.Address, country, *run.FinishedAt)
	case isTierOrBusinessProfile(run.Profile) || run.Tier != "":
		// A retired tier profile keeps the verdict it was stored with.
		if run.Status == "completed" && isTierOrBusinessProfile(run.Profile) {
			switch run.Profile {
			case L3Profile:
				run.Verdict, result.ConflictSources = evaluateL3WithConflicts(result, run.Address, country)
			case OverviewProfile:
				run.Verdict, result.ConflictSources = evaluateOverview(result, run.Address, country)
			default:
				run.Verdict = EvaluateProfile(result, run.Address, country, run.Profile)
			}
		}
	default:
		assessment := AssessRecorded(result.Checks, run.Address, run.FinishedAt, time.Now().UTC())
		result.Assessment = &assessment
		if run.Profile == PublicProfile && run.Status == "completed" && run.FinishedAt != nil {
			// Judged when it finished; ValidUntil says how long that holds.
			run.Verdict = evaluatePublic(result, run.Address, country, *run.FinishedAt)
		}
	}
	if run.Status == "completed" {
		if run.Verdict == "pass" || run.Verdict == "review" || run.Verdict == "fail" {
			result.PlatformVerdict = run.Verdict
		}
		if run.FinishedAt != nil && !run.FinishedAt.IsZero() {
			vu := run.FinishedAt.Add(reuseWindow(run.Profile))
			result.ValidUntil = &vu
		}
	}
	run.Result = &result
	return run
}

func (s *Service) currentRun(r Run, c Candidate) bool {
	if r.Profile == PublicProfile || r.Profile == L3Profile {
		return r.Address == c.Address
	}
	return c.Revision == r.Revision && s.fingerprint(c) == r.fingerprint
}

func (s *Service) Run(ctx context.Context, id string) (Run, error) {
	r, err := scanRun(s.db.QueryRowContext(ctx, "SELECT "+runColumns+" FROM ip_runs WHERE id=?", id))
	if err != nil {
		return r, err
	}
	c, e := s.loadCandidate(ctx, s.db, r.Address)
	if e == nil {
		r.Current = s.currentRun(r, c)
	}
	var d Decision
	var dCreated string
	err = s.db.QueryRowContext(ctx, "SELECT id,decision,actor_id,note,created_at FROM ip_decisions WHERE run_id=?", id).Scan(&d.ID, &d.Decision, &d.ActorID, &d.Note, &dCreated)
	if err == nil {
		d.CreatedAt = parseTS(dCreated)
		r.Decision = &d
	} else if !errors.Is(err, sql.ErrNoRows) {
		return r, err
	}
	rows, err := s.db.QueryContext(ctx, "SELECT name FROM ip_artifacts WHERE run_id=? ORDER BY name", id)
	if err != nil {
		return r, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return r, err
		}
		r.Artifacts = append(r.Artifacts, name)
	}
	return r, rows.Err()
}

func (s *Service) Batch(ctx context.Context, id string) (Batch, error) {
	runs, err := s.queryJoinedRuns(ctx, `SELECT `+joinedRunColumns+`
 FROM ip_batch_runs br
 JOIN ip_runs r ON r.id=br.run_id
 LEFT JOIN ip_candidates c ON c.address=r.address
 LEFT JOIN ip_decisions d ON d.run_id=r.id
 WHERE br.batch_id=?
 ORDER BY br.run_id`, id)
	if err != nil {
		return Batch{}, err
	}
	batch := Batch{ID: id, Runs: runs}
	var skipped string
	err = s.db.QueryRowContext(ctx, "SELECT skipped FROM ip_batches WHERE id=?", id).Scan(&skipped)
	if errors.Is(err, sql.ErrNoRows) {
		return Batch{}, ErrNotFound
	}
	if err != nil {
		return Batch{}, err
	}
	if skipped != "" {
		if err := json.Unmarshal([]byte(skipped), &batch.Skipped); err != nil {
			return Batch{}, err
		}
	}
	return batch, nil
}

func (s *Service) History(ctx context.Context, address string) ([]Run, error) {
	return s.listRuns(ctx, `WHERE r.address=? ORDER BY r.created_at DESC,r.id DESC LIMIT 20`, address)
}

func (s *Service) queryJoinedRuns(ctx context.Context, query string, args ...any) ([]Run, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []Run{}
	for rows.Next() {
		r, scanErr := scanJoinedRun(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Service) listRuns(ctx context.Context, clause string, args ...any) ([]Run, error) {
	query := `SELECT ` + joinedRunColumns + `
 FROM ip_runs r
 LEFT JOIN ip_candidates c ON c.address=r.address
 LEFT JOIN ip_decisions d ON d.run_id=r.id ` + clause
	return s.queryJoinedRuns(ctx, query, args...)
}

func (s *Service) Recent(ctx context.Context, allowed []string) ([]Run, error) {
	// 獨立版沒有呼叫者範圍：直接回傳最近 50 筆。
	return s.listRuns(ctx, `ORDER BY r.created_at DESC,r.id DESC LIMIT 50`)
}

const (
	DefaultRunPageSize = 50
	MaxRunPageSize     = 200
)

// RunPage is one page of run summaries, newest first.
type RunPage struct {
	Runs   []Run          `json:"runs"`
	Total  int            `json:"total"`
	Counts map[string]int `json:"counts"` // all runs by status
}

func (s *Service) RunSummaries(ctx context.Context, limit, offset int) (RunPage, error) {
	if limit < 1 || offset < 0 {
		return RunPage{}, ErrInvalid
	}
	page := RunPage{Counts: map[string]int{"queued": 0, "running": 0, "completed": 0, "cancelled": 0}}
	rows, err := s.db.QueryContext(ctx, "SELECT status,COUNT(*) FROM ip_runs GROUP BY status")
	if err != nil {
		return RunPage{}, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var status string
		var n int
		if err := rows.Scan(&status, &n); err != nil {
			return RunPage{}, err
		}
		page.Counts[status] = n
		page.Total += n
	}
	if err := rows.Err(); err != nil {
		return RunPage{}, err
	}
	page.Runs, err = s.listRuns(ctx, `ORDER BY r.created_at DESC,r.id DESC LIMIT ? OFFSET ?`, min(limit, MaxRunPageSize), offset)
	for i := range page.Runs {
		page.Runs[i] = summarizeRun(page.Runs[i])
	}
	return page, err
}

// summarizeRun keeps only what a list row shows. Checks and sources are most of
// a result, and a list is polled.
func summarizeRun(run Run) Run {
	run.Candidate = nil
	if run.Result == nil {
		return run
	}
	full := run.Result
	summary := &Result{Tier: full.Tier, BusinessLine: full.BusinessLine, PlatformVerdict: full.PlatformVerdict, ValidUntil: full.ValidUntil, Checks: []Check{}}
	if n := full.Network; n != nil {
		summary.Network = &NetworkMetrics{RTTMS: n.RTTMS, PacketLossPct: n.PacketLossPct}
	}
	if a := full.Assessment; a != nil {
		summary.Assessment = &Assessment{Version: a.Version, Score: a.Score, Coverage: a.Coverage, State: a.State}
	}
	if a := full.Attributes; a != nil {
		summary.Attributes = &IPAttributes{
			NativeIP: a.NativeIP, DualISP: a.DualISP, PeeringDBType: a.PeeringDBType, SpamhausPBL: a.SpamhausPBL,
			ShellISPSuspected: a.ShellISPSuspected, TunnelChainRisk: a.TunnelChainRisk, EdgeMismatch: a.EdgeMismatch,
		}
	}
	run.Result = summary
	return run
}

// ---- Worker 租約 ----

func sha256Hex(v string) string { h := sha256.Sum256([]byte(v)); return hex.EncodeToString(h[:]) }

// Claim leases the oldest eligible run. Runs that can no longer execute are
// closed and skipped, so one bad row never blocks the queue behind it.
func (s *Service) Claim(ctx context.Context) (*Work, error) {
	for {
		work, closed, err := s.claimNext(ctx)
		if err != nil || !closed {
			return work, err
		}
	}
}

// claimNext handles one queue head; closed reports that it was ended, not leased.
func (s *Service) claimNext(ctx context.Context) (work *Work, closed bool, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback() }()
	now := time.Now().UTC()
	nowStr := ts(now)

	var runningBrowser, runningL1, runningTier int
	rows, err := tx.QueryContext(ctx, "SELECT profile, COUNT(*) FROM ip_runs WHERE status='running' AND lease_until>? GROUP BY profile", nowStr)
	if err != nil {
		return nil, false, err
	}
	for rows.Next() {
		var prof string
		var cnt int
		if scanErr := rows.Scan(&prof, &cnt); scanErr != nil {
			_ = rows.Close()
			return nil, false, scanErr
		}
		switch {
		case prof == Profile:
			runningBrowser += cnt
		case prof == L1Profile:
			runningL1 += cnt
		default:
			runningTier += cnt
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, false, err
	}
	_ = rows.Close()

	runningTotal := runningBrowser + runningL1 + runningTier
	if maxGlobal := s.maxConcurrentRuns(); maxGlobal > 0 && runningTotal >= maxGlobal {
		return nil, false, tx.Commit()
	}

	allowBrowser := runningBrowser < s.browserConcurrency()
	allowL1 := runningL1 < s.l1Concurrency()
	allowTier := runningTier < s.tierConcurrency()
	if !allowBrowser && !allowL1 && !allowTier {
		return nil, false, tx.Commit()
	}

	var classPreds []string
	if allowBrowser {
		classPreds = append(classPreds, "profile='"+Profile+"'")
	}
	if allowL1 {
		classPreds = append(classPreds, "profile='"+L1Profile+"'")
	}
	if allowTier {
		classPreds = append(classPreds, "profile NOT IN ('"+Profile+"','"+L1Profile+"')")
	}
	claimSQL := "SELECT " + runColumns + " FROM ip_runs WHERE status IN ('queued','running') AND (status='queued' OR lease_until<?) AND (" + strings.Join(classPreds, " OR ") + ") ORDER BY created_at,id LIMIT 1"
	r, err := scanRun(tx.QueryRowContext(ctx, claimSQL, nowStr))
	if errors.Is(err, ErrNotFound) {
		return nil, false, tx.Commit()
	}
	if err != nil {
		return nil, false, err
	}
	var attempts int
	if err = tx.QueryRowContext(ctx, "SELECT attempts FROM ip_runs WHERE id=?", r.ID).Scan(&attempts); err != nil {
		return nil, false, err
	}
	if attempts >= 2 {
		return nil, true, closeRun(ctx, tx, r.ID, "worker_lease_expired", now)
	}
	if !supportedProfile(r.Profile) {
		return nil, true, closeRun(ctx, tx, r.ID, "profile_unsupported", now)
	}
	c, err := s.loadCandidate(ctx, tx, r.Address)
	switch {
	case errors.Is(err, ErrUnavailable):
		log.Printf("run %s cancelled: candidate endpoint cannot be decrypted with the configured key", r.ID)
		return nil, true, closeRun(ctx, tx, r.ID, "candidate_decrypt_failed", now)
	case errors.Is(err, ErrNotFound), errors.Is(err, ErrInvalid):
		return nil, true, closeRun(ctx, tx, r.ID, "candidate_unusable", now)
	case err != nil:
		return nil, false, err
	case !s.currentRun(r, c):
		return nil, true, closeRun(ctx, tx, r.ID, "candidate_changed", now)
	}
	secret := make([]byte, 32)
	if _, err = rand.Read(secret); err != nil {
		return nil, false, err
	}
	lease := hex.EncodeToString(secret)
	_, err = tx.ExecContext(ctx, `UPDATE ip_runs SET status='running',started_at=?,attempts=attempts+1,lease_hash=?,lease_until=? WHERE id=?`,
		ts(now), sha256Hex(lease), ts(now.Add(LeaseDuration)), r.ID)
	if err != nil {
		return nil, false, err
	}
	if err = tx.Commit(); err != nil {
		return nil, false, err
	}
	work = &Work{
		RunID:        r.ID,
		Lease:        lease,
		Address:      c.Address,
		CountryCode:  c.CountryCode,
		Endpoint:     c.Endpoint,
		Profile:      r.Profile,
		Tier:         r.Tier,
		BusinessLine: r.BusinessLine,
		BridgedRelay: c.BridgedRelay,
		ExternalID:   c.ExternalID,
	}
	if r.Profile == PublicProfile || r.Profile == L3Profile {
		work.Endpoint = Endpoint{}
	}
	return work, false, nil
}

// closeRun cancels a run that cannot be leased and records why, then commits.
// It is never "completed": a completed run is reused as a valid result.
func closeRun(ctx context.Context, tx *sql.Tx, id, reason string, now time.Time) error {
	raw, err := json.Marshal(Result{Checks: []Check{facts("exit_before", "review", reason)}})
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE ip_runs SET status='cancelled',verdict='review',result=?,finished_at=?,lease_hash=NULL,lease_until=NULL WHERE id=?", string(raw), ts(now), id); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Service) Heartbeat(ctx context.Context, id, lease string) error {
	r, err := s.db.ExecContext(ctx, `UPDATE ip_runs SET lease_until=? WHERE id=? AND status='running' AND lease_hash=? AND lease_until>?`,
		ts(time.Now().UTC().Add(LeaseDuration)), id, sha256Hex(lease), ts(time.Now().UTC()))
	if err != nil {
		return err
	}
	n, _ := r.RowsAffected()
	if n != 1 {
		return ErrConflict
	}
	return nil
}

func (s *Service) Cancel(ctx context.Context, id string) error {
	r, err := s.db.ExecContext(ctx, `UPDATE ip_runs SET status='cancelled',finished_at=?,lease_hash=NULL,lease_until=NULL WHERE id=? AND status IN('queued','running')`, ts(time.Now()), id)
	if err != nil {
		return err
	}
	n, _ := r.RowsAffected()
	if n == 0 {
		return ErrConflict
	}
	return nil
}

func (s *Service) Complete(ctx context.Context, id, lease string, result Result, artifacts []Artifact) error {
	if len(artifacts) > MaxBrowserArtifacts {
		return ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	r, err := scanRun(tx.QueryRowContext(ctx, "SELECT "+runColumns+" FROM ip_runs WHERE id=?", id))
	if err != nil {
		return err
	}
	var valid bool
	if err = tx.QueryRowContext(ctx, "SELECT status='running' AND lease_hash=? AND lease_until>? FROM ip_runs WHERE id=?", sha256Hex(lease), ts(time.Now().UTC()), id).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return ErrConflict
	}
	c, err := s.loadCandidate(ctx, tx, r.Address)
	if (err == nil && !s.currentRun(r, c)) || errors.Is(err, ErrNotFound) || errors.Is(err, ErrInvalid) {
		if _, err := tx.ExecContext(ctx, "UPDATE ip_runs SET status='cancelled',finished_at=?,lease_hash=NULL,lease_until=NULL WHERE id=?", ts(time.Now()), r.ID); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		return ErrConflict
	}
	if err != nil {
		return err
	}
	if result.Connectivity != nil || result.Reachability != nil {
		return ErrInvalid
	}
	if err := ValidateResult(result, time.Now()); err != nil {
		return err
	}
	if r.Profile == PublicProfile && (validatePublicResult(result) != nil || len(artifacts) > 0) {
		return ErrInvalid
	}
	if (r.Profile == L3Profile || r.Profile == OverviewProfile) && len(artifacts) > 0 {
		return ErrInvalid
	}
	collectorExitIP := strings.TrimSpace(os.Getenv("IP_ACCEPTANCE_REPUTATION_EXIT_IP"))
	for i := range result.Checks {
		for _, cred := range []string{c.Endpoint.Username, c.Endpoint.Password} {
			if len(cred) >= 4 {
				result.Checks[i].Evidence = strings.ReplaceAll(result.Checks[i].Evidence, cred, "[redacted]")
			}
		}
		for _, secret := range []string{s.WorkerToken, lease, collectorExitIP} {
			if secret != "" {
				result.Checks[i].Evidence = strings.ReplaceAll(result.Checks[i].Evidence, secret, "[redacted]")
			}
		}
		if result.Checks[i].Evidence != "" {
			result.Checks[i].Evidence = truncateAttr(result.Checks[i].Evidence, 4096)
		}
		if collectorExitIP != "" && result.Checks[i].Environment != nil {
			for j, ip := range result.Checks[i].Environment.WebRTCIPs {
				if ip == collectorExitIP {
					result.Checks[i].Environment.WebRTCIPs[j] = "collector_host_redacted"
				}
			}
		}
	}
	artifactNames := map[string]bool{}
	for _, a := range artifacts {
		if artifactNames[a.Name] {
			return ErrInvalid
		}
		artifactNames[a.Name] = true
	}
	for i := range result.Checks {
		ch := &result.Checks[i]
		if isRequiredPassArtifact(ch.Name) && ch.State == "pass" && !artifactNames[ch.Name] {
			ch.State = "review"
			ch.Reason = "browser_evidence_missing"
		}
	}
	for _, a := range artifacts {
		data, hash, e := a.Decode()
		if e != nil {
			return e
		}
		if _, err = tx.ExecContext(ctx, `INSERT OR REPLACE INTO ip_artifacts(run_id,name,sha256,content) VALUES(?,?,?,?)`, id, a.Name, hash, data); err != nil {
			return err
		}
	}
	now := time.Now().UTC()
	if r.Profile == Profile {
		assessment := Assess(result.Checks, c.Address, now)
		result.Assessment = &assessment
	}
	var verdict string
	switch r.Profile {
	case L3Profile:
		verdict, result.ConflictSources = evaluateL3WithConflicts(result, c.Address, c.CountryCode)
	case OverviewProfile:
		verdict, result.ConflictSources = evaluateOverview(result, c.Address, c.CountryCode)
	default:
		verdict = EvaluateProfile(result, c.Address, c.CountryCode, r.Profile)
	}
	if result.Tier == "" && r.Tier != "" {
		result.Tier = r.Tier
	}
	if result.BusinessLine == "" && r.BusinessLine != "" {
		result.BusinessLine = r.BusinessLine
	}
	result.PlatformVerdict = verdict
	vu := now.Add(reuseWindow(r.Profile))
	result.ValidUntil = &vu
	raw, _ := json.Marshal(result)
	_, err = tx.ExecContext(ctx, `UPDATE ip_runs SET status='completed',verdict=?,result=?,finished_at=?,lease_hash=NULL,lease_until=NULL WHERE id=?`,
		verdict, string(raw), ts(now), id)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Service) Decide(ctx context.Context, id string, req DecisionRequest, actor int64) (Decision, error) {
	if (req.Decision != "accepted" && req.Decision != "rejected") || len(req.Note) > 2000 || actor <= 0 || strings.TrimSpace(req.Note) == "" {
		return Decision{}, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Decision{}, err
	}
	defer func() { _ = tx.Rollback() }()
	r, err := scanRun(tx.QueryRowContext(ctx, "SELECT "+runColumns+" FROM ip_runs WHERE id=?", id))
	if err != nil {
		return Decision{}, err
	}
	c, err := s.loadCandidate(ctx, tx, r.Address)
	if err != nil {
		return Decision{}, err
	}
	if r.Profile != Profile || r.Status != "completed" || !s.currentRun(r, c) {
		return Decision{}, ErrConflict
	}
	var prior Decision
	var priorCreated string
	e := tx.QueryRowContext(ctx, "SELECT id,decision,actor_id,note,created_at FROM ip_decisions WHERE run_id=?", id).Scan(&prior.ID, &prior.Decision, &prior.ActorID, &prior.Note, &priorCreated)
	if e == nil {
		prior.CreatedAt = parseTS(priorCreated)
		if prior.Decision != req.Decision || prior.Note != req.Note {
			return prior, ErrConflict
		}
		return prior, nil
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return Decision{}, e
	}
	if req.Decision == "accepted" && (r.Verdict != "pass" || r.FinishedAt == nil || time.Since(*r.FinishedAt) > reuseWindow(r.Profile)) {
		return Decision{}, ErrConflict
	}
	d := Decision{ID: uuid.NewString(), Decision: req.Decision, ActorID: actor, Note: req.Note, CreatedAt: time.Now().UTC()}
	_, err = tx.ExecContext(ctx, "INSERT INTO ip_decisions(id,run_id,address,decision,actor_id,note,created_at) VALUES(?,?,?,?,?,?,?)",
		d.ID, id, r.Address, d.Decision, actor, d.Note, ts(d.CreatedAt))
	if err != nil {
		return d, err
	}
	return d, tx.Commit()
}

func (s *Service) Artifact(ctx context.Context, id, name string) ([]byte, string, error) {
	if !isAllowedArtifactName(name) {
		return nil, "", ErrInvalid
	}
	var b []byte
	var hash string
	err := s.db.QueryRowContext(ctx, "SELECT content,sha256 FROM ip_artifacts WHERE run_id=? AND name=?", id, name).Scan(&b, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", ErrNotFound
	}
	return b, hash, err
}

func (s *Service) Info() map[string]any {
	maxConc := s.maxConcurrentRuns()
	if maxConc == 0 {
		maxConc = s.browserConcurrency()
	}
	return map[string]any{
		"available":               s.Available(),
		"profile":                 Profile,
		"max_batch":               MaxBatch,
		"max_import_batch":        MaxImportBatch,
		"max_sync_batch":          MaxSyncBatch,
		"default_candidate_limit": DefaultCandidateLimit,
		"browser_concurrency":     s.browserConcurrency(),
		"l1_concurrency":          s.l1Concurrency(),
		"tier_concurrency":        s.tierConcurrency(),
		"max_concurrent_runs":     maxConc,
		"max_browser_artifacts":   MaxBrowserArtifacts,
		"light_profile":           LightProfile,
		"public_profile":          PublicProfile,
		"l1_profile":              L1Profile,
		"l2_profile":              L2Profile,
		"l3_profile":              L3Profile,
		"claude_api_profile":      ClaudeAPIProfile,
		"overview_profile":        OverviewProfile,
		"tiers":                   []string{"L1", "L2", "L3"},
		"business_lines":          []string{"general", "claude-api"},
		"profiles": map[string]string{
			"full":       Profile,
			"light":      LightProfile,
			"public":     PublicProfile,
			"l1":         L1Profile,
			"l2":         L2Profile,
			"l3":         L3Profile,
			"claude_api": ClaudeAPIProfile,
			"overview":   OverviewProfile,
		},
		"public_checks":          publicChecks(),
		"cooldown_seconds":       600,
		"reuse_seconds":          int(reuseWindow(Profile).Seconds()),
		"light_reuse_seconds":    int(reuseWindow(LightProfile).Seconds()),
		"l1_reuse_seconds":       int(reuseWindow(L1Profile).Seconds()),
		"l2_reuse_seconds":       int(reuseWindow(L2Profile).Seconds()),
		"l3_reuse_seconds":       int(reuseWindow(L3Profile).Seconds()),
		"overview_reuse_seconds": int(reuseWindow(OverviewProfile).Seconds()),
		"required_checks":        requiredChecks(),
		"source_references":      SourceReferences(),
	}
}

func (s *Service) fingerprint(c Candidate) string {
	h := hmac.New(sha256.New, []byte(s.FingerprintKey))
	_, _ = h.Write([]byte(Fingerprint(c)))
	return hex.EncodeToString(h.Sum(nil))
}

// ImportAndCreate 在單一交易中匯入候選並建立批次。
func (s *Service) ImportAndCreate(ctx context.Context, items []ImportItem, key string, actor int64, modes ...string) (Batch, error) {
	if !s.Available() {
		return Batch{}, ErrUnavailable
	}
	if !identifierPattern.MatchString(key) || actor <= 0 || len(items) == 0 || len(items) > MaxBatch {
		return Batch{}, ErrInvalid
	}
	mode := "full"
	if len(modes) > 1 {
		return Batch{}, ErrInvalid
	}
	if len(modes) == 1 && modes[0] != "" {
		mode = strings.ToLower(strings.TrimSpace(modes[0]))
	}
	if _, _, _, modeErr := ResolveMode(mode, ""); modeErr != nil {
		return Batch{}, ErrInvalid
	}
	canonical := append([]ImportItem(nil), items...)
	sort.Slice(canonical, func(i, j int) bool { return canonical[i].Address < canonical[j].Address })
	raw, _ := json.Marshal(struct {
		Items []ImportItem
		Actor int64
		Mode  string
	}{canonical, actor, mode})
	h := hmac.New(sha256.New, []byte(s.FingerprintKey))
	_, _ = h.Write(raw)
	importHash := hex.EncodeToString(h.Sum(nil))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Batch{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var existing string
	var previous sql.NullString
	err = tx.QueryRowContext(ctx, "SELECT id,import_hash FROM ip_batches WHERE idempotency_key=?", key).Scan(&existing, &previous)
	if err == nil {
		if !previous.Valid || previous.String != importHash {
			return Batch{}, ErrConflict
		}
		if err = tx.Commit(); err != nil {
			return Batch{}, err
		}
		return s.Batch(ctx, existing)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Batch{}, err
	}
	addresses, err := s.importTx(ctx, tx, canonical)
	if err != nil {
		return Batch{}, err
	}
	batch, err := s.createTx(ctx, tx, CreateRequest{Addresses: addresses, IdempotencyKey: key, Mode: mode}, actor)
	if err != nil {
		return Batch{}, err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE ip_batches SET import_hash=? WHERE id=?", importHash, batch.ID); err != nil {
		return Batch{}, err
	}
	if err = tx.Commit(); err != nil {
		return Batch{}, err
	}
	return s.Batch(ctx, batch.ID)
}

// evaluatePublic / validatePublicResult 保留供型別與歷史 profile 使用。
func validatePublicResult(result Result) error {
	for _, check := range result.Checks {
		if !publicCheck(check.Name) || check.ExitIP != "" || check.Environment != nil || check.Runtime != nil || check.Checkout != nil {
			return ErrInvalid
		}
	}
	return nil
}

func evaluatePublic(result Result, address, expectedCountry string, now time.Time) string {
	if validatePublicResult(result) != nil {
		return "review"
	}
	verdict := "pass"
	seen := map[string]bool{}
	countries := map[string]bool{}
	for _, check := range result.Checks {
		if seen[check.Name] {
			return "review"
		}
		seen[check.Name] = true
		if check.Report != nil && check.Report.TargetIP != address {
			return "fail"
		}
		if check.State == "fail" || adverseClassification(check) || check.Report != nil && check.Report.flagged() {
			verdict = "fail"
		}
		if isExtendedCheck(check.Name) {
			continue
		}
		if !currentSource(&check.CheckedAt, now) || check.State != "pass" || check.Report != nil && check.Report.needsReview() {
			if verdict != "fail" {
				verdict = "review"
			}
		}
		if check.CountryCode != "" {
			countries[check.CountryCode] = true
			if expectedCountry != "" && check.CountryCode != expectedCountry {
				verdict = "fail"
			}
		}
	}
	if len(countries) > 1 {
		verdict = "fail"
	}
	for _, name := range publicChecks() {
		if !seen[name] && verdict != "fail" {
			verdict = "review"
		}
	}
	return verdict
}
