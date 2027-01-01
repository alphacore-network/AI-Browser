package ipacceptance

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

// SampleSubnets groups candidates by IPv4 /24 subnet and picks up to perSubnet
// distinct rotating addresses per /24 for the given round.
func SampleSubnets(candidates []Candidate, perSubnet int, round int) (subnets []string, picked []string) {
	if perSubnet <= 0 {
		perSubnet = 4
	}
	if round < 0 {
		round = 0
	}
	type octAddr struct {
		addr  string
		octet uint8
	}
	grouped := map[string][]octAddr{}
	seen := map[string]bool{}
	for _, c := range candidates {
		ipStr := strings.TrimSpace(c.Address)
		if seen[ipStr] {
			continue
		}
		addr, err := netip.ParseAddr(ipStr)
		if err != nil || !addr.Is4() {
			continue
		}
		seen[ipStr] = true
		b := addr.As4()
		subnet := fmt.Sprintf("%d.%d.%d.0/24", b[0], b[1], b[2])
		grouped[subnet] = append(grouped[subnet], octAddr{addr: ipStr, octet: b[3]})
	}

	subnets = make([]string, 0, len(grouped))
	for sub := range grouped {
		subnets = append(subnets, sub)
	}
	sort.Strings(subnets)

	for _, sub := range subnets {
		list := grouped[sub]
		sort.Slice(list, func(i, j int) bool {
			if list[i].octet != list[j].octet {
				return list[i].octet < list[j].octet
			}
			return list[i].addr < list[j].addr
		})
		n := len(list)
		if n <= perSubnet {
			for _, item := range list {
				picked = append(picked, item.addr)
			}
			continue
		}
		for k := 0; k < perSubnet; k++ {
			idx := ((k*n)/perSubnet + round) % n
			picked = append(picked, list[idx].addr)
		}
	}
	return subnets, picked
}

type ScheduleTriggerRequest struct {
	Tier         string   `json:"tier"`
	Subnet       string   `json:"subnet,omitempty"`
	Supplier     string   `json:"supplier,omitempty"`
	Batch        string   `json:"batch,omitempty"`
	BusinessLine string   `json:"business_line,omitempty"`
	Addresses    []string `json:"addresses,omitempty"`
	SampleSize   int      `json:"sample_size,omitempty"`
	Round        *int     `json:"round,omitempty"`
	Force        bool     `json:"force,omitempty"`
}

type ScheduleTriggerResponse struct {
	BatchID      string   `json:"batch_id"`
	Tier         string   `json:"tier"`
	Profile      string   `json:"profile"`
	BusinessLine string   `json:"business_line,omitempty"`
	Subnets      int      `json:"subnets"`
	Candidates   int      `json:"candidates"`
	Selected     int      `json:"selected"`
	Queued       int      `json:"queued"`
	Reused       int      `json:"reused"`
	Round        int      `json:"round"`
	RunIDs       []string `json:"run_ids"`

	Skipped []SkippedAddress `json:"skipped,omitempty"`
}

func resolveScheduleTier(rawTier, businessLine string) (profile, tier, resolvedBL string, err error) {
	t := strings.ToLower(strings.TrimSpace(rawTier))
	switch t {
	case "l1", "l2", "l3", "claude_api", "claude-api":
		return ResolveMode(t, businessLine)
	default:
		// Heavy 14-check full browser profile is intentionally excluded from bulk scheduler triggers.
		return "", "", "", ErrInvalid
	}
}

// enqueueAddressesTx inserts an ip_batches record and queues or reuses runs for
// an arbitrary number of sorted public IPv4 addresses within an existing SQLite tx.
// Completed runs newer than maxAge are reused unless force is set.
func (s *Service) enqueueAddressesTx(
	ctx context.Context,
	tx *sql.Tx,
	idempotencyKey string,
	actor int64,
	profile, tier, businessLine string,
	addresses []string,
	force bool,
	maxAge time.Duration,
	now time.Time,
) (batchID string, queuedCount int, runIDs []string, skipped []SkippedAddress, err error) {
	reqMap := map[string]any{
		"profile":       profile,
		"tier":          tier,
		"business_line": businessLine,
		"addresses":     addresses,
		"force":         force,
		"actor_id":      actor,
	}
	batchID, populated, err := createBatchRecord(ctx, tx, idempotencyKey, actor, reqMap)
	if err != nil {
		return "", 0, nil, nil, err
	}
	if populated {
		rows, err := tx.QueryContext(ctx, "SELECT run_id FROM ip_batch_runs WHERE batch_id=? ORDER BY run_id", batchID)
		if err != nil {
			return "", 0, nil, nil, err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var rid string
			if err := rows.Scan(&rid); err != nil {
				return "", 0, nil, nil, err
			}
			runIDs = append(runIDs, rid)
		}
		return batchID, 0, runIDs, nil, rows.Err()
	}

	cutoff := ts(now.Add(-maxAge))
	for _, addr := range addresses {
		var c Candidate
		var replacement sql.NullString
		qErr := tx.QueryRowContext(ctx, `SELECT address,label,supplier,country_code,batch,replacement_for,external_id,business_line,revision,fingerprint,share_when_passed,bridged_relay
 FROM ip_candidates WHERE address=?`, addr).Scan(
			&c.Address, &c.Label, &c.Supplier, &c.CountryCode, &c.Batch, &replacement,
			&c.ExternalID, &c.BusinessLine, &c.Revision, &c.Fingerprint, &c.ShareWhenPassed, &c.BridgedRelay,
		)
		if errors.Is(qErr, sql.ErrNoRows) {
			return "", 0, nil, nil, ErrNotFound
		}
		if qErr != nil {
			return "", 0, nil, nil, qErr
		}
		c.ReplacementFor = replacement.String
		runBL := businessLine
		if runBL == "" {
			runBL = c.BusinessLine
		}

		var runID, activeProfile, activeFP string
		e := tx.QueryRowContext(ctx, `SELECT id,profile,fingerprint FROM ip_runs WHERE address=? AND tier=? AND status IN('queued','running') LIMIT 1`, addr, tier).Scan(&runID, &activeProfile, &activeFP)
		if e != nil && !errors.Is(e, sql.ErrNoRows) {
			return "", 0, nil, nil, e
		}
		if e == nil {
			if activeFP != c.Fingerprint || activeProfile != profile {
				skipped = append(skipped, SkippedAddress{Address: addr, Reason: SkipOtherRunActive, RunID: runID})
				continue
			}
		} else {
			if !force {
				e = tx.QueryRowContext(ctx, `SELECT id FROM ip_runs WHERE address=? AND fingerprint=?
 AND profile=? AND revision=? AND status='completed' AND finished_at>?
 ORDER BY created_at DESC, id DESC LIMIT 1`,
					addr, c.Fingerprint, profile, c.Revision, cutoff).Scan(&runID)
				if e != nil && !errors.Is(e, sql.ErrNoRows) {
					return "", 0, nil, nil, e
				}
			} else {
				e = sql.ErrNoRows
			}
			if errors.Is(e, sql.ErrNoRows) {
				runID = uuid.NewString()
				snapshot, _ := json.Marshal(c)
				if _, e = tx.ExecContext(ctx, `INSERT INTO ip_runs(id,batch_id,address,revision,fingerprint,profile,tier,business_line,candidate,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
					runID, batchID, addr, c.Revision, c.Fingerprint, profile, tier, runBL, string(snapshot), ts(now)); e != nil {
					return "", 0, nil, nil, e
				}
				queuedCount++
			}
		}
		if err := linkBatchRun(ctx, tx, batchID, runID); err != nil {
			return "", 0, nil, nil, err
		}
		runIDs = append(runIDs, runID)
	}
	return batchID, queuedCount, runIDs, skipped, saveSkipped(ctx, tx, batchID, skipped)
}

// nextRound returns the current /24 sampling round of a tier and advances it.
func nextRound(ctx context.Context, tx *sql.Tx, tier string) (int, error) {
	var next int
	err := tx.QueryRowContext(ctx, `INSERT INTO ip_schedules(tier,round) VALUES(?,1)
 ON CONFLICT(tier) DO UPDATE SET round=round+1 RETURNING round`, tier).Scan(&next)
	return next - 1, err
}

func (s *Service) TriggerSchedule(ctx context.Context, req ScheduleTriggerRequest, actor int64) (ScheduleTriggerResponse, error) {
	return s.triggerSchedule(ctx, req, actor, 0)
}

// triggerSchedule queues a tier sweep. maxAge bounds how old a reusable run may
// be; zero means the profile's normal reuse window.
func (s *Service) triggerSchedule(ctx context.Context, req ScheduleTriggerRequest, actor int64, maxAge time.Duration) (ScheduleTriggerResponse, error) {
	if !s.Available() {
		return ScheduleTriggerResponse{}, ErrUnavailable
	}
	if actor <= 0 {
		actor = 1
	}
	profile, tier, resolvedBL, err := resolveScheduleTier(req.Tier, req.BusinessLine)
	if err != nil {
		return ScheduleTriggerResponse{}, err
	}
	if maxAge <= 0 {
		maxAge = reuseWindow(profile)
	}

	var matched []Candidate
	if len(req.Addresses) > 0 {
		if len(req.Addresses) > MaxCandidateLimit {
			return ScheduleTriggerResponse{}, ErrInvalid
		}
		seen := map[string]bool{}
		for _, a := range req.Addresses {
			a = strings.TrimSpace(a)
			if !PublicIP(a) || seen[a] {
				return ScheduleTriggerResponse{}, ErrInvalid
			}
			seen[a] = true
			matched = append(matched, Candidate{Address: a})
		}
	} else {
		filter := CandidateFilter{
			Limit:    MaxCandidateLimit,
			Batch:    req.Batch,
			Supplier: req.Supplier,
			Subnet:   req.Subnet,
		}
		cands, lErr := s.ListCandidates(ctx, filter)
		if lErr != nil {
			return ScheduleTriggerResponse{}, lErr
		}
		if req.BusinessLine != "" {
			for _, c := range cands {
				if c.BusinessLine == "" || strings.EqualFold(c.BusinessLine, req.BusinessLine) {
					matched = append(matched, c)
				}
			}
		} else {
			matched = cands
		}
	}

	if len(matched) == 0 {
		return ScheduleTriggerResponse{
			Tier:         tier,
			Profile:      profile,
			BusinessLine: resolvedBL,
			RunIDs:       []string{},
		}, nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ScheduleTriggerResponse{}, err
	}
	defer func() { _ = tx.Rollback() }()

	round := 0
	var subnets []string
	var selected []string
	if (tier == "L2" || tier == "L3") && (len(req.Addresses) == 0 || req.SampleSize > 0) {
		if req.Round != nil {
			if *req.Round < 0 {
				return ScheduleTriggerResponse{}, ErrInvalid
			}
			round = *req.Round
		} else if round, err = nextRound(ctx, tx, tier); err != nil {
			return ScheduleTriggerResponse{}, err
		}
		sampleSize := req.SampleSize
		if sampleSize <= 0 {
			sampleSize = defaultSampleSize(tier)
		}
		subnets, selected = SampleSubnets(matched, sampleSize, round)
	} else {
		subnets, _ = SampleSubnets(matched, 1, 0)
		selected = make([]string, 0, len(matched))
		for _, c := range matched {
			selected = append(selected, c.Address)
		}
	}
	sort.Strings(selected)

	now := time.Now().UTC()
	h := sha256.Sum256([]byte(fmt.Sprintf("%s|%d|%d", tier, now.UnixNano(), round)))
	idemKey := fmt.Sprintf("sched-%s-%s", strings.ToLower(tier), hex.EncodeToString(h[:10]))

	batchID, queuedCount, runIDs, skipped, err := s.enqueueAddressesTx(ctx, tx, idemKey, actor, profile, tier, resolvedBL, selected, req.Force, maxAge, now)
	if err != nil {
		return ScheduleTriggerResponse{}, err
	}
	if err := tx.Commit(); err != nil {
		return ScheduleTriggerResponse{}, err
	}
	return ScheduleTriggerResponse{
		BatchID:      batchID,
		Tier:         tier,
		Profile:      profile,
		BusinessLine: resolvedBL,
		Subnets:      len(subnets),
		Candidates:   len(matched),
		Selected:     len(selected),
		Queued:       queuedCount,
		Reused:       len(runIDs) - queuedCount,
		Round:        round,
		RunIDs:       runIDs,
		Skipped:      skipped,
	}, nil
}

type SchedulerConfig struct {
	L1Interval   time.Duration
	L2Interval   time.Duration
	L3Interval   time.Duration
	L2SampleSize int
	L3SampleSize int
}

func defaultSampleSize(tier string) int {
	if tier == "L3" {
		return 3
	}
	return 4
}

const schedulerPollInterval = time.Minute

type tierSchedule struct {
	tier     string
	interval time.Duration
	sample   int
}

func (cfg SchedulerConfig) tiers() []tierSchedule {
	list := []tierSchedule{
		{tier: "L1", interval: cfg.L1Interval},
		{tier: "L2", interval: cfg.L2Interval, sample: cfg.L2SampleSize},
		{tier: "L3", interval: cfg.L3Interval, sample: cfg.L3SampleSize},
	}
	defaults := []time.Duration{12 * time.Hour, 24 * time.Hour, 168 * time.Hour}
	for i := range list {
		if list[i].interval <= 0 {
			list[i].interval = defaults[i]
		}
	}
	return list
}

// StartScheduler runs background periodic L1 (default 12h), L2 /24-sampled (default 24h),
// and L3 /24-sampled (default 168h) sweeps until ctx is cancelled. Due times live in
// SQLite, so a restart neither resets nor skips a sweep. The heavy 14-check full
// profile is never scheduled automatically.
func (s *Service) StartScheduler(ctx context.Context, cfg SchedulerConfig) {
	tiers := cfg.tiers()
	go func() {
		tick := time.NewTicker(schedulerPollInterval)
		defer tick.Stop()
		for {
			for _, t := range tiers {
				if err := s.runTierIfDue(ctx, t, time.Now().UTC()); err != nil && ctx.Err() == nil {
					log.Printf("scheduler %s error: %v", t.tier, err)
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
}

// runTierIfDue sweeps one tier when its stored due time has passed. The due time
// only advances after a successful sweep, so a failed one is retried.
func (s *Service) runTierIfDue(ctx context.Context, t tierSchedule, now time.Time) error {
	var stored sql.NullString
	err := s.db.QueryRowContext(ctx, "SELECT next_run_at FROM ip_schedules WHERE tier=?", t.tier).Scan(&stored)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	due := parseNullTS(stored)
	latest := now.Add(t.interval)
	if due == nil || due.After(latest) {
		// First activation, or the interval was shortened since the last sweep.
		return s.setNextRun(ctx, t.tier, latest)
	}
	if due.After(now) {
		return nil
	}
	// A run always finishes after the sweep that queued it, so reusing results up
	// to a full interval old would skip every other sweep.
	res, err := s.triggerSchedule(ctx, ScheduleTriggerRequest{Tier: t.tier, SampleSize: t.sample}, 1, t.interval/2)
	if err != nil {
		return err
	}
	if res.Queued > 0 {
		log.Printf("scheduler %s queued %d/%d runs (batch=%s)", t.tier, res.Queued, res.Selected, res.BatchID)
	}
	return s.setNextRun(ctx, t.tier, latest)
}

func (s *Service) setNextRun(ctx context.Context, tier string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO ip_schedules(tier,next_run_at) VALUES(?,?)
 ON CONFLICT(tier) DO UPDATE SET next_run_at=excluded.next_run_at`, tier, ts(at))
	return err
}
