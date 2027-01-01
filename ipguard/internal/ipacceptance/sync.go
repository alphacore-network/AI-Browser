package ipacceptance

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

type SyncItem struct {
	Username   string `json:"username"`
	Password   string `json:"password"`
	EntryIP    string `json:"entry_ip"`
	EntryPort  int    `json:"entry_port"`
	EgressIP   string `json:"egress_ip"`
	Socks5URL  string `json:"socks5_url"`
	ExternalID string `json:"external_id,omitempty"`
	Label      string `json:"label,omitempty"`
}

type SyncRequest struct {
	Source         string     `json:"source,omitempty"`
	Supplier       string     `json:"supplier,omitempty"`
	CountryCode    string     `json:"country_code,omitempty"`
	Batch          string     `json:"batch,omitempty"`
	BusinessLine   string     `json:"business_line,omitempty"`
	IdempotencyKey string     `json:"idempotency_key"`
	Mode           string     `json:"mode,omitempty"`
	DryRun         bool       `json:"dry_run,omitempty"`
	AllowPartial   bool       `json:"allow_partial,omitempty"`
	Items          []SyncItem `json:"items"`
}

type SyncItemResult struct {
	Index      int    `json:"index"`
	EgressIP   string `json:"egress_ip,omitempty"`
	ExternalID string `json:"external_id,omitempty"`
	Status     string `json:"status"` // created | updated | unchanged | rejected
	Revision   int64  `json:"revision,omitempty"`
	Field      string `json:"field,omitempty"`
	Error      string `json:"error,omitempty"`
}

type SyncResponse struct {
	SyncID         string           `json:"sync_id,omitempty"`
	IdempotencyKey string           `json:"idempotency_key"`
	Mode           string           `json:"mode"`
	DryRun         bool             `json:"dry_run"`
	Idempotent     bool             `json:"idempotent,omitempty"`
	Total          int              `json:"total"`
	Created        int              `json:"created"`
	Updated        int              `json:"updated"`
	Unchanged      int              `json:"unchanged"`
	Rejected       int              `json:"rejected"`
	BatchIDs       []string         `json:"batch_ids,omitempty"`
	QueuedRuns     int              `json:"queued_runs,omitempty"`
	SkippedRuns    []SkippedAddress `json:"skipped_runs,omitempty"`
	Results        []SyncItemResult `json:"results"`
}

func normalizeSyncMode(raw string) (string, error) {
	m := strings.ToLower(strings.TrimSpace(raw))
	switch m {
	case "", "sync_only":
		return "sync_only", nil
	case "import_only":
		return "import_only", nil
	case "full", "light", "public", "l1", "l2", "l3", "overview":
		return m, nil
	case "claude_api", "claude-api":
		return "claude_api", nil
	default:
		return "", ErrInvalid
	}
}

func (s *Service) computeSyncHash(req SyncRequest, normalizedMode, countryCode, businessLine string) string {
	payload := struct {
		Source       string     `json:"source"`
		Supplier     string     `json:"supplier"`
		CountryCode  string     `json:"country_code"`
		Batch        string     `json:"batch"`
		BusinessLine string     `json:"business_line"`
		Mode         string     `json:"mode"`
		AllowPartial bool       `json:"allow_partial"`
		Items        []SyncItem `json:"items"`
	}{
		Source:       strings.TrimSpace(req.Source),
		Supplier:     strings.TrimSpace(req.Supplier),
		CountryCode:  countryCode,
		Batch:        strings.TrimSpace(req.Batch),
		BusinessLine: businessLine,
		Mode:         normalizedMode,
		AllowPartial: req.AllowPartial,
		Items:        req.Items,
	}
	raw, _ := json.Marshal(payload)
	mac := hmac.New(sha256.New, []byte(s.FingerprintKey))
	_, _ = mac.Write(raw)
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *Service) Sync(ctx context.Context, req SyncRequest, actor int64) (SyncResponse, error) {
	if !s.Available() {
		return SyncResponse{}, ErrUnavailable
	}
	key := strings.TrimSpace(req.IdempotencyKey)
	if !identifierPattern.MatchString(key) || actor <= 0 || len(req.Items) == 0 || len(req.Items) > MaxSyncBatch {
		return SyncResponse{}, ErrInvalid
	}
	mode, err := normalizeSyncMode(req.Mode)
	if err != nil {
		return SyncResponse{}, err
	}
	cc := strings.ToUpper(strings.TrimSpace(req.CountryCode))
	if cc != "" && !countryPattern.MatchString(cc) {
		return SyncResponse{}, ErrInvalid
	}
	supplier := strings.TrimSpace(req.Supplier)
	if supplier == "" {
		supplier = strings.TrimSpace(req.Source)
	}
	batchName := strings.TrimSpace(req.Batch)
	businessLine := strings.TrimSpace(req.BusinessLine)
	if len(req.Source) > 100 || len(supplier) > 100 || len(batchName) > 100 ||
		len(businessLine) > 64 || (businessLine != "" && !identifierPattern.MatchString(businessLine)) {
		return SyncResponse{}, ErrInvalid
	}

	reqHash := s.computeSyncHash(req, mode, cc, businessLine)
	if !req.DryRun {
		var priorHash, priorRespJSON string
		err := s.db.QueryRowContext(ctx, "SELECT request_hash,response_json FROM ip_sync_batches WHERE idempotency_key=?", key).Scan(&priorHash, &priorRespJSON)
		if err == nil {
			if priorHash != reqHash {
				return SyncResponse{}, ErrConflict
			}
			var replay SyncResponse
			if err := json.Unmarshal([]byte(priorRespJSON), &replay); err != nil {
				return SyncResponse{}, err
			}
			replay.Idempotent = true
			return replay, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return SyncResponse{}, err
		}
	}

	type validatedEntry struct {
		idx        int
		egressIP   string
		externalID string
		label      string
		endpoint   Endpoint
	}

	resp := SyncResponse{
		IdempotencyKey: key,
		Mode:           mode,
		DryRun:         req.DryRun,
		Total:          len(req.Items),
		Results:        make([]SyncItemResult, len(req.Items)),
	}

	seenEgress := make(map[string]int, len(req.Items))
	validEntries := make([]validatedEntry, 0, len(req.Items))

	for idx, it := range req.Items {
		extID := strings.TrimSpace(it.ExternalID)
		if len(extID) > 128 || strings.ContainsAny(extID, "\r\n\x00") {
			resp.Rejected++
			resp.Results[idx] = SyncItemResult{
				Index:    idx,
				EgressIP: truncateAttr(it.EgressIP, 64),
				Status:   "rejected",
				Field:    "external_id",
				Error:    "external_id must be <= 128 valid characters",
			}
			continue
		}
		rawLabel := strings.TrimSpace(it.Label)
		if len(rawLabel) > 100 || strings.ContainsAny(rawLabel, "\r\n\x00") {
			resp.Rejected++
			resp.Results[idx] = SyncItemResult{
				Index:      idx,
				EgressIP:   truncateAttr(it.EgressIP, 64),
				ExternalID: extID,
				Status:     "rejected",
				Field:      "label",
				Error:      "label must be <= 100 valid characters",
			}
			continue
		}

		ep, egress, vErr := ValidateSupplierEndpoint(SupplierEndpointInput{
			Username:  it.Username,
			Password:  it.Password,
			EntryIP:   it.EntryIP,
			EntryPort: it.EntryPort,
			EgressIP:  it.EgressIP,
			Socks5URL: it.Socks5URL,
		}, seenEgress, idx)
		if vErr != nil {
			resp.Rejected++
			safeEgress := ""
			if PublicIP(egress) {
				safeEgress = egress
			} else {
				safeEgress = truncateAttr(strings.TrimSpace(it.EgressIP), 64)
			}
			resp.Results[idx] = SyncItemResult{
				Index:      idx,
				EgressIP:   safeEgress,
				ExternalID: extID,
				Status:     "rejected",
				Field:      vErr.Field,
				Error:      vErr.Message,
			}
			continue
		}

		if rawLabel == "" {
			rawLabel = truncateAttr(ep.Username, 100)
		}
		validEntries = append(validEntries, validatedEntry{
			idx:        idx,
			egressIP:   egress,
			externalID: extID,
			label:      rawLabel,
			endpoint:   ep,
		})
	}

	if resp.Rejected > 0 && !req.AllowPartial {
		return resp, ErrInvalid
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return SyncResponse{}, err
	}
	defer func() { _ = tx.Rollback() }()

	// Replay check inside transaction as well for race safety
	if !req.DryRun {
		var priorHash, priorRespJSON string
		err := tx.QueryRowContext(ctx, "SELECT request_hash,response_json FROM ip_sync_batches WHERE idempotency_key=?", key).Scan(&priorHash, &priorRespJSON)
		if err == nil {
			if priorHash != reqHash {
				return SyncResponse{}, ErrConflict
			}
			var replay SyncResponse
			if err := json.Unmarshal([]byte(priorRespJSON), &replay); err != nil {
				return SyncResponse{}, err
			}
			replay.Idempotent = true
			return replay, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return SyncResponse{}, err
		}
	}

	now := time.Now().UTC()
	nowStr := ts(now)
	acceptedAddresses := make([]string, 0, len(validEntries))

	for _, ve := range validEntries {
		var existRev int64
		var existFP, existLabel, existSupplier, existCC, existBatch, existExtID, existBL string
		var existReplacement sql.NullString
		var existShare, existBridgedRelay bool
		qErr := tx.QueryRowContext(ctx, `SELECT revision,fingerprint,label,supplier,country_code,batch,external_id,business_line,replacement_for,share_when_passed,bridged_relay
 FROM ip_candidates WHERE address=?`, ve.egressIP).Scan(
			&existRev, &existFP, &existLabel, &existSupplier, &existCC, &existBatch, &existExtID, &existBL, &existReplacement, &existShare, &existBridgedRelay,
		)
		if qErr != nil && !errors.Is(qErr, sql.ErrNoRows) {
			return SyncResponse{}, qErr
		}

		cand := Candidate{
			Address:      ve.egressIP,
			CountryCode:  cc,
			Label:        ve.label,
			Supplier:     supplier,
			Batch:        batchName,
			ExternalID:   ve.externalID,
			BusinessLine: businessLine,
			Endpoint:     ve.endpoint,
		}
		if qErr == nil {
			cand.ReplacementFor = existReplacement.String
			cand.ShareWhenPassed = existShare
			cand.BridgedRelay = existBridgedRelay
		}
		newFP := s.fingerprint(cand)

		status := "created"
		rev := int64(1)
		fpChanged := true

		if qErr == nil {
			fpChanged = existFP != newFP
			metaSame := existLabel == ve.label &&
				existSupplier == supplier &&
				existCC == cc &&
				existBatch == batchName &&
				existExtID == ve.externalID &&
				existBL == businessLine
			if !fpChanged && metaSame {
				status = "unchanged"
				rev = existRev
			} else {
				status = "updated"
				rev = existRev
				if fpChanged {
					rev = existRev + 1
				}
			}
		}

		switch status {
		case "created":
			resp.Created++
		case "updated":
			resp.Updated++
		case "unchanged":
			resp.Unchanged++
		}
		resp.Results[ve.idx] = SyncItemResult{
			Index:      ve.idx,
			EgressIP:   ve.egressIP,
			ExternalID: ve.externalID,
			Status:     status,
			Revision:   rev,
		}
		acceptedAddresses = append(acceptedAddresses, ve.egressIP)

		if !req.DryRun && status != "unchanged" {
			rawJSON, _ := json.Marshal(struct {
				Address  string
				Endpoint Endpoint
			}{ve.egressIP, ve.endpoint})
			sealed, cipherErr := s.Cipher.Encrypt(string(rawJSON))
			if cipherErr != nil {
				return SyncResponse{}, ErrUnavailable
			}
			_, err := tx.ExecContext(ctx, `INSERT INTO ip_candidates(address,country_code,batch,replacement_for,endpoint,fingerprint,label,supplier,external_id,business_line,share_when_passed,revision,updated_at)
 VALUES(?,?,?,NULLIF(?,''),?,?,?,?,?,?,?,1,?)
 ON CONFLICT(address) DO UPDATE SET
 country_code=excluded.country_code,batch=excluded.batch,replacement_for=excluded.replacement_for,endpoint=excluded.endpoint,
 label=excluded.label,supplier=excluded.supplier,external_id=excluded.external_id,business_line=excluded.business_line,
 share_when_passed=excluded.share_when_passed,
 revision=CASE WHEN ip_candidates.fingerprint=excluded.fingerprint THEN ip_candidates.revision ELSE ip_candidates.revision+1 END,
 fingerprint=excluded.fingerprint,updated_at=excluded.updated_at`,
				ve.egressIP, cc, batchName, cand.ReplacementFor, sealed, newFP, ve.label, supplier, ve.externalID, businessLine, cand.ShareWhenPassed, nowStr,
			)
			if err != nil {
				return SyncResponse{}, err
			}
			if fpChanged && status == "updated" {
				if _, err := tx.ExecContext(ctx, `UPDATE ip_runs SET status='cancelled',finished_at=?,lease_hash=NULL,lease_until=NULL
 WHERE address=? AND fingerprint<>? AND status IN('queued','running')`, nowStr, ve.egressIP, newFP); err != nil {
					return SyncResponse{}, err
				}
			}
		}
	}

	if req.DryRun {
		return resp, nil
	}

	if mode != "sync_only" && mode != "import_only" && len(acceptedAddresses) > 0 {
		sorted := append([]string(nil), acceptedAddresses...)
		sort.Strings(sorted)
		profile, tier, resolvedBL, rErr := ResolveMode(mode, businessLine)
		if rErr != nil {
			return SyncResponse{}, rErr
		}
		for start := 0; start < len(sorted); start += MaxBatch {
			end := min(start+MaxBatch, len(sorted))
			chunk := sorted[start:end]
			chunkKey := fmt.Sprintf("%s-chunk-%d", key, start/MaxBatch+1)
			if len(chunkKey) > 100 {
				h := sha256.Sum256([]byte(chunkKey))
				chunkKey = "sync-" + hex.EncodeToString(h[:16])
			}
			batchID, queuedCount, _, skipped, qErr := s.enqueueAddressesTx(ctx, tx, chunkKey, actor, profile, tier, resolvedBL, chunk, false, reuseWindow(profile), now)
			if qErr != nil {
				return SyncResponse{}, qErr
			}
			resp.BatchIDs = append(resp.BatchIDs, batchID)
			resp.QueuedRuns += queuedCount
			resp.SkippedRuns = append(resp.SkippedRuns, skipped...)
		}
	}

	resp.SyncID = uuid.NewString()
	respRaw, err := json.Marshal(resp)
	if err != nil {
		return SyncResponse{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO ip_sync_batches(id,idempotency_key,request_hash,response_json,created_at) VALUES(?,?,?,?,?)`,
		resp.SyncID, key, reqHash, string(respRaw), nowStr); err != nil {
		return SyncResponse{}, err
	}
	if err := tx.Commit(); err != nil {
		return SyncResponse{}, err
	}
	return resp, nil
}
