package ipacceptance

import (
	"context"
	"log"
	"time"
)

const artifactPurgeInterval = 6 * time.Hour

// PurgeArtifacts deletes screenshots of runs finished before the cutoff. Run
// results are kept, and so is the evidence behind a human decision.
func (s *Service) PurgeArtifacts(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM ip_artifacts WHERE run_id IN (
 SELECT id FROM ip_runs WHERE finished_at<? AND id NOT IN (SELECT run_id FROM ip_decisions))`, ts(before))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// StartArtifactRetention periodically removes screenshots older than keep.
func (s *Service) StartArtifactRetention(ctx context.Context, keep time.Duration) {
	go func() {
		tick := time.NewTicker(artifactPurgeInterval)
		defer tick.Stop()
		for {
			if n, err := s.PurgeArtifacts(ctx, time.Now().Add(-keep)); err != nil {
				log.Printf("artifact retention error: %v", err)
			} else if n > 0 {
				log.Printf("artifact retention removed %d screenshots older than %s", n, keep)
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
}
