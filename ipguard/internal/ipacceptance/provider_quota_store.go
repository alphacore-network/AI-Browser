package ipacceptance

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// AcquireProviderQuota counts one request against the limits shared by all workers.
func (s *Service) AcquireProviderQuota(ctx context.Context, provider string) (bool, error) {
	lim, limited := defaultProviderLimits[provider]
	if !limited {
		return true, nil
	}
	allowed := false
	err := s.updateProviderQuota(ctx, provider, func(st *providerQuotaWindow) {
		allowed = st.take(lim, time.Now())
	})
	return allowed && err == nil, err
}

// StartProviderCooldown pauses a source for all workers after it refused one.
func (s *Service) StartProviderCooldown(ctx context.Context, provider string) error {
	lim, limited := defaultProviderLimits[provider]
	if !limited {
		return nil
	}
	return s.updateProviderQuota(ctx, provider, func(st *providerQuotaWindow) {
		st.cooldownUntil = time.Now().UTC().Add(lim.Cooldown)
	})
}

func (s *Service) updateProviderQuota(ctx context.Context, provider string, change func(*providerQuotaWindow)) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var st providerQuotaWindow
	var cooldown string
	err = tx.QueryRowContext(ctx, "SELECT minute,minute_count,day,day_count,cooldown_until FROM ip_provider_quota WHERE provider=?", provider).
		Scan(&st.minuteKey, &st.minuteCount, &st.dayKey, &st.dayCount, &cooldown)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	st.cooldownUntil = parseTS(cooldown)
	change(&st)
	if _, err := tx.ExecContext(ctx, `INSERT INTO ip_provider_quota(provider,minute,minute_count,day,day_count,cooldown_until) VALUES(?,?,?,?,?,?)
 ON CONFLICT(provider) DO UPDATE SET minute=excluded.minute,minute_count=excluded.minute_count,day=excluded.day,day_count=excluded.day_count,cooldown_until=excluded.cooldown_until`,
		provider, st.minuteKey, st.minuteCount, st.dayKey, st.dayCount, ts(st.cooldownUntil)); err != nil {
		return err
	}
	return tx.Commit()
}
