// Package caller carries the authenticated caller across HTTP, services and
// repositories. Pages do not decide which rows an operator can see.
package caller

import "context"

// Caller is the common identity contract. Authentication creates it from live
// database membership, rather than trusting a role or pool supplied by a client.
type Caller interface {
	ID() int64
	IsRoot() bool
	PoolScope() *PoolScope
}

// PoolScope identifies the pool ownership tag. Cached ID sets are useful for
// request validation; repositories recheck the canonical ownership tables.
type PoolScope struct {
	PoolID     int64   `json:"-"`
	ActorID    int64   `json:"-"`
	Slug       string  `json:"slug"`
	Name       string  `json:"name"`
	AccountIDs []int64 `json:"-"`
	UserIDs    []int64 `json:"-"`
	ProxyIDs   []int64 `json:"-"`
	GroupIDs   []int64 `json:"-"`
}

func (s *PoolScope) Owns(id int64) bool {
	if s != nil && id > 0 {
		for _, candidate := range s.AccountIDs {
			if candidate == id {
				return true
			}
		}
	}
	return false
}

type identity struct {
	id    int64
	root  bool
	scope *PoolScope
}

func (c identity) ID() int64             { return c.id }
func (c identity) IsRoot() bool          { return c.root }
func (c identity) PoolScope() *PoolScope { return c.scope }

func Root(id int64) Caller { return identity{id: id, root: true} }
func User(id int64) Caller { return identity{id: id} }
func Operator(scope *PoolScope) Caller {
	if scope == nil {
		return User(0)
	}
	return identity{id: scope.ActorID, scope: scope}
}

type contextKey struct{}

func WithContext(ctx context.Context, value Caller) context.Context {
	return context.WithValue(ctx, contextKey{}, value)
}
func FromContext(ctx context.Context) Caller {
	value, _ := ctx.Value(contextKey{}).(Caller)
	return value
}
func ScopeFromContext(ctx context.Context) *PoolScope {
	if value := FromContext(ctx); value != nil {
		return value.PoolScope()
	}
	return nil
}
