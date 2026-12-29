// Package pgxrbac runs rbac on pgx.
package pgxrbac

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/safayet404/rbac"
)

// Conn is *pgxpool.Pool, *pgxpool.Conn, *pgx.Conn or pgx.Tx.
type Conn interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Begin(ctx context.Context) (pgx.Tx, error)
}

// DB is an rbac.DB on c. On a pgx.Tx, each change is a savepoint: when a
// method fails, the transaction is still usable.
func DB(c Conn) rbac.DB { return db{c} }

type db struct{ c Conn }

func (d db) Query(ctx context.Context, sql string, args ...any) (rbac.Rows, error) {
	return d.c.Query(ctx, sql, args...)
}

func (d db) Exec(ctx context.Context, sql string, args ...any) error {
	_, err := d.c.Exec(ctx, sql, args...)
	return err
}

func (d db) InTx(ctx context.Context, fn func(rbac.DB) error) error {
	return pgx.BeginFunc(ctx, d.c, func(tx pgx.Tx) error { return fn(db{tx}) })
}
