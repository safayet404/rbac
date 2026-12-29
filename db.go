package rbac

import (
	"context"
	"database/sql"
)

// DB is what the package needs from a Postgres connection. Use SQL for
// database/sql and pgxrbac.DB for pgx.
type DB interface {
	Query(ctx context.Context, sql string, args ...any) (Rows, error)
	Exec(ctx context.Context, sql string, args ...any) error
	// InTx runs fn in a transaction, committed when fn returns nil. Inside
	// a transaction already, fn joins it.
	InTx(ctx context.Context, fn func(DB) error) error
}

// Rows is a query's result.
type Rows interface {
	Next() bool
	Scan(dest ...any) error
	Err() error
	Close()
}

// SQLConn is *sql.DB, *sql.Conn or *sql.Tx.
type SQLConn interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// SQL is a DB on database/sql, with any Postgres driver. On a *sql.Tx,
// changes join it without a savepoint: roll back when a method fails.
func SQL(c SQLConn) DB { return sqlDB{c} }

type sqlDB struct{ c SQLConn }

func (d sqlDB) Query(ctx context.Context, q string, args ...any) (Rows, error) {
	rows, err := d.c.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	return sqlRows{rows}, nil
}

func (d sqlDB) Exec(ctx context.Context, q string, args ...any) error {
	_, err := d.c.ExecContext(ctx, q, args...)
	return err
}

func (d sqlDB) InTx(ctx context.Context, fn func(DB) error) error {
	b, ok := d.c.(interface {
		BeginTx(context.Context, *sql.TxOptions) (*sql.Tx, error)
	})
	if !ok {
		return fn(d)
	}
	tx, err := b.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() // after Commit it does nothing
	if err := fn(sqlDB{tx}); err != nil {
		return err
	}
	return tx.Commit()
}

type sqlRows struct{ *sql.Rows }

func (r sqlRows) Close() { r.Rows.Close() }
