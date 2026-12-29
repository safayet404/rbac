// Package rbac is roles and permissions for Go, in the style of
// spatie/laravel-permission: roles hold permissions, subjects (usually
// users) hold roles and sometimes permissions directly, and optionally all
// of it is per team (a company, a workspace, a tenant).
//
// It keeps everything in five Postgres tables with the same layout as
// spatie/laravel-permission, so an application moving from Laravel to Go
// keeps its data as it is.
//
// Every check is one SQL query, however many permissions it asks about.
// Nothing is cached: a change is seen by the next check.
//
//	r, err := rbac.New(pgxrbac.DB(pool), rbac.Options{Teams: true, SuperRole: "Owner"})
//	ok, err := r.Can(ctx, user, "orders.view")
//
// The package decides what a subject may do. Who may change roles is the
// application's rule: check it before calling the methods that write.
package rbac

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

var (
	// ErrNoSubject: a nil subject, or one without an ID.
	ErrNoSubject = errors.New("rbac: no subject")
	// ErrNoTeam: teams are on and the call needs a team, but none was given.
	ErrNoTeam = errors.New("rbac: no team")
	// ErrTeamsOff: a team was given but Options.Teams is false.
	ErrTeamsOff = errors.New("rbac: teams are off")
	// ErrRoleNotFound: no such role in the team (nor a global one, where those count).
	ErrRoleNotFound = errors.New("rbac: role not found")
	// ErrRoleExists: the name is taken in the team or by a global role.
	ErrRoleExists = errors.New("rbac: role already exists")
	// ErrPermissionNotFound: a permission that was never created.
	ErrPermissionNotFound = errors.New("rbac: permission not found")
	// ErrSuperRole: the super role cannot be created, renamed, deleted or
	// edited as an ordinary role. See CreateSuperRole.
	ErrSuperRole = errors.New("rbac: the super role is fixed")
	// ErrInvalidName: a role or permission name that is empty, longer than
	// 255 characters or not valid text.
	ErrInvalidName = errors.New("rbac: invalid name")
)

// Options configure New. The zero value is Spatie's defaults, without teams.
type Options struct {
	// Teams makes every role assignment and direct permission belong to a
	// team. It must match the tables.
	Teams bool
	// TeamColumn is the team column. Default "team_id".
	TeamColumn string
	// SuperRole, when set, is the name of the role whose holders pass every
	// check in that team, even for permissions that do not exist.
	SuperRole string
	// Guard is the guard_name of the roles and permissions. Default "web".
	Guard string
	// SubjectType is the model_type of subjects that do not name their own.
	// Default `App\Models\User`, as Laravel writes it.
	SubjectType string
	// SubjectColumn is the subject ID column. Default "model_id".
	SubjectColumn string
	// Tables are the table names, each optionally with a schema ("auth.roles").
	Tables Tables
}

// Tables are the table names; an empty one is Spatie's default.
type Tables struct {
	Roles              string // roles
	Permissions        string // permissions
	RolePermissions    string // role_has_permissions
	SubjectRoles       string // model_has_roles
	SubjectPermissions string // model_has_permissions
}

// RBAC answers checks and changes roles. It is safe for concurrent use
// when its DB is.
type RBAC struct {
	db DB
	o  Options

	// Quoted identifiers.
	roles, perms, rolePerms, subRoles, subPerms string
	team, subject                               string
}

var identifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// New checks the options and returns an RBAC on db. It does not touch the
// database.
func New(db DB, o Options) (*RBAC, error) {
	if db == nil {
		return nil, errors.New("rbac: New needs a DB")
	}
	def := func(s *string, v string) {
		if *s == "" {
			*s = v
		}
	}
	def(&o.TeamColumn, "team_id")
	def(&o.Guard, "web")
	def(&o.SubjectType, `App\Models\User`)
	def(&o.SubjectColumn, "model_id")
	def(&o.Tables.Roles, "roles")
	def(&o.Tables.Permissions, "permissions")
	def(&o.Tables.RolePermissions, "role_has_permissions")
	def(&o.Tables.SubjectRoles, "model_has_roles")
	def(&o.Tables.SubjectPermissions, "model_has_permissions")

	r := &RBAC{db: db, o: o}
	for _, x := range []struct {
		name  string
		to    *string
		table bool
	}{
		{o.Tables.Roles, &r.roles, true},
		{o.Tables.Permissions, &r.perms, true},
		{o.Tables.RolePermissions, &r.rolePerms, true},
		{o.Tables.SubjectRoles, &r.subRoles, true},
		{o.Tables.SubjectPermissions, &r.subPerms, true},
		{o.TeamColumn, &r.team, false},
		{o.SubjectColumn, &r.subject, false},
	} {
		parts := strings.Split(x.name, ".")
		if len(parts) > 2 || len(parts) == 2 && !x.table {
			return nil, fmt.Errorf("rbac: bad table or column name %q", x.name)
		}
		for i, p := range parts {
			if !identifier.MatchString(p) {
				return nil, fmt.Errorf("rbac: bad table or column name %q", x.name)
			}
			parts[i] = `"` + p + `"`
		}
		*x.to = strings.Join(parts, ".")
	}
	return r, nil
}

// With is the same RBAC on another DB: usually the caller's transaction,
// so role changes commit or roll back with the rest of the work.
func (r *RBAC) With(db DB) *RBAC {
	c := *r
	c.db = db
	return &c
}

// Team says where a role or a subject belongs. The zero value is "no
// team": with teams on, checks on it are denied and changes fail with
// ErrNoTeam, so a forgotten team never becomes a global one.
type Team struct {
	id     int64
	global bool
}

// InTeam is the team with this ID. An ID below 1 is no team.
func InTeam(id int64) Team {
	if id < 1 {
		return Team{}
	}
	return Team{id: id}
}

// Global is the place of roles that every team can use. With teams off it
// is the only place there is, and the same as Team{}.
func Global() Team { return Team{global: true} }

// ID is the team's ID; 0 for Global and for no team.
func (t Team) ID() int64 { return t.id }

// IsGlobal reports whether t is Global.
func (t Team) IsGlobal() bool { return t.global }

// Subject is who holds roles: implement it on the application's user type,
// or pass a Ref.
//
//	func (u *User) RBACSubject() rbac.Ref {
//		return rbac.Ref{ID: u.ID, Team: rbac.InTeam(u.CompanyID)}
//	}
type Subject interface {
	RBACSubject() Ref
}

// Ref points at a subject in a team.
type Ref struct {
	ID   int64
	Team Team
	// Type is the model_type; empty is Options.SubjectType.
	Type string
}

// RBACSubject makes a Ref a Subject.
func (r Ref) RBACSubject() Ref { return r }

// ref is the subject's Ref, complete. inTeam is false when teams are on
// and the subject is in none: such a subject holds nothing.
func (r *RBAC) ref(s Subject) (ref Ref, inTeam bool, err error) {
	if s == nil {
		return Ref{}, false, ErrNoSubject
	}
	ref = s.RBACSubject()
	if ref.ID == 0 {
		return Ref{}, false, ErrNoSubject
	}
	if ref.Type == "" {
		ref.Type = r.o.SubjectType
	}
	if !r.o.Teams {
		if ref.Team.id != 0 {
			return Ref{}, false, ErrTeamsOff
		}
		return ref, true, nil
	}
	return ref, ref.Team.id != 0, nil
}

// place checks the team a role lives in.
func (r *RBAC) place(t Team) error {
	switch {
	case !r.o.Teams && t.id != 0:
		return ErrTeamsOff
	case r.o.Teams && t == Team{}:
		return ErrNoTeam
	}
	return nil
}

func checkName(name string) error {
	if name == "" || utf8.RuneCountInString(name) > 255 || !utf8.ValidString(name) || strings.ContainsRune(name, 0) {
		return fmt.Errorf("%w: %.40q", ErrInvalidName, name)
	}
	return nil
}

// params collects a query's arguments; each method returns the placeholder.
// Lists travel as one text argument cast in SQL, so the same statement
// works with every driver and for any length.
type params []any

func (p *params) text(s string) string { return p.add(s) + "::text" }
func (p *params) int(n int64) string   { return p.add(n) + "::bigint" }

func (p *params) texts(xs []string) string {
	var b strings.Builder
	b.WriteByte('{')
	for i, x := range xs {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('"')
		b.WriteString(arrayEscaper.Replace(x))
		b.WriteByte('"')
	}
	b.WriteByte('}')
	return p.add(b.String()) + "::text::text[]"
}

func (p *params) ints(xs []int64) string {
	parts := make([]string, len(xs))
	for i, x := range xs {
		parts[i] = strconv.FormatInt(x, 10)
	}
	return p.add("{"+strings.Join(parts, ",")+"}") + "::text::bigint[]"
}

func (p *params) add(v any) string {
	*p = append(*p, v)
	return "$" + strconv.Itoa(len(*p))
}

var arrayEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

// each runs a query and calls row for every row.
func (r *RBAC) each(ctx context.Context, sql string, args []any, row func(scan func(...any) error) error) error {
	rows, err := r.db.Query(ctx, sql, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := row(rows.Scan); err != nil {
			return err
		}
	}
	return rows.Err()
}

// column is a query's one column.
func column[T any](ctx context.Context, r *RBAC, sql string, args []any) ([]T, error) {
	out := []T{}
	err := r.each(ctx, sql, args, func(scan func(...any) error) error {
		var v T
		if err := scan(&v); err != nil {
			return err
		}
		out = append(out, v)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// tx runs fn in a transaction.
func (r *RBAC) tx(ctx context.Context, fn func(*RBAC) error) error {
	return r.db.InTx(ctx, func(db DB) error { return fn(r.With(db)) })
}

// lock serialises writers of the same thing until the transaction ends.
func (r *RBAC) lock(ctx context.Context, parts ...string) error {
	key := "rbac:" + r.roles + ":" + strings.Join(parts, ":")
	return r.db.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))`, key)
}
