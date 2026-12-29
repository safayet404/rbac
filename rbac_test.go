package rbac_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "github.com/lib/pq"

	"github.com/safayet404/rbac"
	"github.com/safayet404/rbac/pgxrbac"
)

// newPool is a pool on a schema of the test's own, dropped afterwards.
// RBAC_TEST_DATABASE_URL is a throwaway Postgres.
func newPool(t testing.TB) (*pgxpool.Pool, string) {
	t.Helper()
	url := os.Getenv("RBAC_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("RBAC_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	schema := "t_" + strings.ToLower(strings.NewReplacer("/", "_", "-", "_").Replace(t.Name()))
	schema = schema[:min(len(schema), 60)]
	cfg, err := pgxpool.ParseConfig(url)
	must(t, err)
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	cfg.ConnConfig.RuntimeParams["synchronous_commit"] = "off" // faster; the data is thrown away
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	must(t, err)
	_, err = pool.Exec(ctx, `DROP SCHEMA IF EXISTS `+schema+` CASCADE; CREATE SCHEMA `+schema)
	must(t, err)
	t.Cleanup(func() {
		pool.Exec(ctx, `DROP SCHEMA `+schema+` CASCADE`)
		pool.Close()
	})
	return pool, schema
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantErr(t testing.TB, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got error %v, want %v", err, want)
	}
}

func want[T any](t testing.TB, what string, got, want T) {
	t.Helper()
	if g, w := fmt.Sprintf("%#v", got), fmt.Sprintf("%#v", want); g != w {
		t.Fatalf("%s:\n got %s\nwant %s", what, g, w)
	}
}

// newRBAC is an RBAC with its tables and a few permissions.
func newRBAC(t testing.TB, o rbac.Options) (*rbac.RBAC, *pgxpool.Pool) {
	t.Helper()
	pool, _ := newPool(t)
	r, err := rbac.New(pgxrbac.DB(pool), o)
	must(t, err)
	must(t, r.Migrate(context.Background()))
	must(t, r.CreatePermissions(context.Background(), "a", "b", "c"))
	return r, pool
}

func user(id, team int64) rbac.Ref { return rbac.Ref{ID: id, Team: rbac.InTeam(team)} }

type op struct {
	Do    string
	Team  int64
	Role  string
	To    string
	User  int64
	Names []string
	SQL   string
}

// TestSpatieParity replays what testdata/spatie.php recorded from the real
// package: after every change the tables hold the same rows and every user
// may do the same, through each database driver.
func TestSpatieParity(t *testing.T) {
	data, err := os.ReadFile("testdata/spatie.json")
	must(t, err)
	var golden struct {
		Runs []struct {
			Teams  bool
			Seed   int
			Schema map[string][]string
			Steps  []struct {
				Op    op
				Error string
				State []string
				Can   map[string][]string
			}
		}
	}
	must(t, json.Unmarshal(data, &golden))
	if len(golden.Runs) == 0 {
		t.Fatal("nothing recorded")
	}
	wantErrs := map[string]error{
		"role not found": rbac.ErrRoleNotFound, "permission not found": rbac.ErrPermissionNotFound, "role exists": rbac.ErrRoleExists,
	}
	ctx := context.Background()
	for _, driver := range []string{"pgxpool", "pgx", "postgres"} {
		for _, run := range golden.Runs {
			t.Run(fmt.Sprintf("%s-%d", driver, run.Seed), func(t *testing.T) {
				t.Parallel()
				pool, schema := newPool(t)
				db := pgxrbac.DB(pool)
				if driver != "pgxpool" {
					url := os.Getenv("RBAC_TEST_DATABASE_URL")
					sep := "?"
					if strings.Contains(url, "?") {
						sep = "&"
					}
					std, err := sql.Open(driver, url+sep+"synchronous_commit=off&search_path="+schema)
					must(t, err)
					defer std.Close()
					db = rbac.SQL(std)
				}
				r, err := rbac.New(db, rbac.Options{Teams: run.Teams, SuperRole: "Owner"})
				must(t, err)
				must(t, r.Migrate(ctx))
				must(t, r.Migrate(ctx)) // a second time changes nothing
				want(t, "schema", catalog(t, pool, schema), run.Schema)
				for i, s := range run.Steps {
					got := apply(ctx, r, pool, run.Teams, s.Op)
					if s.Error == "" && got != nil || s.Error != "" && !errors.Is(got, wantErrs[s.Error]) {
						t.Fatalf("step %d %+v: got error %v, Spatie %q", i, s.Op, got, s.Error)
					}
					want(t, fmt.Sprintf("rows after step %d %+v", i, s.Op), state(t, pool, run.Teams), s.State)
					for who, can := range s.Can {
						var team, id int64
						_, err := fmt.Sscanf(who, "%d/%d", &team, &id)
						must(t, err)
						set, err := r.Granted(ctx, user(id, team), "a.view", "a.edit", "b.view", "b.edit", `it's "odd", \{ok}`, "missing", "other.guard")
						must(t, err)
						slices.Sort(can)
						want(t, fmt.Sprintf("step %d: %s can", i, who), slices.Sorted(maps.Keys(set)), append([]string(nil), can...))
						// The other questions agree with Granted.
						all, err := r.PermissionsOf(ctx, user(id, team))
						must(t, err)
						slices.Sort(all)
						known := slices.DeleteFunc(slices.Clone(can), func(n string) bool { return n == "missing" || n == "other.guard" })
						want(t, fmt.Sprintf("step %d: PermissionsOf %s", i, who), all, append([]string{}, known...))
						for _, n := range []string{"a.view", "b.edit", "missing"} {
							place := rbac.InTeam(team)
							if !run.Teams {
								place = rbac.Global()
							}
							ids, err := r.Holders(ctx, place, n)
							must(t, err)
							if slices.Contains(ids, id) != set.Can(n) {
								t.Fatalf("step %d: Holders(%s) = %v, Granted for %s says %v", i, n, ids, who, set.Can(n))
							}
						}
					}
				}
			})
		}
	}
}

func apply(ctx context.Context, r *rbac.RBAC, pool *pgxpool.Pool, teams bool, o op) error {
	team := rbac.InTeam(o.Team)
	if o.Team == 0 {
		team = rbac.Global()
	}
	u := user(o.User, o.Team)
	switch o.Do {
	case "sql":
		_, err := pool.Exec(ctx, o.SQL)
		return err
	case "permissions":
		return r.CreatePermissions(ctx, o.Names...)
	case "create":
		if o.Role == "Owner" {
			_, err := r.CreateSuperRole(ctx, team)
			return err
		}
		_, err := r.CreateRole(ctx, team, o.Role)
		return err
	case "rename":
		return r.RenameRole(ctx, team, o.Role, o.To)
	case "delete":
		return r.DeleteRole(ctx, team, o.Role)
	case "give":
		return r.GivePermission(ctx, team, o.Role, o.Names...)
	case "revoke":
		return r.RevokePermission(ctx, team, o.Role, o.Names...)
	case "sync":
		return r.SyncPermissions(ctx, team, o.Role, o.Names...)
	case "assign":
		return r.AssignRole(ctx, u, o.Names...)
	case "remove":
		return r.RemoveRole(ctx, u, o.Names...)
	case "syncroles":
		return r.SyncRoles(ctx, u, o.Names...)
	case "givedirect":
		return r.GiveDirect(ctx, u, o.Names...)
	case "syncdirect":
		return r.SyncDirect(ctx, u, o.Names...)
	}
	return fmt.Errorf("unknown op %q", o.Do)
}

func strs(t testing.TB, pool *pgxpool.Pool, q string, args ...any) []string {
	t.Helper()
	rows, err := pool.Query(context.Background(), q, args...)
	must(t, err)
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	must(t, err)
	return out
}

func state(t testing.TB, pool *pgxpool.Pool, teams bool) []string {
	id := func(a string) string {
		if teams {
			return "coalesce(" + a + ".team_id, 0)"
		}
		return "0"
	}
	out := strs(t, pool, `SELECT 'role '||`+id("r")+`||' '||r.guard_name||' '||r.name FROM roles r
		UNION ALL SELECT 'role_perm '||`+id("r")+`||' '||r.name||' '||p.name FROM role_has_permissions rp JOIN roles r ON r.id = rp.role_id JOIN permissions p ON p.id = rp.permission_id
		UNION ALL SELECT 'user_role '||`+id("m")+`||' '||m.model_type||' '||m.model_id||' '||`+id("r")+`||' '||r.name FROM model_has_roles m JOIN roles r ON r.id = m.role_id
		UNION ALL SELECT 'user_perm '||`+id("m")+`||' '||m.model_type||' '||m.model_id||' '||p.name FROM model_has_permissions m JOIN permissions p ON p.id = m.permission_id`)
	slices.Sort(out)
	return out
}

func catalog(t testing.TB, pool *pgxpool.Pool, schema string) map[string][]string {
	return map[string][]string{
		"columns": strs(t, pool, `SELECT table_name||'.'||column_name||' '||udt_name||' '||coalesce(character_maximum_length::text, datetime_precision::text, '')||' '||is_nullable
			FROM information_schema.columns WHERE table_schema = $1 ORDER BY 1`, schema),
		"constraints": strs(t, pool, `SELECT conrelid::regclass||' '||conname||' '||pg_get_constraintdef(oid)
			FROM pg_constraint WHERE connamespace = $1::text::regnamespace AND contype <> 'n' ORDER BY 1`, schema),
		"indexes": strs(t, pool, `SELECT replace(indexdef, $1||'.', '') FROM pg_indexes WHERE schemaname = $1 ORDER BY 1`, schema),
	}
}

// One team never reaches another's roles, nor the global ones to change them.
func TestTeamsAreApart(t *testing.T) {
	r, _ := newRBAC(t, rbac.Options{Teams: true, TeamColumn: "company_id", SuperRole: "Owner"})
	ctx := context.Background()
	one, two := rbac.InTeam(1), rbac.InTeam(2)

	mine, err := r.CreateRole(ctx, one, "clerk")
	must(t, err)
	must(t, r.GivePermission(ctx, one, "clerk", "a"))
	_, err = r.CreateRole(ctx, rbac.Global(), "shared")
	must(t, err)

	wantErr(t, r.GivePermission(ctx, two, "clerk", "b"), rbac.ErrRoleNotFound)
	wantErr(t, r.RenameRole(ctx, two, "clerk", "x"), rbac.ErrRoleNotFound)
	wantErr(t, r.DeleteRole(ctx, two, "clerk"), rbac.ErrRoleNotFound)
	wantErr(t, r.AssignRole(ctx, user(7, 2), "clerk"), rbac.ErrRoleNotFound)
	_, err = r.RoleByID(ctx, two, mine.ID)
	wantErr(t, err, rbac.ErrRoleNotFound)
	wantErr(t, r.SyncPermissions(ctx, one, "shared", "a"), rbac.ErrRoleNotFound)
	wantErr(t, r.DeleteRole(ctx, one, "shared"), rbac.ErrRoleNotFound)
	_, err = r.CreateRole(ctx, one, "shared")
	wantErr(t, err, rbac.ErrRoleExists)
	_, err = r.CreateRole(ctx, rbac.Global(), "clerk")
	wantErr(t, err, rbac.ErrRoleExists)

	must(t, r.AssignRole(ctx, user(7, 1), "clerk", "shared"))
	for team, wantOK := range map[int64]bool{0: false, 1: true, 2: false} {
		ok, err := r.Can(ctx, user(7, team), "a")
		must(t, err)
		want(t, fmt.Sprint("team ", team), ok, wantOK)
	}
	roles, err := r.Roles(ctx, one)
	must(t, err)
	want(t, "roles", roles[0], rbac.Role{ID: mine.ID, Name: "clerk", Team: one, Permissions: []string{"a"}})
	want(t, "roles", len(roles), 2)
	want(t, "global role", roles[1].Team, rbac.Global())
	counts, err := r.RoleCounts(ctx, one)
	must(t, err)
	want(t, "counts", counts, map[int64]int64{mine.ID: 1, roles[1].ID: 1})

	must(t, r.AssignRole(ctx, user(7, 2), "shared"))
	must(t, r.SyncRoles(ctx, user(7, 1)))
	held, err := r.RolesOf(ctx, user(7, 2))
	must(t, err)
	want(t, "roles in the other team", held, []string{"shared"})
	must(t, r.GiveDirect(ctx, user(7, 1), "c"))
	must(t, r.Forget(ctx, user(7, 1)))
	for _, team := range []int64{1, 2} {
		held, err := r.PermissionsOf(ctx, user(7, team))
		must(t, err)
		want(t, "after Forget", held, []string{})
	}
}

// A forgotten team is refused, never taken as global.
func TestNoTeam(t *testing.T) {
	r, _ := newRBAC(t, rbac.Options{Teams: true, SuperRole: "Owner"})
	ctx := context.Background()
	for _, team := range []rbac.Team{{}, rbac.InTeam(0), rbac.InTeam(-1)} {
		_, err := r.CreateRole(ctx, team, "x")
		wantErr(t, err, rbac.ErrNoTeam)
		_, err = r.Roles(ctx, team)
		wantErr(t, err, rbac.ErrNoTeam)
		wantErr(t, r.AssignRole(ctx, rbac.Ref{ID: 1, Team: team}, "x"), rbac.ErrNoTeam)
	}
	_, err := r.CreateSuperRole(ctx, rbac.Global())
	must(t, err)
	wantErr(t, r.AssignRole(ctx, rbac.Ref{ID: 1, Team: rbac.Global()}, "Owner"), rbac.ErrNoTeam)
	_, err = r.Holders(ctx, rbac.Global(), "a")
	wantErr(t, err, rbac.ErrNoTeam)
	_, err = r.Can(ctx, nil, "a")
	wantErr(t, err, rbac.ErrNoSubject)
	_, err = r.Can(ctx, user(0, 1), "a")
	wantErr(t, err, rbac.ErrNoSubject)
}

func TestTeamsOff(t *testing.T) {
	r, _ := newRBAC(t, rbac.Options{})
	ctx := context.Background()
	_, err := r.CreateRole(ctx, rbac.InTeam(1), "x")
	wantErr(t, err, rbac.ErrTeamsOff)
	_, err = r.Can(ctx, user(1, 1), "a")
	wantErr(t, err, rbac.ErrTeamsOff)
	_, err = r.CreateRole(ctx, rbac.Global(), "x")
	must(t, err)
	must(t, r.GivePermission(ctx, rbac.Team{}, "x", "a"))
	must(t, r.AssignRole(ctx, rbac.Ref{ID: 1}, "x"))
	ok, err := r.CanAll(ctx, rbac.Ref{ID: 1}, "a")
	must(t, err)
	want(t, "can", ok, true)
	_, err = r.CreateSuperRole(ctx, rbac.Global())
	wantErr(t, err, rbac.ErrSuperRole)
}

// A role form cannot make, or become, the super role.
func TestSuperRole(t *testing.T) {
	r, _ := newRBAC(t, rbac.Options{Teams: true, SuperRole: "Owner"})
	ctx := context.Background()
	one := rbac.InTeam(1)
	_, err := r.CreateRole(ctx, one, "Owner")
	wantErr(t, err, rbac.ErrSuperRole)
	_, err = r.CreateRole(ctx, one, "clerk")
	must(t, err)
	wantErr(t, r.RenameRole(ctx, one, "clerk", "Owner"), rbac.ErrSuperRole)
	_, err = r.CreateSuperRole(ctx, one)
	must(t, err)
	wantErr(t, r.RenameRole(ctx, one, "Owner", "x"), rbac.ErrSuperRole)
	wantErr(t, r.DeleteRole(ctx, one, "Owner"), rbac.ErrSuperRole)
	wantErr(t, r.SyncPermissions(ctx, one, "Owner"), rbac.ErrSuperRole)

	must(t, r.AssignRole(ctx, user(1, 1), "Owner"))
	ok, err := r.CanAll(ctx, user(1, 1), "a", "not created")
	must(t, err)
	want(t, "super can", ok, true)
	ok, err = r.CanAny(ctx, user(1, 1))
	must(t, err)
	want(t, "super can nothing in particular", ok, false)
	ok, err = r.HasRole(ctx, user(1, 1), "clerk")
	must(t, err)
	want(t, "super is not a clerk", ok, false)
}

func TestNames(t *testing.T) {
	r, _ := newRBAC(t, rbac.Options{})
	ctx := context.Background()
	for _, name := range []string{"", strings.Repeat("x", 256), "a\x00b", "\xff"} {
		_, err := r.CreateRole(ctx, rbac.Global(), name)
		wantErr(t, err, rbac.ErrInvalidName)
		wantErr(t, r.CreatePermissions(ctx, "ok", name), rbac.ErrInvalidName)
	}
	odd := []string{`"`, `\`, `{},`, `NULL`, `'; DROP TABLE roles; --`, `মালিক`, ` `}
	must(t, r.CreatePermissions(ctx, odd...))
	must(t, r.GiveDirect(ctx, rbac.Ref{ID: 1}, odd...))
	ok, err := r.CanAll(ctx, rbac.Ref{ID: 1}, odd...)
	must(t, err)
	want(t, "odd names", ok, true)
	must(t, r.DeletePermission(ctx, "NULL"))
	ok, err = r.Can(ctx, rbac.Ref{ID: 1}, "NULL")
	must(t, err)
	want(t, "deleted permission", ok, false)

	pool, _ := newPool(t)
	for _, o := range []rbac.Options{
		{TeamColumn: `x"; --`}, {TeamColumn: "a.b"}, {Tables: rbac.Tables{Roles: "a.b.c"}}, {Tables: rbac.Tables{Roles: "a b"}},
	} {
		if _, err := rbac.New(pgxrbac.DB(pool), o); err == nil {
			t.Errorf("%+v was accepted", o)
		}
	}
}

// With the caller's transaction, changes go when it does; a failed one
// leaves it usable.
func TestWithTx(t *testing.T) {
	r, pool := newRBAC(t, rbac.Options{})
	ctx := context.Background()
	tx, err := pool.Begin(ctx)
	must(t, err)
	in := r.With(pgxrbac.DB(tx))
	_, err = in.CreateRole(ctx, rbac.Global(), "x")
	must(t, err)
	wantErr(t, in.GivePermission(ctx, rbac.Global(), "x", "a", "nope"), rbac.ErrPermissionNotFound)
	must(t, in.GivePermission(ctx, rbac.Global(), "x", "a"))
	must(t, tx.Rollback(ctx))
	_, err = r.FindRole(ctx, rbac.Global(), "x")
	wantErr(t, err, rbac.ErrRoleNotFound)
}

// Many writers at once: one role of a name, and one whole list after syncs.
func TestConcurrentWrites(t *testing.T) {
	r, _ := newRBAC(t, rbac.Options{Teams: true})
	ctx := context.Background()
	for _, team := range []rbac.Team{rbac.Global(), rbac.InTeam(1)} {
		var wg sync.WaitGroup
		errs := make([]error, 12)
		for i := range errs {
			wg.Go(func() { _, errs[i] = r.CreateRole(ctx, team, fmt.Sprint("race ", team.ID())) })
		}
		wg.Wait()
		made := 0
		for _, err := range errs {
			if err == nil {
				made++
			} else {
				wantErr(t, err, rbac.ErrRoleExists)
			}
		}
		want(t, "roles made", made, 1)
	}
	for range 20 {
		var wg sync.WaitGroup
		for _, list := range [][]string{{"a"}, {"b"}, {"c"}} {
			wg.Go(func() {
				if err := r.SyncDirect(ctx, user(1, 1), list...); err != nil {
					t.Error(err)
				}
				if err := r.SyncPermissions(ctx, rbac.InTeam(1), "race 1", list...); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		held, err := r.PermissionsOf(ctx, user(1, 1))
		must(t, err)
		want(t, "permissions after syncs", len(held), 1)
		role, err := r.FindRole(ctx, rbac.InTeam(1), "race 1")
		must(t, err)
		want(t, "role permissions after syncs", len(role.Permissions), 1)
	}
}

func TestCustomTables(t *testing.T) {
	pool, schema := newPool(t)
	ctx := context.Background()
	r, err := rbac.New(pgxrbac.DB(pool), rbac.Options{Teams: true, TeamColumn: "shop", SubjectColumn: "user_id", SubjectType: "user", Guard: "api", Tables: rbac.Tables{
		Roles: schema + ".x_roles", Permissions: "x_permissions", RolePermissions: "x_role_permissions", SubjectRoles: "x_user_roles", SubjectPermissions: "x_user_permissions",
	}})
	must(t, err)
	_, err = pool.Exec(ctx, r.Schema())
	must(t, err)
	must(t, r.Migrate(ctx))
	must(t, r.CreatePermissions(ctx, "a"))
	_, err = r.CreateRole(ctx, rbac.InTeam(3), "clerk")
	must(t, err)
	must(t, r.GivePermission(ctx, rbac.InTeam(3), "clerk", "a"))
	must(t, r.AssignRole(ctx, user(1, 3), "clerk"))
	ids, err := r.Holders(ctx, rbac.InTeam(3), "a")
	must(t, err)
	want(t, "holders", ids, []int64{1})
	_, err = pool.Exec(ctx, r.DropSchema())
	must(t, err)
	want(t, "tables left", strs(t, pool, `SELECT tablename::text FROM pg_tables WHERE schemaname = $1`, schema), []string{})
}

func TestMiddleware(t *testing.T) {
	r, pool := newRBAC(t, rbac.Options{})
	ctx := context.Background()
	_, err := r.CreateRole(ctx, rbac.Global(), "clerk")
	must(t, err)
	must(t, r.AssignRole(ctx, rbac.Ref{ID: 1}, "clerk"))
	must(t, r.GiveDirect(ctx, rbac.Ref{ID: 1}, "a"))
	mw := rbac.Middleware{RBAC: r, Subject: func(req *http.Request) (rbac.Subject, bool) {
		var id int64
		fmt.Sscan(req.Header.Get("User"), &id)
		return rbac.Ref{ID: id}, id != 0
	}}
	reached := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	check := func(what, who string, h http.Handler, code int) {
		t.Helper()
		req := httptest.NewRequest("GET", "/", nil)
		req.Header.Set("User", who)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		want(t, what, rec.Code, code)
	}
	check("nobody", "", mw.Require("a")(reached), 401)
	check("any", "1", mw.Require("b", "a")(reached), 204)
	check("none", "1", mw.Require("b", "c")(reached), 403)
	check("not all", "1", mw.RequireAll("a", "b")(reached), 403)
	check("all", "1", mw.RequireAll("a")(reached), 204)
	check("role", "1", mw.RequireRole("clerk")(reached), 204)
	check("other", "2", mw.RequireRole("clerk")(reached), 403)

	var denied error
	mw.Deny = func(w http.ResponseWriter, _ *http.Request, err error) { denied = err; w.WriteHeader(418) }
	check("own answer", "2", mw.Require("a")(reached), 418)
	wantErr(t, denied, rbac.ErrForbidden)
	mw.Deny = nil
	guarded := mw.Require("a")(reached)
	pool.Exec(ctx, r.DropSchema())
	check("database error", "1", guarded, 500)

	defer func() {
		if recover() == nil {
			t.Error("Require() without a permission did not panic")
		}
	}()
	mw.Require()
}

func BenchmarkGranted(b *testing.B) {
	r, _ := newRBAC(b, rbac.Options{Teams: true, SuperRole: "Owner"})
	ctx := context.Background()
	_, err := r.CreateRole(ctx, rbac.InTeam(1), "clerk")
	must(b, err)
	must(b, r.GivePermission(ctx, rbac.InTeam(1), "clerk", "a", "b"))
	must(b, r.AssignRole(ctx, user(1, 1), "clerk"))
	for b.Loop() {
		if ok, err := r.Can(ctx, user(1, 1), "b"); err != nil || !ok {
			b.Fatal(ok, err)
		}
	}
}
