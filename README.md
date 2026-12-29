# rbac

Roles and permissions for Go, in the style of
[spatie/laravel-permission](https://github.com/spatie/laravel-permission),
on Postgres.

- Roles hold permissions; users hold roles, and permissions directly if needed.
- Optional teams: the same user can have different roles in each company.
- Optional super role whose holders pass every check.
- One SQL query per check, however many permissions it asks about.
- The same tables as Spatie's, so a Laravel application's data works as it is.
- pgx or `database/sql`; middleware for `net/http` and chi.

Status: v0. The API may still change.

## Setup

```go
r, err := rbac.New(pgxrbac.DB(pool), rbac.Options{ // or rbac.SQL(db)
	Teams:     true,
	SuperRole: "Owner",
})

err = r.Migrate(ctx) // or put r.Schema() in your own migrations
err = r.CreatePermissions(ctx, "orders.view", "orders.edit", "users.manage")
```

`Migrate` and `CreatePermissions` leave what exists alone, so both can run at
every deploy.

Tell it who a user is:

```go
func (u *User) RBACSubject() rbac.Ref {
	return rbac.Ref{ID: u.ID, Team: rbac.InTeam(u.CompanyID)}
}
```

Without teams, leave `Team` out. Subject and team IDs are `int64`.

## Check

```go
ok, err := r.Can(ctx, user, "orders.view")
ok, err := r.CanAny(ctx, user, "orders.view", "orders.edit")
ok, err := r.CanAll(ctx, user, "orders.view", "orders.edit")

// Several answers from one query:
set, err := r.Granted(ctx, user, "orders.view", "orders.edit", "users.manage")
if set.Can("orders.edit") { ... }

ids, err := r.Holders(ctx, rbac.InTeam(5), "orders.view") // who to notify
```

Also `HasRole`, `RolesOf` and `PermissionsOf`.

## Change

```go
team := rbac.InTeam(5)

role, err := r.CreateRole(ctx, team, "Cashier")
err = r.GivePermission(ctx, team, "Cashier", "orders.view")
err = r.AssignRole(ctx, user, "Cashier")
```

| Role | Its permissions | A user's roles | A user's direct permissions |
| --- | --- | --- | --- |
| `CreateRole` | `GivePermission` | `AssignRole` | `GiveDirect` |
| `RenameRole` | `RevokePermission` | `RemoveRole` | `RevokeDirect` |
| `DeleteRole` | `SyncPermissions` | `SyncRoles` | `SyncDirect` |

`Roles`, `FindRole`, `RoleByID` and `RoleCounts` read them back. Call `Forget`
when a user is deleted.

Each change is all or nothing. To make it part of your own transaction:

```go
err = r.With(pgxrbac.DB(tx)).AssignRole(ctx, user, "Cashier")
```

## Middleware

```go
mw := rbac.Middleware{
	RBAC: r,
	Subject: func(r *http.Request) (rbac.Subject, bool) {
		u := auth.UserFrom(r.Context())
		return u, u != nil
	},
}

router.With(mw.Require("orders.view", "orders.edit")).Get("/orders", list) // any of them
```

`RequireAll` wants every permission, `RequireRole` any of the roles. Set `Deny`
to answer in your own format; the default is a plain 401, 403 or 500.

## Teams

- A user in no team can do nothing, and a change without a team fails with
  `ErrNoTeam`. A forgotten team never turns into a global role.
- `rbac.Global()` holds roles every team can use. A team can assign them but
  not change them.
- A team cannot see, assign or change another team's roles.

## What your application must check

The package answers what a user may do. Who may *change* that is your rule, so
check it before calling a method that writes. In particular:

- **`AssignRole` can assign the super role.** Do not pass it role names from a
  form without checking the person may grant them.
- Usually nobody should grant a permission they do not have: compare with
  `Granted` first.

`CreateRole` and `RenameRole` refuse the super role's name, so a role form
cannot make one. Use `CreateSuperRole` when a team signs up.

## Coming from Laravel

Set the options to match `config/permission.php`:

| Laravel | Options |
| --- | --- |
| `teams`, `team_foreign_key` | `Teams`, `TeamColumn` |
| guard | `Guard` (default `web`) |
| `table_names` | `Tables` |
| `model_morph_key` | `SubjectColumn` |
| the user model or its morph map name | `SubjectType` (default `App\Models\User`) |
| `Gate::before` for a super admin | `SuperRole` |

While a Laravel application still uses the same tables, clear its permission
cache after changing roles from Go.

Not supported: wildcard permissions, UUID keys, custom `role_pivot_key` /
`permission_pivot_key`, and databases other than Postgres.

## Tests

```sh
docker run -d --rm --name rbac-pgtest -e POSTGRES_PASSWORD=test \
  -e POSTGRES_DB=rbac_test -p 127.0.0.1:55433:5432 postgres:16-alpine

RBAC_TEST_DATABASE_URL='postgres://postgres:test@127.0.0.1:55433/rbac_test?sslmode=disable' \
  go test -race ./...
```

Without the variable the tests are skipped. `TestSpatieParity` replays random
changes recorded from the real Spatie package (`testdata/spatie.json`) and
compares the schema, the rows and every user's permissions after each one.
`testdata/spatie.php` records them again.

## License

MIT, see [LICENSE](LICENSE).
