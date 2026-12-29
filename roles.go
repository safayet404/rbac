package rbac

import (
	"context"
	"fmt"
	"slices"
)

// Role is a stored role.
type Role struct {
	ID   int64
	Name string
	// Team is where it lives: a team, or Global.
	Team Team
	// Permissions are the names it holds, sorted. The super role passes
	// every check whatever is listed here.
	Permissions []string
}

const now = `date_trunc('second', now() AT TIME ZONE 'utc')`

// CreateRole adds a role to a team, or to all of them with Global.
// ErrRoleExists when the team or the global roles have the name already; a
// global role's name must be free in every team.
func (r *RBAC) CreateRole(ctx context.Context, team Team, name string) (Role, error) {
	if r.isSuper(name) {
		return Role{}, ErrSuperRole
	}
	return r.createRole(ctx, team, name)
}

// CreateSuperRole adds the role named Options.SuperRole. It is apart from
// CreateRole so that a role form can never make one.
func (r *RBAC) CreateSuperRole(ctx context.Context, team Team) (Role, error) {
	if r.o.SuperRole == "" {
		return Role{}, ErrSuperRole
	}
	return r.createRole(ctx, team, r.o.SuperRole)
}

func (r *RBAC) isSuper(name string) bool { return r.o.SuperRole != "" && name == r.o.SuperRole }

func (r *RBAC) createRole(ctx context.Context, team Team, name string) (Role, error) {
	if err := r.place(team); err != nil {
		return Role{}, err
	}
	if err := checkName(name); err != nil {
		return Role{}, err
	}
	role := Role{Name: name, Team: Team{id: team.id, global: team.id == 0}, Permissions: []string{}}
	err := r.tx(ctx, func(r *RBAC) error {
		if err := r.nameFree(ctx, team, name); err != nil {
			return err
		}
		var p params
		cols, vals := `name, guard_name, created_at, updated_at`, p.text(name)+`, `+p.text(r.o.Guard)+`, `+now+`, `+now
		if r.o.Teams && team.id != 0 {
			cols += `, ` + r.team
			vals += `, ` + p.int(team.id)
		}
		ids, err := column[int64](ctx, r, `INSERT INTO `+r.roles+` (`+cols+`) VALUES (`+vals+`) RETURNING id`, p)
		if err != nil {
			return err
		}
		role.ID = ids[0]
		return nil
	})
	if err != nil {
		return Role{}, err
	}
	return role, nil
}

// nameFree is ErrRoleExists when a role in the team, or a global one, has
// the name; for a global role, when any team has it. Two writers of one
// name wait for each other: the unique index alone misses global roles.
func (r *RBAC) nameFree(ctx context.Context, team Team, name string) error {
	if err := r.lock(ctx, "role", r.o.Guard, name); err != nil {
		return err
	}
	var p params
	q := `SELECT id FROM ` + r.roles + ` WHERE name = ` + p.text(name) + ` AND guard_name = ` + p.text(r.o.Guard)
	if r.o.Teams && team.id != 0 {
		q += ` AND (` + r.team + ` IS NULL OR ` + r.team + ` = ` + p.int(team.id) + `)`
	}
	ids, err := column[int64](ctx, r, q+` LIMIT 1`, p)
	if err != nil {
		return err
	}
	if len(ids) > 0 {
		return fmt.Errorf("%w: %q", ErrRoleExists, name)
	}
	return nil
}

// ownRole is the ID of the role with the name in exactly this place, its
// row locked: a team cannot change a global role or another team's.
func (r *RBAC) ownRole(ctx context.Context, team Team, name string) (int64, error) {
	if err := r.place(team); err != nil {
		return 0, err
	}
	if r.isSuper(name) {
		return 0, ErrSuperRole
	}
	var p params
	q := `SELECT id FROM ` + r.roles + ` WHERE name = ` + p.text(name) + ` AND guard_name = ` + p.text(r.o.Guard)
	switch {
	case r.o.Teams && team.id != 0:
		q += ` AND ` + r.team + ` = ` + p.int(team.id)
	case r.o.Teams:
		q += ` AND ` + r.team + ` IS NULL`
	}
	ids, err := column[int64](ctx, r, q+` ORDER BY id LIMIT 1 FOR UPDATE`, p)
	if err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, fmt.Errorf("%w: %q", ErrRoleNotFound, name)
	}
	return ids[0], nil
}

// RenameRole changes a role's name; who holds it and what it may do stay.
func (r *RBAC) RenameRole(ctx context.Context, team Team, name, to string) error {
	if r.isSuper(to) {
		return ErrSuperRole
	}
	if err := checkName(to); err != nil {
		return err
	}
	return r.tx(ctx, func(r *RBAC) error {
		id, err := r.ownRole(ctx, team, name)
		if err != nil || name == to {
			return err
		}
		if err := r.nameFree(ctx, team, to); err != nil {
			return err
		}
		var p params
		return r.db.Exec(ctx, `UPDATE `+r.roles+` SET name = `+p.text(to)+`, updated_at = `+now+` WHERE id = `+p.int(id), p...)
	})
}

// DeleteRole removes a role, from everyone who holds it too. To refuse
// that, look at RoleCounts first.
func (r *RBAC) DeleteRole(ctx context.Context, team Team, name string) error {
	return r.tx(ctx, func(r *RBAC) error {
		id, err := r.ownRole(ctx, team, name)
		if err != nil {
			return err
		}
		// The foreign keys cascade; said here too, for tables without them.
		for _, q := range []string{
			`DELETE FROM ` + r.rolePerms + ` WHERE role_id = $1`,
			`DELETE FROM ` + r.subRoles + ` WHERE role_id = $1`,
			`DELETE FROM ` + r.roles + ` WHERE id = $1`,
		} {
			if err := r.db.Exec(ctx, q, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// Roles is the roles a team can use, its own and the global ones, by name,
// each with its permissions. With Global it is the global ones only.
func (r *RBAC) Roles(ctx context.Context, team Team) ([]Role, error) {
	return r.findRoles(ctx, team, func(*params) string { return "" })
}

// FindRole is the role with the name that the team can use: its own, else
// the global one.
func (r *RBAC) FindRole(ctx context.Context, team Team, name string) (Role, error) {
	return r.findRole(ctx, team, name, func(p *params) string { return ` AND r.name = ` + p.text(name) })
}

// RoleByID is the role with the ID, when the team can use it. Another
// team's is ErrRoleNotFound.
func (r *RBAC) RoleByID(ctx context.Context, team Team, id int64) (Role, error) {
	return r.findRole(ctx, team, id, func(p *params) string { return ` AND r.id = ` + p.int(id) })
}

func (r *RBAC) findRole(ctx context.Context, team Team, what any, where func(*params) string) (Role, error) {
	roles, err := r.findRoles(ctx, team, where)
	if err != nil {
		return Role{}, err
	}
	if len(roles) == 0 {
		return Role{}, fmt.Errorf("%w: %v", ErrRoleNotFound, what)
	}
	return roles[0], nil
}

func (r *RBAC) findRoles(ctx context.Context, team Team, where func(*params) string) ([]Role, error) {
	if err := r.place(team); err != nil {
		return nil, err
	}
	var p params
	teamCol, own := `NULL::bigint`, ""
	if r.o.Teams {
		teamCol = `r.` + r.team
		own = ` AND (r.` + r.team + ` IS NULL`
		if team.id != 0 {
			own += ` OR r.` + r.team + ` = ` + p.int(team.id)
		}
		own += `)`
	}
	// One row per permission; a team's own role before a global namesake.
	q := `SELECT r.id, r.name, ` + teamCol + `, pm.name FROM ` + r.roles + ` r
LEFT JOIN ` + r.rolePerms + ` rp ON rp.role_id = r.id
LEFT JOIN ` + r.perms + ` pm ON pm.id = rp.permission_id
WHERE r.guard_name = ` + p.text(r.o.Guard) + own + where(&p) + `
ORDER BY r.name, ` + teamCol + ` NULLS LAST, r.id, pm.name`
	out := []Role{}
	err := r.each(ctx, q, p, func(scan func(...any) error) error {
		var id int64
		var name string
		var teamID *int64
		var perm *string
		if err := scan(&id, &name, &teamID, &perm); err != nil {
			return err
		}
		if n := len(out); n == 0 || out[n-1].ID != id {
			t := Global()
			if teamID != nil {
				t = Team{id: *teamID}
			}
			out = append(out, Role{ID: id, Name: name, Team: t, Permissions: []string{}})
		}
		if perm != nil {
			role := &out[len(out)-1]
			role.Permissions = append(role.Permissions, *perm)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// RoleCounts is how many subjects hold each role in the team, by role ID.
// With Global it counts the global roles' holders across all teams. A
// role nobody holds is not in the map.
func (r *RBAC) RoleCounts(ctx context.Context, team Team) (map[int64]int64, error) {
	if err := r.place(team); err != nil {
		return nil, err
	}
	var p params
	q := `SELECT sr.role_id, count(*) FROM ` + r.subRoles + ` sr JOIN ` + r.roles + ` r ON r.id = sr.role_id
WHERE r.guard_name = ` + p.text(r.o.Guard)
	switch {
	case r.o.Teams && team.id != 0:
		t := p.int(team.id)
		q += ` AND sr.` + r.team + ` = ` + t + ` AND (r.` + r.team + ` IS NULL OR r.` + r.team + ` = ` + t + `)`
	case r.o.Teams:
		q += ` AND r.` + r.team + ` IS NULL`
	}
	out := map[int64]int64{}
	err := r.each(ctx, q+` GROUP BY sr.role_id`, p, func(scan func(...any) error) error {
		var id, n int64
		if err := scan(&id, &n); err != nil {
			return err
		}
		out[id] = n
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// GivePermission adds permissions to a role; those it has stay. When one
// does not exist nothing changes: ErrPermissionNotFound.
func (r *RBAC) GivePermission(ctx context.Context, team Team, role string, permissions ...string) error {
	return r.editRole(ctx, team, role, permissions, false, true)
}

// RevokePermission takes permissions from a role.
func (r *RBAC) RevokePermission(ctx context.Context, team Team, role string, permissions ...string) error {
	return r.editRole(ctx, team, role, permissions, true, false)
}

// SyncPermissions makes these the role's only permissions; with none given
// it has none.
func (r *RBAC) SyncPermissions(ctx context.Context, team Team, role string, permissions ...string) error {
	return r.editRole(ctx, team, role, permissions, true, true)
}

// editRole: remove alone takes the named ones, add alone adds them, both
// replace what is there.
func (r *RBAC) editRole(ctx context.Context, team Team, role string, permissions []string, remove, add bool) error {
	return r.tx(ctx, func(r *RBAC) error {
		id, err := r.ownRole(ctx, team, role)
		if err != nil {
			return err
		}
		ids, err := r.permissionIDs(ctx, permissions)
		if err != nil {
			return err
		}
		if remove {
			var p params
			q := `DELETE FROM ` + r.rolePerms + ` WHERE role_id = ` + p.int(id)
			if !add {
				q += ` AND permission_id = ANY(` + p.ints(ids) + `)`
			}
			if err := r.db.Exec(ctx, q, p...); err != nil {
				return err
			}
		}
		if !add || len(ids) == 0 {
			return nil
		}
		var p params
		return r.db.Exec(ctx, `INSERT INTO `+r.rolePerms+` (permission_id, role_id)
SELECT x, `+p.int(id)+` FROM unnest(`+p.ints(ids)+`) AS x ON CONFLICT DO NOTHING`, p...)
	})
}

// permissionIDs is each name's ID, or ErrPermissionNotFound with the first
// that has none.
func (r *RBAC) permissionIDs(ctx context.Context, names []string) ([]int64, error) {
	if len(names) == 0 {
		return nil, nil
	}
	var p params
	q := `SELECT name, id FROM ` + r.perms + ` WHERE name = ANY(` + p.texts(names) + `) AND guard_name = ` + p.text(r.o.Guard)
	return r.idsByName(ctx, q, p, names, ErrPermissionNotFound)
}

func (r *RBAC) idsByName(ctx context.Context, q string, p params, names []string, missing error) ([]int64, error) {
	found := map[string]bool{}
	var ids []int64
	err := r.each(ctx, q, p, func(scan func(...any) error) error {
		var name string
		var id int64
		if err := scan(&name, &id); err != nil {
			return err
		}
		found[name] = true
		ids = append(ids, id)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if i := slices.IndexFunc(names, func(n string) bool { return !found[n] }); i >= 0 {
		return nil, fmt.Errorf("%w: %q", missing, names[i])
	}
	return ids, nil
}

// CreatePermissions adds the permissions that do not exist yet; the rest
// stay as they are. Call it at deploy with the application's full list.
func (r *RBAC) CreatePermissions(ctx context.Context, names ...string) error {
	for _, n := range names {
		if err := checkName(n); err != nil {
			return err
		}
	}
	if len(names) == 0 {
		return nil
	}
	var p params
	return r.db.Exec(ctx, `INSERT INTO `+r.perms+` (name, guard_name, created_at, updated_at)
SELECT n.name, `+p.text(r.o.Guard)+`, `+now+`, `+now+` FROM unnest(`+p.texts(names)+`) WITH ORDINALITY AS n(name, i) ORDER BY n.i
ON CONFLICT (name, guard_name) DO NOTHING`, p...)
}

// Permissions is the names of every permission, sorted.
func (r *RBAC) Permissions(ctx context.Context) ([]string, error) {
	var p params
	return column[string](ctx, r, `SELECT name FROM `+r.perms+` WHERE guard_name = `+p.text(r.o.Guard)+` ORDER BY name`, p)
}

// DeletePermission removes a permission from every role and subject in
// every team.
func (r *RBAC) DeletePermission(ctx context.Context, name string) error {
	return r.tx(ctx, func(r *RBAC) error {
		ids, err := r.permissionIDs(ctx, []string{name})
		if err != nil {
			return err
		}
		for _, q := range []string{
			`DELETE FROM ` + r.rolePerms + ` WHERE permission_id = $1`,
			`DELETE FROM ` + r.subPerms + ` WHERE permission_id = $1`,
			`DELETE FROM ` + r.perms + ` WHERE id = $1`,
		} {
			if err := r.db.Exec(ctx, q, ids[0]); err != nil {
				return err
			}
		}
		return nil
	})
}
