package rbac

import "context"

// held is the CTE of the roles a subject holds in its team: assigned in
// the team, on a role that is the team's own or global.
func (r *RBAC) held(p *params, ref Ref) string {
	q := `WITH held AS (
	SELECT r.id, r.name FROM ` + r.subRoles + ` sr JOIN ` + r.roles + ` r ON r.id = sr.role_id
	WHERE sr.model_type = ` + p.text(ref.Type) + ` AND sr.` + r.subject + ` = ` + p.int(ref.ID)
	if r.o.Teams {
		team := p.int(ref.Team.id)
		q += ` AND sr.` + r.team + ` = ` + team + ` AND (r.` + r.team + ` IS NULL OR r.` + r.team + ` = ` + team + `)`
	}
	return q + ")\n"
}

// has is the condition that permission row pm is held through a role or directly.
func (r *RBAC) has(p *params, ref Ref) string {
	q := `(EXISTS (SELECT 1 FROM ` + r.rolePerms + ` rp JOIN held ON held.id = rp.role_id WHERE rp.permission_id = pm.id)
	OR EXISTS (SELECT 1 FROM ` + r.subPerms + ` sp WHERE sp.permission_id = pm.id
		AND sp.model_type = ` + p.text(ref.Type) + ` AND sp.` + r.subject + ` = ` + p.int(ref.ID)
	if r.o.Teams {
		q += ` AND sp.` + r.team + ` = ` + p.int(ref.Team.id)
	}
	return q + `))`
}

// super is the condition that the subject holds the super role.
func (r *RBAC) super(p *params) string {
	if r.o.SuperRole == "" {
		return "false"
	}
	return `EXISTS (SELECT 1 FROM held WHERE held.name = ` + p.text(r.o.SuperRole) + `)`
}

// Can reports whether the subject has the permission in its team: through
// a role, directly, or by holding the super role. A permission that does
// not exist is denied.
func (r *RBAC) Can(ctx context.Context, s Subject, permission string) (bool, error) {
	return r.CanAny(ctx, s, permission)
}

// CanAny reports whether the subject has at least one of the permissions.
// With none given it is false.
func (r *RBAC) CanAny(ctx context.Context, s Subject, permissions ...string) (bool, error) {
	set, err := r.Granted(ctx, s, permissions...)
	return err == nil && set.CanAny(permissions...), err
}

// CanAll reports whether the subject has every one of the permissions.
// With none given it is false.
func (r *RBAC) CanAll(ctx context.Context, s Subject, permissions ...string) (bool, error) {
	set, err := r.Granted(ctx, s, permissions...)
	return err == nil && set.CanAll(permissions...), err
}

// Granted is which of the permissions the subject has, in one query. Use
// it when a page or a request checks several.
func (r *RBAC) Granted(ctx context.Context, s Subject, permissions ...string) (Set, error) {
	ref, inTeam, err := r.ref(s)
	if err != nil {
		return nil, err
	}
	out := Set{}
	if !inTeam || len(permissions) == 0 {
		return out, nil
	}
	// One name is compared as itself, not as a list of one: Postgres guesses
	// a list's length, and then plans the query anew on every call instead
	// of keeping its plan, which costs more than running it.
	var p params
	q := r.held(&p, ref)
	if r.o.SuperRole != "" {
		q += `SELECT NULL AS name WHERE ` + r.super(&p) + ` UNION ALL `
	}
	q += `SELECT pm.name FROM ` + r.perms + ` pm WHERE pm.guard_name = ` + p.text(r.o.Guard) + ` AND pm.name = `
	if len(permissions) == 1 {
		q += p.text(permissions[0])
	} else {
		q += `ANY(` + p.texts(permissions) + `)`
	}
	names, err := column[*string](ctx, r, q+` AND `+r.has(&p, ref), p)
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		if n == nil { // the super role: everything asked
			for _, n := range permissions {
				out[n] = struct{}{}
			}
			break
		}
		out[*n] = struct{}{}
	}
	return out, nil
}

// Set is the permissions Granted found. A nil Set has none.
type Set map[string]struct{}

// Can reports whether the permission is in the set.
func (s Set) Can(permission string) bool {
	_, ok := s[permission]
	return ok
}

// CanAny reports whether any of the permissions is; false for none given.
func (s Set) CanAny(permissions ...string) bool {
	for _, n := range permissions {
		if s.Can(n) {
			return true
		}
	}
	return false
}

// CanAll reports whether all of the permissions are; false for none given.
func (s Set) CanAll(permissions ...string) bool {
	for _, n := range permissions {
		if !s.Can(n) {
			return false
		}
	}
	return len(permissions) > 0
}

// HasRole reports whether the subject holds at least one of the roles in
// its team. Holding the super role does not count as holding another.
func (r *RBAC) HasRole(ctx context.Context, s Subject, roles ...string) (bool, error) {
	held, err := r.RolesOf(ctx, s)
	if err != nil {
		return false, err
	}
	for _, h := range held {
		for _, want := range roles {
			if h == want {
				return true, nil
			}
		}
	}
	return false, nil
}

// RolesOf is the names of the roles the subject holds in its team, sorted.
func (r *RBAC) RolesOf(ctx context.Context, s Subject) ([]string, error) {
	ref, inTeam, err := r.ref(s)
	if err != nil {
		return nil, err
	}
	if !inTeam {
		return []string{}, nil
	}
	var p params
	return column[string](ctx, r, r.held(&p, ref)+`SELECT DISTINCT name FROM held ORDER BY name`, p)
}

// PermissionsOf is the names of every permission the subject has, sorted:
// for a holder of the super role, all there are.
func (r *RBAC) PermissionsOf(ctx context.Context, s Subject) ([]string, error) {
	ref, inTeam, err := r.ref(s)
	if err != nil {
		return nil, err
	}
	if !inTeam {
		return []string{}, nil
	}
	var p params
	q := r.held(&p, ref) + `SELECT pm.name FROM ` + r.perms + ` pm WHERE pm.guard_name = ` + p.text(r.o.Guard) +
		` AND (` + r.super(&p) + ` OR ` + r.has(&p, ref) + `) ORDER BY pm.name`
	return column[string](ctx, r, q, p)
}

// Holders is the IDs of the subjects (of Options.SubjectType) that have
// the permission in the team, sorted: who to notify, for example. It knows
// nothing of the application's users, so leave out inactive ones yourself.
func (r *RBAC) Holders(ctx context.Context, team Team, permission string) ([]int64, error) {
	if err := r.place(team); err != nil {
		return nil, err
	}
	if r.o.Teams && team.global {
		return nil, ErrNoTeam // roles are held in a team, never globally
	}
	var p params
	typ, guard, name := p.text(r.o.SubjectType), p.text(r.o.Guard), p.text(permission)
	inRoles, inPerms := "", ""
	if r.o.Teams {
		t := p.int(team.id)
		inRoles = ` AND sr.` + r.team + ` = ` + t + ` AND (r.` + r.team + ` IS NULL OR r.` + r.team + ` = ` + t + `)`
		inPerms = ` AND sp.` + r.team + ` = ` + t
	}
	super := ""
	if r.o.SuperRole != "" {
		super = `r.name = ` + p.text(r.o.SuperRole) + ` OR `
	}
	q := `WITH pm AS (SELECT id FROM ` + r.perms + ` WHERE name = ` + name + ` AND guard_name = ` + guard + `)
SELECT sr.` + r.subject + ` AS id FROM ` + r.subRoles + ` sr JOIN ` + r.roles + ` r ON r.id = sr.role_id
WHERE sr.model_type = ` + typ + inRoles + ` AND (` + super + `EXISTS (
	SELECT 1 FROM ` + r.rolePerms + ` rp JOIN pm ON pm.id = rp.permission_id WHERE rp.role_id = r.id))
UNION
SELECT sp.` + r.subject + ` FROM ` + r.subPerms + ` sp JOIN pm ON pm.id = sp.permission_id
WHERE sp.model_type = ` + typ + inPerms + `
ORDER BY id`
	return column[int64](ctx, r, q, p)
}
