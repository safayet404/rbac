package rbac

import (
	"context"
	"strconv"
)

// AssignRole gives the subject roles in its team, the team's own or global
// ones; those it has stay. When one does not exist nothing changes:
// ErrRoleNotFound.
//
// The super role can be assigned like any other, so check that whoever
// asks may do that.
func (r *RBAC) AssignRole(ctx context.Context, s Subject, roles ...string) error {
	return r.editSubject(ctx, s, r.subRoles, "role_id", (*RBAC).assignable, roles, false, true)
}

// RemoveRole takes roles from the subject in its team.
func (r *RBAC) RemoveRole(ctx context.Context, s Subject, roles ...string) error {
	return r.editSubject(ctx, s, r.subRoles, "role_id", (*RBAC).usable, roles, true, false)
}

// SyncRoles makes these the subject's only roles in its team; with none
// given it has none. Its roles in other teams stay.
func (r *RBAC) SyncRoles(ctx context.Context, s Subject, roles ...string) error {
	return r.editSubject(ctx, s, r.subRoles, "role_id", (*RBAC).assignable, roles, true, true)
}

// GiveDirect gives the subject permissions in its team without a role;
// those it has stay.
func (r *RBAC) GiveDirect(ctx context.Context, s Subject, permissions ...string) error {
	return r.editSubject(ctx, s, r.subPerms, "permission_id", (*RBAC).permissionsFor, permissions, false, true)
}

// RevokeDirect takes direct permissions from the subject in its team. What
// its roles give stays.
func (r *RBAC) RevokeDirect(ctx context.Context, s Subject, permissions ...string) error {
	return r.editSubject(ctx, s, r.subPerms, "permission_id", (*RBAC).permissionsFor, permissions, true, false)
}

// SyncDirect makes these the subject's only direct permissions in its
// team; with none given it has none.
func (r *RBAC) SyncDirect(ctx context.Context, s Subject, permissions ...string) error {
	return r.editSubject(ctx, s, r.subPerms, "permission_id", (*RBAC).permissionsFor, permissions, true, true)
}

// Forget removes all the subject's roles and direct permissions, in every
// team. Call it when the subject is deleted: no foreign key does.
func (r *RBAC) Forget(ctx context.Context, s Subject) error {
	ref, _, err := r.ref(s)
	if err != nil {
		return err
	}
	return r.tx(ctx, func(r *RBAC) error {
		for _, table := range []string{r.subRoles, r.subPerms} {
			var p params
			if err := r.db.Exec(ctx, `DELETE FROM `+table+` WHERE model_type = `+p.text(ref.Type)+` AND `+r.subject+` = `+p.int(ref.ID), p...); err != nil {
				return err
			}
		}
		return nil
	})
}

// editSubject changes the subject's rows of a pivot table, as editRole
// does a role's.
func (r *RBAC) editSubject(ctx context.Context, s Subject, table, column string,
	find func(*RBAC, context.Context, Ref, []string) ([]int64, error), names []string, remove, add bool,
) error {
	ref, inTeam, err := r.ref(s)
	if err != nil {
		return err
	}
	if !inTeam {
		return ErrNoTeam
	}
	return r.tx(ctx, func(r *RBAC) error {
		// Two syncs at once would otherwise leave both lists.
		if err := r.lock(ctx, "subject", ref.Type, strconv.FormatInt(ref.ID, 10)); err != nil {
			return err
		}
		ids, err := find(r, ctx, ref, names)
		if err != nil {
			return err
		}
		if remove {
			var p params
			q := `DELETE FROM ` + table + ` WHERE model_type = ` + p.text(ref.Type) + ` AND ` + r.subject + ` = ` + p.int(ref.ID)
			if r.o.Teams {
				q += ` AND ` + r.team + ` = ` + p.int(ref.Team.id)
			}
			if !add {
				q += ` AND ` + column + ` = ANY(` + p.ints(ids) + `)`
			}
			if err := r.db.Exec(ctx, q, p...); err != nil {
				return err
			}
		}
		if !add || len(ids) == 0 {
			return nil
		}
		var p params
		cols, vals := column+`, model_type, `+r.subject, `x, `+p.text(ref.Type)+`, `+p.int(ref.ID)
		if r.o.Teams {
			cols += `, ` + r.team
			vals += `, ` + p.int(ref.Team.id)
		}
		return r.db.Exec(ctx, `INSERT INTO `+table+` (`+cols+`)
SELECT `+vals+` FROM unnest(`+p.ints(ids)+`) AS x ON CONFLICT DO NOTHING`, p...)
	})
}

func (r *RBAC) permissionsFor(ctx context.Context, _ Ref, names []string) ([]int64, error) {
	return r.permissionIDs(ctx, names)
}

// usable is the IDs of every role with one of the names that the
// subject's team can use.
func (r *RBAC) usable(ctx context.Context, ref Ref, names []string) ([]int64, error) {
	return r.roleIDs(ctx, ref, names, `SELECT r.name, r.id`, ``)
}

// assignable is one role per name: the team's own before a global one, if
// tables written elsewhere have both.
func (r *RBAC) assignable(ctx context.Context, ref Ref, names []string) ([]int64, error) {
	order := ` ORDER BY r.name, r.id`
	if r.o.Teams {
		order = ` ORDER BY r.name, r.` + r.team + ` NULLS LAST, r.id`
	}
	return r.roleIDs(ctx, ref, names, `SELECT DISTINCT ON (r.name) r.name, r.id`, order)
}

func (r *RBAC) roleIDs(ctx context.Context, ref Ref, names []string, sel, order string) ([]int64, error) {
	if len(names) == 0 {
		return nil, nil
	}
	var p params
	q := sel + ` FROM ` + r.roles + ` r WHERE r.name = ANY(` + p.texts(names) + `) AND r.guard_name = ` + p.text(r.o.Guard)
	if r.o.Teams {
		q += ` AND (r.` + r.team + ` IS NULL OR r.` + r.team + ` = ` + p.int(ref.Team.id) + `)`
	}
	return r.idsByName(ctx, q+order, p, names, ErrRoleNotFound)
}
