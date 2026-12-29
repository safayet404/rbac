package rbac

import (
	"context"
	"strings"
)

// Schema is the SQL that creates the tables, for the application's own
// migrations: the same tables, keys and index names as Spatie's migration
// makes on Postgres. Each statement leaves alone what exists.
func (r *RBAC) Schema() string { return strings.Join(r.schema(), ";\n\n") + ";\n" }

// DropSchema is the SQL that removes the tables and all that is in them.
func (r *RBAC) DropSchema() string {
	return `DROP TABLE IF EXISTS ` + strings.Join([]string{r.rolePerms, r.subRoles, r.subPerms, r.roles, r.perms}, ", ") + ";\n"
}

// Migrate runs Schema in a transaction. On tables that exist, Laravel's
// included, it changes nothing.
func (r *RBAC) Migrate(ctx context.Context) error {
	return r.tx(ctx, func(r *RBAC) error {
		if err := r.lock(ctx, "schema"); err != nil {
			return err
		}
		for _, q := range r.schema() {
			if err := r.db.Exec(ctx, q); err != nil {
				return err
			}
		}
		return nil
	})
}

func (r *RBAC) schema() []string {
	t := r.o.Tables
	// Index and key names carry the table name, without its schema.
	name := func(table, suffix string) string {
		return `"` + table[strings.LastIndexByte(table, '.')+1:] + suffix + `"`
	}
	roleTeam, roleUnique, roleUniqueName := "", `name, guard_name`, name(t.Roles, "_name_guard_name_unique")
	if r.o.Teams {
		roleTeam = "\n\t" + r.team + ` bigint,`
		roleUnique = r.team + `, name, guard_name`
		roleUniqueName = name(t.Roles, "_"+r.o.TeamColumn+"_name_guard_name_unique")
	}
	out := []string{
		`CREATE TABLE IF NOT EXISTS ` + r.perms + ` (
	id bigserial PRIMARY KEY,
	name varchar(255) NOT NULL,
	guard_name varchar(255) NOT NULL,
	created_at timestamp(0),
	updated_at timestamp(0),
	CONSTRAINT ` + name(t.Permissions, "_name_guard_name_unique") + ` UNIQUE (name, guard_name)
)`,
		`CREATE TABLE IF NOT EXISTS ` + r.roles + ` (
	id bigserial PRIMARY KEY,` + roleTeam + `
	name varchar(255) NOT NULL,
	guard_name varchar(255) NOT NULL,
	created_at timestamp(0),
	updated_at timestamp(0),
	CONSTRAINT ` + roleUniqueName + ` UNIQUE (` + roleUnique + `)
)`,
	}
	if r.o.Teams {
		out = append(out, `CREATE INDEX IF NOT EXISTS `+name(t.Roles, "_team_foreign_key_index")+` ON `+r.roles+` (`+r.team+`)`)
	}
	for _, x := range []struct{ raw, table, key, ref string }{
		{t.SubjectPermissions, r.subPerms, "permission_id", r.perms},
		{t.SubjectRoles, r.subRoles, "role_id", r.roles},
	} {
		team, primary := "", ""
		if r.o.Teams {
			team = "\n\t" + r.team + ` bigint NOT NULL,`
			primary = r.team + `, `
		}
		out = append(out, `CREATE TABLE IF NOT EXISTS `+x.table+` (
	`+x.key+` bigint NOT NULL CONSTRAINT `+name(x.raw, "_"+x.key+"_foreign")+` REFERENCES `+x.ref+` (id) ON DELETE CASCADE,
	model_type varchar(255) NOT NULL,
	`+r.subject+` bigint NOT NULL,`+team+`
	PRIMARY KEY (`+primary+x.key+`, `+r.subject+`, model_type)
)`,
			`CREATE INDEX IF NOT EXISTS `+name(x.raw, "_model_id_model_type_index")+` ON `+x.table+` (`+r.subject+`, model_type)`)
		if r.o.Teams {
			out = append(out, `CREATE INDEX IF NOT EXISTS `+name(x.raw, "_team_foreign_key_index")+` ON `+x.table+` (`+r.team+`)`)
		}
	}
	return append(out, `CREATE TABLE IF NOT EXISTS `+r.rolePerms+` (
	permission_id bigint NOT NULL CONSTRAINT `+name(t.RolePermissions, "_permission_id_foreign")+` REFERENCES `+r.perms+` (id) ON DELETE CASCADE,
	role_id bigint NOT NULL CONSTRAINT `+name(t.RolePermissions, "_role_id_foreign")+` REFERENCES `+r.roles+` (id) ON DELETE CASCADE,
	PRIMARY KEY (permission_id, role_id)
)`)
}
