<?php
// Records what the real spatie/laravel-permission does: random role and
// permission changes, and after each one the tables' content and what every
// user may do. TestSpatieParity replays the changes in Go and compares.
//
//   php testdata/spatie.php <vendor dir> <port of a throwaway Postgres> > testdata/spatie.json
//
// It uses only the vendor directory of a Laravel app, not the app or its
// .env, and wipes the public schema of database rbac_test on 127.0.0.1.

use Illuminate\Config\Repository;
use Illuminate\Foundation\Application;
use Illuminate\Foundation\Auth\User as Authenticatable;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Facade;
use Illuminate\Support\Facades\Schema;
use Spatie\Permission\Exceptions\PermissionDoesNotExist;
use Spatie\Permission\Exceptions\RoleAlreadyExists;
use Spatie\Permission\Exceptions\RoleDoesNotExist;
use Spatie\Permission\Models\Permission;
use Spatie\Permission\Models\Role;
use Spatie\Permission\PermissionRegistrar;
use Spatie\Permission\PermissionServiceProvider;
use Spatie\Permission\Traits\HasRoles;

[, $vendor, $port] = $argv;
require $vendor.'/autoload.php';

class RbacUser extends Authenticatable
{
    use HasRoles;

    protected $table = 'users';

    public function getMorphClass()
    {
        return 'App\Models\User';
    }
}

function record(string $vendor, int $port, bool $teams, int $seed, int $steps): array
{
    mt_srand($seed);
    $permission = require $vendor.'/spatie/laravel-permission/config/permission.php';
    $permission['teams'] = $teams;
    $app = new Application(sys_get_temp_dir().'/rbac-spatie');
    $app->instance('config', new Repository([
        'app' => ['key' => str_repeat('x', 32), 'cipher' => 'AES-256-CBC', 'timezone' => 'UTC', 'locale' => 'en', 'fallback_locale' => 'en'],
        'auth' => [
            'defaults' => ['guard' => 'web'],
            'guards' => ['web' => ['driver' => 'session', 'provider' => 'users']],
            'providers' => ['users' => ['driver' => 'eloquent', 'model' => RbacUser::class]],
        ],
        'cache' => ['default' => 'array', 'stores' => ['array' => ['driver' => 'array']]],
        'database' => ['default' => 'pgsql', 'connections' => ['pgsql' => [
            'driver' => 'pgsql', 'host' => '127.0.0.1', 'port' => $port, 'database' => 'rbac_test',
            'username' => 'postgres', 'password' => 'test', 'charset' => 'utf8', 'search_path' => 'public',
        ]]],
        'permission' => $permission,
    ]));
    Facade::clearResolvedInstances();
    Facade::setFacadeApplication($app);
    foreach ([Illuminate\Filesystem\FilesystemServiceProvider::class, Illuminate\Cache\CacheServiceProvider::class,
        Illuminate\Database\DatabaseServiceProvider::class, Illuminate\Translation\TranslationServiceProvider::class, Illuminate\Auth\AuthServiceProvider::class,
        PermissionServiceProvider::class] as $p) {
        $app->register($p);
    }
    $app->boot();

    DB::statement('DROP SCHEMA public CASCADE');
    DB::statement('CREATE SCHEMA public');
    (require $vendor.'/spatie/laravel-permission/database/migrations/create_permission_tables.php.stub')->up();
    $schema = [
        'columns' => array_column(DB::select("SELECT table_name||'.'||column_name||' '||udt_name||' '||coalesce(character_maximum_length::text, datetime_precision::text, '')||' '||is_nullable AS x
            FROM information_schema.columns WHERE table_schema = 'public' ORDER BY 1"), 'x'),
        'constraints' => array_column(DB::select("SELECT conrelid::regclass||' '||conname||' '||pg_get_constraintdef(oid) AS x
            FROM pg_constraint WHERE connamespace = 'public'::regnamespace AND contype <> 'n' ORDER BY 1"), 'x'),
        'indexes' => array_column(DB::select("SELECT replace(indexdef, 'public.', '') AS x FROM pg_indexes WHERE schemaname = 'public' ORDER BY 1"), 'x'),
    ];

    $registrar = $app->make(PermissionRegistrar::class);
    $setTeam = function (?int $team) use ($registrar, $teams) {
        if ($teams) {
            $registrar->setPermissionsTeamId($team);
        }
    };
    $pick = fn (array $xs) => $xs[mt_rand(0, count($xs) - 1)];
    $some = function (array $xs, int $max) {
        shuffle($xs);

        return array_slice($xs, 0, mt_rand(0, $max));
    };
    $user = function (int $id) {
        $u = new RbacUser;
        $u->forceFill(['id' => $id]);
        $u->exists = true;

        return $u;
    };

    $perms = ['a.view', 'a.edit', 'b.view', 'b.edit', 'it\'s "odd", \\{ok}'];
    $teamIds = $teams ? [1, 2] : [0];
    $userIds = [1, 2, 3];
    $askable = [...$perms, 'missing', 'other.guard'];

    $steps0 = [];
    $step = function (array $op, callable $do) use (&$steps0, $setTeam, $user, $teams, $teamIds, $userIds, $askable, $registrar) {
        $setTeam($op['team'] ?? null ?: null);
        $error = '';
        try {
            $do();
        } catch (RoleDoesNotExist) {
            $error = 'role not found';
        } catch (PermissionDoesNotExist) {
            $error = 'permission not found';
        } catch (RoleAlreadyExists) {
            $error = 'role exists';
        }
        $registrar->forgetCachedPermissions();
        $tid = fn (string $t) => $teams ? "coalesce($t.team_id, 0)" : '0';
        $state = array_column(DB::select("
            SELECT 'role '||{$tid('r')}||' '||r.guard_name||' '||r.name AS x FROM roles r
            UNION ALL SELECT 'role_perm '||{$tid('r')}||' '||r.name||' '||p.name FROM role_has_permissions rp JOIN roles r ON r.id = rp.role_id JOIN permissions p ON p.id = rp.permission_id
            UNION ALL SELECT 'user_role '||{$tid('m')}||' '||m.model_type||' '||m.model_id||' '||{$tid('r')}||' '||r.name FROM model_has_roles m JOIN roles r ON r.id = m.role_id
            UNION ALL SELECT 'user_perm '||{$tid('m')}||' '||m.model_type||' '||m.model_id||' '||p.name FROM model_has_permissions m JOIN permissions p ON p.id = m.permission_id"), 'x');
        sort($state, SORT_STRING);
        $can = [];
        foreach ($teamIds as $team) {
            $setTeam($team);
            foreach ($userIds as $id) {
                $u = $user($id);
                // Gate::before with the super role, as an application writes it.
                $super = $u->hasRole('Owner');
                $can["$team/$id"] = array_values(array_filter($askable, fn ($p) => $super || $u->checkPermissionTo($p)));
            }
        }
        $steps0[] = ['op' => $op, 'error' => $error, 'state' => $state, 'can' => $can];
    };
    $ownRole = function (int $team, string $name) use ($teams) {
        $r = Role::where('name', $name)->where('guard_name', 'web')
            ->when($teams, fn ($q) => $team ? $q->where('team_id', $team) : $q->whereNull('team_id'))->first();

        return $r ?? throw RoleDoesNotExist::named($name, 'web');
    };
    $create = fn (int $team, string $name) => fn () => Role::create(['name' => $name] + ($teams ? ['team_id' => $team ?: null] : []));

    $step(['do' => 'permissions', 'names' => $perms], function () use ($perms) {
        foreach ($perms as $p) {
            Permission::create(['name' => $p]);
        }
    });
    $raw = fn (string $sql) => $step(['do' => 'sql', 'sql' => $sql], fn () => DB::statement($sql));
    $raw("INSERT INTO permissions (name, guard_name) VALUES ('other.guard', 'api')");
    if ($teams) {
        $step(['do' => 'create', 'team' => 0, 'role' => 'shared'], $create(0, 'shared'));
        $step(['do' => 'give', 'team' => 0, 'role' => 'shared', 'names' => ['b.view']], fn () => $ownRole(0, 'shared')->givePermissionTo(['b.view']));
    }
    foreach ($teamIds as $t) {
        $step(['do' => 'create', 'team' => $t, 'role' => 'editor'], $create($t, 'editor'));
        $step(['do' => 'create', 'team' => $t, 'role' => 'Owner'], $create($t, 'Owner'));
    }
    if ($teams) {
        // Rows that must never count: a role of team 2 assigned in team 1.
        $raw("INSERT INTO model_has_roles (role_id, model_type, model_id, team_id) SELECT id, 'App\\Models\\User', 1, 1 FROM roles WHERE team_id = 2 AND name = 'Owner'");
    }
    $raw('INSERT INTO model_has_roles (role_id, model_type, model_id'.($teams ? ', team_id' : '').") SELECT id, 'App\\Models\\Robot', 2".($teams ? ', team_id' : '')." FROM roles WHERE name = 'Owner'".($teams ? ' AND team_id IS NOT NULL' : ''));
    $raw('INSERT INTO model_has_permissions (permission_id, model_type, model_id'.($teams ? ', team_id' : '').") SELECT id, 'App\\Models\\User', 3".($teams ? ', 2' : '')." FROM permissions WHERE name = 'other.guard'");

    $names = ['editor', 'viewer', 'clerk', 'shared', 'packer'];
    for ($i = 0; $i < $steps; $i++) {
        $team = $pick($teamIds);
        $name = $pick($names);
        $id = $pick($userIds);
        $ps = $some(mt_rand(0, 9) ? $perms : [...$perms, 'missing'], 3);
        $rs = $some(mt_rand(0, 3) ? $names : [...$names, 'Owner'], 3);
        $role = ['team' => $team, 'role' => $name, 'names' => $ps];
        $uroles = ['team' => $team, 'user' => $id, 'names' => $rs];
        $uperms = ['team' => $team, 'user' => $id, 'names' => $ps];
        switch (mt_rand(0, 13)) {
            case 0: case 1: $step(['do' => 'create', 'team' => $team, 'role' => $name], $create($team, $name)); break;
            case 2: case 3: $step(['do' => 'give'] + $role, fn () => $ownRole($team, $name)->givePermissionTo($ps)); break;
            case 4: $step(['do' => 'revoke'] + $role, function () use ($ownRole, $team, $name, $ps) {
                $r = $ownRole($team, $name);
                // Spatie takes one at a time; all must exist first, as here.
                foreach ($ps as $p) { Permission::findByName($p); }
                foreach ($ps as $p) { $r->revokePermissionTo($p); }
            }); break;
            case 5: $step(['do' => 'sync'] + $role, fn () => $ownRole($team, $name)->syncPermissions($ps)); break;
            case 6: case 7: $step(['do' => 'assign'] + $uroles, fn () => $user($id)->assignRole($rs)); break;
            case 8: $step(['do' => 'remove'] + $uroles, fn () => $user($id)->removeRole($rs)); break;
            case 9: $step(['do' => 'syncroles'] + $uroles, fn () => $user($id)->syncRoles($rs)); break;
            case 10: $step(['do' => 'givedirect'] + $uperms, fn () => $user($id)->givePermissionTo($ps)); break;
            case 11: $step(['do' => 'syncdirect'] + $uperms, fn () => $user($id)->syncPermissions($ps)); break;
            case 12: $step(['do' => 'delete', 'team' => $team, 'role' => $name], fn () => $ownRole($team, $name)->delete()); break;
            case 13: $to = "renamed $i"; $step(['do' => 'rename', 'team' => $team, 'role' => $name, 'to' => $to], fn () => $ownRole($team, $name)->update(['name' => $to])); break;
        }
    }
    DB::statement('DROP SCHEMA public CASCADE');
    DB::statement('CREATE SCHEMA public');
    DB::disconnect();

    return ['teams' => $teams, 'seed' => $seed, 'schema' => $schema, 'steps' => $steps0];
}

echo json_encode([
    'spatie' => Composer\InstalledVersions::getPrettyVersion('spatie/laravel-permission'),
    'runs' => [record($vendor, (int) $port, true, 1, 150), record($vendor, (int) $port, true, 2, 150), record($vendor, (int) $port, false, 3, 120)],
], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), "\n";
