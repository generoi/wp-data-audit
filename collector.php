<?php

/*
 * wp-data-audit collector, piped to `wp eval-file - --skip-plugins
 * --skip-themes` (so only core, mu-plugins and drop-ins run beside it).
 * wp-data-audit puts $wpda_public_roles above this file. Read-only: it
 * changes nothing on the site and prints facts as JSON between WPDA-BEGIN and
 * WPDA-END. Judging them is the Go side's job, so rules change without
 * touching sites.
 *
 * Personal data is kept to what an audit needs. Public roles are the ones
 * anyone can get on a site: `customer` where WooCommerce runs, plus what the
 * repo declares per site (host or blog id => roles). Users holding only
 * public roles are counted; everyone else (and anyone with extra capabilities
 * or application passwords) is listed. Content is never printed, only what
 * matched, cut short.
 */

global $wpdb;

// The lowest CPU priority: the site's visitors come first. (The database
// server's own work can't be lowered from here; the queries below keep it
// small: paged, each page forgotten before the next.)
function_exists('proc_nice') && @proc_nice(19);

// Each page of rows is handed to $each, then dropped (wpdb keeps a copy of
// the last result otherwise), so memory holds one page whatever the table's
// size. Keyset paging by a unique, indexed $key: each page continues where
// the last ended, so the table is read once in all.
$wpda_pages = function (string $sql, string $key, int $page, callable $each, int $max = PHP_INT_MAX) use ($wpdb): ?string {
    $last = 0;
    $seen = 0;
    while ($seen < $max) {
        $rows = $wpdb->get_results("{$sql} AND {$key} > {$last} ORDER BY {$key} LIMIT {$page}");
        if ($wpdb->last_error) {
            return $wpdb->last_error;
        }
        foreach ($rows as $r) {
            $each($r);
            $last = (int) $r->wpda_k;
        }
        $seen += count($rows);
        $wpdb->flush();
        if (count($rows) < $page) {
            return null;
        }
    }

    return 'truncated';
};

$wpda_public_roles = isset($wpda_public_roles) && is_array($wpda_public_roles) ? $wpda_public_roles : [];
$wpda_public = function (int $blog) use ($wpda_public_roles): array {
    $host = strtolower((string) parse_url(home_url(), PHP_URL_HOST));
    $roles = array_merge($wpda_public_roles[$host] ?? [], $wpda_public_roles[(string) $blog] ?? []);
    if (get_option('woocommerce_version')) {
        $roles[] = 'customer';
    }
    // Open registration: anyone gets the default role, so it's public here,
    // but only while it can do no more than read. A default role with more is
    // the registration check's urgent flag, and its holders stay listed.
    $open = is_multisite()
        ? $blog === (int) get_main_site_id() && in_array(get_site_option('registration'), ['user', 'all'], true)
        : (bool) get_option('users_can_register');
    $default = (string) get_option('default_role');
    $role = $open && $default !== '' ? get_role($default) : null;
    if ($role && ! array_diff(array_keys(array_filter($role->capabilities)), ['read', 'level_0'])) {
        $roles[] = $default;
    }

    return $roles;
};
$wpda_errors = [];
$wpda_rows = 20000;   // candidate rows per content table (read 100 at a time); reaching it marks the scan truncated
$wpda_max = 500;      // matches, upload files

// On a multisite, per-site facts (options, roles, content, WooCommerce keys)
// are collected for every site; anything from a site other than the main
// one is tagged "<blog id>:".
$wpda_main = is_multisite() ? (int) get_main_site_id() : (int) get_current_blog_id();
$wpda_blogs = is_multisite() ? array_map('intval', get_sites(['fields' => 'ids', 'number' => 0, 'deleted' => 0])) : [$wpda_main];
$wpda_tag = fn (int $blog, string $s): string => $blog === $wpda_main ? $s : "{$blog}:{$s}";
$wpda_each = function (callable $fn) use ($wpda_blogs) {
    foreach ($wpda_blogs as $blog) {
        is_multisite() && switch_to_blog($blog);
        try {
            $fn($blog);
        } finally {
            is_multisite() && restore_current_blog();
        }
    }
};

$wpda = [
    'version' => 1,
    'generated_at' => gmdate('c'),
    'home' => (string) get_option('home'),
    'wp_version' => (string) get_bloginfo('version'),
    'woocommerce' => get_option('woocommerce_version') !== false, // plugins are skipped: the option, not the class
    'multisite' => is_multisite(),
    'timings' => [],
];
// Each section's seconds, for -v; $wpda_skip (from the Go side) names the
// sections not to run: content, retention, checksums.
$wpda_skip ??= [];
$wpda_t = microtime(true);
$wpda_timed = function (string $section) use (&$wpda, &$wpda_t) {
    $now = microtime(true);
    $wpda['timings'][$section] = round($now - $wpda_t, 2);
    $wpda_t = $now;
};

$wpda_options = [];
$wpda_each(function (int $blog) use (&$wpda_options, $wpda_tag) {
    foreach (['siteurl', 'home', 'admin_email'] as $name) {
        $wpda_options[$wpda_tag($blog, $name)] = (string) get_option($name);
    }
});
$wpda['options'] = (object) $wpda_options;

// Registration: the main site's default role; on a multisite, the network
// setting decides whether anyone can sign up.
$wpda_default_role = (string) get_option('default_role');
$wpda_role = get_role($wpda_default_role);
$wpda['registration'] = [
    'users_can_register' => is_multisite() ? in_array(get_site_option('registration'), ['user', 'all'], true) : (bool) get_option('users_can_register'),
    'default_role' => $wpda_default_role,
    'default_role_caps' => $wpda_role ? array_keys(array_filter($wpda_role->capabilities)) : [],
];

// Users: roles from each site's capabilities meta directly, so a capability
// granted outside any role (role injection) shows up as extra_caps.
$wpda_user_roles = [];
$wpda_privileged = [];
$wpda_detail = [];
$wpda_counts = [];
$wpda_public_caps = [];
$wpda_each(function (int $blog) use ($wpdb, $wpda_tag, $wpda_public, $wpda_pages, &$wpda_errors, &$wpda_user_roles, &$wpda_privileged, &$wpda_detail, &$wpda_counts, &$wpda_public_caps) {
    $site_roles = wp_roles();
    $public = $wpda_public($blog);
    // Role definitions are data too: a public role that grants more than
    // reading makes all its users privileged without listing them.
    foreach ($public as $r) {
        $role = $site_roles->get_role($r);
        $wpda_public_caps[$wpda_tag($blog, $r)] = $role ? array_keys(array_filter($role->capabilities)) : [];
    }
    $capkey = $wpdb->get_blog_prefix() . 'capabilities';
    // A shop's customers can be hundreds of thousands of rows: paged.
    $sql = $wpdb->prepare("SELECT umeta_id AS wpda_k, user_id, meta_value FROM {$wpdb->usermeta} WHERE meta_key = %s", $capkey);
    $err = $wpda_pages($sql, 'umeta_id', 5000, function ($row) use ($blog, $site_roles, $public, $wpda_tag, &$wpda_user_roles, &$wpda_privileged, &$wpda_detail, &$wpda_counts) {
        $caps = maybe_unserialize($row->meta_value);
        $roles = [];
        $extra = [];
        foreach (is_array($caps) ? $caps : [] as $cap => $on) {
            if (! $on) {
                continue;
            }
            if ($site_roles->is_role($cap)) {
                $roles[] = (string) $cap;
            } else {
                $extra[] = $wpda_tag($blog, (string) $cap);
            }
        }
        foreach ($roles ?: ['(none)'] as $r) {
            $k = $wpda_tag($blog, $r);
            $wpda_counts[$k] = ($wpda_counts[$k] ?? 0) + 1;
        }
        $id = (int) $row->user_id;
        foreach ($roles as $r) {
            $wpda_user_roles[$id][] = $wpda_tag($blog, $r);
        }
        if (array_diff($roles, $public)) {
            $wpda_privileged[$id] = true;
        }
        if (isset($wpda_privileged[$id]) || $extra) {
            $wpda_detail[$id] ??= ['extra_caps' => [], 'app_passwords' => []];
            array_push($wpda_detail[$id]['extra_caps'], ...$extra);
        }
    });
    if ($err !== null) {
        $wpda_errors[] = "users of blog {$blog}: {$err}";
    }
});
if (is_multisite()) {
    foreach (get_super_admins() as $login) {
        $u = get_user_by('login', $login);
        if ($u) {
            $wpda_user_roles[$u->ID][] = 'super_admin';
            $wpda_privileged[$u->ID] = true;
            $wpda_detail[$u->ID] ??= ['extra_caps' => [], 'app_passwords' => []];
        }
    }
}
$wpda['role_counts'] = (object) $wpda_counts;
$wpda['public_role_caps'] = (object) $wpda_public_caps;

foreach ($wpdb->get_results("SELECT user_id, meta_value FROM {$wpdb->usermeta} WHERE meta_key = '_application_passwords'") as $row) {
    $list = maybe_unserialize($row->meta_value);
    if (! is_array($list) || ! $list) {
        continue;
    }
    $id = (int) $row->user_id;
    $wpda_detail[$id] ??= ['extra_caps' => [], 'app_passwords' => []];
    foreach ($list as $p) {
        $wpda_detail[$id]['app_passwords'][] = [
            'uuid' => (string) ($p['uuid'] ?? ''),
            'name' => (string) ($p['name'] ?? ''),
            'created' => (int) ($p['created'] ?? 0),
            'last_used' => (int) ($p['last_used'] ?? 0),
            'last_ip' => (string) ($p['last_ip'] ?? ''),
        ];
    }
}

$wpda['users'] = [];
foreach ($wpda_detail as $id => $d) {
    $u = get_userdata($id);
    if (! $u) {
        continue;
    }
    $roles = $wpda_user_roles[$id] ?? [];
    $sessions = [];
    $tokens = get_user_meta($id, 'session_tokens', true);
    foreach (is_array($tokens) ? $tokens : [] as $t) { // keys are token hashes: never printed
        if (is_array($t)) {
            $sessions[] = [
                'ip' => (string) ($t['ip'] ?? ''),
                'ua' => substr((string) ($t['ua'] ?? ''), 0, 200),
                'login' => (int) ($t['login'] ?? 0),
                'expiration' => (int) ($t['expiration'] ?? 0),
            ];
        }
    }
    usort($sessions, fn ($a, $b) => $b['login'] <=> $a['login']);
    // WordPress keeps no last login; WooCommerce and login-tracking plugins
    // do, under these keys (a timestamp or a date).
    $last_active = 0;
    foreach (['wc_last_active', 'last_login', '_last_login', 'wp-last-login', 'last_activity'] as $key) {
        $v = get_user_meta($id, $key, true);
        $t = is_numeric($v) ? (int) $v : (is_string($v) && $v !== '' ? (int) strtotime($v) : 0);
        $last_active = max($last_active, $t > 0 && $t <= time() + 86400 ? $t : 0);
    }
    // The hash's scheme, never the hash: since WordPress 6.8 a password login
    // rehashes phpass ($P$) to $wp$, so phpass means no password login since.
    $pass = (string) $u->user_pass;
    $hash = match (true) {
        str_starts_with($pass, '$wp$') => 'wp-bcrypt',
        str_starts_with($pass, '$P$') || str_starts_with($pass, '$H$') => 'phpass',
        (bool) preg_match('/^[0-9a-f]{32}$/', $pass) => 'md5',
        str_starts_with($pass, '$2y$') || str_starts_with($pass, '$argon') => 'bcrypt',
        default => 'other',
    };
    $wpda['users'][] = [
        'id' => $id,
        'login' => (string) $u->user_login,
        'email' => (string) $u->user_email,
        'registered' => (string) $u->user_registered,
        'roles' => $roles,
        'privileged' => isset($wpda_privileged[$id]),
        'extra_caps' => $d['extra_caps'],
        'sessions' => array_slice($sessions, 0, 20),
        'app_passwords' => $d['app_passwords'],
        'last_active' => $last_active,
        'hash' => $hash,
    ];
}

$wpda_timed('accounts');

// WooCommerce REST API keys, without the key or secret.
$wpda['woo_keys'] = [];
$wpda_each(function (int $blog) use ($wpdb, &$wpda) {
    $table = $wpdb->prefix . 'woocommerce_api_keys';
    if (! $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like($table)))) {
        return;
    }
    foreach ($wpdb->get_results("SELECT key_id, user_id, description, permissions, truncated_key, last_access FROM {$table}") as $k) {
        $wpda['woo_keys'][] = [
            'blog' => $blog,
            'key_id' => (int) $k->key_id,
            'user_id' => (int) $k->user_id,
            'description' => (string) $k->description,
            'permissions' => (string) $k->permissions,
            'truncated_key' => (string) $k->truncated_key,
            'last_access' => (string) $k->last_access,
        ];
    }
});

// Per site: active plugins, scheduled (cron) hook names, and a hash of each
// sensitive option (never its value: gateway settings hold API keys). The Go
// side compares them with the last audit. Network-active plugins are
// "network"'s.
$wpda['active_plugins'] = [];
// Installed: the plugin folder's entries (folders, and single-file plugins),
// by name only, as plugins aren't loaded.
$wpda['installed_plugins'] = [];
foreach (defined('WP_PLUGIN_DIR') && is_dir(WP_PLUGIN_DIR) ? (scandir(WP_PLUGIN_DIR) ?: []) : [] as $entry) {
    if ($entry[0] !== '.' && (is_dir(WP_PLUGIN_DIR . "/{$entry}") || str_ends_with($entry, '.php')) && $entry !== 'index.php') {
        $wpda['installed_plugins'][] = $entry;
    }
}
$wpda['cron'] = [];
// Scheduled hooks WordPress itself handles: a core function is hooked to
// them. Plugins aren't loaded here, so a callback found is core's.
$wpda_core = static function (string $hook): bool {
    global $wp_filter;
    if (!isset($wp_filter[$hook])) {
        return false;
    }
    foreach ($wp_filter[$hook]->callbacks as $callbacks) {
        foreach ($callbacks as $cb) {
            try {
                $f = $cb['function'];
                $r = is_array($f) ? new ReflectionMethod($f[0], $f[1]) : (($f instanceof Closure || (is_string($f) && strpos($f, '::') === false)) ? new ReflectionFunction($f) : null);
            } catch (Throwable $e) {
                $r = null;
            }
            $file = $r ? str_replace('\\', '/', (string) $r->getFileName()) : '';
            // WordPress core and host-injected Kinsta plugins (loaded via kinsta-mu-plugins).
            foreach ([ABSPATH . WPINC . '/', ABSPATH . 'wp-admin/', '/usr/share/kinsta_wp_plugins/'] as $dir) {
                if ($file !== '' && strpos($file, str_replace('\\', '/', $dir)) === 0) {
                    return true;
                }
            }
        }
    }
    return false;
};
$wpda['cron_core'] = [];
$wpda['sensitive'] = [];
$wpda['roles'] = [];
if (is_multisite()) {
    $wpda['active_plugins']['network'] = array_map('strval', array_keys((array) get_site_option('active_sitewide_plugins', [])));
}
$wpda_each(function (int $blog) use ($wpdb, &$wpda, $wpda_tag, $wpda_core) {
    $wpda['active_plugins'][(string) $blog] = array_values(array_map('strval', (array) get_option('active_plugins', [])));
    $hooks = [];
    foreach ((array) (function_exists('_get_cron_array') ? _get_cron_array() : []) as $events) {
        foreach (array_keys((array) $events) as $hook) {
            $hooks[(string) $hook] = true;
        }
    }
    ksort($hooks);
    $wpda['cron'][(string) $blog] = array_keys($hooks);
    $wpda['cron_core'][(string) $blog] = array_values(array_filter(array_keys($hooks), $wpda_core));
    // Theme, upload paths, role definitions, SMTP plugins' settings, and each
    // payment gateway's settings (WooCommerce's gateway order names them).
    $names = ['template', 'stylesheet', 'upload_path', 'upload_url_path', $wpdb->prefix . 'user_roles',
        'wp_mail_smtp', 'postman_options', 'post_smtp_options', 'swpsmtp_options', 'easy_wp_smtp', 'fluentmail-settings', 'woocommerce_gateway_order'];
    foreach (array_keys((array) get_option('woocommerce_gateway_order', [])) as $gateway) {
        if (preg_match('/^[a-z0-9_-]{1,60}$/i', (string) $gateway)) {
            $names[] = "woocommerce_{$gateway}_settings";
        }
    }
    $in = implode(', ', array_fill(0, count($names), '%s'));
    foreach ($wpdb->get_results($wpdb->prepare("SELECT option_name, option_value FROM {$wpdb->options} WHERE option_name IN ({$in})", $names)) as $o) {
        $name = $o->option_name === $wpdb->prefix . 'user_roles' ? 'user_roles' : (string) $o->option_name;
        $raw = (string) $o->option_value;
        // Strip non-delivery metadata from wp_mail_smtp so plugin updates that
        // touch notifications/reports/usage keys don't flag; mailer and transport
        // credentials still change the hash.
        if ($name === 'wp_mail_smtp') {
            $parsed = maybe_unserialize($raw);
            if (is_array($parsed)) {
                foreach (['general', 'lite_reports', 'notifications', 'usage_tracking', 'db_version', 'setup_wizard', 'misc', 'control', 'alert_events', 'debug_events'] as $meta) {
                    unset($parsed[$meta]);
                }
                ksort($parsed);
                $raw = serialize($parsed);
            }
        }
        $wpda['sensitive'][$wpda_tag($blog, $name)] = substr(hash('sha256', $raw), 0, 16);
    }
    $blog_roles = [];
    foreach ((array) get_option($wpdb->prefix . 'user_roles', []) as $rslug => $rdata) {
        $caps = array_keys(array_filter((array) ($rdata['capabilities'] ?? [])));
        sort($caps);
        $blog_roles[(string) $rslug] = array_values(array_map('strval', $caps));
    }
    ksort($blog_roles);
    $wpda['roles'][(string) $blog] = (object) $blog_roles;
    $wpdb->flush();
});
$wpda['active_plugins'] = (object) $wpda['active_plugins'];
$wpda['cron'] = (object) $wpda['cron'];
$wpda['cron_core'] = (object) $wpda['cron_core'];
$wpda['sensitive'] = (object) $wpda['sensitive'];
$wpda['roles'] = (object) $wpda['roles'];
$wpda_timed('plugins');

// How long personal data is kept: per Gravity Forms form its entry count,
// oldest entry and retention setting; per WooCommerce shop its order count,
// oldest order and the anonymise/delete settings. Counts and dates only.
// Also every active form whose honeypot throws a caught submission away
// instead of keeping it as spam: a real person caught by it is lost unseen.
$wpda['retention'] = ['forms' => [], 'woo' => [], 'honeypot' => [], 'cleantalk_deletes' => [], 'state_lifespan' => [], 'orphan_uploads' => [], 'upload_hosts' => [], 'tmp_pending' => []];
empty($wpda_skip['retention']) && $wpda_each(function (int $blog) use ($wpdb, &$wpda) {
    $has = fn (string $t) => (bool) $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like($t)));
    $p = $wpdb->prefix;
    if ($has("{$p}gf_entry") && $has("{$p}gf_form")) {
        $meta = [];
        if ($has("{$p}gf_form_meta")) {
            $sql = "SELECT m.form_id, m.display_meta, f.title, f.is_active, f.is_trash FROM {$p}gf_form_meta m JOIN {$p}gf_form f ON f.id = m.form_id";
            foreach ($wpdb->get_results($sql) as $m) {
                $d = json_decode((string) $m->display_meta, true);
                $meta[(int) $m->form_id] = $d['personalData']['retention'] ?? [];
                // Unset is spam since Gravity Forms 2.9.8.
                if (!empty($d['enableHoneypot']) && ($d['honeypotAction'] ?? 'spam') === 'abort' && $m->is_active && !$m->is_trash) {
                    $wpda['retention']['honeypot'][] = ['blog' => $blog, 'form_id' => (int) $m->form_id, 'title' => substr((string) $m->title, 0, 120)];
                }
            }
        }
        // Trashed entries too: Gravity Forms never empties the trash, so a
        // form set to trash keeps every entry there.
        $sql = "SELECT f.id, f.title, SUM(e.status = 'active') AS n, MIN(IF(e.status = 'active', e.date_created, NULL)) AS oldest,
            SUM(e.status = 'trash') AS trashed, MIN(IF(e.status = 'trash', e.date_created, NULL)) AS trashed_oldest FROM {$p}gf_form f
            JOIN {$p}gf_entry e ON e.form_id = f.id AND e.status IN ('active', 'trash') GROUP BY f.id, f.title";
        foreach ($wpdb->get_results($sql) as $f) {
            $r = $meta[(int) $f->id] ?? [];
            $wpda['retention']['forms'][] = [
                'blog' => $blog,
                'form_id' => (int) $f->id,
                'title' => substr((string) $f->title, 0, 120),
                'entries' => (int) $f->n,
                'oldest' => (string) $f->oldest,
                'trashed' => (int) $f->trashed,
                'trashed_oldest' => (string) $f->trashed_oldest,
                'policy' => (string) ($r['policy'] ?? 'retain'),
                'days' => (int) ($r['retain_entries_days'] ?? 0),
            ];
        }
        // Uploads no entry references: Gravity Forms deletes an entry's files
        // only when their URL is under the uploads URL, so files of entries
        // stored on another host (www, an old domain) outlive the entry. Per
        // form the count, bytes and oldest date; files changed in the last
        // two days are skipped, as their entry may still be saving.
        $up = wp_upload_dir();
        $root = $up['basedir'] . '/gravity_forms';
        if (is_dir($root) && $has("{$p}gf_entry_meta")) {
            $refs = [];
            $uploadHost = strtolower((string) parse_url($up['baseurl'], PHP_URL_HOST));
            // On a network whose content URL follows the request's host (a
            // Bedrock network's WP_CONTENT_URL from WP_HOME), this run sees a
            // subsite's uploads on the host it runs as, while the subsite stores
            // and deletes its links on its own home host: that host is its
            // uploads URL too.
            $ownHosts = [$uploadHost];
            if (is_multisite() && !is_main_site()) {
                $ownHosts[] = strtolower((string) parse_url(home_url(), PHP_URL_HOST));
            }
            $hosts = [];
            foreach ($wpdb->get_col("SELECT meta_value FROM {$p}gf_entry_meta WHERE meta_value LIKE '%gravity\\_forms%'") as $v) {
                preg_match_all('#(?:https?://([^/"\'\s]+))?[^"\'\s]*?/gravity_forms/([^"\'\s\]\\\\|]+)#i', stripslashes((string) $v), $m, PREG_SET_ORDER);
                foreach ($m as $hit) {
                    $refs[rawurldecode($hit[2])] = true;
                    $h = strtolower($hit[1] ?? '');
                    if ($h !== '' && !in_array($h, $ownHosts, true)) {
                        $hosts[$h] = ($hosts[$h] ?? 0) + 1;
                    }
                }
            }
            foreach ($hosts as $h => $n) {
                $wpda['retention']['upload_hosts'][] = ['blog' => $blog, 'host' => $h, 'links' => $n, 'upload_host' => $uploadHost];
            }
            // A form's tmp/ holds uploads of submissions never finished (a file
            // picked, then swapped or abandoned): no entry ever references them.
            // Gravity Forms deletes them, once past 2 days (30 with Save and
            // Continue), only on that form's next submission; under 30 days
            // they're counted, older ones are a form nobody submitted since.
            $cutoff = time() - 2 * DAY_IN_SECONDS;
            $tmpCutoff = time() - 30 * DAY_IN_SECONDS;
            $tmpPending = 0;
            foreach ((array) glob($root . '/*', GLOB_ONLYDIR) as $dir) {
                if (!preg_match('/^(\d+)-[0-9a-f]{32}$/', basename($dir), $fm)) {
                    continue;
                }
                $found = ['orphan' => [0, 0, 0], 'tmp' => [0, 0, 0]]; // files, bytes, oldest
                $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS));
                foreach ($it as $f) {
                    $name = $f->getFilename();
                    if (!$f->isFile() || $name === 'index.html' || $name === '.htaccess' || $f->getMTime() > $cutoff) {
                        continue;
                    }
                    $tmp = str_starts_with(substr($f->getPathname(), strlen($dir)), '/tmp/');
                    if ($tmp && $f->getMTime() > $tmpCutoff) {
                        $tmpPending++;
                        continue;
                    }
                    if (!$tmp && !empty($refs[ltrim(substr($f->getPathname(), strlen($root)), '/')])) {
                        continue;
                    }
                    $k = $tmp ? 'tmp' : 'orphan';
                    $found[$k][0]++;
                    $found[$k][1] += $f->getSize();
                    $found[$k][2] = $found[$k][2] === 0 ? $f->getMTime() : min($found[$k][2], $f->getMTime());
                }
                foreach ($found as $k => [$files, $bytes, $oldest]) {
                    if ($files > 0) {
                        $wpda['retention']['orphan_uploads'][] = ['blog' => $blog, 'form_id' => (int) $fm[1], 'files' => $files, 'bytes' => $bytes, 'oldest' => gmdate('Y-m-d', $oldest), 'tmp' => $k === 'tmp'];
                    }
                }
            }
            if ($tmpPending > 0) {
                $wpda['retention']['tmp_pending'][] = ['blog' => $blog, 'files' => $tmpPending];
            }
        }
        // CleanTalk deletes the Gravity Forms entries it judges spam unless
        // its "save spam" setting is on.
        $plugin = 'cleantalk-spam-protect/cleantalk.php';
        $ct = get_option('cleantalk_settings');
        $active = in_array($plugin, (array) get_option('active_plugins', []), true)
            || (is_multisite() && isset(((array) get_site_option('active_sitewide_plugins', []))[$plugin]));
        if ($active && is_array($ct) && !empty($ct['forms__contact_forms_test']) && empty($ct['forms__gravityforms_save_spam'])) {
            $wpda['retention']['cleantalk_deletes'][] = $blog;
        }
        // How long a rendered form's state token stays valid: Gravity Forms
        // rejects submissions from a page cached longer. Its default is 48 h;
        // only mu-plugins can raise it here (themes and plugins aren't loaded).
        $gf = 'gravityforms/gravityforms.php';
        if (in_array($gf, (array) get_option('active_plugins', []), true)
            || (is_multisite() && isset(((array) get_site_option('active_sitewide_plugins', []))[$gf]))) {
            $life = apply_filters('gform_state_lifespan', 2 * DAY_IN_SECONDS, 0);
            $wpda['retention']['state_lifespan'][] = ['blog' => $blog, 'seconds' => is_int($life) ? $life : 2 * DAY_IN_SECONDS];
        }
    }
    if (get_option('woocommerce_version') === false) {
        return;
    }
    $hpos = get_option('woocommerce_custom_orders_table_enabled') === 'yes' && $has("{$p}wc_orders");
    // Orders a customer placed: an abandoned checkout draft or an auto-draft
    // holds no one's details, and an install whose plugin is gone keeps a
    // few of those in its tables.
    $drafts = "('wc-checkout-draft', 'checkout-draft', 'auto-draft', 'draft')";
    $row = $hpos
        ? $wpdb->get_row("SELECT COUNT(*) AS n, MIN(date_created_gmt) AS oldest FROM {$p}wc_orders WHERE type = 'shop_order' AND status NOT IN {$drafts}")
        : $wpdb->get_row("SELECT COUNT(*) AS n, MIN(post_date_gmt) AS oldest FROM {$wpdb->posts} WHERE post_type = 'shop_order' AND post_status NOT IN {$drafts}");
    $settings = [];
    foreach (['delete_inactive_accounts', 'trash_pending_orders', 'trash_failed_orders', 'trash_cancelled_orders', 'anonymize_refunded_orders', 'anonymize_completed_orders'] as $k) {
        $v = get_option("woocommerce_{$k}");
        $settings[$k] = is_array($v) && ! empty($v['number']) ? (int) $v['number'] . ' ' . (string) ($v['unit'] ?? '') : '';
    }
    $wpda['retention']['woo'][] = [
        'blog' => $blog,
        'orders' => (int) ($row->n ?? 0),
        'oldest' => (string) ($row->oldest ?? ''),
        'settings' => $settings,
    ];
});
$wpda_timed('retention');

// Content. SQL prefilters with LIKE (one scan per table), PHP decodes and
// matches. A match is reported as kind + value: the script's host, the
// iframe's host, or the normalised inline code, so one accepted value (a GTM
// snippet, a YouTube iframe) is accepted wherever it appears.
$wpda_self = '';     // the current site's host, reported as "self"
$wpda_cur_blog = 0;
$wpda_host = function (string $url) use (&$wpda_self): string {
    $url = trim(html_entity_decode($url, ENT_QUOTES | ENT_HTML5));
    if (str_starts_with($url, '//')) {
        $url = 'https:' . $url;
    }
    $host = strtolower((string) parse_url($url, PHP_URL_HOST));

    return $host === '' || $host === $wpda_self ? 'self' : $host;
};
// An iframe is its host, except where one host serves many things: Google's
// Maps embeds and anything else it hosts share www.google.com, so there the
// first path segment is part of the match (www.google.com/maps).
$wpda_iframe = function (string $url) use ($wpda_host): string {
    $host = $wpda_host($url);
    if ($host === 'www.google.com' || $host === 'google.com') {
        $path = (string) parse_url(trim(html_entity_decode($url, ENT_QUOTES | ENT_HTML5)), PHP_URL_PATH);
        $first = explode('/', trim($path, '/'))[0];
        if ($first !== '') {
            return $host . '/' . strtolower($first);
        }
    }

    return $host;
};
// A regex that hits PCRE's backtrack limit returns false: counted, so a scan
// that silently missed something says so.
$wpda_pcre = 0;
$wpda_pm = function (string $re, string $t, &$m = null, int $flags = PREG_PATTERN_ORDER) use (&$wpda_pcre): int {
    $r = preg_match_all($re, $t, $m, $flags);
    if ($r === false) {
        $wpda_pcre++;

        return 0;
    }

    return $r;
};
// $encoded is how a hit was hidden: '' plain, 'base64' (obfuscation), or
// 'escaped' (HTML entities or URL encoding, how editors and fields store markup).
$wpda_scan = function (string $t, string $encoded, int $depth = 0) use (&$wpda_scan, $wpda_host, $wpda_iframe, $wpda_pm): array {
    $found = [];
    $add = function (string $kind, string $value) use (&$found, $encoded) {
        $found[$kind . "\0" . $value] = [$kind, $value, $encoded];
    };
    // The plain scripts and iframes found, left out of the decoded rescan: an
    // inline script with an entity in it ('&amp;', '&copy;') is already
    // reported, and decoded it would be reported again as encoded.
    $spans = [];
    if ($wpda_pm('#<script\b([^>]*)>(.*?)(?:</script\s*>|$)#is', $t, $m, PREG_SET_ORDER)) {
        foreach ($m as $s) {
            // Browsers run a script without a type, a module, or a JavaScript MIME
            // type (text/x-javascript included); anything else is data.
            if (preg_match('#\btype\s*=\s*["\']?([^"\'\s>;]*)#i', $s[1], $type) && $type[1] !== ''
                && ! preg_match('#^(module|(text|application)/(x-)?(java|ecma|j|live)script[0-9.]*)$#i', $type[1])) {
                continue;
            }
            if (preg_match('#\bsrc\s*=\s*["\']?([^"\'\s>]+)#i', $s[1], $src)) {
                $add('script-src', $wpda_host($src[1]));
            } else {
                $add('script-inline', mb_substr(trim(preg_replace('/\s+/', ' ', $s[2])), 0, 4000));
            }
            // Only a closed one: an unclosed script runs to the end of the text,
            // which may hold an encoded one of its own.
            if (preg_match('#</script\s*>$#i', $s[0])) {
                $spans[] = $s[0];
            }
        }
    }
    if ($wpda_pm('#<iframe\b[^>]*\bsrc\s*=\s*["\']?([^"\'\s>]+)#i', $t, $m, PREG_SET_ORDER)) {
        foreach ($m as $s) {
            $add('iframe', $wpda_iframe($s[1]));
            $spans[] = $s[0];
        }
    }
    if ($wpda_pm('#javascript\s*:[^"\'<>]{0,80}#i', $t, $m)) {
        foreach ($m[0] as $v) {
            $add('js-url', trim($v));
        }
    }
    if ($wpda_pm('#data\s*:\s*text/(?:html|javascript)[^"\'\s<>]{0,80}#i', $t, $m)) {
        foreach ($m[0] as $v) {
            $add('data-url', $v);
        }
    }
    if ($wpda_pm('#\b(?:eval|base64_decode|gzinflate|gzuncompress|str_rot13|shell_exec|passthru)\s*\([^)]{0,60}#i', $t, $m)) {
        foreach ($m[0] as $v) {
            $add('php-call', $v);
        }
    }
    if ($wpda_pm('#<(div|span|p)\b[^>]*style\s*=\s*["\'][^"\']*(?:display\s*:\s*none|visibility\s*:\s*hidden|(?:left|top)\s*:\s*-\d{3,}px)[^>]*>(?:(?!</\1>).){0,2000}?<a\b[^>]*href\s*=\s*["\']?([^"\'\s>]+)#is', $t, $m)) {
        foreach ($m[2] as $href) {
            $add('hidden-link', $wpda_host($href));
        }
    }
    if ($depth === 0) {
        if ($wpda_pm('#(?:PHNjcmlwd|PGlmcmFtZ)[A-Za-z0-9+/=]{0,4000}#', $t, $m)) {
            foreach ($m[0] as $b) {
                $found += $wpda_scan((string) base64_decode($b), 'base64', 1);
            }
        }
        $rest = $spans ? str_replace($spans, ' ', $t) : $t;
        $n = html_entity_decode($rest, ENT_QUOTES | ENT_HTML5, 'UTF-8');
        if (stripos($n, '%3c') !== false) {
            $n = urldecode($n);
        }
        if ($n !== $rest) {
            foreach ($wpda_scan($n, 'escaped', 1) as $k => $f) {
                $found[$k] ??= $f;
            }
        }
    }

    return $found;
};

// One entry per distinct kind + value: how often, and the first places.
$wpda_hits = [];
$wpda['content_truncated'] = false;
$wpda_record = function (string $table, int $id, string $field, string $key, ?string $text) use (&$wpda, &$wpda_hits, &$wpda_cur_blog, $wpda_scan, $wpda_max) {
    if ($text === null || $text === '') {
        return;
    }
    foreach ($wpda_scan($text, '') as [$kind, $value, $encoded]) {
        $hash = substr(hash('sha256', $kind . "\0" . $value), 0, 16);
        if (! isset($wpda_hits[$hash])) {
            if (count($wpda_hits) >= $wpda_max) {
                $wpda['content_truncated'] = true;

                continue;
            }
            $wpda_hits[$hash] = ['kind' => $kind, 'hash' => $hash, 'snippet' => mb_substr($value, 0, 160), 'encoded' => $encoded === 'base64', 'escaped' => $encoded === 'escaped', 'count' => 0, 'at' => []];
        }
        $wpda_hits[$hash]['count']++;
        if (count($wpda_hits[$hash]['at']) < 5) {
            $wpda_hits[$hash]['at'][] = ['blog' => $wpda_cur_blog, 'table' => $table, 'id' => $id, 'field' => $field, 'key' => $key];
        }
    }
};
$wpda_patterns = ['<script', '&lt;script', '%3cscript', '<iframe', '&lt;iframe', 'javascript:', 'data:text/', 'PHNjcmlwd', 'PGlmcmFtZ', 'eval(', 'base64_decode(', 'gzinflate(', 'gzuncompress(', 'str_rot13(', 'shell_exec(', 'passthru(', 'display:none', 'display: none', 'visibility:hidden', 'visibility: hidden'];
// Candidate rows are found in SQL and scanned exactly in PHP. One REGEXP over
// the lowercased columns is several times faster than a case-insensitive LIKE
// per pattern and column; the LIKEs stay as the fallback for a database that
// rejects the regex.
$wpda_regexp = function (array $cols) use ($wpdb, $wpda_patterns): string {
    $alts = implode('|', array_map(fn ($p) => preg_quote(strtolower($p), '/'), $wpda_patterns));

    return $wpdb->prepare('LOWER(CONCAT_WS(\' \', ' . implode(', ', $cols) . ')) REGEXP %s', $alts);
};
$wpda_like = function (array $cols) use ($wpdb, $wpda_patterns): string {
    $or = [];
    foreach ($cols as $col) {
        foreach ($wpda_patterns as $p) {
            $or[] = $wpdb->prepare("{$col} LIKE %s", '%' . $wpdb->esc_like($p) . '%');
        }
    }

    return '(' . implode(' OR ', $or) . ')';
};
// Candidate rows, streamed: an unbuffered query hands PHP one row at a time
// from one scan of the table (meta and post values can be megabytes each),
// up to $wpda_rows per table. Safe because matching a row runs no query.
// Without mysqli (a drop-in database driver) they're paged instead.
$wpda_stream = function (string $sql, string $key, callable $each, int $max) use ($wpdb, $wpda_pages): ?string {
    if (! ($wpdb->dbh instanceof mysqli)) {
        return $wpda_pages($sql, $key, 100, $each, $max);
    }
    $sql = $wpdb->remove_placeholder_escape($sql) . ' LIMIT ' . ($max + 1);
    try {
        $res = mysqli_query($wpdb->dbh, $sql, MYSQLI_USE_RESULT);
    } catch (Throwable $e) {
        return $e->getMessage();
    }
    if ($res === false) {
        return mysqli_error($wpdb->dbh);
    }
    $n = 0;
    while ($r = mysqli_fetch_object($res)) {
        if (++$n > $max) {
            break;
        }
        $each($r);
    }
    mysqli_free_result($res); // reads off any rows left, freeing the connection

    return $n > $max ? 'truncated' : null;
};
$wpda_like_only = false;
$wpda_query = function (string $sql, string $key, array $cols, callable $each) use (&$wpda, $wpda_rows, &$wpda_errors, $wpda_regexp, $wpda_like, $wpda_stream, &$wpda_like_only) {
    $err = $wpda_like_only ? 'regexp' : $wpda_stream($sql . $wpda_regexp($cols), $key, $each, $wpda_rows);
    if ($err !== null && $err !== 'truncated' && ! $wpda_like_only) {
        $wpda_like_only = true; // the REGEXP failed before any row: nothing handed over twice
    }
    if ($wpda_like_only) {
        $err = $wpda_stream($sql . $wpda_like($cols), $key, $each, $wpda_rows);
    }
    if ($err === 'truncated') {
        $wpda['content_truncated'] = true;
    } elseif ($err !== null) {
        $wpda_errors[] = 'content query: ' . $err;
    }
};

empty($wpda_skip['content']) && $wpda_each(function (int $blog) use ($wpdb, $wpda_query, $wpda_record, &$wpda_self, &$wpda_cur_blog) {
    $wpda_cur_blog = $blog;
    $wpda_self = strtolower((string) parse_url(home_url(), PHP_URL_HOST));
    // Trashed posts are seen by no one and emptied after 30 days; a restore is
    // a change the next run scans. oembed_cache posts are WordPress's cache of
    // a provider's embed HTML for a URL in content, like _oembed_* postmeta.
    $wpda_query("SELECT ID AS wpda_k, post_title, post_content, post_excerpt FROM {$wpdb->posts} WHERE post_type NOT IN ('revision', 'oembed_cache') AND post_status <> 'trash' AND ", 'ID', ['post_title', 'post_content', 'post_excerpt'], function ($r) use ($wpda_record) {
        $wpda_record('posts', (int) $r->wpda_k, 'post_title', '', $r->post_title);
        $wpda_record('posts', (int) $r->wpda_k, 'post_content', '', $r->post_content);
        $wpda_record('posts', (int) $r->wpda_k, 'post_excerpt', '', $r->post_excerpt);
    });
    // _oembed_* is WordPress's cache of embed HTML for URLs already in content.
    // Revisions' and trashed posts' meta are left out, as their posts are above:
    // copies of what the live post holds, and each edit would add more.
    $wpda_query("SELECT m.meta_id AS wpda_k, m.post_id, m.meta_key, m.meta_value FROM {$wpdb->postmeta} m JOIN {$wpdb->posts} p ON p.ID = m.post_id AND p.post_type <> 'revision' AND p.post_status <> 'trash' WHERE m.meta_key NOT LIKE '\\_oembed\\_%' AND ", 'm.meta_id', ['m.meta_value'], function ($r) use ($wpda_record) {
        $wpda_record('postmeta', (int) $r->post_id, 'meta_value', (string) $r->meta_key, $r->meta_value);
    });
    $wpda_query("SELECT option_id AS wpda_k, option_name, option_value FROM {$wpdb->options} WHERE option_name NOT LIKE '\\_transient\\_%' AND option_name NOT LIKE '\\_site\\_transient\\_%' AND ", 'option_id', ['option_value'], function ($r) use ($wpda_record) {
        $wpda_record('options', 0, 'option_value', (string) $r->option_name, $r->option_value);
    });
    $wpda_query("SELECT tt.term_taxonomy_id AS wpda_k, t.term_id, t.name, tt.description FROM {$wpdb->terms} t JOIN {$wpdb->term_taxonomy} tt ON tt.term_id = t.term_id WHERE ", 'tt.term_taxonomy_id', ['t.name', 'tt.description'], function ($r) use ($wpda_record) {
        $wpda_record('terms', (int) $r->term_id, 'name', '', $r->name);
        $wpda_record('terms', (int) $r->term_id, 'description', '', $r->description);
    });
    $wpda_query("SELECT meta_id AS wpda_k, term_id, meta_key, meta_value FROM {$wpdb->termmeta} WHERE ", 'meta_id', ['meta_value'], function ($r) use ($wpda_record) {
        $wpda_record('termmeta', (int) $r->term_id, 'meta_value', (string) $r->meta_key, $r->meta_value);
    });
    $wpda_query("SELECT comment_ID AS wpda_k, comment_content FROM {$wpdb->comments} WHERE comment_approved = '1' AND ", 'comment_ID', ['comment_content'], function ($r) use ($wpda_record) {
        $wpda_record('comments', (int) $r->wpda_k, 'comment_content', '', $r->comment_content);
    });
});
$wpda['content'] = array_values($wpda_hits);
if ($wpda_pcre > 0) {
    $wpda_errors[] = "content scan: {$wpda_pcre} pattern(s) hit PCRE's backtrack limit, so those values weren't fully scanned";
}
$wpda_timed('content');

// Documents below uploads that published posts and their fields link to (by
// URL, as page builders and ACF link fields store them): linked on purpose,
// so the exposed check only counts them. Paths are below uploads, a network
// site's with its sites/<id>/. Up to $wpda_rows rows a table.
$wpda_linked = [];
empty($wpda_skip['content']) && $wpda_each(function (int $blog) use ($wpdb, $wpda_stream, $wpda_rows, &$wpda_linked, &$wpda_errors) {
    $find = function ($v) use (&$wpda_linked) {
        if (preg_match_all('~/uploads/((?:sites/\d+/)?[^"\'\s<>?#\\\\]+\.(?:pdf|docx?|xlsx?|pptx?|odt|ods|odp|rtf|csv|txt|zip|rar|7z))~i', (string) $v, $m)) {
            foreach ($m[1] as $p) {
                $wpda_linked[rawurldecode($p)] = true;
            }
        }
    };
    foreach ([
        'ID' => "SELECT ID AS wpda_k, post_content FROM {$wpdb->posts} WHERE post_status = 'publish' AND post_type <> 'revision' AND post_content LIKE '%/uploads/%'",
        'm.meta_id' => "SELECT m.meta_id AS wpda_k, m.meta_value FROM {$wpdb->postmeta} m JOIN {$wpdb->posts} p ON p.ID = m.post_id AND p.post_status = 'publish' AND p.post_type <> 'revision' WHERE m.meta_value LIKE '%/uploads/%'",
    ] as $key => $sql) {
        $err = $wpda_stream($sql, $key, function ($r) use ($find) {
            foreach ((array) $r as $k => $v) {
                if ($k !== 'wpda_k') {
                    $find($v);
                }
            }
        }, $wpda_rows);
        if ($err !== null && $err !== 'truncated') {
            $wpda_errors[] = 'linked uploads: ' . $err;
        }
    }
});
$wpda['linked_uploads'] = array_keys($wpda_linked);
$wpda_timed('linked');

// Documents that are media library attachments, as paths below uploads (a
// network site's with its sites/<id>/): uploaded on purpose, also where the
// site keeps its uploads in uploads' root rather than year/month folders.
$wpda_media = [];
empty($wpda_skip['content']) && $wpda_each(function (int $blog) use ($wpdb, $wpda_stream, $wpda_rows, &$wpda_media, &$wpda_errors) {
    $prefix = is_multisite() && ! is_main_site($blog) ? "sites/{$blog}/" : '';
    $err = $wpda_stream(
        "SELECT meta_id AS wpda_k, meta_value FROM {$wpdb->postmeta} WHERE meta_key = '_wp_attached_file' AND meta_value REGEXP '[.](pdf|docx?|xlsx?|pptx?|odt|ods|odp|rtf|csv|txt|zip|rar|7z)$'",
        'meta_id',
        function ($r) use (&$wpda_media, $prefix) {
            $wpda_media[$prefix . ltrim((string) $r->meta_value, '/')] = true;
        },
        $wpda_rows
    );
    if ($err !== null && $err !== 'truncated') {
        $wpda_errors[] = 'media files: ' . $err;
    }
});
$wpda['media_files'] = array_keys($wpda_media);
$wpda_timed('media');

// Files are the hasher's (hasher.php), which runs without WordPress.

// Checksums against wordpress.org, for sites whose files can't be compared
// with a local install of the deployed commit: core, and the wp.org plugins
// (premium ones have none and are only counted as skipped).
$wpda['checksums'] = ['core' => [], 'plugins' => [], 'plugins_skipped' => 0, 'skipped' => ! empty($wpda_skip['checksums'])];
if (empty($wpda_skip['checksums'])) {
    try {
        $r = WP_CLI::runcommand('core verify-checksums', ['return' => 'all', 'exit_error' => false, 'launch' => false]);
        foreach (preg_split('/\R/', $r->stdout . "\n" . $r->stderr) as $line) {
            if (stripos($line, 'Warning:') !== false || stripos($line, 'Error:') !== false) {
                $wpda['checksums']['core'][] = trim($line);
            }
        }
    } catch (Throwable $e) {
        $wpda_errors[] = 'core verify-checksums: ' . $e->getMessage();
    }
    try {
        $r = WP_CLI::runcommand('plugin verify-checksums --all --format=json', ['return' => 'all', 'exit_error' => false, 'launch' => false]);
        if (preg_match('/\[.*\]/s', $r->stdout, $m)) {
            foreach ((array) json_decode($m[0], true) as $row) {
                $wpda['checksums']['plugins'][] = [
                    'plugin' => (string) ($row['plugin_name'] ?? ''),
                    'file' => (string) ($row['file'] ?? ''),
                    'message' => (string) ($row['message'] ?? ''),
                ];
            }
        }
        $wpda['checksums']['plugins_skipped'] = preg_match_all('/Could not retrieve the checksums/i', $r->stderr);
    } catch (Throwable $e) {
        $wpda_errors[] = 'plugin verify-checksums: ' . $e->getMessage();
    }
}
$wpda_timed('checksums');

$wpda['errors'] = $wpda_errors;
$wpda['peak_mb'] = round(memory_get_peak_usage(true) / 1048576, 1); // WordPress's own share included
echo "\nWPDA-BEGIN\n" . wp_json_encode($wpda, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE) . "\nWPDA-END\n";
