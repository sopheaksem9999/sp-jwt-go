<?php
// Runs sp-jwt-auth's own migrations (the PHP contract owner) against SPJWT_PHP_DB, creating the real
// PHP schema and its framework `migrations` rows. Usage: php migrate.php [--pretend]
declare(strict_types=1);

require __DIR__ . '/laravel_app.php';

$app = spjwt_php_app();
$kernel = $app->make(Illuminate\Contracts\Console\Kernel::class);
$status = $kernel->call('migrate', array_filter([
    '--path' => dirname(__DIR__, 3) . '/sp-jwt-auth/database/migrations',
    '--realpath' => true,
    '--force' => true,
    '--pretend' => in_array('--pretend', $argv, true) ?: null,
]));
echo $kernel->output();
exit($status);
