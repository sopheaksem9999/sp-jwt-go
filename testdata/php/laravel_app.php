<?php
// Boots sp-jwt-auth (the PHP contract owner) in an Orchestra Testbench app for interop fixtures and the
// PHP-migrated database snapshot test. TEST-ONLY keys and data. Needs ../../../sp-jwt-auth/vendor.
//
// Database selection through the environment (never a real database):
//   SPJWT_PHP_DB=sqlite   SPJWT_PHP_SQLITE=/path/to/file.sqlite
//   SPJWT_PHP_DB=pgsql    SPJWT_PHP_HOST SPJWT_PHP_PORT SPJWT_PHP_DATABASE SPJWT_PHP_USER
//   SPJWT_PHP_DB=mysql    (same names; SPJWT_PHP_DRIVER=mysql (default, char(36) uuids) or mariadb (native uuid type))
// SPJWT_PHP_ID_TYPE=integer|uuid selects the user id column type (config sp-jwt-auth.id_type).
declare(strict_types=1);

$root = dirname(__DIR__, 3) . '/sp-jwt-auth';
require $root . '/vendor/autoload.php';

use Orchestra\Testbench\Foundation\Application as Testbench;
use Sopheak\JwtAuth\CoreSpJwtAuthServiceProvider;

const SPJWT_TEST_APP_KEY = 'base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=';
const SPJWT_TEST_HASH_KEY = 'php-interop-test-hash-key-0123456789abcdef';

function spjwt_php_app(): Illuminate\Foundation\Application
{
    $root = dirname(__DIR__, 3) . '/sp-jwt-auth';
    $kind = getenv('SPJWT_PHP_DB') ?: 'sqlite';
    $conn = match ($kind) {
        'pgsql' => ['driver' => 'pgsql', 'host' => getenv('SPJWT_PHP_HOST') ?: '127.0.0.1', 'port' => getenv('SPJWT_PHP_PORT') ?: '5432',
            'database' => getenv('SPJWT_PHP_DATABASE'), 'username' => getenv('SPJWT_PHP_USER') ?: 'spjwt', 'password' => '', 'charset' => 'utf8', 'prefix' => '', 'search_path' => 'public', 'sslmode' => 'disable'],
        'mysql' => ['driver' => getenv('SPJWT_PHP_DRIVER') ?: 'mysql', 'host' => getenv('SPJWT_PHP_HOST') ?: '127.0.0.1', 'port' => getenv('SPJWT_PHP_PORT') ?: '3306',
            'database' => getenv('SPJWT_PHP_DATABASE'), 'username' => getenv('SPJWT_PHP_USER') ?: 'root', 'password' => '', 'charset' => 'utf8mb4', 'collation' => 'utf8mb4_unicode_ci', 'prefix' => ''],
        default => ['driver' => 'sqlite', 'database' => getenv('SPJWT_PHP_SQLITE') ?: ':memory:', 'prefix' => '', 'foreign_key_constraints' => true],
    };
    $idType = getenv('SPJWT_PHP_ID_TYPE') ?: 'integer';
    $rsaPriv = (string) file_get_contents($root . '/tests/Fixtures/keys/private.pem');
    $rsaPub = (string) file_get_contents($root . '/tests/Fixtures/keys/public.pem');

    $base = sys_get_temp_dir() . '/spjwt-php-' . getmypid();
    foreach (['bootstrap/cache', 'storage/framework/cache', 'storage/framework/views', 'storage/logs'] as $d) {
        @mkdir($base . '/' . $d, 0o700, true);
    }
    register_shutdown_function(static function () use ($base): void {
        exec('rm -rf ' . escapeshellarg($base));
    });
    $app = Testbench::create(
        basePath: $base,
        options: ['extra' => ['providers' => [CoreSpJwtAuthServiceProvider::class]], 'load_environment_variables' => false],
    );
    $app->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();
    (static function ($app) use ($conn, $idType, $rsaPriv, $rsaPub): void {
            $app['config']->set('app.key', SPJWT_TEST_APP_KEY);
            $app['config']->set('app.cipher', getenv('SPJWT_PHP_CIPHER') ?: 'AES-256-CBC');
            // the encrypter singleton may already be built from the testbench key: rebuild it with the test key
            $app->forgetInstance('encrypter');
            Illuminate\Support\Facades\Facade::clearResolvedInstance('encrypter');
            $app['config']->set('database.default', 'spjwt');
            $app['config']->set('database.connections.spjwt', $conn);
            // the PHP package renamed its config key to sp-jwt (sp-jwt-auth is a fallback): set both
            foreach (['sp-jwt', 'sp-jwt-auth'] as $ns) {
                $app['config']->set($ns . '.id_type', $idType);
                $app['config']->set($ns . '.issuer', 'https://api.example.com');
                $app['config']->set($ns . '.audience', 'https://app.example.com');
                $app['config']->set($ns . '.algorithm', 'RS256');
                $app['config']->set($ns . '.keys.active_kid', 'php-rs256');
                $app['config']->set($ns . '.keys.items.php-rs256', ['state' => 'active', 'private_key' => $rsaPriv, 'public_key' => $rsaPub]);
                $app['config']->set($ns . '.hash_keys.active_id', 'default');
                $app['config']->set($ns . '.hash_keys.items.default', ['state' => 'active', 'key' => SPJWT_TEST_HASH_KEY]);
            }
    })($app);
    $app['db']->purge();

    return $app;
}
