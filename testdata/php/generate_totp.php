<?php
// Generates a PHP-written TOTP factor row (TEST-ONLY key and secret) for the Go interop tests,
// with the contract owner's own Illuminate Encrypter (built exactly as TotpFactorBroker::encrypter()
// does: aes-256-gcm over the raw 32 key bytes), Support\Totp and SecretHasher.
// Run: php testdata/php/generate_totp.php > testdata/php/totp_fixture.json   (needs ../sp-jwt-auth/vendor)
declare(strict_types=1);

$root = dirname(__DIR__, 3) . '/sp-jwt-auth';

const TEST_HASH_KEY = 'php-interop-test-hash-key-0123456789abcdef';
if (! function_exists('config')) {
    function config(?string $key = null, mixed $default = null): mixed
    {
        return match ($key) {
            'sp-jwt-auth.hash_keys.active_id' => 'default',
            'sp-jwt-auth.hash_keys.items.default' => ['state' => 'active', 'key' => TEST_HASH_KEY],
            default => $default,
        };
    }
}
require $root . '/vendor/autoload.php';

use Illuminate\Encryption\Encrypter;
use Illuminate\Support\Str;
use Sopheak\JwtAuth\Security\HashKeyRepository;
use Sopheak\JwtAuth\Security\SecretHasher;
use Sopheak\JwtAuth\Support\Totp;

// TEST-ONLY: a fixed key so the fixture is reproducible. Never used anywhere else.
$rawKey = hash('sha256', 'sp-jwt-go test-only totp key', true);
$configKey = 'base64:' . base64_encode($rawKey);

$encrypter = new Encrypter($rawKey, 'aes-256-gcm');
$secret = 'JBSWY3DPEHPK3PXP7777XXXXYYYYZZZZ'; // base32, 32 chars like Totp::randomSecret()
$encrypted = $encrypter->encryptString($secret);

$unix = 1765335600; // 2025-12-10T03:00:00Z, the instant the Go tests freeze the clock to
$step = Totp::step($unix, 30);
$hasher = new SecretHasher(new HashKeyRepository());
$recovery = 'abcde-23456';
$hash = $hasher->hash(strtolower(str_replace(['-', ' '], '', $recovery)));
$rowTime = gmdate('Y-m-d H:i:s', $unix - 3600);

echo json_encode([
    'encryption_key' => $configKey,
    'hash_key' => TEST_HASH_KEY,
    'hash_key_id' => $hash['hash_key_id'],
    'secret' => $secret,
    'secret_encrypted' => $encrypted,
    'unix' => $unix,
    'step' => $step,
    'code_prev' => Totp::code($secret, $step - 1, 6),
    'code_now' => Totp::code($secret, $step, 6),
    'code_next' => Totp::code($secret, $step + 1, 6),
    'code_now_8' => Totp::code($secret, $step, 8),
    'factor' => [
        'id' => (string) Str::uuid(),
        'user_type' => 'App\\Models\\User',
        'user_id' => '42',
        'secret_encrypted' => $encrypted,
        'confirmed_at' => $rowTime,
        'last_used_step' => null,
        'failed_attempts' => 0,
        'created_at' => $rowTime,
        'updated_at' => $rowTime,
    ],
    'recovery' => [
        'id' => (string) Str::uuid(),
        'plain' => $recovery,
        'code_hash' => $hash['hash'],
        'hash_key_id' => $hash['hash_key_id'],
        'created_at' => $rowTime,
        'updated_at' => $rowTime,
    ],
], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
