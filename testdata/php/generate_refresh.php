<?php
// Generates a PHP-minted refresh token + access token rows + access JWT (TEST-ONLY data) for the
// Go token interop test, using the contract owner's own SecretHasher and php-jwt.
// Run: php testdata/php/generate_refresh.php   (needs ../sp-jwt-auth/vendor)
declare(strict_types=1);

$root = dirname(__DIR__, 3) . '/sp-jwt-auth';

// SecretHasher reads config(); a tiny stand-in keeps this script free of a booted Laravel app.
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

use Firebase\JWT\JWT;
use Illuminate\Support\Str;
use Sopheak\JwtAuth\Security\HashKeyRepository;
use Sopheak\JwtAuth\Security\SecretHasher;

$hasher = new SecretHasher(new HashKeyRepository());
$accessId = (string) Str::uuid();
$refreshId = (string) Str::uuid();
$sessionId = (string) Str::uuid();
$secret = bin2hex(random_bytes(32));
$hash = $hasher->hash($secret);

$iat = 1765335600; // 2025-12-10T03:00:00Z, the instant the Go test freezes the clock to (+60 s)
$accessExp = $iat + 900;
$refreshExp = $iat + 60 * 86400;
$fmt = static fn (int $t): string => gmdate('Y-m-d H:i:s', $t);
$userType = 'App\\Models\\User';

$claims = [
    'iss' => 'https://api.example.com', 'sub' => '42', 'jti' => $accessId, 'iat' => $iat, 'nbf' => $iat,
    'exp' => $accessExp, 'scopes' => ['records:read'], 'sid' => $sessionId, 'tenant' => 'acme',
    'aud' => 'https://app.example.com', 'subject' => ['type' => 'user', 'id' => '42'],
];
$rsaPriv = (string) file_get_contents($root . '/tests/Fixtures/keys/private.pem');

$out = [
    'hash_key' => TEST_HASH_KEY,
    'hash_key_id' => $hash['hash_key_id'],
    'refresh_token' => $refreshId . '.' . $secret,
    'access_jwt' => JWT::encode($claims, $rsaPriv, 'RS256', 'php-rs256'),
    'access' => [
        'id' => $accessId, 'user_type' => $userType, 'user_id' => '42', 'session_id' => $sessionId,
        'subject_type' => 'user', 'subject_id' => '42', 'scopes' => json_encode(['records:read']),
        'claims' => json_encode(['tenant' => 'acme']), 'issuer' => 'https://api.example.com',
        'audience' => 'https://app.example.com', 'key_id' => 'php-rs256',
        'expires_at' => $fmt($accessExp), 'created_at' => $fmt($iat), 'updated_at' => $fmt($iat),
    ],
    'refresh' => [
        'id' => $refreshId, 'access_token_id' => $accessId, 'user_type' => $userType, 'user_id' => '42',
        'session_id' => $sessionId, 'secret_hash' => $hash['hash'], 'hash_key_id' => $hash['hash_key_id'],
        'scopes' => json_encode(['records:read']), 'claims' => json_encode(['tenant' => 'acme']),
        'expires_at' => $fmt($refreshExp), 'created_at' => $fmt($iat), 'updated_at' => $fmt($iat),
    ],
];
file_put_contents(__DIR__ . '/refresh_fixture.json', json_encode($out, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");
echo "wrote refresh_fixture.json\n";
