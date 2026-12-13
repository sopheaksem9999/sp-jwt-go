<?php
// Verifies a Go-minted JWT with firebase/php-jwt against a JWKS file.
// Usage: php verify.php <token> <jwks.json> <unix-now>; prints the claims as JSON, exit 1 on failure.
declare(strict_types=1);

require dirname(__DIR__, 3) . '/sp-jwt-auth/vendor/autoload.php';

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;

[, $token, $jwksPath, $now] = $argv;
JWT::$timestamp = (int) $now;
$keys = JWK::parseKeySet(json_decode((string) file_get_contents($jwksPath), true));
try {
    echo json_encode(JWT::decode($token, $keys), JSON_UNESCAPED_SLASHES), "\n";
} catch (Throwable $e) {
    fwrite(STDERR, get_class($e) . ': ' . $e->getMessage() . "\n");
    exit(1);
}
