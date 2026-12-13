<?php
// Verifies a Go-hashed secret with the contract owner's own SecretHasher (sp-jwt-auth) and the TEST-ONLY hash key.
// Usage: php verify_hash.php <secret> <hash> <hash_key_id>   -> exit 0 when PHP accepts it, 1 otherwise.
declare(strict_types=1);

putenv('SPJWT_PHP_DB=sqlite');
require __DIR__ . '/laravel_app.php';

use Sopheak\JwtAuth\Security\SecretHasher;

[, $secret, $hash, $keyId] = $argv;
$app = spjwt_php_app();
try {
    exit($app->make(SecretHasher::class)->verify($secret, $hash, $keyId) ? 0 : 1);
} catch (Throwable) {
    exit(1);
}
