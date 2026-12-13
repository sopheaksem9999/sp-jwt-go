<?php
// Reads provider_tokens as the contract owner's ExternalIdentity model does (Crypt::decryptString of {"enc": ...},
// or legacy plain JSON) with the TEST-ONLY app key. Usage: php decrypt_external.php <column-json> -> prints the tokens as JSON.
declare(strict_types=1);

putenv('SPJWT_PHP_DB=sqlite');
require __DIR__ . '/laravel_app.php';

use Sopheak\JwtAuth\Models\ExternalIdentity;

$app = spjwt_php_app();
$model = new ExternalIdentity();
$model->setRawAttributes(['provider_tokens' => $argv[1]]);
echo json_encode($model->provider_tokens, JSON_UNESCAPED_SLASHES), "\n";
