package testapp

import (
	"strings"

	"go.laravel.com/config"
	"go.laravel.com/crypt"
)

// applyAppKey makes APP_KEY, APP_CIPHER and APP_PREVIOUS_KEYS of env the application encryption settings.
// laraveltest.Config() fixes a random APP_KEY when it builds the config, and laraveltest.Env only overlays
// the env lookup, so a test that needs PHP's key (or a fixed one) must set it on the config itself.
func applyAppKey(cfg *config.Config, env map[string]string) {
	if v := env["APP_KEY"]; v != "" {
		cfg.App.Key = v
	}
	if v := env["APP_PREVIOUS_KEYS"]; v != "" {
		cfg.App.PreviousKeys = strings.Split(v, ",")
	}
	switch strings.ToLower(env["APP_CIPHER"]) {
	case "aes-128-cbc":
		cfg.App.Cipher = crypt.AES128CBC
	case "aes-256-gcm":
		cfg.App.Cipher = crypt.AES256GCM
	case "aes-128-gcm":
		cfg.App.Cipher = crypt.AES128GCM
	case "aes-256-cbc":
		cfg.App.Cipher = crypt.AES256CBC
	}
}
