package interop_test

import (
	"strconv"

	"github.com/sopheaksem9999/sp-jwt-go/modules/apikeys"
	"github.com/sopheaksem9999/sp-jwt-go/modules/devices"
)

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func apiKeyContext() apikeys.Context {
	return apikeys.Context{OwnerType: "company", OwnerID: "9", Name: "go key", Scopes: []string{"records:read"}}
}

func deviceRegistration() devices.Registration {
	return devices.Registration{Platform: "ios", Name: "iPhone"}
}
