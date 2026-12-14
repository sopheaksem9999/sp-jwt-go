package sessions

import (
	"context"

	"github.com/sopheaksem9999/sp-jwt-go/store"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

// NewDeviceCheck returns the token.Options.NewDevice hook of
// SP_JWT_NEW_DEVICE_EVENT. A login is from an unknown device when the subject
// has signed in before (any access row, revoked or not) and none of those rows
// used the same device id, or, without a device id, the same IP address and user
// agent. A subject's first ever login is never unknown. This is PHP's
// isUnknownDevice.
func NewDeviceCheck(st store.SessionStore) func(ctx context.Context, q token.DeviceLookup) (bool, error) {
	return func(ctx context.Context, q token.DeviceLookup) (bool, error) {
		hasAny, matched, err := st.DeviceHistory(ctx, store.DeviceQuery(q))
		if err != nil {
			return false, err
		}
		return hasAny && !matched, nil
	}
}
