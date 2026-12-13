package token

// DeviceUserType is the stored user_type of a device's tokens. It is the PHP
// class name of sp-jwt-auth's Device model, so a database shared with PHP keeps
// one meaning for it (PHP's prune command and AuthenticateDevice match on it).
const DeviceUserType = `Sopheak\JwtAuth\Models\Device`

// DeviceSubjectType is the type of the optional "subject" claim of a device
// token ({"type":"device","id":<device public id>}).
const DeviceSubjectType = "device"

// IsDeviceToken reports whether a verified token belongs to a device. PHP
// device tokens carry no subject claim, so the stored row decides as well: the
// claim, the subject columns and the stored user type are each enough. User
// guards refuse every such token whatever scopes it holds.
func IsDeviceToken(v *Validated) bool {
	if v == nil {
		return false
	}
	if v.Claims.SubjectRef != nil && v.Claims.SubjectRef.Type == DeviceSubjectType {
		return true
	}
	return v.Record.SubjectType == DeviceSubjectType ||
		v.Record.UserType == DeviceUserType || v.Record.UserType == DeviceSubjectType
}
