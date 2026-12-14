package memory

import (
	"context"
	"maps"
	"slices"
	"time"

	"github.com/sopheaksem9999/sp-jwt-go/store"
)

var _ store.OAuthStore = (*Store)(nil)

// oauthState holds the sp_oauth_* tables; it lives in Store so one memory store serves every module.
type oauthState struct {
	clients map[string]store.OAuthClientRecord
	codes   map[string]store.OAuthAuthCodeRecord
	access  map[string]store.OAuthAccessRecord
	refresh map[string]store.OAuthRefreshRecord
	device  map[string]store.OAuthDeviceCodeRecord
	// consents is created on first use (consent.go).
	consents map[consentKey]store.OAuthConsentRecord
}

func (s *Store) oa() *oauthState {
	if s.o == nil {
		s.o = &oauthState{
			clients: map[string]store.OAuthClientRecord{}, codes: map[string]store.OAuthAuthCodeRecord{}, access: map[string]store.OAuthAccessRecord{},
			refresh: map[string]store.OAuthRefreshRecord{}, device: map[string]store.OAuthDeviceCodeRecord{},
		}
	}
	return s.o
}

func cloneClient(r store.OAuthClientRecord) store.OAuthClientRecord {
	r.RedirectURIs, r.AllowedGrants, r.AllowedScopes = slices.Clone(r.RedirectURIs), slices.Clone(r.AllowedGrants), slices.Clone(r.AllowedScopes)
	r.ExchangeSubjectClients = slices.Clone(r.ExchangeSubjectClients)
	return r
}

// InsertOAuthClient implements store.OAuthStore.
func (s *Store) InsertOAuthClient(_ context.Context, r store.OAuthClientRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.oa().clients[r.ID] = cloneClient(r)
	return nil
}

// FindOAuthClient implements store.OAuthStore.
func (s *Store) FindOAuthClient(_ context.Context, id string) (*store.OAuthClientRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.oa().clients[id]
	if !ok {
		return nil, nil
	}
	c := cloneClient(r)
	return &c, nil
}

// SetOAuthClientSecret implements store.OAuthStore.
func (s *Store) SetOAuthClientSecret(_ context.Context, id, secretHash, hashKeyID, preview string, _ time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.oa().clients[id]
	if !ok {
		return false, nil
	}
	r.Confidential, r.SecretHash, r.HashKeyID, r.SecretPreview = true, secretHash, hashKeyID, preview
	s.oa().clients[id] = r
	return true, nil
}

// RevokeOAuthClient implements store.OAuthStore.
func (s *Store) RevokeOAuthClient(_ context.Context, id string, at time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.oa().clients[id]
	if !ok {
		return false, nil
	}
	r.RevokedAt = &at
	s.oa().clients[id] = r
	return true, nil
}

func cloneCode(r store.OAuthAuthCodeRecord) store.OAuthAuthCodeRecord {
	r.Scopes, r.Claims = slices.Clone(r.Scopes), maps.Clone(r.Claims)
	return r
}

// InsertOAuthAuthCode implements store.OAuthStore.
func (s *Store) InsertOAuthAuthCode(_ context.Context, r store.OAuthAuthCodeRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.oa().codes[r.ID] = cloneCode(r)
	return nil
}

// FindLiveOAuthAuthCode implements store.OAuthStore.
func (s *Store) FindLiveOAuthAuthCode(_ context.Context, clientID string, hashes []string, now time.Time, _ bool) (*store.OAuthAuthCodeRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.oa().codes {
		if r.ClientID == clientID && r.RevokedAt == nil && r.ExpiresAt.After(now) && slices.Contains(hashes, r.CodeHash) {
			c := cloneCode(r)
			return &c, nil
		}
	}
	return nil, nil
}

// ClaimOAuthAuthCode implements store.OAuthStore.
func (s *Store) ClaimOAuthAuthCode(_ context.Context, id string, at time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.oa().codes[id]
	if !ok || r.RevokedAt != nil {
		return false, nil
	}
	r.RevokedAt = &at
	s.oa().codes[id] = r
	return true, nil
}

func cloneOAuthAccess(r store.OAuthAccessRecord) store.OAuthAccessRecord {
	r.Scopes, r.Claims = slices.Clone(r.Scopes), cloneClaims(r.Claims)
	return r
}

func cloneClaims(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	return maps.Clone(m)
}

// InsertOAuthAccess implements store.OAuthStore.
func (s *Store) InsertOAuthAccess(_ context.Context, r store.OAuthAccessRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.oa().access {
		if e.PublicID == r.PublicID {
			return store.ErrDuplicate
		}
	}
	s.oa().access[r.ID] = cloneOAuthAccess(r)
	return nil
}

// FindOAuthAccess implements store.OAuthStore.
func (s *Store) FindOAuthAccess(_ context.Context, publicID string) (*store.OAuthAccessRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.oa().access {
		if r.PublicID == publicID {
			c := cloneOAuthAccess(r)
			return &c, nil
		}
	}
	return nil, nil
}

// TouchOAuthAccess implements store.OAuthStore.
func (s *Store) TouchOAuthAccess(_ context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.oa().access[id]; ok {
		r.LastUsedAt = &at
		s.oa().access[id] = r
	}
	return nil
}

// RevokeOAuthAccess implements store.OAuthStore.
func (s *Store) RevokeOAuthAccess(_ context.Context, clientID, publicID string, at time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, r := range s.oa().access {
		if r.PublicID == publicID && r.ClientID == clientID && r.RevokedAt == nil {
			r.RevokedAt = &at
			s.oa().access[id] = r
			return true, nil
		}
	}
	return false, nil
}

// RevokeOAuthAccessByID implements store.OAuthStore.
func (s *Store) RevokeOAuthAccessByID(_ context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.oa().access[id]; ok && r.RevokedAt == nil {
		r.RevokedAt = &at
		s.oa().access[id] = r
	}
	return nil
}

func cloneOAuthRefresh(r store.OAuthRefreshRecord) store.OAuthRefreshRecord {
	r.Scopes, r.Claims = slices.Clone(r.Scopes), cloneClaims(r.Claims)
	return r
}

// InsertOAuthRefresh implements store.OAuthStore.
func (s *Store) InsertOAuthRefresh(_ context.Context, r store.OAuthRefreshRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.oa().refresh {
		if e.PublicID == r.PublicID {
			return store.ErrDuplicate
		}
	}
	s.oa().refresh[r.ID] = cloneOAuthRefresh(r)
	return nil
}

// FindOAuthRefresh implements store.OAuthStore.
func (s *Store) FindOAuthRefresh(_ context.Context, publicID string, _ bool) (*store.OAuthRefreshRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.oa().refresh {
		if r.PublicID == publicID {
			c := cloneOAuthRefresh(r)
			return &c, nil
		}
	}
	return nil, nil
}

// ClaimOAuthRefresh implements store.OAuthStore.
func (s *Store) ClaimOAuthRefresh(_ context.Context, id string, at time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.oa().refresh[id]
	if !ok || r.RevokedAt != nil {
		return false, nil
	}
	r.RevokedAt = &at
	s.oa().refresh[id] = r
	return true, nil
}

func family(c map[string]any) string {
	f, _ := c[store.FamilyClaim].(string)
	return f
}

// RevokeOAuthFamily implements store.OAuthStore.
func (s *Store) RevokeOAuthFamily(_ context.Context, clientID, userType, userID, fam string, at time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, r := range s.oa().refresh {
		if r.ClientID == clientID && r.UserType == userType && r.UserID == userID && r.RevokedAt == nil && family(r.Claims) == fam {
			r.RevokedAt = &at
			s.oa().refresh[id] = r
			n++
		}
	}
	for id, r := range s.oa().access {
		if r.ClientID == clientID && r.UserType == userType && r.UserID == userID && r.RevokedAt == nil && family(r.Claims) == fam {
			r.RevokedAt = &at
			s.oa().access[id] = r
			n++
		}
	}
	return n, nil
}

func cloneDeviceCode(r store.OAuthDeviceCodeRecord) store.OAuthDeviceCodeRecord {
	r.Scopes = slices.Clone(r.Scopes)
	return r
}

// InsertOAuthDeviceCode implements store.OAuthStore.
func (s *Store) InsertOAuthDeviceCode(_ context.Context, r store.OAuthDeviceCodeRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.oa().device {
		if e.DevicePublicID == r.DevicePublicID {
			return store.ErrDuplicate
		}
	}
	s.oa().device[r.ID] = cloneDeviceCode(r)
	return nil
}

// FindOAuthDeviceCode implements store.OAuthStore.
func (s *Store) FindOAuthDeviceCode(_ context.Context, publicID string, _ bool) (*store.OAuthDeviceCodeRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.oa().device {
		if r.DevicePublicID == publicID {
			c := cloneDeviceCode(r)
			return &c, nil
		}
	}
	return nil, nil
}

// FindPendingOAuthDeviceCode implements store.OAuthStore.
func (s *Store) FindPendingOAuthDeviceCode(_ context.Context, userCodeHash string, now time.Time, _ bool) (*store.OAuthDeviceCodeRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.oa().device {
		if r.UserCodeHash == userCodeHash && r.Status == store.DeviceCodePending && r.ConsumedAt == nil && r.ExpiresAt.After(now) {
			c := cloneDeviceCode(r)
			return &c, nil
		}
	}
	return nil, nil
}

// PollOAuthDeviceCode implements store.OAuthStore.
func (s *Store) PollOAuthDeviceCode(_ context.Context, id string, interval int, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.oa().device[id]; ok {
		r.LastPolledAt = &at
		if interval > 0 {
			r.IntervalSeconds = interval
		}
		s.oa().device[id] = r
	}
	return nil
}

// DecideOAuthDeviceCode implements store.OAuthStore.
func (s *Store) DecideOAuthDeviceCode(_ context.Context, id, status, userType, userID string, scopes []string, _ time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.oa().device[id]
	if !ok || r.Status != store.DeviceCodePending || r.ConsumedAt != nil {
		return false, nil
	}
	r.Status = status
	if status == store.DeviceCodeApproved {
		r.UserType, r.UserID, r.Scopes = userType, userID, slices.Clone(scopes)
	}
	s.oa().device[id] = r
	return true, nil
}

// ConsumeOAuthDeviceCode implements store.OAuthStore.
func (s *Store) ConsumeOAuthDeviceCode(_ context.Context, id string, at time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.oa().device[id]
	if !ok || r.ConsumedAt != nil {
		return false, nil
	}
	r.ConsumedAt = &at
	s.oa().device[id] = r
	return true, nil
}

// CountLiveOAuth implements store.OAuthStore.
func (s *Store) CountLiveOAuth(_ context.Context, clientID string, now time.Time) (store.OAuthCounts, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n store.OAuthCounts
	for _, r := range s.oa().access {
		if r.ClientID == clientID && r.RevokedAt == nil {
			n.Access++
		}
	}
	for _, r := range s.oa().refresh {
		if r.ClientID == clientID && r.RevokedAt == nil {
			n.Refresh++
		}
	}
	for _, r := range s.oa().codes {
		if r.ClientID == clientID && r.RevokedAt == nil && r.ExpiresAt.After(now) {
			n.AuthCodes++
		}
	}
	return n, nil
}
