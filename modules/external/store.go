package external

import (
	"context"
	"errors"
	"time"
	"unicode/utf8"

	"go.laravel.com/date"
	"go.laravel.com/event"

	"github.com/sopheaksem9999/sp-jwt-go/events"
	"github.com/sopheaksem9999/sp-jwt-go/store"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

// Identity is what a provider told us (the PHP ExternalIdentity DTO). "" means NULL.
type Identity struct {
	Provider       string
	ProviderUserID string
	Email          string
	EmailVerified  bool
	Name           string
	Avatar         string
	RawProfile     map[string]any
	ProviderTokens map[string]any
}

// String hides the provider tokens.
func (i Identity) String() string {
	return "external.Identity{provider=" + i.Provider + ", id=" + i.ProviderUserID + "}"
}

// User is the host user an identity is linked to: the PHP `$user::class` and `getAuthIdentifier()`.
type User struct{ Type, ID string }

// Record is a stored identity with its provider tokens decrypted.
type Record struct {
	ID             string
	Provider       string
	ProviderUserID string
	UserType       string
	UserID         string
	Email          string
	EmailVerified  bool
	Name           string
	Avatar         string
	RawProfile     map[string]any
	ProviderTokens map[string]any
	LastResolvedAt *time.Time
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// String hides the provider tokens.
func (r Record) String() string {
	return "external.Record{id=" + r.ID + ", provider=" + r.Provider + ", user=" + r.UserType + "#" + r.UserID + "}"
}

// ErrInvalid means the identity cannot be stored (empty or over-long provider keys).
var ErrInvalid = errors.New("sp-jwt: an external identity needs a provider (max 80 characters) and a provider user id (max 191 characters)")

// Options configure the Service.
type Options struct {
	Store                 store.ExternalIdentityStore
	StoreProviderTokens   bool // SP_JWT_EXTERNAL_STORE_PROVIDER_TOKENS
	EncryptProviderTokens bool // SP_JWT_EXTERNAL_ENCRYPT_PROVIDER_TOKENS
	Cipher                Cipher
	Clock                 func(context.Context) time.Time
	Dispatch              func(context.Context, any) error
}

// Service is the ExternalIdentityStore: store, unlink and find linked social/SSO identities.
type Service struct{ o Options }

// ExternalIdentityStore is the PHP name of Service.
type ExternalIdentityStore = Service

// New builds the service.
func New(o Options) (*Service, error) {
	if o.Store == nil {
		return nil, errors.New("sp-jwt: the external identity store needs a data store")
	}
	if o.Cipher == nil {
		o.Cipher = AppCipher{}
	}
	if o.Clock == nil {
		o.Clock = date.Now
	}
	if o.Dispatch == nil {
		o.Dispatch = event.Dispatch
	}
	return &Service{o: o}, nil
}

func valid(provider, id string) bool {
	return provider != "" && id != "" && utf8.RuneCountInString(provider) <= 80 && utf8.RuneCountInString(id) <= 191
}

// Store saves the identity: it creates the row, or refreshes the one of the same (provider, provider
// user id). A nil user keeps an existing link (use Unlink to remove it); a user (re)links. Provider
// tokens are kept only with StoreProviderTokens, encrypted unless EncryptProviderTokens is off.
// ExternalIdentityResolved is dispatched afterwards (identifiers only).
func (s *Service) Store(ctx context.Context, in Identity, user *User) (Record, error) {
	if !valid(in.Provider, in.ProviderUserID) {
		return Record{}, ErrInvalid
	}
	now := s.o.Clock(ctx).UTC()
	rec := store.ExternalIdentityRecord{
		ID: token.NewUUID(), Provider: in.Provider, ProviderUserID: in.ProviderUserID, Email: in.Email, EmailVerified: in.EmailVerified,
		Name: in.Name, Avatar: in.Avatar, RawProfile: in.RawProfile, LastResolvedAt: &now, CreatedAt: now, UpdatedAt: now,
	}
	if s.o.StoreProviderTokens {
		sealed, err := seal(ctx, s.o.Cipher, in.ProviderTokens, s.o.EncryptProviderTokens)
		if err != nil {
			return Record{}, err
		}
		rec.ProviderTokens = sealed
	}
	if user != nil {
		rec.UserType, rec.UserID = user.Type, user.ID
	}
	saved, err := s.o.Store.SaveExternalIdentity(ctx, rec, user != nil)
	if err != nil {
		return Record{}, err
	}
	out, err := s.record(ctx, saved)
	if err != nil {
		return Record{}, err
	}
	if err := s.o.Dispatch(ctx, events.ExternalIdentityResolved{
		RecordID: out.ID, Provider: out.Provider, ProviderUserID: out.ProviderUserID, UserType: out.UserType, UserID: out.UserID,
	}); err != nil {
		return Record{}, err
	}
	return out, nil
}

// Unlink clears the user link of the identity and keeps the row (and its profile).
func (s *Service) Unlink(ctx context.Context, provider, providerUserID string) error {
	return s.o.Store.UnlinkExternalIdentity(ctx, provider, providerUserID)
}

// Find returns the identity of an exact (provider, provider user id), or nil, nil.
func (s *Service) Find(ctx context.Context, provider, providerUserID string) (*Record, error) {
	saved, err := s.o.Store.FindExternalIdentity(ctx, provider, providerUserID)
	if err != nil || saved == nil {
		return nil, err
	}
	out, err := s.record(ctx, *saved)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Service) record(ctx context.Context, r store.ExternalIdentityRecord) (Record, error) {
	tokens, err := open(ctx, s.o.Cipher, r.ProviderTokens)
	if err != nil {
		return Record{}, err
	}
	return Record{
		ID: r.ID, Provider: r.Provider, ProviderUserID: r.ProviderUserID, UserType: r.UserType, UserID: r.UserID,
		Email: r.Email, EmailVerified: r.EmailVerified, Name: r.Name, Avatar: r.Avatar, RawProfile: r.RawProfile,
		ProviderTokens: tokens, LastResolvedAt: r.LastResolvedAt, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
	}, nil
}
