// Command contract is the loopback contract harness the JS and Dart client
// suites run against: the package's real routes plus the host-style routes the
// clients call (POST /auth/login, POST /auth/refresh, POST /auth/logout, GET /me).
//
//	go run ./internal/testapp/contract --port 18000 --print-env
//
// Everything secret is ephemeral: the RS256 key pair, the refresh hash key and
// the seeded user's password are generated at start, held in memory and never
// written to disk. The server binds an IPv4 loopback address only and refuses
// APP_ENV=production. --print-env writes the SP_CONTRACT_* lines (they contain a
// working token and the seeded password) and keeps serving.
package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	spjwt "github.com/sopheak/sp-jwt-go"
	"github.com/sopheak/sp-jwt-go/handlers"
	"github.com/sopheak/sp-jwt-go/signing"
	"github.com/sopheak/sp-jwt-go/token"
)

const (
	defaultPort  = 18000
	seededEmail  = "contract@example.test"
	maxLoginBody = 16 << 10
)

// refuse rejects APP_ENV values that name a production environment: the harness
// hands out a working token and a known user, so it must never run there.
func refuse(appEnv string) error {
	switch strings.ToLower(strings.TrimSpace(appEnv)) {
	case "production", "prod", "live":
		return errors.New("the contract harness refuses to run with APP_ENV=production")
	}
	return nil
}

// parseBind returns host:port for an IPv4 loopback address only.
func parseBind(bind string, port int) (string, error) {
	ip := net.ParseIP(bind).To4()
	if ip == nil || !ip.IsLoopback() {
		return "", errors.New("--bind accepts only an IPv4 loopback address (127.0.0.1)")
	}
	if port < 0 || port > 65535 {
		return "", errors.New("--port must be 0-65535")
	}
	return net.JoinHostPort(ip.String(), fmt.Sprint(port)), nil
}

type options struct {
	bind      string
	port      int
	printEnv  bool
	transport string
	out       io.Writer
}

// user is a host user; it satisfies auth.Authenticatable for the guard.
type user struct{ ID, Email string }

func (u user) AuthIdentifier() string  { return u.ID }
func (user) AuthPassword() string      { return "" }
func (user) AuthRememberToken() string { return "" }

// directory holds the seeded users in memory.
type directory struct {
	mu       sync.Mutex
	byEmail  map[string]entry
	emailOf  map[string]string
	nextUser int
}

type entry struct {
	id, password string
}

func (d *directory) add(email, password string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.nextUser++
	id := fmt.Sprint(d.nextUser)
	d.byEmail[email] = entry{id: id, password: password}
	d.emailOf[id] = email
	return id
}

// authenticate checks the password in constant time; unknown emails still compare.
func (d *directory) authenticate(email, password string) (string, bool) {
	d.mu.Lock()
	e, ok := d.byEmail[email]
	d.mu.Unlock()
	want := e.password
	if !ok {
		want = strings.Repeat("x", 32)
	}
	match := subtle.ConstantTimeCompare([]byte(want), []byte(password)) == 1
	return e.id, ok && match
}

// FindByID implements spjwt.SubjectResolver.
func (d *directory) FindByID(_ context.Context, id string) (*user, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	email, ok := d.emailOf[id]
	if !ok {
		return nil, nil
	}
	return &user{ID: id, Email: email}, nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("contract: no randomness: " + err.Error())
	}
	return hex.EncodeToString(b)
}

type server struct {
	http *http.Server
	app  *laravel.App
	url  string
	done chan error
}

// Close stops the listener and the application.
func (s *server) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = s.http.Shutdown(ctx)
	_ = s.app.Close()
}

// start boots the application on the loopback address and begins serving.
func start(_ context.Context, o options) (*server, error) {
	addr, err := parseBind(o.bind, o.port)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		return nil, err
	}
	base := "http://" + ln.Addr().String()

	priv, pub, err := signing.GenerateKeyPair(signing.RS256)
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	transport := o.transport
	if transport == "" {
		transport = "body"
	}
	password := randomHex(16)
	if v := os.Getenv("SP_CONTRACT_USER_PASSWORD"); v != "" {
		password = v
	}
	email := seededEmail
	if v := strings.TrimSpace(os.Getenv("SP_CONTRACT_USER_EMAIL")); v != "" {
		email = v
	}
	dir := &directory{byEmail: map[string]entry{}, emailOf: map[string]string{}}
	userID := dir.add(email, password)

	// The keys travel through the in-process Env only: no file, no OS environment.
	// CONTRACT_SESSIONS=1 turns the session routes on (the gate sets it for the sessions suite).
	settings := map[string]string{
		"APP_ENV":                        "local",
		"APP_KEY":                        "base64:" + randomBase64Key(),
		"SP_JWT_ACTIVE_KID":              "contract-key",
		"SP_JWT_ALGORITHM":               "RS256",
		"SP_JWT_PRIVATE_KEY":             string(priv),
		"SP_JWT_PUBLIC_KEY":              string(pub),
		"SP_JWT_REFRESH_HASH_KEY":        randomHex(32),
		"SP_JWT_ISSUER":                  base,
		"SP_JWT_STORE":                   "memory",
		"SP_JWT_TOKEN_ENDPOINTS_ENABLED": "true",
		"SP_JWT_REFRESH_TRANSPORT":       transport,
		// The host aliases (/auth/refresh, /auth/logout) sit beside /auth/token/*, so a
		// browser must send the refresh cookie to all of /auth.
		"SP_JWT_REFRESH_COOKIE_PATH": "/auth",
	}
	if os.Getenv("CONTRACT_SESSIONS") == "1" {
		settings["SP_JWT_SESSION_ROUTES_ENABLED"] = "true"
	}
	env := config.NewEnv(settings)
	pkg := spjwt.New(spjwt.WithSubjectResolver[user](dir))
	app, err := laravel.New(laravel.Options{
		Env:      env,
		Logger:   slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})),
		Packages: []laravel.Package{pkg},
		Routes: laravel.Routes{Bare: func(route *routing.Router, _ *config.Config) {
			mount(route, pkg, dir)
		}},
	})
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	svc, err := pkg.Tokens()
	if err != nil {
		_ = ln.Close()
		_ = app.Close()
		return nil, err
	}

	s := &server{app: app, url: base, done: make(chan error, 1)}
	s.http = &http.Server{Handler: app, ReadHeaderTimeout: 10 * time.Second}
	go func() { s.done <- s.http.Serve(ln) }()

	if o.printEnv && o.out != nil {
		seeded, err := svc.Issue(app.Context(context.Background()), token.IssueRequest{UserType: "user", UserID: userID})
		if err != nil {
			s.Close()
			return nil, err
		}
		lines := []string{
			"SP_CONTRACT_URL=" + base,
			"SP_CONTRACT_TOKEN=" + seeded.AccessToken,
			"SP_CONTRACT_ISSUER=" + base,
			"SP_CONTRACT_USER_EMAIL=" + email,
			"SP_CONTRACT_USER_PASSWORD=" + password,
		}
		if os.Getenv("CONTRACT_SESSIONS") == "1" {
			lines = append(lines, "SP_CONTRACT_SESSIONS=1")
		}
		// The gate stops reading the credentials at this line.
		lines = append(lines, "SP_CONTRACT_END=1")
		for _, line := range lines {
			fmt.Fprintln(o.out, line)
		}
	}
	return s, nil
}

func randomBase64Key() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("contract: no randomness: " + err.Error())
	}
	return base64.StdEncoding.EncodeToString(b)
}

// mount registers the host-style routes the client suites call.
func mount(route *routing.Router, pkg *spjwt.Package, dir *directory) {
	r := route.JSON().Middleware(handlers.NoStore())
	ep := pkg.TokenEndpoints()
	errs := handlers.Errors{Mode: "raw"}

	r.Limits(web.Limits{Body: maxLoginBody}).Post("/auth/login", func(req *web.Request) *web.Response {
		var in struct {
			Email    any `json:"email"`
			Password any `json:"password"`
		}
		if err := req.JSONInto(&in); err != nil {
			return errs.Unauthenticated()
		}
		em, ok1 := in.Email.(string)
		pw, ok2 := in.Password.(string)
		if !ok1 || !ok2 {
			return errs.Unauthenticated()
		}
		id, ok := dir.authenticate(em, pw)
		if !ok {
			return errs.Unauthenticated()
		}
		svc, err := pkg.Tokens()
		if err != nil {
			return errs.Server()
		}
		pair, err := svc.Issue(req.Context(), token.IssueRequest{
			UserType: "user", UserID: id, IPAddress: req.IP(), UserAgent: req.Header.Get("User-Agent"),
		})
		if err != nil {
			return errs.Server()
		}
		res := web.JSON(map[string]any{
			"user":  map[string]any{"id": id, "email": em},
			"token": ep.Payload(req.Context(), pair),
		})
		return ep.Attach(req.Context(), res, pair)
	})
	// The refresh and revoke handlers again under the host names; ?case= is ignored.
	r.Limits(web.Limits{Body: handlers.MaxBodyBytes}).Post("/auth/refresh", ep.Refresh())
	r.Limits(web.Limits{Body: handlers.MaxBodyBytes}).Post("/auth/logout", ep.Revoke())
	r.Middleware(spjwt.AuthenticateJwt[user](pkg)).Get("/me", func(req *web.Request) *web.Response {
		u := req.User[user]()
		return web.JSON(map[string]any{"id": u.ID, "email": u.Email})
	})
}

func main() {
	if err := refuse(os.Getenv("APP_ENV")); err != nil {
		fmt.Fprintln(os.Stderr, "contract: "+err.Error())
		os.Exit(2)
	}
	o := options{out: os.Stdout, transport: os.Getenv("CONTRACT_TRANSPORT")}
	fs := flag.NewFlagSet("contract", flag.ContinueOnError)
	fs.IntVar(&o.port, "port", defaultPort, "port to listen on (loopback only)")
	fs.StringVar(&o.bind, "bind", "127.0.0.1", "IPv4 loopback address")
	fs.BoolVar(&o.printEnv, "print-env", false, "print the SP_CONTRACT_* lines (they contain a working token and the seeded password)")
	if err := fs.Parse(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "usage: contract [--port N] [--bind 127.0.0.1] [--print-env]")
		os.Exit(2)
	}
	srv, err := start(context.Background(), o)
	if err != nil {
		fmt.Fprintln(os.Stderr, "contract: "+err.Error())
		os.Exit(1)
	}
	fmt.Fprintln(os.Stderr, "contract: listening on "+srv.url)
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	select {
	case <-stop:
	case err := <-srv.done:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintln(os.Stderr, "contract: "+err.Error())
			srv.Close()
			os.Exit(1)
		}
	}
	srv.Close()
}
