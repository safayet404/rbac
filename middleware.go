package rbac

import (
	"errors"
	"net/http"
)

var (
	// ErrUnauthenticated: the middleware found nobody signed in.
	ErrUnauthenticated = errors.New("rbac: not signed in")
	// ErrForbidden: the subject lacks the permission or role.
	ErrForbidden = errors.New("rbac: forbidden")
)

// Middleware guards net/http handlers (and so chi, gorilla/mux and others
// that take func(http.Handler) http.Handler).
type Middleware struct {
	RBAC *RBAC
	// Subject is who is signed in, as the authentication middleware left
	// them on the request; false when nobody is.
	Subject func(*http.Request) (Subject, bool)
	// Deny writes the answer to a request that does not pass: err is
	// ErrUnauthenticated, ErrForbidden or a database error. By default 401,
	// 403 or 500 in plain text, without the error's own message.
	Deny func(w http.ResponseWriter, r *http.Request, err error)
}

// Require lets a request through when the subject has any of the permissions.
func (m Middleware) Require(permissions ...string) func(http.Handler) http.Handler {
	return m.guard(permissions, func(r *http.Request, s Subject) (bool, error) {
		return m.RBAC.CanAny(r.Context(), s, permissions...)
	})
}

// RequireAll lets a request through when the subject has all the permissions.
func (m Middleware) RequireAll(permissions ...string) func(http.Handler) http.Handler {
	return m.guard(permissions, func(r *http.Request, s Subject) (bool, error) {
		return m.RBAC.CanAll(r.Context(), s, permissions...)
	})
}

// RequireRole lets a request through when the subject holds any of the roles.
func (m Middleware) RequireRole(roles ...string) func(http.Handler) http.Handler {
	return m.guard(roles, func(r *http.Request, s Subject) (bool, error) {
		return m.RBAC.HasRole(r.Context(), s, roles...)
	})
}

// guard panics on a mistake in the route table, when the routes are built.
func (m Middleware) guard(names []string, pass func(*http.Request, Subject) (bool, error)) func(http.Handler) http.Handler {
	if m.RBAC == nil || m.Subject == nil {
		panic("rbac: Middleware needs RBAC and Subject")
	}
	if len(names) == 0 {
		panic("rbac: middleware without a permission or role")
	}
	deny := m.Deny
	if deny == nil {
		deny = denyText
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s, ok := m.Subject(r)
			if !ok || s == nil {
				deny(w, r, ErrUnauthenticated)
				return
			}
			ok, err := pass(r, s)
			switch {
			case err != nil:
				deny(w, r, err)
			case !ok:
				deny(w, r, ErrForbidden)
			default:
				next.ServeHTTP(w, r)
			}
		})
	}
}

func denyText(w http.ResponseWriter, _ *http.Request, err error) {
	code := http.StatusInternalServerError
	switch {
	case errors.Is(err, ErrUnauthenticated):
		code = http.StatusUnauthorized
	case errors.Is(err, ErrForbidden):
		code = http.StatusForbidden
	}
	http.Error(w, http.StatusText(code), code)
}
