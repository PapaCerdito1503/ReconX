package httpkit

import (
	"context"
	"testing"

	"reconx/internal/models"
)

// TestCookieAuth_NameOnlyValue covers the common UX mistake of pasting only
// the cookie value (e.g. "abc123") into the Token field while putting the
// cookie name (e.g. "PHPSESSID") into the credential Name field. The session
// must compose the two into a usable cookie rather than treating "abc123" as
// a malformed Cookie header (which yields a cookie with empty Value, which
// the server then rejects, which silently breaks all auth-dependent tools).
func TestCookieAuth_NameOnlyValue(t *testing.T) {
	tok := "cmqtocmmvfar9agj6pc008d4am"
	cred := &models.AuthCredential{
		AuthType: models.AuthTypeCookie,
		Name:     "PHPSESSID",
		Token:    &tok,
	}
	sess := NewAuthSession(cred)
	if err := sess.Login(context.Background(), nil); err != nil {
		t.Fatalf("login: %v", err)
	}
	cookies := sess.Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 cookie, got %d", len(cookies))
	}
	if cookies[0].Name != "PHPSESSID" || cookies[0].Value != tok {
		t.Errorf("cookie = %+v, want PHPSESSID=%s", cookies[0], tok)
	}
	if got := sess.CookieHeader(); got != "PHPSESSID=cmqtocmmvfar9agj6pc008d4am" {
		t.Errorf("CookieHeader = %q", got)
	}
}

// TestCookieAuth_FullHeader keeps the existing format working: a user that
// pastes a full "name=value; other=value2" header should still get one cookie
// per pair, ignoring the credential Name field.
func TestCookieAuth_FullHeader(t *testing.T) {
	tok := "PHPSESSID=abc123; XSRF-TOKEN=def456"
	cred := &models.AuthCredential{
		AuthType: models.AuthTypeCookie,
		Name:     "ignored-when-token-has-equals",
		Token:    &tok,
	}
	sess := NewAuthSession(cred)
	if err := sess.Login(context.Background(), nil); err != nil {
		t.Fatalf("login: %v", err)
	}
	cookies := sess.Cookies()
	if len(cookies) != 2 {
		t.Fatalf("expected 2 cookies, got %d", len(cookies))
	}
	got := map[string]string{}
	for _, c := range cookies {
		got[c.Name] = c.Value
	}
	if got["PHPSESSID"] != "abc123" || got["XSRF-TOKEN"] != "def456" {
		t.Errorf("cookies = %+v", got)
	}
}
