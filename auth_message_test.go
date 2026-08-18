package amrreader_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	amrreader "github.com/Innotech-Development/amr-reader"
	"github.com/prongbang/callx"
)

// Auth() posts a form, so the fixture server has to answer both the pre-auth GET (the login page
// carrying the hidden __VIEWSTATE fields) and the POST that follows. Only the POST response
// decides the outcome, which is what these tests vary.
func newAuthFixture(t *testing.T, postStatus int, postBody string) amrreader.AmrX {
	t.Helper()
	loginPage := `<html><body><form>` +
		`<input type="hidden" id="__VIEWSTATE" value="vs" />` +
		`<input type="hidden" id="__EVENTVALIDATION" value="ev" />` +
		`</form></body></html>`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.Method == http.MethodPost {
			w.WriteHeader(postStatus)
			_, _ = w.Write([]byte(postBody))
			return
		}
		_, _ = w.Write([]byte(loginPage))
	}))
	t.Cleanup(srv.Close)

	callX := callx.New(callx.Config{Timeout: 10, Cookies: true})
	return amrreader.New(amrreader.Config{BaseURL: srv.URL, Logger: false}, callX)
}

// TestAuthReportsPortalMessage: the portal answers a failed login with the reason on the page.
// The reader used to collapse every non-302 into "รหัสผ่านใกล้หมดอายุหรือหมดอายุแล้ว", so an
// operator chasing a wrong-password account (real case: cost center 10076) was told the password
// had expired. The error must carry what the portal actually said.
func TestAuthReportsPortalMessage(t *testing.T) {
	const portalMsg = "ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง"

	cases := []struct {
		name string
		body string
	}{
		{
			// ASP.NET RegisterStartupScript — the portal's usual way of showing a login error.
			name: "alert script",
			body: `<html><body><script type="text/javascript">alert('` + portalMsg + `');</script></body></html>`,
		},
		{
			name: "server label",
			body: `<html><body><span id="lblMessage">` + portalMsg + `</span></body></html>`,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			amr := newAuthFixture(t, http.StatusOK, c.body)

			session, err := amr.Auth(amrreader.Credential{Username: "u", Password: "p"})
			if session != nil {
				t.Fatalf("session = %v, want nil on a failed login", session)
			}
			if err == nil {
				t.Fatal("err = nil, want a login failure")
			}
			if !strings.Contains(err.Error(), portalMsg) {
				t.Errorf("err = %q, want it to carry the portal message %q", err.Error(), portalMsg)
			}
			if strings.Contains(err.Error(), "หมดอายุ") {
				t.Errorf("err = %q, must not claim the password expired when the portal said otherwise", err.Error())
			}
		})
	}
}

// TestAuthReportsExpiryWhenPortalSaysSo: the old message is not banned, it just has to be true.
func TestAuthReportsExpiryWhenPortalSaysSo(t *testing.T) {
	const portalMsg = "รหัสผ่านของท่านหมดอายุแล้ว กรุณาเปลี่ยนรหัสผ่าน"
	amr := newAuthFixture(t, http.StatusOK,
		`<html><body><span id="lblError">`+portalMsg+`</span></body></html>`)

	_, err := amr.Auth(amrreader.Credential{Username: "u", Password: "p"})
	if err == nil {
		t.Fatal("err = nil, want a login failure")
	}
	if !strings.Contains(err.Error(), portalMsg) {
		t.Errorf("err = %q, want it to carry %q", err.Error(), portalMsg)
	}
}

// TestAuthReportsStatusWhenPageHasNoMessage: a portal outage or a WAF block has no message to
// quote, so the status code is the whole diagnosis and must be in the error.
func TestAuthReportsStatusWhenPageHasNoMessage(t *testing.T) {
	amr := newAuthFixture(t, http.StatusServiceUnavailable, `<html><body>Service Unavailable</body></html>`)

	_, err := amr.Auth(amrreader.Credential{Username: "u", Password: "p"})
	if err == nil {
		t.Fatal("err = nil, want a login failure")
	}
	if !strings.Contains(err.Error(), "503") {
		t.Errorf("err = %q, want it to carry the HTTP status 503", err.Error())
	}
	if strings.Contains(err.Error(), "หมดอายุ") {
		t.Errorf("err = %q, must not claim the password expired for a 503", err.Error())
	}
}

// TestAuthKeepsSuccessPath: a 302 is still the success signal and must not have been disturbed.
func TestAuthKeepsSuccessPath(t *testing.T) {
	amr := newAuthFixture(t, http.StatusFound, "")

	session, err := amr.Auth(amrreader.Credential{Username: "u", Password: "p"})
	if err != nil {
		t.Fatalf("err = %v, want nil on a 302", err)
	}
	if session == nil || session.Username != "u" {
		t.Fatalf("session = %v, want a session for user u", session)
	}
}

// TestAuthErrorMessageIsBounded: the fallback must not paste a whole HTML page into an error
// string when the portal returns an unexpected body.
func TestAuthErrorMessageIsBounded(t *testing.T) {
	long := strings.Repeat("ก", 5000)
	amr := newAuthFixture(t, http.StatusOK, `<html><body><span id="lblError">`+long+`</span></body></html>`)

	_, err := amr.Auth(amrreader.Credential{Username: "u", Password: "p"})
	if err == nil {
		t.Fatal("err = nil, want a login failure")
	}
	if n := len([]rune(err.Error())); n > 300 {
		t.Errorf("error message is %d runes, want it bounded to a readable length", n)
	}
}
