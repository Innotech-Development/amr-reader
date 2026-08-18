package amrreader_test

import (
	"fmt"
	"os"
	"testing"

	"github.com/goccy/go-json"
	amrreader "github.com/Innotech-Development/amr-reader"
	"github.com/prongbang/callx"
)

// requireLivePortal skips a test unless the live-portal credentials are in the environment.
//
// The tests below talk to the real PEA portal. They are opt-in because `go test ./...` must not
// reach it by accident: the AMR accounts are shared, and repeated failed logins lock them out —
// which takes the daily meter sync down for every store on that account.
func requireLivePortal(t *testing.T) {
	t.Helper()
	for _, key := range []string{"AMR_BASE_URL", "AMR_USERNAME", "AMR_PASSWORD"} {
		if os.Getenv(key) == "" {
			t.Skipf("skipping live-portal test: %s is not set (set AMR_BASE_URL, AMR_USERNAME and "+
				"AMR_PASSWORD to run it — it logs in to the real portal)", key)
		}
	}
}

func TestAuth(t *testing.T) {
	requireLivePortal(t)

	callX := callx.New(callx.Config{
		Timeout:            60,
		Cookies:            true,
		InsecureSkipVerify: true,
	})

	config := amrreader.Config{
		BaseURL: os.Getenv("AMR_BASE_URL"),
		Logger:  true,
	}
	amr := amrreader.New(config, callX)

	session, err := amr.Auth(amrreader.Credential{
		Username: os.Getenv("AMR_USERNAME"),
		Password: os.Getenv("AMR_PASSWORD"),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Write header to file
	b, err := json.Marshal(session.Header)
	if err != nil {
		t.Error("can't convert to bytes")
	}
	err = os.WriteFile(".header", b, 0755)
	if err != nil {
		t.Error("can't write to file")
	}
}

func TestGetAccount(t *testing.T) {
	requireLivePortal(t)

	callX := callx.New(callx.Config{
		Timeout:            60,
		Cookies:            true,
		InsecureSkipVerify: true,
	})

	config := amrreader.Config{
		BaseURL: os.Getenv("AMR_BASE_URL"),
		Logger:  true,
	}
	amr := amrreader.New(config, callX)

	// Read last header
	b, err := os.ReadFile(".header")
	if err != nil {
		t.Error("can't read the .header")
	}
	session := amrreader.Session{
		Username: os.Getenv("AMR_USERNAME"),
	}
	err = json.Unmarshal(b, &session.Header)
	if err != nil {
		t.Error("can't parse the .header to map")
	}

	// Get account
	acc, err := amr.GetAccount(session)
	fmt.Println("error:", err)
	fmt.Println("account:", acc)
}

func TestPasswordRotation(t *testing.T) {
	requireLivePortal(t)
	if os.Getenv("AMR_NEW_PASSWORD") == "" {
		t.Skip("skipping live-portal test: AMR_NEW_PASSWORD is not set (it changes the account password)")
	}

	callX := callx.New(callx.Config{
		Timeout:            60,
		Cookies:            true,
		InsecureSkipVerify: true,
	})

	config := amrreader.Config{
		BaseURL: os.Getenv("AMR_BASE_URL"),
		Logger:  true,
	}
	amr := amrreader.New(config, callX)

	// Read last header
	b, err := os.ReadFile(".header")
	if err != nil {
		t.Error("can't read the .header")
	}
	session := amrreader.Session{
		Username: os.Getenv("AMR_USERNAME"),
	}
	err = json.Unmarshal(b, &session.Header)
	if err != nil {
		t.Error("can't parse the .header to map")
	}

	// Change password
	credential := amrreader.PasswordRotationCredential{
		Username:    session.Username,
		OldPassword: os.Getenv("AMR_PASSWORD"),
		NewPassword: os.Getenv("AMR_NEW_PASSWORD"),
	}
	newSession, err := amr.PasswordRotation(credential, &session.Header)
	fmt.Println("err:", err)
	fmt.Println("newSession:", newSession)
	if err == nil {
		// The new password is deliberately not printed — test output ends up in CI logs.
		fmt.Println("password changed for:", credential.Username)
	}
}
