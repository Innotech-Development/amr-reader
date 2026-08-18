package amrreader_test

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	amrreader "github.com/Innotech-Development/amr-reader"
	"github.com/prongbang/callx"
)

// These tests never touch the real PEA portal. Every response comes from an httptest server
// serving an HTML fixture shaped like showDailyProfile.aspx, because hitting the live portal
// with wrong or repeated credentials risks locking the shared AMR account.

// quarterLabels returns the 96 timestamp labels the portal prints for one day.
//
// The portal labels each quarter by its END: the first row of day D is "00.15" (covering
// 00:00-00:15) and the last row is "24.00" (covering 23:45-24:00). There is no "00.00" row and
// no "23.45"-as-last row — 24.00 is the 96th label, which is the one Go's "15" layout cannot
// parse.
func quarterLabels(date string) []string {
	labels := make([]string, 0, 96)
	for i := 1; i <= 96; i++ {
		mins := i * 15
		labels = append(labels, fmt.Sprintf("%s %02d.%02d", date, mins/60, mins%60))
	}
	return labels
}

// dailyProfileHTML renders the #divTable the scraper reads: row 0 is a header row and every
// later row carries the timestamp label in the first cell and the kWh value in the last cell.
func dailyProfileHTML(labels []string) string {
	var b strings.Builder
	b.WriteString(`<html><body><div id="divTable"><table>`)
	b.WriteString(`<tr><td>เวลา</td><td>หน่วยสะสม</td><td>หน่วยที่ใช้ (kWh)</td></tr>`)
	for i, label := range labels {
		fmt.Fprintf(&b, `<tr><td>%s</td><td>%d</td><td>%d.5</td></tr>`, label, 1000+i, i)
	}
	b.WriteString(`</table></div></body></html>`)
	return b.String()
}

// newFixtureAmr serves body for every request and returns a reader pointed at it.
func newFixtureAmr(t *testing.T, status int, body string) (amrreader.AmrX, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)

	callX := callx.New(callx.Config{Timeout: 10, Cookies: true})
	return amrreader.New(amrreader.Config{BaseURL: srv.URL, Logger: false}, callX), srv
}

func bangkok(t *testing.T) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation("Asia/Bangkok")
	if err != nil {
		t.Fatalf("load Asia/Bangkok: %v", err)
	}
	return loc
}

// TestGetProfileDailyKeepsHour24Row is the regression test for the silent data loss:
// the portal prints 96 rows a day, the scraper used to return 95 because the "24.00" label
// failed time.ParseInLocation and the row was dropped without an error anywhere.
func TestGetProfileDailyKeepsHour24Row(t *testing.T) {
	loc := bangkok(t)
	amr, _ := newFixtureAmr(t, http.StatusOK, dailyProfileHTML(quarterLabels("17/08/2026")))

	pm, err := amr.GetProfileDaily(amrreader.Account{Header: callx.Header{}}, "17/08/2026")
	if err != nil {
		t.Fatalf("GetProfileDaily: %v", err)
	}

	if len(pm.Profile) != 96 {
		t.Fatalf("row count = %d, want 96 (the 24.00 row is being dropped)", len(pm.Profile))
	}

	want := []struct {
		idx int
		at  time.Time
	}{
		{0, time.Date(2026, 8, 17, 0, 15, 0, 0, loc)},
		{94, time.Date(2026, 8, 17, 23, 45, 0, 0, loc)},
		// "17/08/2026 24.00" is the end of 17 Aug, i.e. 00:00 of 18 Aug. Consumers shift a label
		// back by 15 minutes, so this is what makes them report 17 Aug 23:45.
		{95, time.Date(2026, 8, 18, 0, 0, 0, 0, loc)},
	}
	for _, w := range want {
		got := pm.Profile[w.idx].Time
		if got == nil {
			t.Fatalf("profile[%d].Time is nil", w.idx)
		}
		if !got.Equal(w.at) {
			t.Errorf("profile[%d].Time = %s, want %s", w.idx, got.Format(time.RFC3339), w.at.Format(time.RFC3339))
		}
	}

	// The value column must still line up with the row, not just the timestamp.
	if kwh := pm.Profile[95].EnergyConsumption; kwh == nil || *kwh != 95.5 {
		t.Errorf("profile[95].EnergyConsumption = %v, want 95.5", kwh)
	}
}

// TestGetProfileDailyHour24RollsOverCalendar covers the boundaries where "add a day" is not
// "increment the day number": end of month, end of a leap February, and end of year.
func TestGetProfileDailyHour24RollsOverCalendar(t *testing.T) {
	loc := bangkok(t)
	cases := []struct {
		date string
		want time.Time
	}{
		{"31/12/2026", time.Date(2027, 1, 1, 0, 0, 0, 0, loc)},
		{"31/08/2026", time.Date(2026, 9, 1, 0, 0, 0, 0, loc)},
		{"28/02/2027", time.Date(2027, 3, 1, 0, 0, 0, 0, loc)},
		{"28/02/2028", time.Date(2028, 2, 29, 0, 0, 0, 0, loc)}, // leap year
	}
	for _, c := range cases {
		t.Run(c.date, func(t *testing.T) {
			amr, _ := newFixtureAmr(t, http.StatusOK, dailyProfileHTML([]string{c.date + " 24.00"}))
			pm, err := amr.GetProfileDaily(amrreader.Account{Header: callx.Header{}}, c.date)
			if err != nil {
				t.Fatalf("GetProfileDaily: %v", err)
			}
			if len(pm.Profile) != 1 {
				t.Fatalf("row count = %d, want 1", len(pm.Profile))
			}
			if got := pm.Profile[0].Time; got == nil || !got.Equal(c.want) {
				t.Fatalf("Time = %v, want %s", got, c.want.Format(time.RFC3339))
			}
		})
	}
}

// TestGetProfileDailyWarnsOnDroppedRow is the visibility half of the fix. Callers construct the
// reader with Logger: false, so a warning gated on that flag would be no better than the silence
// that let the missing quarter go unnoticed — this asserts the warning still comes out, and that
// it names the row it threw away.
func TestGetProfileDailyWarnsOnDroppedRow(t *testing.T) {
	var logged bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	amr, _ := newFixtureAmr(t, http.StatusOK, dailyProfileHTML([]string{
		"17/08/2026 00.15",
		"รวมทั้งหมด",
	}))

	if _, err := amr.GetProfileDaily(amrreader.Account{Header: callx.Header{}, MeterPoint: "MP-1"}, "17/08/2026"); err != nil {
		t.Fatalf("GetProfileDaily: %v", err)
	}

	out := logged.String()
	if !strings.Contains(out, "level=WARN") {
		t.Fatalf("no warning was logged for the dropped row; got %q", out)
	}
	for _, want := range []string{"รวมทั้งหมด", "17/08/2026", "MP-1"} {
		if !strings.Contains(out, want) {
			t.Errorf("warning %q does not mention %q", out, want)
		}
	}
	// A row that parsed must not be reported as dropped.
	if strings.Contains(out, "00.15") {
		t.Errorf("warning %q mentions a row that was kept", out)
	}
}

// TestGetProfileDailyDropsUnparsableRow pins the other half of the contract: a row whose label
// is genuinely not a timestamp is still dropped (it is not data), and the reader keeps going.
func TestGetProfileDailyDropsUnparsableRow(t *testing.T) {
	loc := bangkok(t)
	amr, _ := newFixtureAmr(t, http.StatusOK, dailyProfileHTML([]string{
		"17/08/2026 00.15",
		"รวมทั้งหมด",
		"17/08/2026 24.00",
	}))

	pm, err := amr.GetProfileDaily(amrreader.Account{Header: callx.Header{}}, "17/08/2026")
	if err != nil {
		t.Fatalf("GetProfileDaily: %v", err)
	}
	if len(pm.Profile) != 2 {
		t.Fatalf("row count = %d, want 2 (the summary row must stay dropped)", len(pm.Profile))
	}
	if got := pm.Profile[1].Time; got == nil || !got.Equal(time.Date(2026, 8, 18, 0, 0, 0, 0, loc)) {
		t.Fatalf("profile[1].Time = %v, want 2026-08-18T00:00", got)
	}
}
