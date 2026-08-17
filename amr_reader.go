package amrreader

import (
	"crypto/sha1"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/innotechdevops/core"
	"github.com/innotechdevops/timex"
	"github.com/pkg/errors"
	"github.com/prongbang/callx"
)

var hiddenIdList = []string{"__EVENTTARGET", "__EVENTARGUMENT", "__LASTFOCUS", "__VIEWSTATE", "__VIEWSTATEGENERATOR", "__EVENTVALIDATION"}

type Config struct {
	BaseURL string
	Logger  bool
}

func (c Config) Hostname() string {
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return c.BaseURL
	}
	return u.Hostname()
}

type Credential struct {
	Username string
	Password string
}

type PasswordRotationCredential struct {
	Username    string
	OldPassword string
	NewPassword string
}

func (c *Credential) Checksum() string {
	sh := sha1.New()
	sh.Write([]byte(c.Username + ":" + c.Password))
	return fmt.Sprintf("%x", sh.Sum(nil))
}

type Account struct {
	Header       callx.Header
	MeterNo      string
	MeterPoint   string
	CustomerId   string
	CustomerCode string
}

type Profile struct {
	Time              *time.Time `json:"time"`
	EnergyConsumption *float64   `json:"energyConsumption"`
}

type ProfileMeter struct {
	CustomerId   string    `json:"customerId"`
	CustomerCode string    `json:"customerCode"`
	MeterNo      string    `json:"meterNo"`
	MeterPoint   string    `json:"meterPoint"`
	Profile      []Profile `json:"profile"`
}

type Session struct {
	Header   callx.Header
	Username string
}

type AmrX interface {
	Auth(config Credential) (*Session, error)
	GetAccount(session Session) (*Account, error)
	GetProfileDaily(acc Account, date string) (*ProfileMeter, error)
	PasswordRotation(config PasswordRotationCredential, header *callx.Header) (*Session, error)
	Logout() error
}

type amrX struct {
	Config  Config
	CallX   callx.CallX
	session callx.Header
	logger  Logger
}

func Header(hostname string) callx.Header {
	return callx.Header{
		"sec-ch-ua":                 "\"Chromium\";v=\"128\", \"Not;A=Brand\";v=\"24\", \"Google Chrome\";v=\"128\"",
		"sec-ch-ua-mobile":          "?0",
		"sec-ch-ua-platform":        "\"macOS\"",
		"Upgrade-Insecure-Requests": "1",
		"User-Agent":                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
		"Sec-Fetch-Site":            "same-origin",
		"Sec-Fetch-Mode":            "navigate",
		"Sec-Fetch-User":            "?1",
		"Sec-Fetch-Dest":            "document",
		"Connection":                "keep-alive",
		"Host":                      hostname,
		"host":                      hostname,
		"Accept":                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
	}
}

func (a *amrX) Logout() error {
	custom := callx.Custom{
		URL:    a.Config.BaseURL + "/Logout.aspx",
		Method: http.MethodGet,
		Header: Header(a.Config.Hostname()),
	}
	resp := a.CallX.Req(custom)
	if resp.Code == http.StatusOK {
		return nil
	}
	return errors.New(http.StatusText(resp.Code))
}

func (a *amrX) PasswordRotation(config PasswordRotationCredential, header *callx.Header) (*Session, error) {
	var session *Session
	var account *Account
	if header != nil {
		acc, err := a.GetAccount(Session{
			Header:   *header,
			Username: config.Username,
		})
		if err != nil {
			sess, err := a.Auth(Credential{
				Username: config.Username,
				Password: config.OldPassword,
			})
			if err != nil {
				return nil, err
			}
			session = sess
			acc, err = a.GetAccount(*sess)
			if err != nil {
				return nil, err
			}
			account = acc
		} else {
			account = acc
		}
	}

	// Pre-Change Password
	query := map[string]string{
		"Custid":   account.CustomerId,
		"CustCode": account.CustomerCode,
	}
	custom := callx.Custom{
		URL:    a.Config.BaseURL + "/ChgPassword.aspx?" + core.ToQuery(query),
		Method: http.MethodGet,
		Header: account.Header,
	}

	a.logger.Info("Pre-Change Password:")
	a.logger.Info("> Request:")
	a.logger.Info(fmt.Sprintf("	POST -> %s", custom.URL))

	preChangePassRs := a.CallX.Req(custom)

	a.logger.Info("> Response:")
	a.logger.Info(fmt.Sprintf("	Cookie %s", preChangePassRs.Cookies))

	// Parse html string to dom
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(string(preChangePassRs.Data)))
	if err != nil {
		a.logger.Fatal("Error loading HTML:", err)
	}

	// Post-Change Password
	form := url.Values{
		"txtPassword": {config.OldPassword},
		"txtNewPass":  {config.NewPassword},
		"txtConfPass": {config.NewPassword},
		"btnSubmit":   {"ตกลง"},
	}

	// Hidden input
	hdnId, hdnIdExist := doc.Find("#hdnId").Attr("value")
	if hdnIdExist {
		form.Set("hdnId", hdnId)
	}
	for _, id := range hiddenIdList {
		value, exists := doc.Find(fmt.Sprintf("#%s", id)).Attr("value")
		if exists {
			form.Set(id, value)
		}
	}
	custom.Header["Content-Type"] = "application/x-www-form-urlencoded"

	custom.Method = http.MethodPost
	custom.Form = strings.NewReader(form.Encode())
	data := a.CallX.Req(custom)

	a.logger.Info("Change Password:", "code", data.Code)
	if data.Code == http.StatusOK {
		return session, nil
	}

	return session, errors.New("cannot change password")
}

// profileTimeLayout is the format the daily profile table prints its timestamp labels in.
const profileTimeLayout = "02/01/2006 15.04"

// parseProfileTime parses one timestamp label from the daily profile table.
//
// The portal labels every 15-minute interval by its END, so a day runs 00.15, 00.30 … 23.45 and
// closes with "24.00" — 96 labels. Go's reference layout "15" accepts hours 00-23 only, so that
// last label fails a plain parse; before this fallback existed the row was dropped without an
// error anywhere and every day lost its final quarter permanently.
//
// "D 24.00" is the end of day D, i.e. 00:00 of D+1, and it is parsed as such. That keeps the
// label-relative contract callers already rely on: a caller that shifts a label back by 15
// minutes to get the interval start reads D+1 00:00 as D 23:45, which is correct and needs no
// change on their side.
func parseProfileTime(text string, loc *time.Location) (time.Time, error) {
	if parsed, err := time.ParseInLocation(profileTimeLayout, text, loc); err == nil {
		return parsed, nil
	}

	if fields := strings.Fields(text); len(fields) == 2 && strings.HasPrefix(fields[1], "24.") {
		parsed, err := time.ParseInLocation(profileTimeLayout, fields[0]+" 00."+fields[1][len("24."):], loc)
		if err == nil {
			// AddDate, not a 24h addition: this is a calendar day, so month and year roll over
			// correctly (31/12 -> 01/01, 28/02 of a leap year -> 29/02).
			return parsed.AddDate(0, 0, 1), nil
		}
	}

	return time.Time{}, errors.Errorf("unsupported profile timestamp %q", strings.TrimSpace(text))
}

// GetProfileDaily
// date is supported format "19/09/2024"
func (a *amrX) GetProfileDaily(acc Account, date string) (*ProfileMeter, error) {
	loc, _ := time.LoadLocation(timex.TimeZoneAsiaBangkok)

	query := map[string]string{
		"Custid":     acc.CustomerId,
		"CustCode":   acc.CustomerCode,
		"MeterPoint": acc.MeterPoint,
		"RepDate":    date,
		"SumMeter":   "0",
		"GrphType":   "Col",
		"DataType":   "0",
		"kWh":        "1", // กิโลวัตต์ชั่วโมง (kWh)
		"kVarh":      "0", // กิโลวาร์ชั่วโมง (kVarh)
		"kW":         "0", // กิโลวัตต์ (kW)
		"kVar":       "0", // กิโลวาร์ (kVar)
		"kWh1":       "0",
		"kVarh1":     "0",
		"kW1":        "0",
		"kVar1":      "0",
		"Cur":        "0",
		"Vol":        "0",
		"PF":         "0",
		"PD":         "0",
		"chk":        "0",
	}

	custom := callx.Custom{
		URL:    a.Config.BaseURL + "/showDailyProfile.aspx?" + core.ToQuery(query),
		Method: http.MethodGet,
		Header: acc.Header,
	}
	data := a.CallX.Req(custom)

	// Parse html string to dom
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(string(data.Data)))
	if err != nil {
		a.logger.Info("Error loading HTML:", "error", err.Error())
		return nil, err
	}

	divTable := doc.Find("#divTable")

	profileMeter := ProfileMeter{
		CustomerId:   acc.CustomerId,
		CustomerCode: acc.CustomerCode,
		MeterNo:      acc.MeterNo,
		MeterPoint:   acc.MeterPoint,
		Profile:      []Profile{},
	}

	// Find the <tr> and iterate over its <td> elements
	maxCol := 0
	divTable.Find("tr").Each(func(row int, s *goquery.Selection) {
		profile := Profile{}
		label := ""

		s.Find("td").Each(func(col int, td *goquery.Selection) {
			if row == 0 {
				maxCol = col
			} else {
				text := td.Text()
				if col == 0 {
					label = text
					parsedTime, tErr := parseProfileTime(text, loc)
					if tErr == nil {
						profile.Time = &parsedTime
					}
				} else if col == maxCol {
					floatVal, fErr := strconv.ParseFloat(strings.ReplaceAll(text, ",", ""), 64)
					if fErr == nil {
						profile.EnergyConsumption = &floatVal
					}
				}
			}
		})

		if profile.Time != nil {
			profileMeter.Profile = append(profileMeter.Profile, profile)
			return
		}

		// A row whose label will not parse is thrown away. That is the right call for the
		// summary rows the portal appends, but it is also how a whole quarter of every day went
		// missing unnoticed — so it is never silent again.
		if strings.TrimSpace(label) != "" {
			a.logger.Warn("GetProfileDaily: dropping a profile row, its timestamp label did not parse",
				"date", date, "meterPoint", acc.MeterPoint, "label", strings.TrimSpace(label))
		}
	})

	a.logger.Info("GetProfileDaily", "date", date)

	return &profileMeter, nil
}

func (a *amrX) Auth(config Credential) (*Session, error) {
	// Pre-Auth
	custom := callx.Custom{
		URL:    a.Config.BaseURL + "/Index.aspx",
		Method: http.MethodGet,
		Header: Header(a.Config.Hostname()),
	}

	a.logger.Info("Pre-Auth:")
	a.logger.Info("> Request:")
	a.logger.Info(fmt.Sprintf("	POST -> %s", custom.URL))

	preAuthRs := a.CallX.Req(custom)

	a.logger.Info("> Response:")
	a.logger.Info(fmt.Sprintf("	Cookie %s", preAuthRs.Cookies))

	// Parse html string to dom
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(string(preAuthRs.Data)))
	if err != nil {
		a.logger.Fatal("Error loading HTML:", err)
	}

	// Post-Auth
	form := url.Values{
		"btnOK":       {"เข้าสู่ระบบ"},
		"txtUsername": {config.Username},
		"txtPassword": {config.Password},
		"ddlLanguage": {"th-TH"},
	}

	a.logger.Info("Auth:")
	a.logger.Info("> Request:")
	a.logger.Info(fmt.Sprintf("	Header: %s", custom.Header))
	a.logger.Info(fmt.Sprintf("	Form: %s", form.Encode()))

	// Hidden input
	for _, id := range hiddenIdList {
		value, exists := doc.Find(fmt.Sprintf("#%s", id)).Attr("value")
		if exists {
			form.Set(id, value)
		}
	}
	custom.Header["Content-Type"] = "application/x-www-form-urlencoded"

	// Get cookies session id
	re := regexp.MustCompile(`ASP\.NET_SessionId=([^;]+)`)
	match := re.FindStringSubmatch(preAuthRs.Cookies["ASP.NET_SessionId"])
	if len(match) > 1 {
		custom.Header["Cookie"] = fmt.Sprintf("ASP.NET_SessionId=%s", match[1])
	}
	custom.Method = http.MethodPost
	custom.Form = strings.NewReader(form.Encode())

	a.logger.Info("Post-Auth:")
	a.logger.Info("> Request:")
	a.logger.Info(fmt.Sprintf("	POST -> %s", custom.URL))
	a.logger.Info(fmt.Sprintf("	Header: %s", custom.Header))
	a.logger.Info(fmt.Sprintf("	Form: %s", form.Encode()))

	postAuthRs := a.CallX.Req(custom)

	a.logger.Info("> Response:")
	a.logger.Info(fmt.Sprintf("	Status %d %s", postAuthRs.Code, http.StatusText(postAuthRs.Code)))
	a.logger.Info(fmt.Sprintf("	Cookie %s", custom.Header["Cookie"]))

	if postAuthRs.Code == http.StatusFound {
		return &Session{Header: custom.Header, Username: config.Username}, nil
	}

	// Report what the portal actually answered. This used to be a fixed string claiming the
	// password had expired, which was returned for every non-302 outcome — so an account with a
	// wrong password, a portal outage and a blocked request all read as "password expired" and
	// were chased in the wrong direction.
	reason := authFailureReason(postAuthRs)
	a.logger.Error("Auth failure", "status", postAuthRs.Code, "reason", reason)

	// reset session
	a.session = callx.Header{}

	return nil, errors.Errorf("ไม่สามารถเข้าสู่ระบบได้: %s", reason)
}

// authMessageMaxRunes bounds the portal text quoted in an error, so an unexpected body cannot
// turn a login failure into a page-sized error string.
const authMessageMaxRunes = 200

// authAlertPattern matches the alert() the portal emits via ASP.NET RegisterStartupScript, which
// is where its login errors are usually shown.
var authAlertPattern = regexp.MustCompile(`alert\(\s*['"](.*?)['"]\s*\)`)

// authMessageSelectors are the server-control ids and classes a login error is rendered into
// when it is not an alert(). First non-empty match wins.
var authMessageSelectors = []string{
	"[id*='lbl']", "[id*='Lbl']", "[id*='Msg']", "[id*='msg']",
	"[id*='Error']", "[id*='error']", "[id*='Alert']",
	".error", ".alert", ".text-danger",
}

// authFailureReason describes a failed login using the portal's own words when it has any, and
// the HTTP status when it does not. The status is always present because a portal that answers
// with no message at all still has to be diagnosable.
func authFailureReason(res callx.Response) string {
	status := fmt.Sprintf("HTTP %d %s", res.Code, http.StatusText(res.Code))
	message := portalMessage(res.Data)
	if message == "" {
		return status
	}
	return fmt.Sprintf("%s (%s)", message, status)
}

// portalMessage extracts the human-readable message from a portal HTML response.
func portalMessage(body []byte) string {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(string(body)))
	if err != nil {
		return ""
	}

	if match := authAlertPattern.FindStringSubmatch(doc.Find("script").Text()); len(match) > 1 {
		if msg := condense(match[1]); msg != "" {
			return msg
		}
	}

	message := ""
	for _, selector := range authMessageSelectors {
		doc.Find(selector).EachWithBreak(func(_ int, s *goquery.Selection) bool {
			if msg := condense(s.Text()); msg != "" {
				message = msg
				return false
			}
			return true
		})
		if message != "" {
			return message
		}
	}

	return ""
}

// condense collapses whitespace and clips the result to a length that fits in an error string.
func condense(text string) string {
	collapsed := strings.Join(strings.Fields(text), " ")
	runes := []rune(collapsed)
	if len(runes) <= authMessageMaxRunes {
		return collapsed
	}
	return string(runes[:authMessageMaxRunes]) + "…"
}

func (a *amrX) GetAccount(session Session) (*Account, error) {
	mainCustCustom := callx.Custom{URL: a.Config.BaseURL + "/MainCust.aspx", Method: http.MethodGet, Header: session.Header}

	a.logger.Info("Main Customer:")
	a.logger.Info("> Request:")
	a.logger.Info(fmt.Sprintf("	GET -> %s", mainCustCustom.URL))
	a.logger.Info(fmt.Sprintf("	Header: %s", mainCustCustom.Header))

	mainCustRs := a.CallX.Req(mainCustCustom)
	mainCustHtml := string(mainCustRs.Data)

	a.logger.Info("> Response:")
	a.logger.Info(fmt.Sprintf("	Status %d %s", mainCustRs.Code, http.StatusText(mainCustRs.Code)))

	// Parse html string to dom
	docCust, errCust := goquery.NewDocumentFromReader(strings.NewReader(mainCustHtml))
	if errCust != nil {
		a.logger.Fatal("Error loading HTML:", errCust)
	}

	/// Get url from iframe: <iframe id="frmMain" name="frmMain" src="..."
	custUrl, exists := docCust.Find("#frmMain").Attr("src")
	if exists {
		custUrl = strings.ReplaceAll(custUrl, "./", a.Config.BaseURL+"/")
		queryParams := core.Query(custUrl)
		custID := queryParams.Get("Custid")
		meterNo := queryParams.Get("PeaNo")
		custDashboardCustom := callx.Custom{URL: custUrl, Method: http.MethodGet, Header: session.Header}

		a.logger.Info("Customer Dashboard Custom:")
		a.logger.Info("> Request:")
		a.logger.Info(fmt.Sprintf("	GET -> %s", custDashboardCustom.URL))
		a.logger.Info(fmt.Sprintf("	Header: %s", custDashboardCustom.Header))

		// Get meter no and meter point
		custDashboardRs := a.CallX.Req(custDashboardCustom)

		a.logger.Info("> Response:")
		a.logger.Info(fmt.Sprintf("	Status %d %s", mainCustRs.Code, http.StatusText(mainCustRs.Code)))

		// Parse html string to dom
		docDash, errDash := goquery.NewDocumentFromReader(strings.NewReader(string(custDashboardRs.Data)))
		if errDash != nil {
			a.logger.Fatal("Error loading HTML:", errCust)
		}

		meterPoint := docDash.Find("select#ddlMeter option[selected]").AttrOr("value", "")
		meterNo = docDash.Find("select#ddlMeter option[selected]").Text()

		// reset session
		a.session = session.Header

		return &Account{
			Header:       session.Header,
			CustomerId:   custID,
			CustomerCode: session.Username,
			MeterNo:      meterNo,
			MeterPoint:   meterPoint,
		}, nil
	} else {
		a.logger.Error("Id frmMain not found")
	}
	return nil, errors.New("cannot get customer information")
}

func New(config Config, callX callx.CallX) AmrX {
	return &amrX{
		Config:  config,
		CallX:   callX,
		session: callx.Header{},
		logger:  Logger{Enabled: config.Logger},
	}
}
