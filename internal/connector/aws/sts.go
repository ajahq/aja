package aws

import (
	"bytes"
	"context"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	stsVersion  = "2011-06-15"
	maxRespSize = 64 << 10
	stsTimeout  = 30 * time.Second
)

// Tag is one STS session tag.
type Tag struct{ Key, Value string }

// AssumeRoleWithSAMLInput is one STS AssumeRoleWithSAML call.
type AssumeRoleWithSAMLInput struct {
	RoleARN         string
	PrincipalARN    string // the SAML provider ARN
	Assertion       string // base64 of the signed SAML Response
	Policy          string // session policy JSON
	DurationSeconds int
}

// SessionCredentials are the temporary credentials STS returned.
type SessionCredentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	Expiration      time.Time
}

// AssumeRoleOutput is a parsed AssumeRoleWithSAML response.
type AssumeRoleOutput struct {
	Credentials    SessionCredentials
	AssumedRoleARN string
}

// STSClient makes calls to STS. AssumeRoleWithSAML is not signed: the SAML
// assertion is the credential. The zero value is not usable; build it
// with NewSTSClient.
type STSClient struct {
	region   string
	endpoint *url.URL
	http     *http.Client
	// redact lists values removed from any text taken from a response.
	redact func() []string
}

// NewSTSClient builds a client for the region. endpoint overrides
// https://sts.<region>.amazonaws.com/ ("" for the default). httpClient may be
// nil (system roots, 30 s timeout); redirects are never followed.
func NewSTSClient(region, endpoint string, httpClient *http.Client) (*STSClient, error) {
	if endpoint == "" {
		endpoint = "https://sts." + region + ".amazonaws.com/"
	}
	if err := checkEndpoint(endpoint); err != nil {
		return nil, errf(CodeSTS, "endpoint: "+err.Error())
	}
	u, _ := url.Parse(endpoint)
	if httpClient == nil {
		httpClient = &http.Client{}
	}
	hc := *httpClient
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if hc.Timeout == 0 {
		hc.Timeout = stsTimeout
	}
	return &STSClient{region: region, endpoint: u, http: &hc, redact: func() []string { return nil }}, nil
}

// AssumeRoleWithSAML calls sts:AssumeRoleWithSAML. The request carries no
// Authorization header. Errors are *Error with CodeSTS and never contain the
// assertion or the returned secrets.
func (c *STSClient) AssumeRoleWithSAML(ctx context.Context, in AssumeRoleWithSAMLInput) (AssumeRoleOutput, error) {
	form := url.Values{}
	form.Set("Action", "AssumeRoleWithSAML")
	form.Set("Version", stsVersion)
	form.Set("RoleArn", in.RoleARN)
	form.Set("PrincipalArn", in.PrincipalARN)
	form.Set("SAMLAssertion", in.Assertion)
	form.Set("DurationSeconds", strconv.Itoa(in.DurationSeconds))
	if in.Policy != "" {
		form.Set("Policy", in.Policy)
	}
	status, body, err := c.post(ctx, form.Encode())
	if err != nil {
		return AssumeRoleOutput{}, err
	}
	if status != http.StatusOK {
		return AssumeRoleOutput{}, c.stsError(status, body, in.Assertion)
	}
	var resp struct {
		Result struct {
			Credentials struct {
				AccessKeyID     string `xml:"AccessKeyId"`
				SecretAccessKey string `xml:"SecretAccessKey"`
				SessionToken    string `xml:"SessionToken"`
				Expiration      string `xml:"Expiration"`
			} `xml:"Credentials"`
			AssumedRoleUser struct {
				Arn string `xml:"Arn"`
			} `xml:"AssumedRoleUser"`
		} `xml:"AssumeRoleWithSAMLResult"`
	}
	if err := xml.Unmarshal(body, &resp); err != nil {
		return AssumeRoleOutput{}, errf(CodeSTS, "unparseable STS response")
	}
	r := resp.Result
	switch {
	case r.Credentials.AccessKeyID == "":
		return AssumeRoleOutput{}, errf(CodeSTS, "missing AccessKeyId")
	case r.Credentials.SecretAccessKey == "":
		return AssumeRoleOutput{}, errf(CodeSTS, "missing SecretAccessKey")
	case r.Credentials.SessionToken == "":
		return AssumeRoleOutput{}, errf(CodeSTS, "missing SessionToken")
	case r.Credentials.Expiration == "":
		return AssumeRoleOutput{}, errf(CodeSTS, "missing Expiration")
	case r.AssumedRoleUser.Arn == "":
		return AssumeRoleOutput{}, errf(CodeSTS, "missing AssumedRoleUser")
	}
	exp, err := time.Parse(time.RFC3339, strings.TrimSpace(r.Credentials.Expiration))
	if err != nil {
		return AssumeRoleOutput{}, errf(CodeSTS, "unparseable Expiration")
	}
	return AssumeRoleOutput{
		Credentials: SessionCredentials{
			AccessKeyID:     r.Credentials.AccessKeyID,
			SecretAccessKey: r.Credentials.SecretAccessKey,
			SessionToken:    r.Credentials.SessionToken,
			Expiration:      exp.UTC(),
		},
		AssumedRoleARN: r.AssumedRoleUser.Arn,
	}, nil
}

func (c *STSClient) post(ctx context.Context, body string) (int, []byte, error) {
	u := *c.endpoint
	u.Path = "/"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(body))
	if err != nil {
		return 0, nil, errf(CodeSTS, "cannot build request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	resp, err := c.http.Do(req)
	if err != nil {
		// The transport error can carry the URL but never our body; still,
		// reduce it to a fixed string plus a cancellation hint.
		if ctx.Err() != nil {
			return 0, nil, errf(CodeSTS, "request cancelled or timed out")
		}
		return 0, nil, errf(CodeSTS, "request to STS failed")
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxRespSize+1))
	if err != nil || len(data) > maxRespSize {
		return 0, nil, errf(CodeSTS, "STS response unreadable or too large")
	}
	return resp.StatusCode, data, nil
}

var errCodeRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// stsError turns a non-200 response into an *Error carrying STS's error code
// and message, after redaction and with control characters removed.
func (c *STSClient) stsError(status int, body []byte, assertion string) error {
	var e struct {
		Code    string `xml:"Error>Code"`
		Message string `xml:"Error>Message"`
	}
	if err := xml.NewDecoder(bytes.NewReader(body)).Decode(&e); err != nil || !errCodeRE.MatchString(e.Code) {
		return errf(CodeSTS, "unparseable STS error response (HTTP "+strconv.Itoa(status)+")")
	}
	secrets := append([]string{assertion}, c.redact()...)
	msg := cleanMessage(e.Message, secrets)
	if echoesAny(msg, assertion) {
		// STS echoed a piece of the assertion (a bearer credential): say
		// nothing of the message.
		return errf(CodeSTS, e.Code+": [message withheld: it contained part of the SAML assertion]")
	}
	if msg == "" {
		return errf(CodeSTS, e.Code)
	}
	return errf(CodeSTS, e.Code+": "+msg)
}

// echoesAny reports whether msg contains any 16-byte piece of secret or of
// its URL-escaped form (so any run of 23 or more bytes of it is caught).
func echoesAny(msg, secret string) bool {
	for _, s := range []string{secret, url.QueryEscape(secret)} {
		for i := 0; i+16 <= len(s); i += 8 {
			if strings.Contains(msg, s[i:i+16]) {
				return true
			}
		}
	}
	return false
}

// cleanMessage removes secret values and non-printable bytes from s and
// truncates it.
func cleanMessage(s string, secrets []string) string {
	for _, sec := range secrets {
		if len(sec) >= 4 {
			s = strings.ReplaceAll(s, sec, "[redacted]")
		}
	}
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}
