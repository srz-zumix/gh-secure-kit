package localscan

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type verificationProvider struct {
	url    string
	method string
	basic  bool
	github bool
	// webhook providers send the detected URL itself as the request target.
	webhook bool
}

const githubPublicVerificationURL = "https://api.github.com/user"

// slackWebhookVerificationURL is a display placeholder; the detected webhook URL is the request target.
const slackWebhookVerificationURL = "https://hooks.slack.com/services/{webhook}"

var slackWebhookURLPattern = regexp.MustCompile(`^https://hooks\.slack\.com/services/T[0-9A-Za-z]{8,10}/B[0-9A-Za-z]{8,10}/[0-9A-Za-z]{24}$`)

var verificationProviders = map[string]verificationProvider{
	"github_personal_access_token": {url: githubPublicVerificationURL, github: true},
	"github_fine_grained_pat":      {url: githubPublicVerificationURL, github: true},
	"github_oauth_token":           {url: githubPublicVerificationURL, github: true},
	"github_app_token":             {url: "https://api.github.com/installation/repositories", github: true},
	"slack_token":                  {url: "https://slack.com/api/auth.test", method: http.MethodPost},
	"slack_webhook_url":            {url: slackWebhookVerificationURL, method: http.MethodPost, webhook: true},
	"stripe_api_key":               {url: "https://api.stripe.com/v1/balance", basic: true},
	"sendgrid_api_key":             {url: "https://api.sendgrid.com/v3/scopes"},
	"npm_access_token":             {url: "https://registry.npmjs.org/-/whoami"},
	"openai_api_key":               {url: "https://api.openai.com/v1/models"},
}

func githubVerificationURL(host string) (string, error) {
	if host == "" {
		host = "github.com"
	}
	endpoint, err := url.Parse("https://" + host)
	if err != nil || endpoint.Host != host || endpoint.User != nil || endpoint.Path != "" ||
		endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" || strings.ContainsAny(host, "#\\") {
		return "", fmt.Errorf("verification host must be a hostname with an optional port, not a URL")
	}
	hostname := strings.ToLower(endpoint.Hostname())
	if hostname == "" || len(hostname) > 253 || strings.HasSuffix(host, ":") {
		return "", fmt.Errorf("invalid verification hostname")
	}
	if port := endpoint.Port(); port != "" {
		value, err := strconv.ParseUint(port, 10, 16)
		if err != nil || value == 0 {
			return "", fmt.Errorf("invalid verification host port")
		}
	}
	if net.ParseIP(hostname) == nil {
		for _, label := range strings.Split(hostname, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return "", fmt.Errorf("invalid verification hostname")
			}
			for _, char := range label {
				if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
					return "", fmt.Errorf("invalid verification hostname")
				}
			}
		}
	}
	endpoint.Host = strings.ToLower(endpoint.Host)
	endpoint.Host = strings.TrimSuffix(endpoint.Host, ":443")
	if hostname == "github.com" || hostname == "api.github.com" {
		port := endpoint.Port()
		endpoint.Host = "api.github.com"
		if port != "" && port != "443" {
			endpoint.Host = net.JoinHostPort("api.github.com", port)
		}
		endpoint.Path = "/user"
	} else if strings.HasSuffix(hostname, ".ghe.com") {
		if !strings.HasPrefix(hostname, "api.") {
			endpoint.Host = "api." + endpoint.Host
		}
		endpoint.Path = "/user"
	} else {
		endpoint.Path = "/api/v3/user"
	}
	return endpoint.String(), nil
}

func verifyJWTExpiry(secret string, now time.Time) string {
	parts := strings.Split(secret, ".")
	if len(parts) != 3 {
		return ValidityUnknown
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ValidityUnknown
	}
	var claims map[string]any
	decoder := json.NewDecoder(strings.NewReader(string(payload)))
	decoder.UseNumber()
	if decoder.Decode(&claims) != nil {
		return ValidityUnknown
	}
	if decoder.Decode(new(any)) != io.EOF {
		return ValidityUnknown
	}
	expiry, ok := claims["exp"].(json.Number)
	if !ok {
		return ValidityUnknown
	}
	seconds, err := strconv.ParseFloat(string(expiry), 64)
	if err != nil || math.IsNaN(seconds) || math.IsInf(seconds, 0) {
		return ValidityUnknown
	}
	if seconds <= float64(now.Unix()) {
		return ValidityInactive
	}
	return ValidityUnknown
}
