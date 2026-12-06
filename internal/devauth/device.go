package devauth

import (
	"net/http"
	"net/url"
	"strings"
	"time"
)

// grantDeviceCode is the grant type a device polls the token endpoint with (RFC 8628, section 3.4).
const grantDeviceCode = "urn:ietf:params:oauth:grant-type:device_code"

// deviceGrant is one device authorization: the code the person types, and whether they approved it.
type deviceGrant struct {
	grant
	userCode string
	expires  time.Time
	approved bool
	denied   bool
}

// The device authorization's timing: how long a code works, and how often the device may poll (seconds).
const (
	deviceCodeFor  = 10 * time.Minute
	deviceInterval = 1
)

// deviceCode answers the device authorization request (RFC 8628, section 3.1): a device code for the device to poll
// with, and a user code the person enters at the verification address. Nothing is approved until a test calls
// ApproveDevice, as a person would at the issuer's page.
func (i *Issuer) deviceCode(w http.ResponseWriter, req *http.Request) {
	i.counted("device")
	if err := req.ParseForm(); err != nil || !i.knownClient(req.PostForm.Get(fieldClientID)) {
		oauthError(w, http.StatusBadRequest, "invalid_client")
		return
	}
	if !strings.Contains(" "+req.PostForm.Get("scope")+" ", " openid ") {
		oauthError(w, http.StatusBadRequest, "invalid_scope")
		return
	}
	device, user := randomText(24), strings.ToUpper(randomText(6))
	i.mu.Lock()
	i.devices[device] = &deviceGrant{
		userCode: user, expires: time.Now().Add(deviceCodeFor),
		grant: grant{client: req.PostForm.Get(fieldClientID), resource: req.PostForm.Get(fieldResource)},
	}
	i.mu.Unlock()
	verification := i.URL + "/device"
	writeJSON(w, http.StatusOK, map[string]any{
		"device_code": device, "user_code": user, "verification_uri": verification,
		"verification_uri_complete": verification + "?" + url.Values{"user_code": {user}}.Encode(),
		"expires_in":                int(deviceCodeFor.Seconds()), "interval": deviceInterval,
	})
}

// ApproveDevice approves (or, with approve false, denies) the device authorization with that user code, as the
// person would at the verification page. It reports whether there was one.
func (i *Issuer) ApproveDevice(userCode string, approve bool) bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	for _, grant := range i.devices {
		if grant.userCode == userCode {
			grant.approved, grant.denied = approve, !approve
			return true
		}
	}
	return false
}

// redeemDevice answers a device's poll (RFC 8628, section 3.5): authorization_pending until the person decided,
// then tokens once (the device code then no longer works), access_denied, or expired_token.
func (i *Issuer) redeemDevice(w http.ResponseWriter, form url.Values) {
	i.counted("device_poll")
	code := form.Get("device_code")
	i.mu.Lock()
	grant, ok := i.devices[code]
	answer := deviceAnswer(grant, ok && form.Get(fieldClientID) == grant.client, time.Now())
	if answer == "" || answer == "access_denied" || answer == "expired_token" {
		delete(i.devices, code)
	}
	i.mu.Unlock()
	if answer != "" {
		oauthError(w, http.StatusBadRequest, answer)
		return
	}
	i.grantUser(w, "", grant.grant, false)
}

// deviceAnswer is the error a poll is answered with; empty when the tokens are due.
func deviceAnswer(grant *deviceGrant, known bool, now time.Time) string {
	switch {
	case !known:
		return "invalid_grant"
	case !now.Before(grant.expires):
		return "expired_token"
	case grant.denied:
		return "access_denied"
	case !grant.approved:
		return "authorization_pending"
	}
	return ""
}
