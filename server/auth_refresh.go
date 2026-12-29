package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/vault"
)

// generateTOTPCode implements RFC 6238 / RFC 4226 6-digit HMAC-SHA1 TOTP with 30s time step.
func generateTOTPCode(secret string, now time.Time) (string, bool) {
	cleaned := strings.TrimRight(strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", "")), "=")
	if cleaned == "" {
		return "", false
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(cleaned)
	if err != nil || len(key) == 0 {
		return "", false
	}
	counter := uint64(now.Unix() / 30)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", code%1000000), true
}

func extractJSONStringField(obj map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := obj[k].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	if data, ok := obj["data"].(map[string]any); ok {
		for _, k := range keys {
			if v, ok := data[k].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
	}
	return ""
}

func executeFormOrJSONLoginRefresh(
	ctx context.Context,
	httpClient *http.Client,
	gov *guard.BountyScopeGovernor,
	v *vault.Store,
	taskID int64,
	credID int64,
	credKind, credUser, credPriv, sessionName string,
	meta map[string]any,
	reCSRFMeta, reCSRFInput *regexp.Regexp,
) bool {
	loginURL, _ := meta["login_url"].(string)
	loginURL = strings.TrimSpace(loginURL)
	if loginURL == "" {
		return false
	}
	if err := sandbox.ValidateExternalURL(ctx, loginURL, false, false); err != nil {
		log.Printf("[vault-refresh] SSRF blocked login_url=%s: %v", loginURL, err)
		return false
	}
	if gov != nil {
		if allowed, reason := gov.ValidateTarget(loginURL); !allowed {
			log.Printf("[vault-refresh] blocked login_url=%s: %s", loginURL, reason)
			return false
		}
	}

	username := strings.TrimSpace(credUser)
	if u, _ := meta["username"].(string); strings.TrimSpace(u) != "" {
		username = strings.TrimSpace(u)
	}
	password, _ := meta["password"].(string)
	if password == "" && v != nil {
		if revealed, err := v.Reveal(ctx, credID, taskID, "auto-auth-login-refresh"); err == nil && revealed != nil {
			if !strings.EqualFold(credKind, "refresh_token") {
				password = revealed.Secret
			}
		}
	}
	if username == "" && password == "" {
		return false
	}

	jar, _ := cookiejar.New(nil)
	var loginClient http.Client
	if httpClient != nil {
		loginClient = *httpClient
	} else {
		loginClient = http.Client{
			Timeout:   15 * time.Second,
			Transport: getSharedDirectProxyTransport(),
		}
	}
	loginClient.Jar = jar
	origCheckRedirect := loginClient.CheckRedirect
	loginClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return fmt.Errorf("too many redirects")
		}
		if err := sandbox.ValidateExternalURL(req.Context(), req.URL.String(), false, false); err != nil {
			return err
		}
		if gov != nil {
			if allowed, reason := gov.ValidateTarget(req.URL.String()); !allowed {
				return fmt.Errorf("blocked redirect target %s: %s", req.URL.String(), reason)
			}
		}
		if len(via) > 0 {
			prev := via[len(via)-1]
			if !strings.EqualFold(req.URL.Host, prev.URL.Host) ||
				(strings.EqualFold(prev.URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https")) {
				req.Header.Del("Authorization")
				req.Header.Del("Cookie")
				req.Header.Del("X-CSRF-Token")
			}
		}
		if origCheckRedirect != nil {
			return origCheckRedirect(req, via)
		}
		return nil
	}

	var csrfTok string
	if csrfURL, _ := meta["csrf_url"].(string); strings.TrimSpace(csrfURL) != "" {
		allowed := sandbox.ValidateExternalURL(ctx, csrfURL, false, false) == nil
		if allowed && gov != nil {
			ok, _ := gov.ValidateTarget(csrfURL)
			allowed = ok
		}
		if allowed {
			if req, err := http.NewRequestWithContext(ctx, http.MethodGet, csrfURL, nil); err == nil {
				if resp, rErr := loginClient.Do(req); rErr == nil {
					rawPage, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
					_ = resp.Body.Close()
					if m := reCSRFMeta.FindSubmatch(rawPage); len(m) > 1 {
						csrfTok = string(bytes.TrimSpace(m[1]))
					} else if m := reCSRFInput.FindSubmatch(rawPage); len(m) > 1 {
						csrfTok = string(bytes.TrimSpace(m[1]))
					}
				}
			}
		}
	}

	userField := "username"
	if uf, _ := meta["user_field"].(string); strings.TrimSpace(uf) != "" {
		userField = strings.TrimSpace(uf)
	}
	passField := "password"
	if pf, _ := meta["pass_field"].(string); strings.TrimSpace(pf) != "" {
		passField = strings.TrimSpace(pf)
	}

	fields := map[string]string{
		userField: username,
		passField: password,
	}
	if csrfTok != "" {
		csrfField := "_csrf"
		if cf, _ := meta["csrf_field"].(string); strings.TrimSpace(cf) != "" {
			csrfField = strings.TrimSpace(cf)
		}
		fields[csrfField] = csrfTok
	}
	if totpSec, _ := meta["totp_secret"].(string); strings.TrimSpace(totpSec) != "" {
		if code, ok := generateTOTPCode(totpSec, time.Now()); ok {
			tf := "totp"
			if tfn, _ := meta["totp_field"].(string); strings.TrimSpace(tfn) != "" {
				tf = strings.TrimSpace(tfn)
			}
			fields[tf] = code
		}
	}
	if extra, ok := meta["extra_fields"].(map[string]any); ok {
		for k, val := range extra {
			if s, ok := val.(string); ok {
				fields[k] = s
			}
		}
	}

	loginFormat, _ := meta["login_format"].(string)
	isJSON := strings.EqualFold(strings.TrimSpace(loginFormat), "json")
	var reqBody io.Reader
	var contentType string
	if isJSON {
		raw, _ := json.Marshal(fields)
		reqBody = bytes.NewReader(raw)
		contentType = "application/json"
	} else {
		vals := url.Values{}
		for k, val := range fields {
			vals.Set(k, val)
		}
		reqBody = strings.NewReader(vals.Encode())
		contentType = "application/x-www-form-urlencoded"
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, loginURL, reqBody)
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", "application/json, text/html;q=0.9, */*;q=0.8")
	if csrfTok != "" {
		req.Header.Set("X-CSRF-Token", csrfTok)
	}

	resp, err := loginClient.Do(req)
	if err != nil {
		return false
	}
	rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	_ = resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return false
	}

	parsedTarget, _ := url.Parse(loginURL)
	var collectedCookies []*http.Cookie
	if jar != nil && parsedTarget != nil {
		collectedCookies = append(collectedCookies, jar.Cookies(parsedTarget)...)
	}
	collectedCookies = append(collectedCookies, resp.Cookies()...)

	hdrs := map[string]string{}
	if csrfTok != "" {
		hdrs["X-CSRF-Token"] = csrfTok
	}
	var accessTok string
	var tokBody map[string]any
	if json.Unmarshal(rawResp, &tokBody) == nil && len(tokBody) > 0 {
		accessTok = extractJSONStringField(tokBody, "access_token", "token", "jwt", "id_token")
		if accessTok != "" {
			hdrs["Authorization"] = "Bearer " + accessTok
		}
	}

	if len(hdrs) == 0 && len(collectedCookies) == 0 {
		return false
	}
	agent.UpdateTaskSessionAuth(taskID, sessionName, hdrs, collectedCookies)
	if rt := agent.GetTaskCRSRuntime(taskID, nil); rt != nil {
		if accessTok != "" {
			_ = rt.RecordAuthArtifact(agent.CRSAuthArtifact{
				Kind:          "bearer",
				PrincipalTier: sessionName,
				Header:        "Authorization",
				Value:         "Bearer " + accessTok,
				OriginURL:     loginURL,
			})
		}
		for _, ck := range collectedCookies {
			if ck != nil && ck.Name != "" && ck.Value != "" {
				_ = rt.RecordAuthArtifact(agent.CRSAuthArtifact{
					Kind:          "cookie",
					PrincipalTier: sessionName,
					Header:        "Cookie",
					Value:         ck.Name + "=" + ck.Value,
					OriginURL:     loginURL,
				})
			}
		}
	}
	if v != nil && accessTok != "" {
		metaBytes, _ := json.Marshal(meta)
		exp := time.Now().Add(30 * time.Minute)
		_, _ = v.Save(ctx, vault.SaveInput{
			TaskID:    taskID,
			Kind:      "bearer",
			Username:  username,
			Secret:    accessTok,
			Privilege: credPriv,
			Meta:      metaBytes,
			ExpiresAt: &exp,
		}, "auto-auth-login-refresh")
	}
	return true
}
