package main

// S3: echter Durchlauf gegen den Bucket der Bindung. Das Objekt
// .live-probe/object mit zufaelligem Nonce schreiben, wieder lesen und
// vergleichen, loeschen. Der Schluessel ist fest: scheitert das Loeschen
// einmal, ueberschreibt der naechste Lauf dasselbe Objekt - im Bucket des
// Nutzers sammelt sich nichts an. Signiert mit AWS Signature Version 4 (Pfad-Stil),
// ohne fremde Bibliothek. Keine Weiterleitungen, kein Proxy.
//
// HTTPS mit Standardpruefung ist der Normalfall. Klartext-HTTP nur mit
// ausdruecklichem Test-Opt-in PROBE_S3_ALLOW_PLAINTEXT=true und nur zu
// privaten/Loopback-Adressen; verbunden wird dann mit genau den geprueften
// Adressen. Es gibt keinen stillen Wechsel zwischen beiden.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// s3Region: SeaweedFS und die meisten S3-kompatiblen Speicher pruefen die
// Region in der Signatur nicht; us-east-1 ist die Vorgabe des Protokolls.
const s3Region = "us-east-1"

const s3Key = ".live-probe/object"

// s3Bucket: Regeln fuer Bucket-Namen (3-63 Zeichen, a-z 0-9 . -). Nur dafuer
// ist die Kanonisierung des Pfads in signV4 sicher.
func validBucket(b string) bool {
	if len(b) < 3 || len(b) > 63 || strings.Contains(b, "..") {
		return false
	}
	for _, r := range b {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-') {
			return false
		}
	}
	return true
}

type s3Target struct {
	base              url.URL // Schema und host[:port], sonst nichts
	bucket            string
	accessKey, secret string
	plain             bool
}

// s3TargetFrom verlangt endpoint, bucket, accessKey und secretKey. Der
// Endpunkt ist eine http(s)-URL ohne Pfad, Query und Zugangsdaten.
func s3TargetFrom(creds map[string]any, allowPlain bool) (s3Target, error) {
	var t s3Target
	get := func(key string) (string, error) {
		v, ok, err := credString(creds, key)
		if err != nil {
			return "", err
		}
		if !ok || v == "" {
			return "", fail(CatConfigInvalid, "missing_field="+key, nil)
		}
		return v, nil
	}
	raw, err := get("endpoint")
	if err != nil {
		return t, err
	}
	u, perr := url.Parse(raw)
	if perr != nil {
		return t, fail(CatConfigInvalid, "malformed_endpoint", nil)
	}
	switch u.Scheme {
	case "https":
	case "http":
		t.plain = true
	default:
		return t, fail(CatConfigInvalid, "endpoint_not_http", nil)
	}
	if u.Hostname() == "" {
		return t, fail(CatConfigInvalid, "missing_endpoint_part=host", nil)
	}
	if p := u.Port(); (p != "" || strings.HasSuffix(u.Host, ":")) && !validPort(p) {
		return t, fail(CatConfigInvalid, "missing_endpoint_part=port", nil)
	}
	if u.User != nil {
		return t, fail(CatConfigInvalid, "endpoint_has_userinfo", nil)
	}
	if strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		return t, fail(CatConfigInvalid, "endpoint_has_path", nil)
	}
	if t.bucket, err = get("bucket"); err != nil {
		return t, err
	}
	if !validBucket(t.bucket) {
		return t, fail(CatConfigInvalid, "malformed_bucket", nil)
	}
	if t.accessKey, err = get("accessKey"); err != nil {
		return t, err
	}
	if t.secret, err = get("secretKey"); err != nil {
		return t, err
	}
	if t.plain && !allowPlain {
		return t, fail(CatPlaintextRefused, "endpoint_is_plain_http", nil)
	}
	t.base = url.URL{Scheme: u.Scheme, Host: u.Host}
	return t, nil
}

func s3Check(t s3Target, roots *x509.CertPool) CheckFunc {
	return func(ctx context.Context) (string, error) {
		tr := &http.Transport{
			Proxy:                  nil,
			ForceAttemptHTTP2:      !t.plain,
			TLSHandshakeTimeout:    10 * time.Second,
			MaxResponseHeaderBytes: 64 << 10,
			DisableKeepAlives:      true,
		}
		if t.plain {
			// Erst pruefen, dann genau diese Adressen waehlen - keine zweite
			// Aufloesung zwischen Pruefung und Verbindung.
			ips, err := privateAddrs(ctx, t.base.Hostname())
			if err != nil {
				return "", sanitize(err)
			}
			port := t.base.Port()
			if port == "" {
				port = "80"
			}
			tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				var last error
				for _, ip := range ips {
					c, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
					if err == nil {
						return c, nil
					}
					last = err
				}
				return nil, last
			}
		} else {
			tr.TLSClientConfig = newTLSConfig(t.base.Hostname(), roots)
		}
		defer tr.CloseIdleConnections()
		client := &http.Client{
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}

		nonce := make([]byte, 16)
		if _, err := rand.Read(nonce); err != nil {
			return "", fail(CatInternal, "nonce", nil)
		}
		key := s3Key

		if _, err := s3Do(ctx, client, t, http.MethodPut, key, nonce, "put", http.StatusOK); err != nil {
			// Auch hier: der Server hat vielleicht schon gespeichert.
			s3Cleanup(client, t, key)
			return "", err
		}
		got, err := s3Do(ctx, client, t, http.MethodGet, key, nil, "get", http.StatusOK)
		if err != nil {
			s3Cleanup(client, t, key)
			return "", err
		}
		if !bytes.Equal(got, nonce) {
			s3Cleanup(client, t, key)
			return "", fail(CatUnexpected, "get:content_mismatch", nil)
		}
		if _, err := s3Do(ctx, client, t, http.MethodDelete, key, nil, "delete", http.StatusNoContent, http.StatusOK); err != nil {
			return "", err
		}
		return "roundtrip=ok", nil
	}
}

// s3Cleanup versucht nach einem Fehler, das Testobjekt nicht liegen zu lassen.
// Das Ergebnis zaehlt nicht; der eigentliche Fehler wird gemeldet.
func s3Cleanup(client *http.Client, t s3Target, key string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = s3Do(ctx, client, t, http.MethodDelete, key, nil, "cleanup", http.StatusNoContent, http.StatusOK)
}

// s3Do: eine signierte Anfrage, Statuscode auswerten, hoechstens maxBody Bytes
// lesen. Antwortkoerper werden nie ausgegeben, auch nicht der S3-Fehlercode.
func s3Do(ctx context.Context, client *http.Client, t s3Target, method, key string, body []byte, step string, want ...int) ([]byte, error) {
	u := t.base
	u.Path = "/" + t.bucket + "/" + key
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, fail(CatConfigInvalid, step+":request", nil)
	}
	req.ContentLength = int64(len(body))
	signV4(req, body, t.accessKey, t.secret, time.Now().UTC())

	resp, err := client.Do(req)
	if err != nil {
		return nil, sanitize(err) // *url.Error enthaelt die Ziel-URL - nie roh zurueckgeben
	}
	defer resp.Body.Close()
	data, rerr := io.ReadAll(io.LimitReader(resp.Body, maxBody)) // ReadAll meldet EOF nie als Fehler
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody))

	code := resp.StatusCode
	for _, w := range want {
		if code == w {
			if rerr != nil {
				return nil, sanitize(rerr)
			}
			return data, nil
		}
	}
	switch {
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return nil, fail(CatAuth, step+":http_"+strconv.Itoa(code), nil)
	case code >= 300 && code < 400:
		return nil, fail(CatUnexpected, step+":redirect_not_followed", nil)
	}
	return nil, fail(CatUnexpected, step+":http_"+strconv.Itoa(code), nil)
}

// signV4 setzt x-amz-date, x-amz-content-sha256 und Authorization nach AWS
// Signature Version 4 fuer den Dienst s3. Signiert werden host und die beiden
// x-amz-Header; Pfad und Query sind bereits kanonisch (Pfad-Stil, keine
// Sonderzeichen im Schluessel, keine Query).
func signV4(req *http.Request, body []byte, accessKey, secret string, now time.Time) {
	amzDate := now.Format("20060102T150405Z")
	day := now.Format("20060102")
	payload := sha256Hex(body)
	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("x-amz-content-sha256", payload)

	host := req.URL.Host
	const signed = "host;x-amz-content-sha256;x-amz-date"
	canonical := strings.Join([]string{
		req.Method,
		req.URL.EscapedPath(),
		req.URL.RawQuery,
		"host:" + host + "\nx-amz-content-sha256:" + payload + "\nx-amz-date:" + amzDate + "\n",
		signed,
		payload,
	}, "\n")
	scope := day + "/" + s3Region + "/s3/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + sha256Hex([]byte(canonical))
	k := hmacSHA256([]byte("AWS4"+secret), day)
	k = hmacSHA256(k, s3Region)
	k = hmacSHA256(k, "s3")
	k = hmacSHA256(k, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(k, toSign))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+accessKey+"/"+scope+
		", SignedHeaders="+signed+", Signature="+sig)
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func hmacSHA256(key []byte, msg string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(msg))
	return h.Sum(nil)
}
