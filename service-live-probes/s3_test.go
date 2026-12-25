package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	s3Access = "synthetic-access"
	s3Secret = "synthetic-secret"
	s3Bucket = "synthetic-bucket"
)

// Referenzwert aus einer unabhaengigen Implementierung (Python hmac/hashlib)
// fuer genau diese Anfrage. Faellt er, signiert die Probe anders als
// SigV4 - ein Server wuerde dann jede Anfrage mit 403 ablehnen.
func TestS3SignatureMatchesReference(t *testing.T) {
	req, _ := http.NewRequest(http.MethodPut, "http://s3.example.invalid:8333/bkt/.live-probe/abc", strings.NewReader("hello"))
	signV4(req, []byte("hello"), "AK", "synthetic-secret", time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC))
	const want = "Signature=5343d460d0f76dd6c0851373a291a35616145d761b3f3041f43cce82e32065f2"
	if got := req.Header.Get("Authorization"); !strings.HasSuffix(got, want) ||
		!strings.Contains(got, "Credential=AK/20300102/us-east-1/s3/aws4_request") {
		t.Fatalf("Authorization weicht ab: %s", got)
	}
}

// fakeS3 ist ein lokaler Klartext-Server auf Loopback. Er prueft die Signatur
// aus seiner eigenen Sicht der Anfrage (Host, Pfad, Koerper) und haelt Objekte
// im Speicher.
type fakeS3 struct {
	*httptest.Server
	mu       sync.Mutex
	objects  map[string][]byte
	requests []string
}

func newFakeS3(t *testing.T, override func(w http.ResponseWriter, r *http.Request) bool) *fakeS3 {
	t.Helper()
	f := &fakeS3{objects: map[string][]byte{}}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.requests = append(f.requests, r.Method+" "+r.URL.Path)
		f.mu.Unlock()
		if override != nil && override(w, r) {
			return
		}
		if !validSig(r, body) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.URL.Path != "/"+s3Bucket+"/"+s3Key {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		switch r.Method {
		case http.MethodPut:
			f.objects[r.URL.Path] = body
		case http.MethodGet:
			b, ok := f.objects[r.URL.Path]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(b)
		case http.MethodDelete:
			delete(f.objects, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

func validSig(r *http.Request, body []byte) bool {
	if r.Header.Get("x-amz-content-sha256") != sha256Hex(body) {
		return false
	}
	at, err := time.Parse("20060102T150405Z", r.Header.Get("x-amz-date"))
	if err != nil {
		return false
	}
	shadow, _ := http.NewRequest(r.Method, "http://"+r.Host+r.URL.RequestURI(), nil)
	signV4(shadow, body, s3Access, s3Secret, at)
	return shadow.Header.Get("Authorization") == r.Header.Get("Authorization")
}

func (f *fakeS3) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.requests...)
}

func (f *fakeS3) left() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.objects)
}

func s3Creds(endpoint string) map[string]any {
	return map[string]any{"endpoint": endpoint, "bucket": s3Bucket, "accessKey": s3Access, "secretKey": s3Secret}
}

func runS3(t *testing.T, creds map[string]any, extra map[string]string) Snapshot {
	t.Helper()
	env := map[string]string{
		"VCAP_SERVICES": vcapWith(t, "seaweedfs-s3", "s3-binding", creds),
		envBinding:      "s3-binding",
	}
	for k, v := range extra {
		env[k] = v
	}
	r := NewRunner("s3", buildCheck("s3", envMap(env)), time.Minute, 5*time.Second, &syncBuffer{}, time.Now)
	snap, _ := r.RunOnce(context.Background())
	return snap
}

var plainOK = map[string]string{envS3Plain: "true"}

func TestS3RoundtripPassesAndCleansUp(t *testing.T) {
	f := newFakeS3(t, nil)
	snap := runS3(t, s3Creds(f.URL), plainOK)
	if snap.State != StatePass || snap.Detail != "roundtrip=ok" {
		t.Fatalf("erwartet PASS/roundtrip=ok, bekam %s/%s/%s", snap.State, snap.Category, snap.Detail)
	}
	got := f.seen()
	if len(got) != 3 || got[0] != "PUT /"+s3Bucket+"/"+s3Key ||
		!strings.HasPrefix(got[1], "GET ") || !strings.HasPrefix(got[2], "DELETE ") {
		t.Fatalf("Anfragen = %v", got)
	}
	if f.left() != 0 {
		t.Fatalf("Testobjekt liegen geblieben")
	}
}

func TestS3PlaintextIsNeverSilent(t *testing.T) {
	f := newFakeS3(t, nil)
	snap := runS3(t, s3Creds(f.URL), nil)
	if snap.Category != CatPlaintextRefused || snap.Detail != "endpoint_is_plain_http" {
		t.Fatalf("ohne Opt-in: %s/%s", snap.Category, snap.Detail)
	}
	if n := len(f.seen()); n != 0 {
		t.Fatalf("ohne Opt-in wurde verbunden: %d Anfragen", n)
	}
}

func TestS3WrongSecretIsAuth(t *testing.T) {
	f := newFakeS3(t, nil)
	c := s3Creds(f.URL)
	c["secretKey"] = "wrong"
	snap := runS3(t, c, plainOK)
	if snap.Category != CatAuth || snap.Detail != "put:http_403" {
		t.Fatalf("falscher Schluessel: %s/%s", snap.Category, snap.Detail)
	}
}

func TestS3ContentMismatchFailsAndCleansUp(t *testing.T) {
	var f *fakeS3
	f = newFakeS3(t, func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte("something else"))
			return true
		}
		return false
	})
	snap := runS3(t, s3Creds(f.URL), plainOK)
	if snap.Category != CatUnexpected || snap.Detail != "get:content_mismatch" {
		t.Fatalf("falscher Inhalt: %s/%s", snap.Category, snap.Detail)
	}
	if f.left() != 0 {
		t.Fatalf("Testobjekt nach Fehler liegen geblieben")
	}
}

func TestS3RedirectNotFollowed(t *testing.T) {
	f := newFakeS3(t, func(w http.ResponseWriter, r *http.Request) bool {
		http.Redirect(w, r, "http://elsewhere.example.invalid/", http.StatusTemporaryRedirect)
		return true
	})
	snap := runS3(t, s3Creds(f.URL), plainOK)
	if snap.Category != CatUnexpected || snap.Detail != "put:redirect_not_followed" {
		t.Fatalf("Redirect: %s/%s", snap.Category, snap.Detail)
	}
	// Zwei Anfragen: der PUT und das Aufraeumen (DELETE) - nie das Ziel der
	// Weiterleitung, das laege nicht auf diesem Server.
	got := f.seen()
	if len(got) != 2 || !strings.HasPrefix(got[0], "PUT ") || !strings.HasPrefix(got[1], "DELETE ") {
		t.Fatalf("Redirect: Anfragen = %v", got)
	}
}

func TestS3BindingRules(t *testing.T) {
	base := func() map[string]any { return s3Creds("https://s3.example.invalid:8333") }
	cases := map[string]func(map[string]any){
		"missing endpoint":  func(c map[string]any) { delete(c, "endpoint") },
		"missing bucket":    func(c map[string]any) { delete(c, "bucket") },
		"missing accessKey": func(c map[string]any) { delete(c, "accessKey") },
		"missing secretKey": func(c map[string]any) { delete(c, "secretKey") },
		"empty secretKey":   func(c map[string]any) { c["secretKey"] = "" },
		"ftp":               func(c map[string]any) { c["endpoint"] = "ftp://s3.example.invalid" },
		"userinfo":          func(c map[string]any) { c["endpoint"] = "https://u:p@s3.example.invalid" },
		"path":              func(c map[string]any) { c["endpoint"] = "https://s3.example.invalid/x" },
		"no host":           func(c map[string]any) { c["endpoint"] = "https:///x" },
		"bucket with slash": func(c map[string]any) { c["bucket"] = "a/b" },
		"bucket upper":      func(c map[string]any) { c["bucket"] = "Abc" },
		"bucket dotdot":     func(c map[string]any) { c["bucket"] = "a..b" },
		"bucket plus":       func(c map[string]any) { c["bucket"] = "a+b" },
		"bucket short":      func(c map[string]any) { c["bucket"] = "ab" },
		"empty port":        func(c map[string]any) { c["endpoint"] = "https://s3.example.invalid:" },
		"endpoint number":   func(c map[string]any) { c["endpoint"] = 8333 },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			c := base()
			mut(c)
			if _, err := s3TargetFrom(c, true); categoryOf(err) != CatConfigInvalid {
				t.Fatalf("erwartet config_invalid, bekam %v", err)
			}
		})
	}
	tg, err := s3TargetFrom(s3Creds("https://s3.example.invalid:8333/"), false)
	if err != nil || tg.plain || tg.base.String() != "https://s3.example.invalid:8333" {
		t.Fatalf("https ohne Opt-in muss gehen: %+v, %v", tg.base, err)
	}
}

func TestS3NoSecretsInOutput(t *testing.T) {
	f := newFakeS3(t, func(w http.ResponseWriter, r *http.Request) bool {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("<Error><Code>" + s3Secret + "</Code></Error>"))
		return true
	})
	buf := &syncBuffer{}
	env := envMap(map[string]string{
		"VCAP_SERVICES": vcapWith(t, "seaweedfs-s3", "s3-binding", s3Creds(f.URL)),
		envBinding:      "s3-binding",
		envS3Plain:      "true",
	})
	r := NewRunner("s3", buildCheck("s3", env), time.Minute, 5*time.Second, buf, time.Now)
	snap, _ := r.RunOnce(context.Background())
	out := buf.String()
	for _, s := range []string{s3Secret, s3Access, s3Bucket, f.URL, strings.TrimPrefix(f.URL, "http://")} {
		if strings.Contains(out, s) {
			t.Fatalf("Ausgabe enthaelt %q: %s", s, out)
		}
	}
	if snap.Detail != "put:http_500" {
		t.Fatalf("Detail: %s", snap.Detail)
	}
}

func TestS3PutFailureStillCleansUp(t *testing.T) {
	var f *fakeS3
	f = newFakeS3(t, func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodPut {
			f.mu.Lock()
			f.objects[r.URL.Path] = []byte("stored before failing")
			f.mu.Unlock()
			w.WriteHeader(http.StatusInternalServerError)
			return true
		}
		return false
	})
	snap := runS3(t, s3Creds(f.URL), plainOK)
	if snap.Detail != "put:http_500" {
		t.Fatalf("Detail: %s", snap.Detail)
	}
	if f.left() != 0 {
		t.Fatalf("Objekt nach PUT-Fehler liegen geblieben")
	}
}

func TestS3PlaintextPublicTargetRefused(t *testing.T) {
	snap := runS3(t, s3Creds("http://192.0.2.1:8333"), plainOK)
	if snap.Category != CatPlaintextRefused {
		t.Fatalf("oeffentliche Adresse mit Opt-in: %s/%s", snap.Category, snap.Detail)
	}
}

func TestS3InvalidSwitchIsConfigInvalid(t *testing.T) {
	snap := runS3(t, s3Creds("http://127.0.0.1:1"), map[string]string{envS3Plain: "yes"})
	if snap.Category != CatConfigInvalid {
		t.Fatalf("Schalter yes: %s/%s", snap.Category, snap.Detail)
	}
}
