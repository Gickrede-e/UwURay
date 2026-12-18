package xmc

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

func TestYggdrasilAPIRejectsUnsafeURLs(t *testing.T) {
	for _, api := range []string{
		"http://example.com", "https://:443", "https://example.com:65536",
		"https://user:sentinel@example.com", "https://user:sentinel@example.com:bad",
		"https://example.com?token=sentinel", "https://example.com#sentinel",
		"https://example.com?", "https://example.com#",
	} {
		_, err := ParseYggdrasilAPI(api)
		if err == nil || strings.Contains(err.Error(), "sentinel") {
			t.Errorf("expected rejection without credentials for %q, got %v", api, err)
		}
	}
}

func TestYggdrasilDoesNotReplayRedirectedPost(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Redirect(w, r, "/replay", http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	client := newYggdrasilHTTPClient()
	client.Transport = server.Client().Transport

	err := doYggdrasilJSON(t.Context(), client, http.MethodPost, server.URL, struct{}{}, nil)

	var response *yggdrasilError
	if !errors.As(err, &response) || response.Status != http.StatusTemporaryRedirect || requests.Load() != 1 {
		t.Fatalf("expected one rejected redirect, got %d requests and %v", requests.Load(), err)
	}
}

type yggdrasilTestTransport func(*http.Request) (*http.Response, error)

func (f yggdrasilTestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestYggdrasilErrorsHideRemoteTextAndPreserveRetry(t *testing.T) {
	for _, tc := range []struct {
		status    int
		body      string
		forbidden bool
	}{
		{403, `{"error":"sentinel-code","errorMessage":"sentinel-password"}`, true},
		{401, `{"error":"ForbiddenOperationException","errorMessage":"sentinel-token"}`, true},
		{401, "", false},
	} {
		client := newYggdrasilHTTPClient()
		client.Transport = yggdrasilTestTransport(func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: tc.status, Status: strconv.Itoa(tc.status) + " sentinel-reason",
				Body: io.NopCloser(strings.NewReader(tc.body)),
			}, nil
		})

		err := doYggdrasilJSON(t.Context(), client, http.MethodPost, "https://example.com/sentinel-url", nil, nil)

		var response *yggdrasilError
		if !errors.As(err, &response) || response.Status != tc.status || isYggdrasilForbidden(err) != tc.forbidden {
			t.Errorf("status %d: expected forbidden=%v, got %v", tc.status, tc.forbidden, err)
		}
		if err == nil || !strings.Contains(err.Error(), strconv.Itoa(tc.status)) || strings.Contains(err.Error(), "sentinel") {
			t.Errorf("expected sanitized status %d, got %v", tc.status, err)
		}
	}
}

func TestYggdrasilRequestErrorsHideURLs(t *testing.T) {
	for _, cause := range []error{nil, context.Canceled, context.DeadlineExceeded} {
		client := newYggdrasilHTTPClient()
		client.Transport = yggdrasilTestTransport(func(*http.Request) (*http.Response, error) {
			if cause != nil {
				return nil, cause
			}
			return &http.Response{
				StatusCode: http.StatusTemporaryRedirect, Body: http.NoBody,
				Header: http.Header{"Location": {"https://example.com/%sentinel-redirect"}},
			}, nil
		})

		err := doYggdrasilJSON(t.Context(), client, http.MethodGet, "https://example.com/sentinel-url", nil, nil)

		if err == nil || strings.Contains(err.Error(), "sentinel") || (cause != nil && !errors.Is(err, cause)) {
			t.Errorf("expected sanitized request error preserving %v, got %v", cause, err)
		}
	}
}

func testYggdrasilKeys(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return x509.MarshalPKCS1PrivateKey(key), public
}

func TestYggdrasilServerRejectsMismatchedKeys(t *testing.T) {
	private, _ := testYggdrasilKeys(t)
	_, other := testYggdrasilKeys(t)
	config := Config{
		Yggdrasil:     &Yggdrasil{Api: "https://example.com"},
		RsaPrivateKey: private,
		RsaPublicKey:  other,
	}
	conn, peer := net.Pipe()
	defer conn.Close()
	defer peer.Close()

	_, err := config.WrapConnServer(t.Context(), conn)
	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("expected server key mismatch, got %v", err)
	}
}

func TestYggdrasilClientChecksPinBeforeResponseAndJoin(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/sessionserver/session/minecraft/join" {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	config, err := newYggdrasilConfig(server.URL, "user", "password", "")
	if err != nil {
		t.Fatal(err)
	}
	auth := newYggdrasilAuth(config)
	auth.client.Transport = server.Client().Transport
	auth.token = yggdrasilToken{accessToken: "test", profile: yggdrasilProfile{ID: "00112233445566778899aabbccddeeff"}}
	_, pin := testYggdrasilKeys(t)
	_, other := testYggdrasilKeys(t)
	var wire bytes.Buffer
	client := clientConn{
		ctx: t.Context(), reader: bytes.NewReader(nil), writer: &wire,
		protocol: latestProtocolVersion, rsaPublicKey: pin, yggdrasil: auth,
	}
	request := func(public Bytes) *mcPacket {
		t.Helper()
		var buf bytes.Buffer
		serverID, token, online := String(""), Bytes{1, 2, 3, 4}, Boolean(true)
		if err := writePacket(&buf, client.protocol.login.clientboundHello, &serverID, &public, &token, &online); err != nil {
			t.Fatal(err)
		}
		packet, err := readPacket(&buf)
		if err != nil {
			t.Fatal(err)
		}
		return packet
	}

	_, joined, err := client.handleEncryptionRequest(request(other), loginProfile{})
	if err == nil || !strings.Contains(err.Error(), "mismatch") || joined || wire.Len() != 0 || requests.Load() != 0 {
		t.Fatalf("wrong pin: err = %v, response bytes = %d, requests = %d", err, wire.Len(), requests.Load())
	}

	_, joined, err = client.handleEncryptionRequest(request(pin), loginProfile{})
	if err != nil || !joined || requests.Load() != 1 {
		t.Fatalf("matching pin: err = %v, joined = %v, requests = %d", err, joined, requests.Load())
	}
	if reply, err := readPacket(&wire); err != nil || reply.packetID != client.protocol.login.serverboundKey {
		t.Fatalf("expected encryption response, got %v, err = %v", reply, err)
	}
}
