//go:build windows

package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestStaticAssetsDoNotRedirect(t *testing.T) {
	srv, err := New(nil)
	if err != nil {
		t.Fatalf("New(nil) failed: %v", err)
	}

	paths := []struct {
		path    string
		snippet string
	}{
		{"/", "<title>LanShaper"},
		{"/style.css", "--bg:"},
		{"/app.js", "EventSource"},
	}

	for _, tc := range paths {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s returned status %d (location=%q), expected 200", tc.path, rec.Code, rec.Header().Get("Location"))
		}
		if !strings.Contains(rec.Body.String(), tc.snippet) {
			t.Fatalf("GET %s body missing expected %q", tc.path, tc.snippet)
		}
	}
}
