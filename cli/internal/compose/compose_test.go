package compose

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestParsePsJSON(t *testing.T) {
	ndjson := "{\"Name\":\"shadowhorn-backend-1\",\"Service\":\"backend\",\"State\":\"running\",\"Health\":\"healthy\",\"Status\":\"Up 2 minutes\"}\n" +
		"{\"Name\":\"shadowhorn-frontend-1\",\"Service\":\"frontend\",\"State\":\"running\",\"Health\":\"\",\"Status\":\"Up 2 minutes\"}\n"

	got, err := ParsePsJSON(ndjson)
	if err != nil {
		t.Fatalf("ParsePsJSON(ndjson): %v", err)
	}
	if len(got) != 2 || got[0].Service != "backend" || got[0].Health != "healthy" {
		t.Fatalf("unexpected ndjson parse result: %+v", got)
	}

	arr := `[{"Name":"shadowhorn-mongo-1","Service":"mongo","State":"running","Health":"healthy","Status":"Up 5m"}]`
	gotArr, err := ParsePsJSON(arr)
	if err != nil {
		t.Fatalf("ParsePsJSON(array): %v", err)
	}
	if len(gotArr) != 1 || gotArr[0].Service != "mongo" {
		t.Fatalf("unexpected array parse result: %+v", gotArr)
	}

	empty, err := ParsePsJSON("   \n")
	if err != nil || len(empty) != 0 {
		t.Fatalf("expected empty slice for blank input, got %v err=%v", empty, err)
	}
}

func TestEnsureComposeFile(t *testing.T) {
	dir := t.TempDir()
	client := NewClient(dir, strings.NewReader(""), &strings.Builder{}, &strings.Builder{})
	path, err := client.EnsureComposeFile()
	if err != nil {
		t.Fatalf("EnsureComposeFile: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	content := string(raw)
	if !strings.Contains(content, "ghcr.io/shadowhorn-io/shadowhorn-backend") {
		t.Fatalf("embedded compose missing GHCR backend image")
	}
	if !strings.Contains(content, "SHADOWHORN_INIT_PASSWORD") {
		t.Fatalf("embedded compose missing SHADOWHORN_INIT_PASSWORD")
	}
}

func TestCheckHealth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"ok","database":"connected"}`))
		case "/degraded":
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"status":"degraded","database":"disconnected"}`))
		}
	}))
	defer srv.Close()

	hr, err := CheckHealth(context.Background(), srv.URL+"/ok")
	if err != nil {
		t.Fatalf("CheckHealth(/ok): %v", err)
	}
	if hr.Status != "ok" || hr.Database != "connected" {
		t.Fatalf("unexpected health response: %+v", hr)
	}

	if _, err := CheckHealth(context.Background(), srv.URL+"/degraded"); err == nil {
		t.Fatal("expected error for 503 health response")
	}
}

func TestComposePluginAssetName(t *testing.T) {
	tests := []struct {
		goos    string
		goarch  string
		want    string
		wantErr bool
	}{
		{"linux", "amd64", "docker-compose-linux-x86_64", false},
		{"linux", "arm64", "docker-compose-linux-aarch64", false},
		{"darwin", "amd64", "docker-compose-darwin-x86_64", false},
		{"darwin", "arm64", "docker-compose-darwin-aarch64", false},
		{"windows", "amd64", "", true},
		{"linux", "386", "", true},
	}
	for _, tt := range tests {
		got, err := ComposePluginAssetName(tt.goos, tt.goarch)
		if (err != nil) != tt.wantErr {
			t.Fatalf("ComposePluginAssetName(%q,%q) err=%v, wantErr=%v", tt.goos, tt.goarch, err, tt.wantErr)
		}
		if got != tt.want {
			t.Fatalf("ComposePluginAssetName(%q,%q) = %q, want %q", tt.goos, tt.goarch, got, tt.want)
		}
	}
}
