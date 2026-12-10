package caddy_storage_s3

import (
	"encoding/json"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
)

func TestStorageCaddyfileAfterMigration(t *testing.T) {
	adapter := caddyfile.Adapter{ServerType: httpcaddyfile.ServerType{}}
	data, _, err := adapter.Adapt([]byte(`{
	admin off
	auto_https off
	storage s3 {
		host localhost:9000
		bucket caddy
		access_id example-access
		secret_key example-secret
		prefix certificates
		insecure true
	}
}
http://localhost:8080 {
}
`), nil)
	if err != nil {
		t.Fatalf("adapt original storage configuration: %v", err)
	}
	var config struct {
		Storage struct {
			Module    string `json:"module"`
			Host      string `json:"host"`
			Bucket    string `json:"bucket"`
			AccessID  string `json:"access_id"`
			SecretKey string `json:"secret_key"`
			Prefix    string `json:"prefix"`
			Insecure  bool   `json:"insecure"`
		} `json:"storage"`
	}
	if err := json.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	s := config.Storage
	if s.Module != "s3" || s.Host != "localhost:9000" || s.Bucket != "caddy" ||
		s.AccessID != "example-access" || s.SecretKey != "example-secret" ||
		s.Prefix != "certificates" || !s.Insecure {
		t.Fatalf("storage configuration changed during adaptation: %+v", s)
	}
}
