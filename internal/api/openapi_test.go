package api

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type openAPIDocument struct {
	OpenAPI string                                 `yaml:"openapi"`
	Paths   map[string]map[string]openAPIOperation `yaml:"paths"`
}

type openAPIOperation struct {
	Responses map[string]any `yaml:"responses"`
}

// expectedOpenAPIStatuses is the response contract for each registered route.
// Both the document and this table must change together when a handler's
// statuses change, so a status drift is visible in CI.
var expectedOpenAPIStatuses = map[string][]string{
	"GET /healthz":                  {"200", "405"},
	"GET /readyz":                   {"200", "503", "405"},
	"GET /app/":                     {"200", "404", "503", "405"},
	"GET /v1/session":               {"200", "401", "405"},
	"GET /v1/overview":              {"200", "401", "405"},
	"GET /metrics":                  {"200", "401", "429", "405"},
	"GET /v1/intent":                {"200", "401", "429", "422", "500", "405"},
	"POST /v1/plan":                 {"200", "401", "429", "422", "500", "502", "405"},
	"POST /v1/apply":                {"200", "400", "401", "403", "429", "404", "409", "422", "500", "502", "405"},
	"GET /v1/drift":                 {"200", "401", "429", "500", "502", "405"},
	"GET /v1/groups/{name}/members": {"200", "401", "429", "404", "422", "500", "405"},
	"POST /v1/webhooks/github":      {"200", "202", "400", "401", "413", "422", "500", "502", "503", "405"},
	"GET /":                         {"200", "303", "404", "405"},
	"GET /tunnels":                  {"200", "303", "405"},
	"GET /groups":                   {"200", "303", "405"},
	"GET /plan":                     {"200", "303", "405"},
	"GET /audit":                    {"200", "303", "405"},
	"GET /login":                    {"200", "303", "500", "405"},
	"POST /login":                   {"303", "401", "403", "500", "405"},
	"POST /logout":                  {"303", "403", "405"},
	"POST /apply":                   {"200", "303", "400", "403", "404", "409", "422", "500", "502", "405"},
	"GET /static/{path}":            {"200", "404", "405"},
}

func TestOpenAPIDocumentsEveryRoute(t *testing.T) {
	api := newTestAPI(t)

	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "openapi.yaml"))
	if err != nil {
		t.Fatalf("read OpenAPI document: %v", err)
	}
	var document openAPIDocument
	if err := yaml.Unmarshal(data, &document); err != nil {
		t.Fatalf("parse OpenAPI document: %v", err)
	}
	if document.OpenAPI != "3.1.0" {
		t.Fatalf("openapi version = %q, want 3.1.0", document.OpenAPI)
	}

	routes := make(map[string]struct{})
	for _, route := range api.server.routes() {
		routes[route.Method+" "+route.Pattern] = struct{}{}
	}

	documented := make(map[string]struct{})
	for path, operations := range document.Paths {
		for method, operation := range operations {
			method = strings.ToUpper(method)
			switch method {
			case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE":
			default:
				t.Fatalf("path %s has non-operation key %q", path, method)
			}
			key := method + " " + path
			documented[key] = struct{}{}
			if _, ok := routes[key]; !ok {
				t.Fatalf("OpenAPI documents %s, but the router does not register it", key)
			}

			expected, ok := expectedOpenAPIStatuses[key]
			if !ok {
				t.Fatalf("route %s has no expected status table entry", key)
			}
			got := make([]string, 0, len(operation.Responses))
			for status := range operation.Responses {
				got = append(got, status)
			}
			sort.Strings(got)
			sort.Strings(expected)
			if strings.Join(got, ",") != strings.Join(expected, ",") {
				t.Fatalf("%s documents statuses %v, want %v", key, got, expected)
			}
		}
	}

	for key := range routes {
		if _, ok := documented[key]; !ok {
			t.Fatalf("router registers %s, but the OpenAPI document does not describe it", key)
		}
	}
}
