package serverapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHealthStates(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/actuator/health" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(`{"status":"UP"}`))
	}))
	defer up.Close()
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write([]byte(`{"status":"DOWN"}`))
	}))
	defer down.Close()

	cases := map[string]string{up.URL: "online", down.URL: "degradado", "http://127.0.0.1:1": "offline"}
	for url, want := range cases {
		if got := NewClient(url, nil).Health(context.Background()).State; got != want {
			t.Errorf("%s: esperado %s, veio %s", url, want, got)
		}
	}
}
