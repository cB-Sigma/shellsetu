package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestThePageIsToldTheLogSearchTemplate: /api/v1/config carries LOG_SEARCH_URL as it is, placeholders unfilled, and
// leaves the field out when there is none.
func TestThePageIsToldTheLogSearchTemplate(t *testing.T) {
	const template = "https://logs.example.com/search?q=serial%3D{serial}&from={start}&to={end}"
	for _, want := range []string{template, ""} {
		router := newTestRouter(Deps{LogSearchURL: want})
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/config", nil))
		var body map[string]any
		if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil || recorder.Code != http.StatusOK {
			t.Fatalf("%d %s", recorder.Code, recorder.Body)
		}
		got, present := body["logSearchUrl"]
		if (want == "" && present) || (want != "" && got != want) {
			t.Errorf("logSearchUrl = %v (present %v), want %q", got, present, want)
		}
	}
}
