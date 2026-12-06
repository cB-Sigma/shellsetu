package httpapi

import (
	"net/http"

	"github.com/cb-sigma/shellsetu/pkg/respond"
)

// HealthBody is the /health response: "ok" while the process serves requests. The service has no backing services
// to report on; the relay's targets are other people's servers, and one of them being down must never make a
// liveness check restart this service.
type HealthBody struct {
	Status string `json:"status"`
}

func health(w http.ResponseWriter, _ *http.Request) {
	respond.JSON(w, http.StatusOK, HealthBody{Status: "ok"})
}
