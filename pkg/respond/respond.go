// Package respond writes JSON HTTP responses in one consistent shape.
//
// Success bodies are whatever the handler passes; errors are {"success": false, "message": "..."}.
package respond

import (
	"encoding/json"
	"log/slog"
	"net/http"
)

// JSON writes v as a JSON response with the given status code.
func JSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Warn("write response", "err", err)
	}
}

// ErrorBody is the JSON body of an error response.
type ErrorBody struct {
	Success bool `json:"success"`
	// Code, when set, names the refusal for the web app, which words it itself.
	Code    string `json:"code,omitempty"`
	Message string `json:"message"`
}

// Error writes an error response with the given status code and message.
func Error(w http.ResponseWriter, status int, message string) {
	JSON(w, status, ErrorBody{Success: false, Message: message})
}

// Refusal writes an error response that also carries a code the web app can tell apart.
func Refusal(w http.ResponseWriter, status int, code, message string) {
	JSON(w, status, ErrorBody{Success: false, Code: code, Message: message})
}
