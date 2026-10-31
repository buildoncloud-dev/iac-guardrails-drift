// Package explain optionally adds an LLM written triage note to the report.
//
// It talks to any OpenAI-compatible endpoint. Configuration comes only from
// the environment (LLM_BASE_URL, LLM_API_KEY, LLM_MODEL) so the tool stays
// usable in CI without a config file. A failure here never fails a scan: the
// deterministic findings are the product, the narrative is a convenience.
package explain

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	envBaseURL = "LLM_BASE_URL"
	envAPIKey  = "LLM_API_KEY"
	envModel   = "LLM_MODEL"
)

// Enabled reports whether the endpoint is configured well enough to call.
func Enabled() bool {
	return os.Getenv(envBaseURL) != "" && os.Getenv(envModel) != ""
}

type chatRequest struct {
	Model       string        `json:"model"`
	Messages    []chatMessage `json:"messages"`
	Temperature float64       `json:"temperature"`
	MaxTokens   int           `json:"max_tokens"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatResponse struct {
	Choices []struct {
		Message chatMessage `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// Summarise asks the model for a <=120 word triage note about the findings.
func Summarise(ctx context.Context, digest string) (string, error) {
	if !Enabled() {
		return "", fmt.Errorf("%s and %s must be set", envBaseURL, envModel)
	}

	reqBody := chatRequest{
		Model: os.Getenv(envModel),
		Messages: []chatMessage{
			{
				Role:    "system",
				Content: "You are a platform engineer. Write a short, factual triage note for a pull request comment about infrastructure drift. State what changed, which change is the security risk and what to do next. No preamble, at most 120 words.",
			},
			{Role: "user", Content: digest},
		},
		Temperature: 0.1,
		MaxTokens:   400,
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return "", err
	}

	// LLM_BASE_URL is expected to include the API version, e.g.
	// https://api.openai.com/v1
	url := strings.TrimSuffix(os.Getenv(envBaseURL), "/") + "/chat/completions"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if key := os.Getenv(envAPIKey); key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}

	resp, err := (&http.Client{Timeout: 45 * time.Second}).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return "", fmt.Errorf("%s returned %d: %s", url, resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var parsed chatResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", fmt.Errorf("decode completion: %w", err)
	}
	if parsed.Error != nil {
		return "", fmt.Errorf("completion error: %s", parsed.Error.Message)
	}
	if len(parsed.Choices) == 0 {
		return "", fmt.Errorf("completion returned no choices")
	}
	return strings.TrimSpace(parsed.Choices[0].Message.Content), nil
}
