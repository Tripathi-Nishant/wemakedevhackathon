package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Tripathi-Nishant/wemakedevhackathon/internal/fetch"
	"github.com/Tripathi-Nishant/wemakedevhackathon/internal/lock"
	"github.com/Tripathi-Nishant/wemakedevhackathon/internal/policy"
	"github.com/Tripathi-Nishant/wemakedevhackathon/internal/scan"
	"github.com/Tripathi-Nishant/wemakedevhackathon/internal/store"
	"github.com/aws/aws-lambda-go/events"
	"github.com/aws/aws-lambda-go/lambda"
)

const maxBodyBytes = 256 * 1024

type apiHandler struct {
	st             store.Store
	bootstrapToken string
}

func hashKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func jsonResp(status int, v any) events.APIGatewayV2HTTPResponse {
	b, _ := json.Marshal(v)
	return events.APIGatewayV2HTTPResponse{
		StatusCode: status,
		Headers: map[string]string{
			"Content-Type":                 "application/json",
			"Access-Control-Allow-Origin":  "*",
			"Access-Control-Allow-Headers": "content-type,x-api-key",
			"Access-Control-Allow-Methods": "GET,POST,PUT,DELETE,OPTIONS",
		},
		Body: string(b),
	}
}

func (h *apiHandler) authenticate(ctx context.Context, req events.APIGatewayV2HTTPRequest) (*store.Org, bool) {
	var key string
	for k, v := range req.Headers {
		if strings.EqualFold(k, "x-api-key") {
			key = v
			break
		}
	}
	if key == "" {
		return nil, false
	}
	kh := hashKey(key)
	org, err := h.st.GetOrgByKeyHash(ctx, kh)
	if err != nil || org == nil {
		return nil, false
	}
	if subtle.ConstantTimeCompare([]byte(org.APIKeyHash), []byte(kh)) != 1 {
		return nil, false
	}
	return org, true
}

func (h *apiHandler) handle(ctx context.Context, req events.APIGatewayV2HTTPRequest) (events.APIGatewayV2HTTPResponse, error) {
	if len(req.Body) > maxBodyBytes {
		return jsonResp(http.StatusRequestEntityTooLarge, map[string]string{"error": "body too large"}), nil
	}
	method := req.RequestContext.HTTP.Method
	path := req.RawPath
	if path == "" {
		path = req.RequestContext.HTTP.Path
	}

	if method == http.MethodOptions {
		return jsonResp(http.StatusNoContent, map[string]string{}), nil
	}
	if method == http.MethodGet && path == "/healthz" {
		return jsonResp(http.StatusOK, map[string]string{"status": "ok"}), nil
	}

	if method == http.MethodPost && path == "/v1/orgs" {
		var body struct {
			Name           string `json:"name"`
			BootstrapToken string `json:"bootstrapToken"`
		}
		if err := json.Unmarshal([]byte(req.Body), &body); err != nil {
			return jsonResp(http.StatusBadRequest, map[string]string{"error": "invalid json"}), nil
		}
		if h.bootstrapToken == "" || subtle.ConstantTimeCompare([]byte(body.BootstrapToken), []byte(h.bootstrapToken)) != 1 {
			return jsonResp(http.StatusUnauthorized, map[string]string{"error": "unauthorized"}), nil
		}
		orgID, _ := randomHex(8)
		apiKey, _ := randomHex(24)
		org := store.Org{
			OrgID:      "org_" + orgID,
			Name:       body.Name,
			APIKeyHash: hashKey(apiKey),
			PolicyYAML: "version: 1\nfailOn: high\nrequirePinning: false\nruntime:\n  onDrift: block\n  onInjection: block\n",
			CreatedAt:  time.Now().UTC().Format(time.RFC3339),
		}
		if err := h.st.PutOrg(ctx, org); err != nil {
			return jsonResp(http.StatusInternalServerError, map[string]string{"error": "failed to create org"}), nil
		}
		return jsonResp(http.StatusCreated, map[string]string{
			"orgId":  org.OrgID,
			"apiKey": apiKey,
		}), nil
	}

	org, ok := h.authenticate(ctx, req)
	if !ok {
		return jsonResp(http.StatusUnauthorized, map[string]string{"error": "unauthorized"}), nil
	}

	switch {
	case method == http.MethodGet && path == "/v1/policy":
		return events.APIGatewayV2HTTPResponse{
			StatusCode: http.StatusOK,
			Headers: map[string]string{
				"Content-Type":                "text/yaml",
				"Access-Control-Allow-Origin": "*",
			},
			Body: org.PolicyYAML,
		}, nil

	case method == http.MethodPut && path == "/v1/policy":
		if _, err := policy.Parse([]byte(req.Body)); err != nil {
			return jsonResp(http.StatusBadRequest, map[string]string{"error": err.Error()}), nil
		}
		if err := h.st.UpdateOrgPolicy(ctx, org.OrgID, req.Body); err != nil {
			return jsonResp(http.StatusInternalServerError, map[string]string{"error": "failed to update policy"}), nil
		}
		return jsonResp(http.StatusOK, map[string]string{"status": "updated"}), nil

	case method == http.MethodPost && path == "/v1/scan-reports":
		key := fmt.Sprintf("reports/%s/%d.json", org.OrgID, time.Now().UnixNano())
		if err := h.st.PutObject(ctx, key, []byte(req.Body)); err != nil {
			return jsonResp(http.StatusInternalServerError, map[string]string{"error": "failed to store report"}), nil
		}
		_ = h.st.PutEvent(ctx, store.Event{
			OrgID:    org.OrgID,
			Type:     "scan",
			Severity: "info",
			Details:  req.Body,
		})
		return jsonResp(http.StatusCreated, map[string]string{"reportKey": key}), nil

	case method == http.MethodGet && path == "/v1/skills":
		skills, err := h.st.ListSkills(ctx, org.OrgID)
		if err != nil {
			return jsonResp(http.StatusInternalServerError, map[string]string{"error": "failed to list skills"}), nil
		}
		return jsonResp(http.StatusOK, map[string]any{"skills": skills}), nil

	case method == http.MethodPost && path == "/v1/skills":
		var body struct {
			SourceURL string `json:"sourceUrl"`
		}
		if err := json.Unmarshal([]byte(req.Body), &body); err != nil || body.SourceURL == "" {
			return jsonResp(http.StatusBadRequest, map[string]string{"error": "sourceUrl required"}), nil
		}
		tmp, err := os.MkdirTemp("", "tripwire-reg-*")
		if err != nil {
			return jsonResp(http.StatusInternalServerError, map[string]string{"error": "temp dir error"}), nil
		}
		defer os.RemoveAll(tmp)
		if err := fetch.FetchToDir(body.SourceURL, tmp); err != nil {
			return jsonResp(http.StatusBadRequest, map[string]string{"error": err.Error()}), nil
		}
		findings, _, err := scan.ScanPaths([]string{tmp}, "")
		if err != nil {
			return jsonResp(http.StatusInternalServerError, map[string]string{"error": "scan error"}), nil
		}
		treeHash, _, err := lock.ComputeTree(tmp)
		if err != nil {
			return jsonResp(http.StatusInternalServerError, map[string]string{"error": "hash error"}), nil
		}
		skillID, _ := randomHex(6)
		sumBytes, _ := json.Marshal(scan.Summarize(findings))
		sk := store.Skill{
			OrgID:           org.OrgID,
			SkillID:         skillID,
			SourceURL:       body.SourceURL,
			PinnedTreeHash:  treeHash,
			LastTreeHash:    treeHash,
			LastCheckedAt:   time.Now().UTC().Format(time.RFC3339),
			Status:          "ok",
			FindingsSummary: string(sumBytes),
		}
		if err := h.st.PutSkill(ctx, sk); err != nil {
			return jsonResp(http.StatusInternalServerError, map[string]string{"error": "failed to save skill"}), nil
		}
		return jsonResp(http.StatusCreated, sk), nil

	case method == http.MethodDelete && strings.HasPrefix(path, "/v1/skills/"):
		id := strings.TrimPrefix(path, "/v1/skills/")
		if err := h.st.DeleteSkill(ctx, org.OrgID, id); err != nil {
			return jsonResp(http.StatusInternalServerError, map[string]string{"error": "failed to delete skill"}), nil
		}
		return jsonResp(http.StatusOK, map[string]string{"deleted": id}), nil

	case method == http.MethodPost && path == "/v1/events":
		var body struct {
			Type     string `json:"type"`
			Severity string `json:"severity"`
			Details  string `json:"details"`
		}
		if err := json.Unmarshal([]byte(req.Body), &body); err != nil {
			return jsonResp(http.StatusBadRequest, map[string]string{"error": "invalid json"}), nil
		}
		if err := h.st.PutEvent(ctx, store.Event{
			OrgID:    org.OrgID,
			Type:     body.Type,
			Severity: body.Severity,
			Details:  body.Details,
		}); err != nil {
			return jsonResp(http.StatusInternalServerError, map[string]string{"error": "failed to write event"}), nil
		}
		return jsonResp(http.StatusCreated, map[string]string{"status": "recorded"}), nil

	case method == http.MethodGet && path == "/v1/events":
		q := req.QueryStringParameters
		limit, _ := strconv.Atoi(q["limit"])
		evs, err := h.st.ListEvents(ctx, org.OrgID, q["type"], q["severity"], limit)
		if err != nil {
			return jsonResp(http.StatusInternalServerError, map[string]string{"error": "failed to list events"}), nil
		}
		return jsonResp(http.StatusOK, map[string]any{"events": evs}), nil
	}

	return jsonResp(http.StatusNotFound, map[string]string{"error": "not found"}), nil
}

func main() {
	ctx := context.Background()
	st, err := store.NewAWSStore(ctx)
	if err != nil {
		panic(err)
	}
	h := &apiHandler{
		st:             st,
		bootstrapToken: os.Getenv("BOOTSTRAP_TOKEN"),
	}
	lambda.Start(h.handle)
}
