package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/Tripathi-Nishant/wemakedevhackathon/internal/store"
	"github.com/aws/aws-lambda-go/events"
)

type mockStore struct {
	orgs    map[string]store.Org
	skills  map[string]store.Skill
	events  []store.Event
	objects map[string][]byte
}

func newMockStore() *mockStore {
	return &mockStore{
		orgs:    map[string]store.Org{},
		skills:  map[string]store.Skill{},
		objects: map[string][]byte{},
	}
}

func (m *mockStore) PutOrg(_ context.Context, org store.Org) error {
	m.orgs[org.OrgID] = org
	return nil
}
func (m *mockStore) GetOrgByKeyHash(_ context.Context, kh string) (*store.Org, error) {
	for _, o := range m.orgs {
		if o.APIKeyHash == kh {
			cp := o
			return &cp, nil
		}
	}
	return nil, errors.New("not found")
}
func (m *mockStore) UpdateOrgPolicy(_ context.Context, orgID, p string) error {
	o := m.orgs[orgID]
	o.PolicyYAML = p
	m.orgs[orgID] = o
	return nil
}
func (m *mockStore) ListOrgs(_ context.Context) ([]store.Org, error) {
	var out []store.Org
	for _, o := range m.orgs {
		out = append(out, o)
	}
	return out, nil
}
func (m *mockStore) PutSkill(_ context.Context, s store.Skill) error {
	m.skills[s.OrgID+":"+s.SkillID] = s
	return nil
}
func (m *mockStore) ListSkills(_ context.Context, orgID string) ([]store.Skill, error) {
	var out []store.Skill
	for _, s := range m.skills {
		if s.OrgID == orgID {
			out = append(out, s)
		}
	}
	return out, nil
}
func (m *mockStore) DeleteSkill(_ context.Context, orgID, skillID string) error {
	delete(m.skills, orgID+":"+skillID)
	return nil
}
func (m *mockStore) PutEvent(_ context.Context, ev store.Event) error {
	m.events = append(m.events, ev)
	return nil
}
func (m *mockStore) ListEvents(_ context.Context, orgID, _, _ string, _ int) ([]store.Event, error) {
	return m.events, nil
}
func (m *mockStore) PutObject(_ context.Context, k string, d []byte) error {
	m.objects[k] = d
	return nil
}
func (m *mockStore) GetObject(_ context.Context, k string) ([]byte, error) {
	return m.objects[k], nil
}

func TestAPIAuthAndPolicy(t *testing.T) {
	h := &apiHandler{st: newMockStore(), bootstrapToken: "secret-boot"}

	// Healthz
	resp, _ := h.handle(context.Background(), events.APIGatewayV2HTTPRequest{
		RawPath:        "/healthz",
		RequestContext: events.APIGatewayV2HTTPRequestContext{HTTP: events.APIGatewayV2HTTPRequestContextHTTPDescription{Method: http.MethodGet}},
	})
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	// Bootstrap org
	resp, _ = h.handle(context.Background(), events.APIGatewayV2HTTPRequest{
		RawPath:        "/v1/orgs",
		RequestContext: events.APIGatewayV2HTTPRequestContext{HTTP: events.APIGatewayV2HTTPRequestContextHTTPDescription{Method: http.MethodPost}},
		Body:           `{"name":"acme","bootstrapToken":"secret-boot"}`,
	})
	if resp.StatusCode != 201 {
		t.Fatalf("expected 201, got %d: %s", resp.StatusCode, resp.Body)
	}
	var created map[string]string
	_ = json.Unmarshal([]byte(resp.Body), &created)
	apiKey := created["apiKey"]

	// Unauthorized policy PUT
	resp, _ = h.handle(context.Background(), events.APIGatewayV2HTTPRequest{
		RawPath:        "/v1/policy",
		RequestContext: events.APIGatewayV2HTTPRequestContext{HTTP: events.APIGatewayV2HTTPRequestContextHTTPDescription{Method: http.MethodPut}},
		Body:           "version: 1\nfailOn: medium\n",
	})
	if resp.StatusCode != 401 {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}

	// Invalid policy YAML
	resp, _ = h.handle(context.Background(), events.APIGatewayV2HTTPRequest{
		RawPath:        "/v1/policy",
		Headers:        map[string]string{"x-api-key": apiKey},
		RequestContext: events.APIGatewayV2HTTPRequestContext{HTTP: events.APIGatewayV2HTTPRequestContextHTTPDescription{Method: http.MethodPut}},
		Body:           "version: 99\nfailOn: invalid\n",
	})
	if resp.StatusCode != 400 {
		t.Fatalf("expected 400 for invalid policy, got %d", resp.StatusCode)
	}
}
