package llm

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/canglong/canglong/internal/control"
	"github.com/canglong/canglong/internal/policy"
	"github.com/canglong/canglong/internal/secret"
)

const providerKeyAAD = "llm_providers.api_key"

// Registry is the model center. It owns validation, sealed credentials, role
// routing and connectivity probes.
type Registry struct {
	store control.Store
	vault *secret.Vault
}

func NewRegistry(store control.Store, vault *secret.Vault) *Registry {
	return &Registry{store: store, vault: vault}
}

// Roles returns the routing slots in display order.
func Roles() []Role { return []Role{RoleFast, RoleReasoning, RoleEmbedding} }

func ValidRole(role string) bool {
	switch Role(role) {
	case RoleFast, RoleReasoning, RoleEmbedding:
		return true
	}
	return false
}

func (r *Registry) Configured(ctx context.Context) bool {
	total, enabled, err := r.Count(ctx)
	_ = total
	return err == nil && enabled > 0
}

func (r *Registry) Count(ctx context.Context) (total, enabled int, err error) {
	rows, err := r.store.ListProviders(ctx)
	if err != nil {
		return 0, 0, err
	}
	for _, p := range rows {
		total++
		if p.Enabled {
			enabled++
		}
	}
	return total, enabled, nil
}

func (r *Registry) List(ctx context.Context) ([]Provider, error) {
	rows, err := r.store.ListProviders(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Provider, 0, len(rows))
	for _, row := range rows {
		out = append(out, r.view(row))
	}
	return out, nil
}

func (r *Registry) Get(ctx context.Context, id string) (Provider, error) {
	row, ok, err := r.store.GetProvider(ctx, id)
	if err != nil {
		return Provider{}, err
	}
	if !ok {
		return Provider{}, errors.New("模型供应商不存在")
	}
	return r.view(row), nil
}

// Save creates or updates a provider. On update an empty APIKey keeps the
// existing sealed key; ClearKey removes it.
func (r *Registry) Save(ctx context.Context, id string, in ProviderInput) (Provider, error) {
	format := in.Format
	if format == "" {
		format = FormatOpenAI
	}
	switch format {
	case FormatOpenAI, FormatAnthropic, FormatOllama:
	default:
		return Provider{}, errors.New("模型格式只能是 openai、anthropic 或 ollama")
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return Provider{}, errors.New("供应商名称不能为空")
	}
	if len([]rune(name)) > 80 {
		return Provider{}, errors.New("供应商名称过长")
	}
	baseURL := strings.TrimSpace(in.BaseURL)
	if format == FormatOllama && baseURL == "" {
		baseURL = "http://127.0.0.1:11434"
	}
	allowPrivate := in.AllowPrivate || format == FormatOllama
	if err := policy.CheckBaseURL(baseURL, allowPrivate); err != nil {
		return Provider{}, err
	}
	model := strings.TrimSpace(in.Model)
	if model == "" {
		return Provider{}, errors.New("模型名称不能为空")
	}
	timeout := in.TimeoutSec
	if timeout <= 0 {
		timeout = 30
	}
	if timeout > 300 {
		timeout = 300
	}
	if in.InputCostMicrosPer1K < 0 || in.OutputCostMicrosPer1K < 0 {
		return Provider{}, errors.New("成本不能为负数")
	}

	rows, err := r.store.ListProviders(ctx)
	if err != nil {
		return Provider{}, err
	}
	for _, row := range rows {
		if row.ID != id && strings.EqualFold(row.Name, name) {
			return Provider{}, errors.New("供应商名称已存在")
		}
	}

	if id == "" {
		cipher, err := r.sealInput(in)
		if err != nil {
			return Provider{}, err
		}
		rec, err := r.store.CreateProvider(ctx, control.Provider{
			Name: name, Format: string(format), BaseURL: baseURL, Model: model,
			APIKeyCipher: cipher, Proxy: strings.TrimSpace(in.Proxy), Enabled: in.Enabled,
			AllowPrivate: allowPrivate, TimeoutSec: timeout,
			InputCostMicrosPer1K: in.InputCostMicrosPer1K, OutputCostMicrosPer1K: in.OutputCostMicrosPer1K,
			HealthStatus: "unknown",
		})
		if err != nil {
			return Provider{}, err
		}
		return r.view(rec), nil
	}

	existing, ok, err := r.store.GetProvider(ctx, id)
	if err != nil {
		return Provider{}, err
	}
	if !ok {
		return Provider{}, errors.New("模型供应商不存在")
	}
	existing.Name = name
	existing.Format = string(format)
	existing.BaseURL = baseURL
	existing.Model = model
	if proxy := strings.TrimSpace(in.Proxy); proxy != "" && proxy != secret.MaskURL(existing.Proxy) {
		existing.Proxy = proxy
	}
	existing.Enabled = in.Enabled
	existing.AllowPrivate = allowPrivate
	existing.TimeoutSec = timeout
	existing.InputCostMicrosPer1K = in.InputCostMicrosPer1K
	existing.OutputCostMicrosPer1K = in.OutputCostMicrosPer1K
	if in.ClearKey {
		existing.APIKeyCipher = ""
	} else if strings.TrimSpace(in.APIKey) != "" {
		cipher, err := r.sealInput(in)
		if err != nil {
			return Provider{}, err
		}
		existing.APIKeyCipher = cipher
	}
	rec, err := r.store.UpdateProvider(ctx, existing)
	if err != nil {
		return Provider{}, err
	}
	return r.view(rec), nil
}

func (r *Registry) Delete(ctx context.Context, id string) error {
	return r.store.DeleteProvider(ctx, id)
}

// Test probes a provider and persists its health snapshot.
func (r *Registry) Test(ctx context.Context, id string) (Health, error) {
	rec, ok, err := r.store.GetProvider(ctx, id)
	if err != nil {
		return Health{}, err
	}
	if !ok {
		return Health{}, errors.New("模型供应商不存在")
	}
	key, err := r.vault.Open(rec.APIKeyCipher, providerKeyAAD)
	if err != nil {
		return Health{}, err
	}
	view := r.view(rec)
	clientView := view
	clientView.Proxy = rec.Proxy
	client, err := NewClient(clientView, key)
	if err != nil {
		return Health{}, err
	}
	health, probeErr := client.Probe(ctx)
	_ = r.store.SetProviderHealth(ctx, id, health.Status, health.LatencyMS, health.CheckedAt)
	return health, probeErr
}

func (r *Registry) Routes(ctx context.Context) (map[Role]Route, error) {
	rows, err := r.store.ListRoutes(ctx)
	if err != nil {
		return nil, err
	}
	out := map[Role]Route{
		RoleFast:      {Role: RoleFast},
		RoleReasoning: {Role: RoleReasoning},
		RoleEmbedding: {Role: RoleEmbedding},
	}
	for _, row := range rows {
		role := Role(row.Role)
		if !ValidRole(string(role)) {
			continue
		}
		out[role] = Route{Role: role, ProviderID: row.ProviderID, ModelOverride: row.ModelOverride, Priority: row.Priority}
	}
	return out, nil
}

func (r *Registry) SetRoutes(ctx context.Context, routes map[Role]RouteInput) error {
	for role, in := range routes {
		if !ValidRole(string(role)) {
			return fmt.Errorf("未知模型角色 %s", role)
		}
		if strings.TrimSpace(in.ProviderID) != "" {
			if _, ok, err := r.store.GetProvider(ctx, in.ProviderID); err != nil {
				return err
			} else if !ok {
				return fmt.Errorf("角色 %s 绑定的供应商不存在", role)
			}
		}
		if err := r.store.SetRoute(ctx, control.Route{
			Role: string(role), ProviderID: strings.TrimSpace(in.ProviderID),
			ModelOverride: strings.TrimSpace(in.ModelOverride),
		}); err != nil {
			return err
		}
	}
	return nil
}

// Route resolves a role to a concrete provider and client. If the role has no
// route, the first enabled provider is used.
func (r *Registry) Route(ctx context.Context, role Role) (Provider, Client, error) {
	route, hasRoute, err := r.store.GetRoute(ctx, string(role))
	if err != nil {
		return Provider{}, nil, err
	}
	var rec control.Provider
	found := false
	if hasRoute && strings.TrimSpace(route.ProviderID) != "" {
		rec, found, err = r.store.GetProvider(ctx, route.ProviderID)
		if err != nil {
			return Provider{}, nil, err
		}
		if found && !rec.Enabled {
			found = false
		}
	}
	if !found {
		rows, listErr := r.store.ListProviders(ctx)
		if listErr != nil {
			return Provider{}, nil, listErr
		}
		for _, row := range rows {
			if row.Enabled {
				rec = row
				found = true
				break
			}
		}
	}
	if !found {
		return Provider{}, nil, errors.New("没有可用的模型供应商，请先在 AI 模型中配置")
	}
	key, err := r.vault.Open(rec.APIKeyCipher, providerKeyAAD)
	if err != nil {
		return Provider{}, nil, err
	}
	view := r.view(rec)
	if hasRoute && route.ProviderID == rec.ID && strings.TrimSpace(route.ModelOverride) != "" {
		view.Model = strings.TrimSpace(route.ModelOverride)
	}
	clientView := view
	clientView.Proxy = rec.Proxy
	client, err := NewClient(clientView, key)
	if err != nil {
		return Provider{}, nil, err
	}
	return view, client, nil
}

func (r *Registry) sealInput(in ProviderInput) (string, error) {
	key := strings.TrimSpace(in.APIKey)
	if key == "" {
		return "", nil
	}
	return r.vault.Seal(key, providerKeyAAD)
}

func (r *Registry) view(rec control.Provider) Provider {
	key, err := r.vault.Open(rec.APIKeyCipher, providerKeyAAD)
	masked := ""
	if err != nil {
		masked = "****"
	} else if key != "" {
		masked = secret.Mask(key)
	}
	return Provider{
		ID: rec.ID, Name: rec.Name, Format: Format(rec.Format), BaseURL: rec.BaseURL, Model: rec.Model,
		MaskedKey: masked, HasKey: rec.APIKeyCipher != "", Proxy: secret.MaskURL(rec.Proxy), Enabled: rec.Enabled,
		AllowPrivate: rec.AllowPrivate, TimeoutSec: rec.TimeoutSec,
		InputCostMicrosPer1K: rec.InputCostMicrosPer1K, OutputCostMicrosPer1K: rec.OutputCostMicrosPer1K,
		HealthStatus: rec.HealthStatus, HealthLatencyMS: rec.HealthLatencyMS, HealthCheckedAt: rec.HealthCheckedAt,
		CreatedAt: rec.CreatedAt, UpdatedAt: rec.UpdatedAt,
	}
}
