// 第四轮中低：密钥库写入口。作者：火柴(huocai250)，AGPL-3.0。
// POST /api/next/secrets 写入、DELETE /api/next/secrets/{name} 删除、
// GET /api/next/secrets/{name}/exists 只查存在性。全部 admin；
// 值只进系统密钥库，永不回显、不进日志（审计只记名称）。
package next

import (
	"context"
	"errors"
	"net/http"
	"strings"
)

// WritableSecretStore 可写密钥库（OSKeyring 实现）。
type WritableSecretStore interface {
	SecretStore
	Set(ctx context.Context, name, secret string) error
	Delete(ctx context.Context, name string) error
}

func (api *SystemAPI) secretStore() WritableSecretStore {
	if api.Secrets != nil {
		return api.Secrets
	}
	return OSKeyring{}
}

func (api *SystemAPI) setSecret(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	if !decodeJSON(w, r, &req, 1<<20) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if err := validSecretAccount(req.Name); err != nil {
		writeAPIError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if req.Value == "" {
		writeAPIError(w, http.StatusBadRequest, "bad_request", "value 必填")
		return
	}
	if err := api.secretStore().Set(r.Context(), req.Name, req.Value); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, ErrKeyringUnavailable) {
			status = http.StatusServiceUnavailable
		}
		writeAPIError(w, status, "keyring", "密钥写入失败（值未落任何明文存储）")
		return
	}
	if api.Logger != nil {
		api.Logger.WithCategory(LogAudit).Info(r.Context(), "secret written", "name", req.Name)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "name": req.Name, "ref": "keyring:" + req.Name})
}

func (api *SystemAPI) deleteSecret(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := validSecretAccount(name); err != nil {
		writeAPIError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if err := api.secretStore().Delete(r.Context(), name); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, ErrSecretNotFound) {
			status = http.StatusNotFound
		}
		writeAPIError(w, status, "keyring", "密钥删除失败")
		return
	}
	if api.Logger != nil {
		api.Logger.WithCategory(LogAudit).Info(r.Context(), "secret deleted", "name", name)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "name": name})
}

func (api *SystemAPI) secretExists(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := validSecretAccount(name); err != nil {
		writeAPIError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	_, err := api.secretStore().Get(r.Context(), name)
	exists := err == nil
	writeJSON(w, http.StatusOK, map[string]any{"name": name, "exists": exists})
}
