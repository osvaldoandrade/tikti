package scim

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

const contentType = "application/scim+json"

// ActorResolver returns the administrator subject of the current request.
type ActorResolver func(*gin.Context) (string, bool)

// Handler is the RFC 7644 delivery adapter.
type Handler struct {
	svc   *Service
	actor ActorResolver
}

// NewHandler builds the delivery adapter.
func NewHandler(svc *Service, actor ActorResolver) *Handler { return &Handler{svc: svc, actor: actor} }

// Register mounts the SCIM service provider on group (/scim/v2/:tenantId).
func (h *Handler) Register(group *gin.RouterGroup) {
	group.Use(h.authenticate)
	group.GET("/ServiceProviderConfig", h.serviceProviderConfig)
	group.GET("/ResourceTypes", h.resourceTypes)
	group.GET("/Schemas", h.schemas)
	group.POST("/Users", h.createUser)
	group.GET("/Users", h.listUsers)
	group.GET("/Users/:id", h.getUser)
	group.PUT("/Users/:id", h.replaceUser)
	group.PATCH("/Users/:id", h.patchUser)
	group.DELETE("/Users/:id", h.deleteUser)
	group.POST("/Groups", h.createGroup)
	group.GET("/Groups", h.listGroups)
	group.GET("/Groups/:id", h.getGroup)
	group.PUT("/Groups/:id", h.replaceGroup)
	group.PATCH("/Groups/:id", h.patchGroup)
	group.DELETE("/Groups/:id", h.deleteGroup)
}

func (h *Handler) authenticate(c *gin.Context) {
	parts := strings.Fields(c.GetHeader("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		writeError(c, errUnauthorized)
		c.Abort()
		return
	}
	if err := h.svc.Authenticate(c.Request.Context(), c.Param("tenantId"), parts[1]); err != nil {
		writeError(c, errUnauthorized)
		c.Abort()
		return
	}
	c.Next()
}

func respond(c *gin.Context, status int, body any) {
	c.Header("Cache-Control", "no-store")
	c.Render(status, scimJSON{body})
}

// scimJSON renders JSON with the SCIM media type.
type scimJSON struct{ body any }

func (r scimJSON) Render(w http.ResponseWriter) error {
	r.WriteContentType(w)
	return json.NewEncoder(w).Encode(r.body)
}

func (r scimJSON) WriteContentType(w http.ResponseWriter) {
	w.Header().Set("Content-Type", contentType+"; charset=utf-8")
}

func writeError(c *gin.Context, err error) {
	var scimErr *Error
	if !errors.As(err, &scimErr) {
		scimErr = errUnavailable
	}
	body := gin.H{"schemas": []string{SchemaError}, "status": strconv.Itoa(scimErr.Status), "detail": scimErr.Detail}
	if scimErr.ScimType != "" {
		body["scimType"] = scimErr.ScimType
	}
	c.Abort()
	respond(c, scimErr.Status, body)
}

func bind(c *gin.Context, out any) bool {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1<<20)
	if err := c.ShouldBindJSON(out); err != nil {
		writeError(c, errBadRequest("invalidSyntax", "malformed JSON body"))
		return false
	}
	return true
}

func paging(c *gin.Context) (int, int) {
	start, _ := strconv.Atoi(c.Query("startIndex"))
	count, _ := strconv.Atoi(c.Query("count"))
	return start, count
}

func (h *Handler) result(c *gin.Context, status int, body any, err error) {
	if err != nil {
		writeError(c, err)
		return
	}
	respond(c, status, body)
}

func (h *Handler) createUser(c *gin.Context) {
	var user User
	if bind(c, &user) {
		created, err := h.svc.CreateUser(c.Request.Context(), c.Param("tenantId"), user)
		h.result(c, http.StatusCreated, created, err)
	}
}

func (h *Handler) listUsers(c *gin.Context) {
	start, count := paging(c)
	list, err := h.svc.ListUsers(c.Request.Context(), c.Param("tenantId"), c.Query("filter"), start, count)
	h.result(c, http.StatusOK, list, err)
}

func (h *Handler) getUser(c *gin.Context) {
	user, err := h.svc.GetUser(c.Request.Context(), c.Param("tenantId"), c.Param("id"))
	h.result(c, http.StatusOK, user, err)
}

func (h *Handler) replaceUser(c *gin.Context) {
	var user User
	if bind(c, &user) {
		replaced, err := h.svc.ReplaceUser(c.Request.Context(), c.Param("tenantId"), c.Param("id"), user)
		h.result(c, http.StatusOK, replaced, err)
	}
}

func (h *Handler) patchUser(c *gin.Context) {
	var patch PatchRequest
	if bind(c, &patch) {
		patched, err := h.svc.PatchUser(c.Request.Context(), c.Param("tenantId"), c.Param("id"), patch)
		h.result(c, http.StatusOK, patched, err)
	}
}

func (h *Handler) deleteUser(c *gin.Context) {
	if err := h.svc.DeleteUser(c.Request.Context(), c.Param("tenantId"), c.Param("id")); err != nil {
		writeError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (h *Handler) createGroup(c *gin.Context) {
	var group Group
	if bind(c, &group) {
		created, err := h.svc.CreateGroup(c.Request.Context(), c.Param("tenantId"), group)
		h.result(c, http.StatusCreated, created, err)
	}
}

func (h *Handler) listGroups(c *gin.Context) {
	start, count := paging(c)
	list, err := h.svc.ListGroups(c.Request.Context(), c.Param("tenantId"), c.Query("filter"), start, count)
	h.result(c, http.StatusOK, list, err)
}

func (h *Handler) getGroup(c *gin.Context) {
	group, err := h.svc.GetGroup(c.Request.Context(), c.Param("tenantId"), c.Param("id"))
	h.result(c, http.StatusOK, group, err)
}

func (h *Handler) replaceGroup(c *gin.Context) {
	var group Group
	if bind(c, &group) {
		replaced, err := h.svc.ReplaceGroup(c.Request.Context(), c.Param("tenantId"), c.Param("id"), group)
		h.result(c, http.StatusOK, replaced, err)
	}
}

func (h *Handler) patchGroup(c *gin.Context) {
	var patch PatchRequest
	if bind(c, &patch) {
		patched, err := h.svc.PatchGroup(c.Request.Context(), c.Param("tenantId"), c.Param("id"), patch)
		h.result(c, http.StatusOK, patched, err)
	}
}

func (h *Handler) deleteGroup(c *gin.Context) {
	if err := h.svc.DeleteGroup(c.Request.Context(), c.Param("tenantId"), c.Param("id")); err != nil {
		writeError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (h *Handler) serviceProviderConfig(c *gin.Context) {
	respond(c, http.StatusOK, gin.H{
		"schemas":               []string{SchemaSPConfig},
		"patch":                 gin.H{"supported": true},
		"bulk":                  gin.H{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":                gin.H{"supported": true, "maxResults": h.svc.maxPageSize},
		"changePassword":        gin.H{"supported": false},
		"sort":                  gin.H{"supported": false},
		"etag":                  gin.H{"supported": false},
		"authenticationSchemes": []gin.H{{"type": "oauthbearertoken", "name": "SCIM bearer token", "description": "Per-tenant token issued by a tenant administrator"}},
	})
}

func (h *Handler) resourceTypes(c *gin.Context) {
	respond(c, http.StatusOK, gin.H{"schemas": []string{SchemaListResponse}, "totalResults": 2, "Resources": []gin.H{
		{"schemas": []string{SchemaResourceType}, "id": "User", "name": "User", "endpoint": "/Users", "schema": SchemaUser},
		{"schemas": []string{SchemaResourceType}, "id": "Group", "name": "Group", "endpoint": "/Groups", "schema": SchemaGroup},
	}})
}

func (h *Handler) schemas(c *gin.Context) {
	respond(c, http.StatusOK, gin.H{"schemas": []string{SchemaListResponse}, "totalResults": 2, "Resources": []gin.H{
		{"id": SchemaUser, "name": "User"}, {"id": SchemaGroup, "name": "Group"},
	}})
}

// IssueToken handles POST /v1/admin/tenants/:tenantId/scim/token.
func (h *Handler) IssueToken(c *gin.Context) {
	actor, _ := h.actor(c)
	token, err := h.svc.IssueToken(c.Request.Context(), c.Param("tenantId"), actor)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "scim token unavailable"})
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusCreated, gin.H{"token": token, "baseUrl": h.svc.baseURL + "/scim/v2/" + c.Param("tenantId")})
}

// RevokeToken handles DELETE /v1/admin/tenants/:tenantId/scim/token.
func (h *Handler) RevokeToken(c *gin.Context) {
	actor, _ := h.actor(c)
	if err := h.svc.RevokeToken(c.Request.Context(), c.Param("tenantId"), actor); err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "scim token unavailable"})
		return
	}
	c.Status(http.StatusNoContent)
}
