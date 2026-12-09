package auth

import (
	"errors"
	"log"
	"net/http"

	"multi-tenant-user-management/pkg/response"

	"github.com/gin-gonic/gin"
)

func (h *Handler) Refresh(c *gin.Context) {

	var request RefreshRequest

	if err := c.ShouldBindJSON(&request); err != nil {
		response.Error(
			c,
			http.StatusBadRequest,
			"VALIDATION_ERROR",
			"Refresh token is required",
		)
		return
	}

	result, err := h.service.Refresh(
		c.Request.Context(),
		request,
	)

	if errors.Is(err, ErrInvalidSession) {
		response.Error(
			c,
			http.StatusUnauthorized,
			"INVALID_REFRESH_TOKEN",
			"Invalid, expired or revoked refresh token",
		)
		return
	}

	if err != nil {
		log.Printf("Token refresh failed: %v", err)

		response.Error(
			c,
			http.StatusInternalServerError,
			"INTERNAL_ERROR",
			"Unable to refresh token",
		)
		return
	}

	response.Success(
		c,
		http.StatusOK,
		"Token refreshed successfully",
		result,
	)
}

func (h *Handler) Logout(c *gin.Context) {

	var request RefreshRequest

	if err := c.ShouldBindJSON(&request); err != nil {
		response.Error(
			c,
			http.StatusBadRequest,
			"VALIDATION_ERROR",
			"Refresh token is required",
		)
		return
	}

	err := h.service.Logout(
		c.Request.Context(),
		request,
	)

	if errors.Is(err, ErrInvalidSession) {
		response.Error(
			c,
			http.StatusUnauthorized,
			"INVALID_REFRESH_TOKEN",
			"Invalid, expired or revoked refresh token",
		)
		return
	}

	if err != nil {
		log.Printf("Logout failed: %v", err)

		response.Error(
			c,
			http.StatusInternalServerError,
			"INTERNAL_ERROR",
			"Unable to logout",
		)
		return
	}

	response.Success(
		c,
		http.StatusOK,
		"Logout successful",
		nil,
	)
}
