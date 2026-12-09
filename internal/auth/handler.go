package auth

import (
	"errors"
	"log"
	"net/http"

	"multi-tenant-user-management/pkg/response"

	"github.com/gin-gonic/gin"
)

type Handler struct {
	service *Service
}

func NewHandler(service *Service) *Handler {
	return &Handler{service: service}
}

func (h *Handler) Login(c *gin.Context) {

	var request LoginRequest

	if err := c.ShouldBindJSON(&request); err != nil {
		response.Error(
			c,
			http.StatusBadRequest,
			"VALIDATION_ERROR",
			"Valid email, password and tenant code are required",
		)
		return
	}

	result, err := h.service.Login(
		c.Request.Context(),
		request,
	)

	if errors.Is(err, ErrInvalidCredentials) {
		response.Error(
			c,
			http.StatusUnauthorized,
			"INVALID_CREDENTIALS",
			"Invalid email, password or tenant",
		)
		return
	}

	if err != nil {
		log.Printf("Login failed: %v", err)

		response.Error(
			c,
			http.StatusInternalServerError,
			"INTERNAL_ERROR",
			"Unable to complete login",
		)
		return
	}

	response.Success(
		c,
		http.StatusOK,
		"Login successful",
		result,
	)
}
