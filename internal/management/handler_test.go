package management

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestPaginationValidationAndBounds(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, test := range []struct {
		name       string
		query      string
		wantStatus int
		wantPage   int
		wantLimit  int
	}{
		{name: "defaults", wantStatus: http.StatusOK, wantPage: 1, wantLimit: 20},
		{name: "caps maximum limit", query: "?page=2&limit=1000", wantStatus: http.StatusOK, wantPage: 2, wantLimit: 100},
		{name: "rejects malformed page", query: "?page=abc", wantStatus: http.StatusBadRequest},
		{name: "rejects nonpositive page", query: "?page=0", wantStatus: http.StatusBadRequest},
		{name: "rejects excessive page", query: "?page=1000001", wantStatus: http.StatusBadRequest},
		{name: "rejects malformed limit", query: "?limit=abc", wantStatus: http.StatusBadRequest},
		{name: "rejects excessive search", query: "?search=" + strings.Repeat("x", 256), wantStatus: http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			ctx, _ := gin.CreateTestContext(recorder)
			ctx.Request = httptest.NewRequest(http.MethodGet, "/"+test.query, nil)
			p, ok := pagination(ctx)
			if test.wantStatus == http.StatusBadRequest {
				if ok || recorder.Code != http.StatusBadRequest {
					t.Fatalf("pagination accepted invalid query; status=%d ok=%v", recorder.Code, ok)
				}
				return
			}
			if !ok || p.Page != test.wantPage || p.Limit != test.wantLimit {
				t.Fatalf("pagination=%+v ok=%v", p, ok)
			}
		})
	}
}

func TestMapErrorNotFoundUses404(t *testing.T) {
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	mapError(ctx, ErrNotFound)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", recorder.Code)
	}
}
