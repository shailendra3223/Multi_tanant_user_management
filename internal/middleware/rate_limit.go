package middleware

import (
	"net/http"
	"sync"
	"time"

	"multi-tenant-user-management/pkg/response"

	"github.com/gin-gonic/gin"
)

type loginBucket struct {
	count int
	reset time.Time
}

func LoginRateLimit(max int, window time.Duration) gin.HandlerFunc {
	var mu sync.Mutex
	buckets := map[string]*loginBucket{}
	return func(c *gin.Context) {
		key := c.ClientIP()
		now := time.Now()
		mu.Lock()
		bucket := buckets[key]
		if bucket == nil || now.After(bucket.reset) {
			bucket = &loginBucket{reset: now.Add(window)}
			buckets[key] = bucket
		}
		bucket.count++
		allowed := bucket.count <= max
		if len(buckets) > 10000 {
			for address, entry := range buckets {
				if now.After(entry.reset) {
					delete(buckets, address)
				}
			}
		}
		mu.Unlock()
		if !allowed {
			response.Error(c, http.StatusTooManyRequests, "TOO_MANY_REQUESTS", "Too many login attempts")
			return
		}
		c.Next()
	}
}
