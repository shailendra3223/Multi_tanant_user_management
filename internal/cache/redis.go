package cache

import (
	"context"
	"fmt"
	"log"
	"time"

	"multi-tenant-user-management/internal/config"

	"github.com/redis/go-redis/v9"
)

func InvalidateTenantPermissions(ctx context.Context, client *redis.Client, tenantID string) error {
	if client == nil {
		return nil
	}
	pattern := fmt.Sprintf("permissions:%s:*", tenantID)
	var cursor uint64
	for {
		keys, next, err := client.Scan(ctx, cursor, pattern, 100).Result()
		if err != nil {
			return err
		}
		if len(keys) > 0 {
			if err := client.Unlink(ctx, keys...).Err(); err != nil {
				return err
			}
		}
		cursor = next
		if cursor == 0 {
			return nil
		}
	}
}

func NewRedis(
	ctx context.Context,
	cfg *config.Config,
) (*redis.Client, error) {

	client := redis.NewClient(&redis.Options{
		Addr:         cfg.RedisAddr,
		Password:     cfg.RedisPassword,
		DB:           cfg.RedisDB,
		PoolSize:     20,
		MinIdleConns: 5,
		DialTimeout:  5 * time.Second,
		ReadTimeout:  3 * time.Second,
		WriteTimeout: 3 * time.Second,
	})

	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	if err := client.Ping(pingCtx).Err(); err != nil {
		log.Printf("Redis unavailable; continuing with database fallback: %v", err)
	} else {
		log.Println("Redis connected successfully")
	}

	return client, nil
}
