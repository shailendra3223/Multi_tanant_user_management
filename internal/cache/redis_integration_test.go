package cache

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

func TestInvalidateTenantPermissionsIntegration(t *testing.T) {
	addr := os.Getenv("REDIS_TEST_ADDR")
	if addr == "" {
		t.Skip("REDIS_TEST_ADDR is unset; Redis integration test was not run")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client := redis.NewClient(&redis.Options{
		Addr:     addr,
		Password: os.Getenv("REDIS_TEST_PASSWORD"),
		DB:       0,
	})
	defer client.Close()
	if err := client.Ping(ctx).Err(); err != nil {
		t.Fatalf("connect isolated Redis test service: %v", err)
	}
	tenantID := uuid.NewString()
	key := "permissions:" + tenantID + ":" + uuid.NewString()
	if err := client.SAdd(ctx, key, "user:read").Err(); err != nil {
		t.Fatal(err)
	}
	if err := InvalidateTenantPermissions(ctx, client, tenantID); err != nil {
		t.Fatal(err)
	}
	exists, err := client.Exists(ctx, key).Result()
	if err != nil {
		t.Fatal(err)
	}
	if exists != 0 {
		t.Fatalf("tenant permission cache key was not invalidated")
	}
}

func TestInvalidateTenantPermissionsReportsUnavailableRedis(t *testing.T) {
	client := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", DialTimeout: 100 * time.Millisecond})
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := InvalidateTenantPermissions(ctx, client, uuid.NewString()); err == nil {
		t.Fatal("expected unavailable Redis error")
	}
}
