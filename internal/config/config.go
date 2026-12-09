package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/joho/godotenv"
)

type Config struct {
	AppPort            string
	AppEnv             string
	DatabaseURL        string
	DBMaxConnections   int32
	DBMinConnections   int32
	JWTSecret          string
	JWTAccessExpiry    time.Duration
	JWTRefreshExpiry   time.Duration
	RedisAddr          string
	RedisPassword      string
	RedisDB            int
	PermissionCacheTTL time.Duration
}

func Load() (*Config, error) {
	_ = godotenv.Load()

	cfg := &Config{
		AppPort:            getEnv("APP_PORT", "8080"),
		AppEnv:             getEnv("APP_ENV", "development"),
		DatabaseURL:        os.Getenv("DATABASE_URL"),
		DBMaxConnections:   int32(getInt("DB_MAX_CONNECTIONS", 25)),
		DBMinConnections:   int32(getInt("DB_MIN_CONNECTIONS", 5)),
		JWTSecret:          os.Getenv("JWT_SECRET"),
		JWTAccessExpiry:    getDuration("JWT_ACCESS_EXPIRY", 15*time.Minute),
		JWTRefreshExpiry:   getDuration("JWT_REFRESH_EXPIRY", 168*time.Hour),
		RedisAddr:          getEnv("REDIS_ADDR", "localhost:6379"),
		RedisPassword:      os.Getenv("REDIS_PASSWORD"),
		RedisDB:            getInt("REDIS_DB", 0),
		PermissionCacheTTL: getDuration("PERMISSION_CACHE_TTL", 5*time.Minute),
	}

	if cfg.DatabaseURL == "" {
		return nil, fmt.Errorf("DATABASE_URL is required")
	}

	if len(cfg.JWTSecret) < 32 ||
		cfg.JWTSecret == "replace_with_generated_secret" ||
		strings.HasPrefix(cfg.JWTSecret, "replace_with_") {
		return nil, fmt.Errorf("JWT_SECRET must be a secure random secret")
	}

	if cfg.DBMaxConnections <= 0 ||
		cfg.DBMinConnections < 0 ||
		cfg.DBMinConnections > cfg.DBMaxConnections {
		return nil, fmt.Errorf("invalid database connection pool configuration")
	}

	return cfg, nil
}

func getEnv(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func getInt(key string, fallback int) int {
	value, err := strconv.Atoi(os.Getenv(key))
	if err != nil {
		return fallback
	}
	return value
}

func getDuration(key string, fallback time.Duration) time.Duration {
	value, err := time.ParseDuration(os.Getenv(key))
	if err != nil || value <= 0 {
		return fallback
	}
	return value
}
