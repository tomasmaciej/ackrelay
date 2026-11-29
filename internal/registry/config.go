package registry

import (
	"fmt"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

type Config struct {
	MaxConnections  int
	MaxPerUser      int
	DefaultPageSize int
	MaxPageSize     int
	ReplaceDevice   bool
}

func DefaultConfig() Config {
	return Config{MaxConnections: 10000, MaxPerUser: 32, DefaultPageSize: 100, MaxPageSize: 1000, ReplaceDevice: true}
}

func (c Config) Validate() error {
	var field string
	switch {
	case c.MaxConnections <= 0 || c.MaxConnections > 100000:
		field = "MaxConnections"
	case c.MaxPerUser <= 0 || c.MaxPerUser > 100000:
		field = "MaxPerUser"
	case c.DefaultPageSize <= 0:
		field = "DefaultPageSize"
	case c.MaxPageSize < c.DefaultPageSize || c.MaxPageSize > 10000:
		field = "MaxPageSize"
	default:
		return nil
	}
	return fmt.Errorf("%w: registry.%s", domain.ErrInvalidLimits, field)
}
