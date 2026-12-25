package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/golang-migrate/migrate/v4/source"
)

type rollbackSource struct {
	source.Driver
}

func (s rollbackSource) ReadDown(version uint) (io.ReadCloser, string, error) {
	body, name, err := s.Driver.ReadDown(version)
	if err != nil || version != 236 || name != "reapply_server_subscription_guards" {
		return body, name, err
	}
	if err := body.Close(); err != nil {
		return nil, name, fmt.Errorf("close migration 236 down source: %w", err)
	}

	// Neither 231 history records who installed the check. Keep it on the
	// 236-to-235 transition and let the 231 down remove its table.
	return io.NopCloser(strings.NewReader("SELECT 1;")), name, nil
}
