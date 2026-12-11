package jit

import (
	"context"
	"log"
	"time"
)

// RunSweeper expires due grants every interval until ctx is cancelled.
func (s *Service) RunSweeper(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := s.ExpireDue(ctx); err != nil {
				log.Printf("jit: sweeper: %v", err)
			}
		}
	}
}
