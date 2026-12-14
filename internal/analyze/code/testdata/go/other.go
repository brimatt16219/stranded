package main

import "context"

func elsewhere(ctx context.Context, s *service) {
	_, _ = s.dns.ListHostedZones(ctx, nil)
}
