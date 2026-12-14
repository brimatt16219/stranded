// Package main is a fixture. ssc:recovery
package main

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/autoscaling"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	r53types "github.com/aws/aws-sdk-go-v2/service/route53/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

const home = "us-east-1"

type service struct {
	dns *route53.Client
}

func run(ctx context.Context) error {
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(home))
	if err != nil {
		return err
	}
	dns := route53.NewFromConfig(cfg)
	_, err = dns.ChangeResourceRecordSets(ctx, &route53.ChangeResourceRecordSetsInput{ChangeBatch: &r53types.ChangeBatch{}})
	if err != nil {
		return err
	}
	tokens := sts.NewFromConfig(cfg, func(o *sts.Options) {
		o.BaseEndpoint = aws.String("https://sts.amazonaws.com")
	})
	_, _ = tokens.GetCallerIdentity(ctx, nil)

	groups := autoscaling.NewFromConfig(regional(ctx))
	_, _ = groups.SetDesiredCapacity(ctx, &autoscaling.SetDesiredCapacityInput{DesiredCapacity: aws.Int32(4)})

	pages := route53.NewListHostedZonesPaginator(dns, nil)
	_ = pages

	s := &service{dns: dns}
	return s.flip(ctx)
}

func regional(ctx context.Context) aws.Config {
	cfg, _ := config.LoadDefaultConfig(ctx)
	return cfg
}

func (s *service) flip(ctx context.Context) error {
	_, err := s.dns.GetChange(ctx, nil)
	return err
}

func store(ctx context.Context, client *s3.Client, name string) {
	_, _ = client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String("payments-failover")})
	_, _ = client.PutObject(ctx, &s3.PutObjectInput{Bucket: &name})
}
