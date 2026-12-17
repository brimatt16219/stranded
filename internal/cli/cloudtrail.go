package cli

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/spf13/cobra"

	"github.com/brimatt16219/stranded/internal/analyze/cloudtrail"
	"github.com/brimatt16219/stranded/internal/awsid"
	"github.com/brimatt16219/stranded/internal/config"
)

// parseTime reads a moment: RFC 3339, a date, or an age such as 36h or 7d.
func parseTime(text string, now time.Time) (time.Time, error) {
	if text == "" {
		return time.Time{}, nil
	}
	for _, layout := range []string{time.RFC3339, time.DateOnly} {
		if t, err := time.Parse(layout, text); err == nil {
			return t, nil
		}
	}
	if days, ok := strings.CutSuffix(text, "d"); ok {
		if n, err := strconv.Atoi(days); err == nil && n >= 0 {
			return now.AddDate(0, 0, -n), nil
		}
	}
	if age, err := time.ParseDuration(text); err == nil && age >= 0 {
		return now.Add(-age), nil
	}
	return time.Time{}, fmt.Errorf("%q is not a time: use 2026-01-31, 2026-01-31T10:00:00Z, 36h or 7d", text)
}

func newCloudTrailCommand() *cobra.Command {
	var configFile, plan, logs, role, since, until, format string
	cmd := &cobra.Command{
		Use:   "cloudtrail",
		Short: "Compare real calls in CloudTrail logs with the static findings",
		Long: "cloudtrail reads CloudTrail logs from a file, a directory or an S3 address, and\n" +
			"lists the calls of a role that static analysis missed. It only reads. With an\n" +
			"S3 address it uses your AWS credentials to list and get objects.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			usage := func(err error) error { return &ExitError{Code: ExitUsage, Err: err} }
			if logs == "" || !awsid.IsRoleARN(role) {
				return usage(errors.New("--logs is needed, and --role must be the ARN of an IAM role"))
			}
			if format != "text" && format != "json" {
				return usage(fmt.Errorf("unknown format %q: use text or json", format))
			}
			filter := cloudtrail.Filter{Role: role}
			var err error
			if filter.Since, err = parseTime(since, time.Now()); err != nil {
				return usage(fmt.Errorf("--since: %w", err))
			}
			if filter.Until, err = parseTime(until, time.Now()); err != nil {
				return usage(fmt.Errorf("--until: %w", err))
			}
			r, err := buildGraph(cmd.ErrOrStderr(), configFile, plan)
			if err != nil {
				return err
			}
			var events []cloudtrail.Event
			if strings.HasPrefix(logs, "s3://") {
				cfg, err := awsconfig.LoadDefaultConfig(cmd.Context())
				if err != nil {
					return err
				}
				events, err = cloudtrail.LoadS3(cmd.Context(), s3.NewFromConfig(cfg), logs, filter)
				if err != nil {
					return err
				}
			} else if events, err = cloudtrail.LoadLocal(logs, filter); err != nil {
				return &ExitError{Code: ExitConfig, Err: err}
			}
			c := cloudtrail.Compare(r.Graph, r.KB, role, events)
			if format == "json" {
				return c.WriteJSON(cmd.OutOrStdout())
			}
			return c.WriteText(cmd.OutOrStdout())
		},
	}
	cmd.Flags().StringVar(&configFile, "config", config.FileName, "configuration file")
	cmd.Flags().StringVar(&plan, "plan", "", "Terraform plan, from terraform show -json")
	cmd.Flags().StringVar(&logs, "logs", "", "log file, directory or s3://bucket/prefix")
	cmd.Flags().StringVar(&role, "role", "", "ARN of the recovery role")
	cmd.Flags().StringVar(&since, "since", "", "start of the time window: a date, a time, or an age such as 36h or 7d")
	cmd.Flags().StringVar(&until, "until", "", "end of the time window, in the same forms")
	cmd.Flags().StringVar(&format, "format", "text", "output format: text or json")
	return cmd
}
