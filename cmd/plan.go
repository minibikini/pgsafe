package cmd

import (
	"fmt"
	"os"
	"time"

	"github.com/minibikini/pgsafe/internal/discovery"
	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/exec"
	"github.com/minibikini/pgsafe/internal/health"
	"github.com/minibikini/pgsafe/internal/output"
	"github.com/minibikini/pgsafe/internal/planner"
	"github.com/spf13/cobra"
)

var (
	planJSON          bool
	planStanza        string
	planRepoType      string
	planS3Bucket      string
	planS3Region      string
	planS3Endpoint    string
	planS3Prefix      string
	planS3Auth        string
	planS3KeyEnv      string
	planS3SecretEnv   string
	planPosixPath     string
	planRetentionFull int
	planRetentionDiff int
	planFullSchedule  string
	planDiffSchedule  string
)

var planCmd = &cobra.Command{
	Use:   "plan",
	Short: "Generate execution plan for PostgreSQL backup and recovery",
	RunE: func(cmd *cobra.Command, args []string) error {
		runner := exec.Runner{}
		discoverer := discovery.NewDiscoverer(runner)
		evaluator := health.DefaultEvaluator{ToolVersion: version}
		purePlanner := planner.NewPlanner()

		// Read defaults from environment if flags are not set
		repoType := planRepoType
		if repoType == "" {
			repoType = os.Getenv("PGSAFE_REPO_TYPE")
		}
		s3Bucket := planS3Bucket
		if s3Bucket == "" {
			s3Bucket = os.Getenv("PGSAFE_S3_BUCKET")
		}
		s3Region := planS3Region
		if s3Region == "" {
			s3Region = os.Getenv("PGSAFE_S3_REGION")
		}
		s3Endpoint := planS3Endpoint
		if s3Endpoint == "" {
			s3Endpoint = os.Getenv("PGSAFE_S3_ENDPOINT")
		}
		s3Prefix := planS3Prefix
		if s3Prefix == "" {
			s3Prefix = os.Getenv("PGSAFE_S3_PREFIX")
		}
		s3Auth := planS3Auth
		if s3Auth == "" {
			s3Auth = os.Getenv("PGSAFE_S3_AUTH")
		}
		if s3Auth == "" {
			s3Auth = "auto"
		}
		s3KeyEnv := planS3KeyEnv
		if s3KeyEnv == "" {
			s3KeyEnv = os.Getenv("PGSAFE_S3_KEY_ENV")
		}
		s3SecretEnv := planS3SecretEnv
		if s3SecretEnv == "" {
			s3SecretEnv = os.Getenv("PGSAFE_S3_SECRET_ENV")
		}
		posixPath := planPosixPath
		if posixPath == "" {
			posixPath = os.Getenv("PGSAFE_POSIX_PATH")
		}

		desiredCfg := domain.DesiredConfig{
			Stanza: planStanza,
			Repository: domain.RepositoryConfig{
				Type:        domain.RepositoryType(repoType),
				Bucket:      s3Bucket,
				Region:      s3Region,
				Endpoint:    s3Endpoint,
				Prefix:      s3Prefix,
				S3Auth:      domain.S3AuthType(s3Auth),
				S3KeyEnv:    s3KeyEnv,
				S3SecretEnv: s3SecretEnv,
				PosixPath:   posixPath,
			},
			RetentionFull: planRetentionFull,
			RetentionDiff: planRetentionDiff,
			Schedule: domain.BackupSchedule{
				FullOnCalendar: planFullSchedule,
				DiffOnCalendar: planDiffSchedule,
			},
		}

		state, err := discoverer.DiscoverPlanningState(cmd.Context(), domain.ManagedConfFilePath, desiredCfg.Repository)
		if err != nil {
			if planJSON {
				_ = output.RenderErrorJSON(cmd.OutOrStdout(), err)
			}
			fmt.Fprintf(os.Stderr, "pgsafe error: %v\n", err)
			return ExitCodeError{Code: 3}
		}

		report := evaluator.Evaluate(state.Recovery)

		changes, err := purePlanner.Plan(state, desiredCfg)
		if err != nil {
			if planJSON {
				_ = output.RenderErrorJSON(cmd.OutOrStdout(), err)
			}
			fmt.Fprintf(os.Stderr, "planning error: %v\n", err)
			return ExitCodeError{Code: 2}
		}

		doc := domain.PlanDocument{
			SchemaVersion:           2,
			ToolVersion:             version,
			GeneratedAt:             time.Now().UTC(),
			TargetCluster:           changes.TargetCluster,
			CurrentStatus:           report.Status,
			RequiresRestart:         changes.RequiresRestart,
			RequiresReload:          changes.RequiresReload,
			Operations:              changes.Operations,
			PostgresPostcondition:   changes.PostgresPostcondition,
			RepositoryPostcondition: changes.RepositoryPostcondition,
			SchedulePostcondition:   changes.SchedulePostcondition,
		}

		if planJSON {
			if err := output.RenderPlanJSON(cmd.OutOrStdout(), doc); err != nil {
				fmt.Fprintf(os.Stderr, "error rendering JSON: %v\n", err)
				return ExitCodeError{Code: 3}
			}
		} else {
			if err := output.RenderPlan(cmd.OutOrStdout(), doc); err != nil {
				fmt.Fprintf(os.Stderr, "error rendering plan: %v\n", err)
				return ExitCodeError{Code: 3}
			}
		}

		return nil
	},
}

func init() {
	planCmd.Flags().BoolVar(&planJSON, "json", false, "Output plan in structured JSON format")
	planCmd.Flags().StringVar(&planStanza, "stanza", "", "pgBackRest stanza name (defaults to resolved cluster name)")
	planCmd.Flags().StringVar(&planRepoType, "repo-type", "", "Repository type ('s3' or 'posix')")
	planCmd.Flags().StringVar(&planS3Bucket, "s3-bucket", "", "S3 bucket name")
	planCmd.Flags().StringVar(&planS3Region, "s3-region", "", "S3 region")
	planCmd.Flags().StringVar(&planS3Endpoint, "s3-endpoint", "", "S3 endpoint URL")
	planCmd.Flags().StringVar(&planS3Prefix, "s3-prefix", "", "S3 prefix/path")
	planCmd.Flags().StringVar(&planS3Auth, "s3-auth", "auto", "S3 authentication mode ('auto' or 'shared')")
	planCmd.Flags().StringVar(&planS3KeyEnv, "s3-key-env", "", "Environment variable containing S3 access key (reference only)")
	planCmd.Flags().StringVar(&planS3SecretEnv, "s3-secret-env", "", "Environment variable containing S3 secret key (reference only)")
	planCmd.Flags().StringVar(&planPosixPath, "posix-path", "", "Local filesystem path for repository (testing/dev only)")
	planCmd.Flags().IntVar(&planRetentionFull, "retention-full", 2, "Full backup retention count")
	planCmd.Flags().IntVar(&planRetentionDiff, "retention-diff", 7, "Differential backup retention count")
	planCmd.Flags().StringVar(&planFullSchedule, "full-schedule", "Sun *-*-* 02:00:00", "Systemd OnCalendar expression for full backups")
	planCmd.Flags().StringVar(&planDiffSchedule, "diff-schedule", "Mon..Sat *-*-* 02:00:00", "Systemd OnCalendar expression for differential backups")

	rootCmd.AddCommand(planCmd)
}
