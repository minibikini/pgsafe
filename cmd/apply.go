package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/minibikini/pgsafe/internal/discovery"
	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/exec"
	"github.com/minibikini/pgsafe/internal/executor"
	"github.com/minibikini/pgsafe/internal/health"
	"github.com/minibikini/pgsafe/internal/output"
	"github.com/minibikini/pgsafe/internal/planner"
	"github.com/spf13/cobra"
)

var (
	applyJSON          bool
	applyDryRun        bool
	applyPlanFile      string
	applyStanza        string
	applyRepoType      string
	applyS3Bucket      string
	applyS3Region      string
	applyS3Endpoint    string
	applyS3Prefix      string
	applyS3Auth        string
	applyS3KeyEnv      string
	applyS3SecretEnv   string
	applyPosixPath     string
	applyRetentionFull int
	applyRetentionDiff int
	applyFullSchedule  string
	applyDiffSchedule  string
)

var applyCmd = &cobra.Command{
	Use:   "apply",
	Short: "Execute backup configuration plan",
	RunE: func(cmd *cobra.Command, args []string) error {
		runner := exec.Runner{}
		execEngine := executor.NewExecutor(runner)

		var doc domain.PlanDocument

		if applyPlanFile != "" {
			data, err := os.ReadFile(applyPlanFile)
			if err != nil {
				appErr := &executor.ApplyError{
					Code:    "plan_file_read_failed",
					Message: fmt.Sprintf("failed to read plan file %s: %v", applyPlanFile, err),
				}
				if applyJSON {
					_ = output.RenderErrorJSON(cmd.OutOrStdout(), appErr)
				} else {
					fmt.Fprintf(os.Stderr, "apply error: %v\n", appErr)
				}
				return ExitCodeError{Code: 2}
			}

			if err := json.Unmarshal(data, &doc); err != nil {
				appErr := &executor.ApplyError{
					Code:    "plan_file_parse_failed",
					Message: fmt.Sprintf("failed to parse plan JSON: %v", err),
				}
				if applyJSON {
					_ = output.RenderErrorJSON(cmd.OutOrStdout(), appErr)
				} else {
					fmt.Fprintf(os.Stderr, "apply error: %v\n", appErr)
				}
				return ExitCodeError{Code: 2}
			}
		} else {
			// In-memory plan generation
			discoverer := discovery.NewDiscoverer(runner)
			evaluator := health.DefaultEvaluator{ToolVersion: version}
			purePlanner := planner.NewPlanner()

			repoType := applyRepoType
			if repoType == "" {
				repoType = os.Getenv("PGSAFE_REPO_TYPE")
			}
			s3Bucket := applyS3Bucket
			if s3Bucket == "" {
				s3Bucket = os.Getenv("PGSAFE_S3_BUCKET")
			}
			s3Region := applyS3Region
			if s3Region == "" {
				s3Region = os.Getenv("PGSAFE_S3_REGION")
			}
			s3Endpoint := applyS3Endpoint
			if s3Endpoint == "" {
				s3Endpoint = os.Getenv("PGSAFE_S3_ENDPOINT")
			}
			s3Prefix := applyS3Prefix
			if s3Prefix == "" {
				s3Prefix = os.Getenv("PGSAFE_S3_PREFIX")
			}
			s3Auth := applyS3Auth
			if s3Auth == "" {
				s3Auth = os.Getenv("PGSAFE_S3_AUTH")
			}
			if s3Auth == "" {
				s3Auth = "auto"
			}
			s3KeyEnv := applyS3KeyEnv
			if s3KeyEnv == "" {
				s3KeyEnv = os.Getenv("PGSAFE_S3_KEY_ENV")
			}
			s3SecretEnv := applyS3SecretEnv
			if s3SecretEnv == "" {
				s3SecretEnv = os.Getenv("PGSAFE_S3_SECRET_ENV")
			}
			posixPath := applyPosixPath
			if posixPath == "" {
				posixPath = os.Getenv("PGSAFE_POSIX_PATH")
			}

			desiredCfg := domain.DesiredConfig{
				Stanza: applyStanza,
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
				RetentionFull: applyRetentionFull,
				RetentionDiff: applyRetentionDiff,
				Schedule: domain.BackupSchedule{
					FullOnCalendar: applyFullSchedule,
					DiffOnCalendar: applyDiffSchedule,
				},
			}

			state, err := discoverer.DiscoverPlanningState(cmd.Context(), domain.ManagedConfFilePath, desiredCfg.Repository)
			if err != nil {
				if applyJSON {
					_ = output.RenderErrorJSON(cmd.OutOrStdout(), err)
				}
				fmt.Fprintf(os.Stderr, "pgsafe error: %v\n", err)
				return ExitCodeError{Code: 3}
			}

			report := evaluator.Evaluate(state.Recovery)

			changes, err := purePlanner.Plan(state, desiredCfg)
			if err != nil {
				if applyJSON {
					_ = output.RenderErrorJSON(cmd.OutOrStdout(), err)
				}
				fmt.Fprintf(os.Stderr, "planning error: %v\n", err)
				return ExitCodeError{Code: 2}
			}

			doc = domain.PlanDocument{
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
		}

		report, execErr := execEngine.Execute(cmd.Context(), doc, executor.ExecuteOptions{
			DryRun: applyDryRun,
		})

		if applyJSON {
			_ = output.RenderApplyJSON(cmd.OutOrStdout(), report)
		} else {
			_ = output.RenderApply(cmd.OutOrStdout(), report)
		}

		if execErr != nil {
			if report.Status == executor.ApplyStatusBlocked {
				return ExitCodeError{Code: 2}
			}
			return ExitCodeError{Code: 1}
		}

		return nil
	},
}

func init() {
	applyCmd.Flags().BoolVar(&applyJSON, "json", false, "Output apply report in structured JSON format")
	applyCmd.Flags().BoolVar(&applyDryRun, "dry-run", false, "Validate preconditions without mutating system")
	applyCmd.Flags().StringVar(&applyPlanFile, "plan", "", "Path to saved plan JSON file")
	applyCmd.Flags().StringVar(&applyStanza, "stanza", "", "pgBackRest stanza name")
	applyCmd.Flags().StringVar(&applyRepoType, "repo-type", "", "Repository type ('s3' or 'posix')")
	applyCmd.Flags().StringVar(&applyS3Bucket, "s3-bucket", "", "S3 bucket name")
	applyCmd.Flags().StringVar(&applyS3Region, "s3-region", "", "S3 region")
	applyCmd.Flags().StringVar(&applyS3Endpoint, "s3-endpoint", "", "S3 endpoint URL")
	applyCmd.Flags().StringVar(&applyS3Prefix, "s3-prefix", "", "S3 prefix/path")
	applyCmd.Flags().StringVar(&applyS3Auth, "s3-auth", "auto", "S3 authentication mode ('auto' or 'shared')")
	applyCmd.Flags().StringVar(&applyS3KeyEnv, "s3-key-env", "", "Environment variable containing S3 access key")
	applyCmd.Flags().StringVar(&applyS3SecretEnv, "s3-secret-env", "", "Environment variable containing S3 secret key")
	applyCmd.Flags().StringVar(&applyPosixPath, "posix-path", "", "Local filesystem path for repository")
	applyCmd.Flags().IntVar(&applyRetentionFull, "retention-full", 2, "Full backup retention count")
	applyCmd.Flags().IntVar(&applyRetentionDiff, "retention-diff", 7, "Differential backup retention count")
	applyCmd.Flags().StringVar(&applyFullSchedule, "full-schedule", "Sun *-*-* 02:00:00", "Systemd OnCalendar expression for full backups")
	applyCmd.Flags().StringVar(&applyDiffSchedule, "diff-schedule", "Mon..Sat *-*-* 02:00:00", "Systemd OnCalendar expression for differential backups")

	rootCmd.AddCommand(applyCmd)
}
