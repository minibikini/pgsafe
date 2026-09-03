package executor_test

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/exec"
	"github.com/minibikini/pgsafe/internal/executor"
	"github.com/minibikini/pgsafe/internal/planner"
)

func validTarget() domain.ClusterIdentifier {
	return domain.ClusterIdentifier{
		MajorVersion:     16,
		ClusterName:      "main",
		ServiceUnit:      "postgresql@16-main.service",
		SystemIdentifier: "1234567890",
		DataDirectory:    "/var/lib/postgresql/16/main",
		SocketDirectory:  "/var/run/postgresql",
		Port:             5432,
		ClusterUser:      "postgres",
	}
}

func validPostcondition(stanza string) *domain.PostgresPostcondition {
	return &domain.PostgresPostcondition{
		ConfigPath: "/etc/postgresql/16/main/conf.d/99-pgsafe.conf",
		Stanza:     stanza,
		Settings: []domain.ExpectedSetting{
			{Name: "wal_level", Value: "replica"},
			{Name: "archive_mode", Value: "on"},
			{Name: "archive_command", Value: planner.GenerateArchiveCommand(stanza)},
		},
	}
}

func validRepoPostcondition(stanza string) *domain.RepositoryPostcondition {
	return &domain.RepositoryPostcondition{
		Stanza:        stanza,
		Type:          domain.RepoTypePosix,
		PosixPath:     "/var/lib/pgbackrest",
		RetentionFull: 2,
		RetentionDiff: 7,
	}
}

func validSchedulePostcondition(stanza string) *domain.SchedulePostcondition {
	return &domain.SchedulePostcondition{
		Stanza:         stanza,
		FullOnCalendar: "Sun *-*-* 02:00:00",
		DiffOnCalendar: "Mon..Sat *-*-* 02:00:00",
	}
}

func validDoc(stanza string) domain.PlanDocument {
	return domain.PlanDocument{
		SchemaVersion:           2,
		TargetCluster:           validTarget(),
		PostgresPostcondition:   validPostcondition(stanza),
		RepositoryPostcondition: validRepoPostcondition(stanza),
		SchedulePostcondition:   validSchedulePostcondition(stanza),
	}
}

func TestValidator_SchemaVersion1_Rejected(t *testing.T) {
	doc := validDoc("main")
	doc.SchemaVersion = 1

	err := executor.ValidatePlanDocument(doc)
	if err == nil {
		t.Fatalf("expected error for schema_version 1")
	}
	appErr, ok := err.(*executor.ApplyError)
	if !ok || appErr.Code != "plan_schema_invalid" {
		t.Errorf("expected plan_schema_invalid, got: %v", err)
	}
}

func TestValidator_MissingPostconditions_Rejected(t *testing.T) {
	// Missing PostgresPostcondition
	doc1 := validDoc("main")
	doc1.PostgresPostcondition = nil
	err := executor.ValidatePlanDocument(doc1)
	if err == nil || err.(*executor.ApplyError).Code != "plan_invalid" {
		t.Errorf("expected plan_invalid for missing postgres_postcondition, got: %v", err)
	}

	// Missing RepositoryPostcondition
	doc2 := validDoc("main")
	doc2.RepositoryPostcondition = nil
	err = executor.ValidatePlanDocument(doc2)
	if err == nil || err.(*executor.ApplyError).Code != "plan_invalid" {
		t.Errorf("expected plan_invalid for missing repository_postcondition, got: %v", err)
	}

	// Missing SchedulePostcondition
	doc3 := validDoc("main")
	doc3.SchedulePostcondition = nil
	err = executor.ValidatePlanDocument(doc3)
	if err == nil || err.(*executor.ApplyError).Code != "plan_invalid" {
		t.Errorf("expected plan_invalid for missing schedule_postcondition, got: %v", err)
	}
}

func TestValidator_Postcondition_InvalidWalLevel_Rejected(t *testing.T) {
	doc := validDoc("main")
	doc.PostgresPostcondition.Settings[0].Value = "minimal"

	err := executor.ValidatePlanDocument(doc)
	if err == nil {
		t.Fatalf("expected error for wal_level=minimal")
	}
	appErr, ok := err.(*executor.ApplyError)
	if !ok || appErr.Code != "plan_security_violation" {
		t.Errorf("expected plan_security_violation, got %v", err)
	}
}

func TestValidator_Postcondition_InvalidArchiveMode_Rejected(t *testing.T) {
	doc := validDoc("main")
	doc.PostgresPostcondition.Settings[1].Value = "off"

	err := executor.ValidatePlanDocument(doc)
	if err == nil {
		t.Fatalf("expected error for archive_mode=off")
	}
	appErr, ok := err.(*executor.ApplyError)
	if !ok || appErr.Code != "plan_security_violation" {
		t.Errorf("expected plan_security_violation, got %v", err)
	}
}

func TestValidator_StanzaDecoupledFromClusterName(t *testing.T) {
	doc := validDoc("production")

	err := executor.ValidatePlanDocument(doc)
	if err != nil {
		t.Fatalf("expected valid document when stanza is production and cluster is main, got %v", err)
	}

	expectedCmd := planner.GenerateArchiveCommand("production")
	if !strings.Contains(expectedCmd, "--stanza=production") {
		t.Errorf("expected archive command to use production stanza, got: %s", expectedCmd)
	}
}

func TestValidator_InjectedContent_Rejected(t *testing.T) {
	confPath := "/etc/postgresql/16/main/conf.d/99-pgsafe.conf"
	doc := validDoc("main")

	injectedContent := `# Managed by pgsafe. Do not edit.
wal_level = 'replica'
archive_mode = 'on'
archive_command = 'pgbackrest --stanza=main archive-push %p'
listen_addresses = '*'
ssl = off
`
	doc.Operations = []domain.Operation{
		{
			ID:       "write_pg_conf",
			Kind:     domain.OpPostgresConfigWrite,
			Category: domain.CategoryPostgres,
			Action:   domain.ActionModify,
			PostgresConfig: &domain.PostgresConfigOperation{
				Path:        confPath,
				Content:     injectedContent, // Injected extra directives!
				Owner:       "root",
				Group:       "postgres",
				Permissions: "0640",
				Settings: []domain.PostgresSettingOperation{
					{Name: "wal_level", After: "replica"},
					{Name: "archive_mode", After: "on"},
					{Name: "archive_command", After: planner.GenerateArchiveCommand("main")},
				},
			},
		},
	}

	err := executor.ValidatePlanDocument(doc)
	if err == nil {
		t.Fatalf("expected error when extra directives are injected into content")
	}
	appErr, ok := err.(*executor.ApplyError)
	if !ok || appErr.Code != "plan_security_violation" {
		t.Errorf("expected plan_security_violation, got %v", err)
	}
}

func TestValidator_SettingsMismatchPostcondition_Rejected(t *testing.T) {
	confPath := "/etc/postgresql/16/main/conf.d/99-pgsafe.conf"
	doc := validDoc("main")
	doc.Operations = []domain.Operation{
		{
			ID:       "write_pg_conf",
			Kind:     domain.OpPostgresConfigWrite,
			Category: domain.CategoryPostgres,
			Action:   domain.ActionModify,
			PostgresConfig: &domain.PostgresConfigOperation{
				Path:        confPath,
				Content:     planner.GeneratePostgresConf("main"),
				Owner:       "root",
				Group:       "postgres",
				Permissions: "0640",
				Settings: []domain.PostgresSettingOperation{
					{Name: "wal_level", After: "logical"}, // Mismatch against postcondition replica!
					{Name: "archive_mode", After: "on"},
					{Name: "archive_command", After: planner.GenerateArchiveCommand("main")},
				},
			},
		},
	}

	err := executor.ValidatePlanDocument(doc)
	if err == nil {
		t.Fatalf("expected error when settings do not match postcondition")
	}
	appErr, ok := err.(*executor.ApplyError)
	if !ok || appErr.Code != "plan_security_violation" {
		t.Errorf("expected plan_security_violation, got %v", err)
	}
}

func TestValidator_SecretMaterialize_BindingsEnforced(t *testing.T) {
	validFP := strings.Repeat("a", 64)

	// Test 1: Only 1 binding instead of 2
	doc1 := validDoc("main")
	doc1.Operations = []domain.Operation{
		{
			ID:       "mat_sec",
			Kind:     domain.OpSecretMaterialize,
			Category: domain.CategorySecrets,
			Action:   domain.ActionAdd,
			SecretMaterialize: &domain.SecretMaterializeOperation{
				Path:        domain.ManagedSecretsFilePath,
				Owner:       "root",
				Group:       "postgres",
				Permissions: "0640",
				Bindings: []domain.SecretBinding{
					{TargetKey: "repo1-s3-key", SourceEnv: "AWS_ACCESS_KEY_ID", SourceFingerprint: validFP},
				},
			},
		},
	}
	err := executor.ValidatePlanDocument(doc1)
	if err == nil {
		t.Fatalf("expected error on 1 binding")
	}

	// Test 2: Unauthorized target key
	doc2 := validDoc("main")
	doc2.Operations = []domain.Operation{
		{
			ID:       "mat_sec",
			Kind:     domain.OpSecretMaterialize,
			Category: domain.CategorySecrets,
			Action:   domain.ActionAdd,
			SecretMaterialize: &domain.SecretMaterializeOperation{
				Path:        domain.ManagedSecretsFilePath,
				Owner:       "root",
				Group:       "postgres",
				Permissions: "0640",
				Bindings: []domain.SecretBinding{
					{TargetKey: "repo1-s3-key", SourceEnv: "AWS_ACCESS_KEY_ID", SourceFingerprint: validFP},
					{TargetKey: "evil-key", SourceEnv: "AWS_SECRET_ACCESS_KEY", SourceFingerprint: validFP},
				},
			},
		},
	}
	err = executor.ValidatePlanDocument(doc2)
	if err == nil {
		t.Fatalf("expected error on unauthorized target key")
	}

	// Test 3: Duplicate target key
	doc3 := validDoc("main")
	doc3.Operations = []domain.Operation{
		{
			ID:       "mat_sec",
			Kind:     domain.OpSecretMaterialize,
			Category: domain.CategorySecrets,
			Action:   domain.ActionAdd,
			SecretMaterialize: &domain.SecretMaterializeOperation{
				Path:        domain.ManagedSecretsFilePath,
				Owner:       "root",
				Group:       "postgres",
				Permissions: "0640",
				Bindings: []domain.SecretBinding{
					{TargetKey: "repo1-s3-key", SourceEnv: "AWS_ACCESS_KEY_ID", SourceFingerprint: validFP},
					{TargetKey: "repo1-s3-key", SourceEnv: "AWS_SECRET_ACCESS_KEY", SourceFingerprint: validFP},
				},
			},
		},
	}
	err = executor.ValidatePlanDocument(doc3)
	if err == nil {
		t.Fatalf("expected error on duplicate target key")
	}

	// Test 4: Empty fingerprint
	doc4 := validDoc("main")
	doc4.Operations = []domain.Operation{
		{
			ID:       "mat_sec",
			Kind:     domain.OpSecretMaterialize,
			Category: domain.CategorySecrets,
			Action:   domain.ActionAdd,
			SecretMaterialize: &domain.SecretMaterializeOperation{
				Path:        domain.ManagedSecretsFilePath,
				Owner:       "root",
				Group:       "postgres",
				Permissions: "0640",
				Bindings: []domain.SecretBinding{
					{TargetKey: "repo1-s3-key", SourceEnv: "AWS_ACCESS_KEY_ID", SourceFingerprint: validFP},
					{TargetKey: "repo1-s3-key-secret", SourceEnv: "AWS_SECRET_ACCESS_KEY", SourceFingerprint: ""},
				},
			},
		},
	}
	err = executor.ValidatePlanDocument(doc4)
	if err == nil {
		t.Fatalf("expected error on empty fingerprint")
	}

	// Test 5: Forged SourceEnv (e.g. GITHUB_TOKEN)
	doc5 := validDoc("main")
	doc5.Operations = []domain.Operation{
		{
			ID:       "mat_sec",
			Kind:     domain.OpSecretMaterialize,
			Category: domain.CategorySecrets,
			Action:   domain.ActionAdd,
			SecretMaterialize: &domain.SecretMaterializeOperation{
				Path:        domain.ManagedSecretsFilePath,
				Owner:       "root",
				Group:       "postgres",
				Permissions: "0640",
				Bindings: []domain.SecretBinding{
					{TargetKey: "repo1-s3-key", SourceEnv: "GITHUB_TOKEN", SourceFingerprint: validFP},
					{TargetKey: "repo1-s3-key-secret", SourceEnv: "AWS_SECRET_ACCESS_KEY", SourceFingerprint: validFP},
				},
			},
		},
	}
	err = executor.ValidatePlanDocument(doc5)
	if err == nil {
		t.Fatalf("expected error on forged SourceEnv GITHUB_TOKEN")
	}
	if err.(*executor.ApplyError).Code != "plan_security_violation" {
		t.Errorf("expected plan_security_violation, got: %v", err)
	}

	// Test 6: Invalid non-64-hex SHA-256 fingerprint
	doc6 := validDoc("main")
	doc6.Operations = []domain.Operation{
		{
			ID:       "mat_sec",
			Kind:     domain.OpSecretMaterialize,
			Category: domain.CategorySecrets,
			Action:   domain.ActionAdd,
			SecretMaterialize: &domain.SecretMaterializeOperation{
				Path:        domain.ManagedSecretsFilePath,
				Owner:       "root",
				Group:       "postgres",
				Permissions: "0640",
				Bindings: []domain.SecretBinding{
					{TargetKey: "repo1-s3-key", SourceEnv: "AWS_ACCESS_KEY_ID", SourceFingerprint: "not-a-hex-sha256"},
					{TargetKey: "repo1-s3-key-secret", SourceEnv: "AWS_SECRET_ACCESS_KEY", SourceFingerprint: validFP},
				},
			},
		},
	}
	err = executor.ValidatePlanDocument(doc6)
	if err == nil {
		t.Fatalf("expected error on invalid fingerprint")
	}
	if err.(*executor.ApplyError).Code != "plan_security_violation" {
		t.Errorf("expected plan_security_violation, got: %v", err)
	}
}

type fakeRunnerRecording struct {
	commands [][]string
}

func (r *fakeRunnerRecording) LookPath(file string) (string, error) {
	return "/bin/" + file, nil
}

func (r *fakeRunnerRecording) Run(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
	full := append([]string{name}, args...)
	r.commands = append(r.commands, full)
	return exec.CommandResult{ExitCode: 0, Stdout: []byte("[]")}, nil
}

func TestExecutor_RootExecutesRunuser(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("skipping root test outside root environment")
	}

	runner := &fakeRunnerRecording{}
	execEngine := &executor.Executor{
		Runner: runner,
	}

	doc := validDoc("main")
	doc.Operations = []domain.Operation{
		{
			ID:       "write_pg_conf",
			Kind:     domain.OpPostgresConfigWrite,
			Category: domain.CategoryPostgres,
			Action:   domain.ActionAdd,
			PostgresConfig: &domain.PostgresConfigOperation{
				Path:         "/etc/postgresql/16/main/conf.d/99-pgsafe.conf",
				Content:      planner.GeneratePostgresConf("main"),
				Owner:        "root",
				Group:        "postgres",
				Permissions:  "0640",
				MustNotExist: true,
				Settings: []domain.PostgresSettingOperation{
					{Name: "wal_level", After: "replica"},
					{Name: "archive_mode", After: "on"},
					{Name: "archive_command", After: planner.GenerateArchiveCommand("main")},
				},
			},
		},
	}

	_, _ = execEngine.Execute(context.Background(), doc, executor.ExecuteOptions{})

	var foundRunuser bool
	for _, cmd := range runner.commands {
		if len(cmd) >= 4 && cmd[0] == "runuser" && cmd[1] == "-u" && cmd[2] == "postgres" {
			foundRunuser = true
			break
		}
	}
	if !foundRunuser {
		t.Errorf("expected root execution to invoke runuser -u postgres")
	}
}
