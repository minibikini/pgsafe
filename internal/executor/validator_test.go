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

func TestValidator_MissingPostcondition_Rejected(t *testing.T) {
	doc := domain.PlanDocument{
		SchemaVersion: 1,
		TargetCluster: validTarget(),
		Operations:    nil,
	}

	err := executor.ValidatePlanDocument(doc)
	if err == nil {
		t.Fatalf("expected error when postcondition is missing")
	}
	appErr, ok := err.(*executor.ApplyError)
	if !ok || appErr.Code != "plan_invalid" {
		t.Errorf("expected plan_invalid, got %v", err)
	}
}

func TestValidator_Postcondition_InvalidWalLevel_Rejected(t *testing.T) {
	postcond := validPostcondition("main")
	postcond.Settings[0].Value = "minimal"

	doc := domain.PlanDocument{
		SchemaVersion:         1,
		TargetCluster:         validTarget(),
		PostgresPostcondition: postcond,
	}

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
	postcond := validPostcondition("main")
	postcond.Settings[1].Value = "off"

	doc := domain.PlanDocument{
		SchemaVersion:         1,
		TargetCluster:         validTarget(),
		PostgresPostcondition: postcond,
	}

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
	// Cluster name is main, but stanza is production
	postcond := validPostcondition("production")

	doc := domain.PlanDocument{
		SchemaVersion:         1,
		TargetCluster:         validTarget(), // ClusterName = main
		PostgresPostcondition: postcond,      // Stanza = production
	}

	err := executor.ValidatePlanDocument(doc)
	if err != nil {
		t.Fatalf("expected valid document when stanza is production and cluster is main, got %v", err)
	}

	// Verify expected archive command contains production, NOT main
	expectedCmd := planner.GenerateArchiveCommand("production")
	if !strings.Contains(expectedCmd, "--stanza=production") {
		t.Errorf("expected archive command to use production stanza, got: %s", expectedCmd)
	}
}

func TestValidator_InjectedContent_Rejected(t *testing.T) {
	confPath := "/etc/postgresql/16/main/conf.d/99-pgsafe.conf"
	postcond := validPostcondition("main")

	injectedContent := `# Managed by pgsafe. Do not edit.
wal_level = 'replica'
archive_mode = 'on'
archive_command = 'pgbackrest --stanza=main archive-push %p'
listen_addresses = '*'
ssl = off
`
	doc := domain.PlanDocument{
		SchemaVersion:         1,
		TargetCluster:         validTarget(),
		PostgresPostcondition: postcond,
		Operations: []domain.Operation{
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
	postcond := validPostcondition("main")

	doc := domain.PlanDocument{
		SchemaVersion:         1,
		TargetCluster:         validTarget(),
		PostgresPostcondition: postcond,
		Operations: []domain.Operation{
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
	postcond := validPostcondition("main")
	target := validTarget()

	// Test 1: Only 1 binding instead of 2
	doc1 := domain.PlanDocument{
		SchemaVersion:         1,
		TargetCluster:         target,
		PostgresPostcondition: postcond,
		Operations: []domain.Operation{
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
						{TargetKey: "repo1-s3-key", SourceEnv: "AWS_ACCESS_KEY_ID", SourceFingerprint: "hash1"},
					},
				},
			},
		},
	}
	err := executor.ValidatePlanDocument(doc1)
	if err == nil {
		t.Fatalf("expected error on 1 binding")
	}

	// Test 2: Unauthorized target key
	doc2 := domain.PlanDocument{
		SchemaVersion:         1,
		TargetCluster:         target,
		PostgresPostcondition: postcond,
		Operations: []domain.Operation{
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
						{TargetKey: "repo1-s3-key", SourceEnv: "AWS_ACCESS_KEY_ID", SourceFingerprint: "hash1"},
						{TargetKey: "evil-key", SourceEnv: "EVIL", SourceFingerprint: "hash2"},
					},
				},
			},
		},
	}
	err = executor.ValidatePlanDocument(doc2)
	if err == nil {
		t.Fatalf("expected error on unauthorized target key")
	}

	// Test 3: Duplicate target key
	doc3 := domain.PlanDocument{
		SchemaVersion:         1,
		TargetCluster:         target,
		PostgresPostcondition: postcond,
		Operations: []domain.Operation{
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
						{TargetKey: "repo1-s3-key", SourceEnv: "AWS_ACCESS_KEY_ID", SourceFingerprint: "hash1"},
						{TargetKey: "repo1-s3-key", SourceEnv: "AWS_SECRET_ACCESS_KEY", SourceFingerprint: "hash2"},
					},
				},
			},
		},
	}
	err = executor.ValidatePlanDocument(doc3)
	if err == nil {
		t.Fatalf("expected error on duplicate target key")
	}

	// Test 4: Empty fingerprint
	doc4 := domain.PlanDocument{
		SchemaVersion:         1,
		TargetCluster:         target,
		PostgresPostcondition: postcond,
		Operations: []domain.Operation{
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
						{TargetKey: "repo1-s3-key", SourceEnv: "AWS_ACCESS_KEY_ID", SourceFingerprint: "hash1"},
						{TargetKey: "repo1-s3-key-secret", SourceEnv: "AWS_SECRET_ACCESS_KEY", SourceFingerprint: ""},
					},
				},
			},
		},
	}
	err = executor.ValidatePlanDocument(doc4)
	if err == nil {
		t.Fatalf("expected error on empty fingerprint")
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

	target := validTarget()
	postcond := validPostcondition("main")
	op := domain.Operation{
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
	}

	// In root environment, executeOperation should trigger runuser -u postgres
	_, _ = execEngine.Execute(context.Background(), domain.PlanDocument{
		SchemaVersion:         1,
		TargetCluster:         target,
		PostgresPostcondition: postcond,
		Operations:            []domain.Operation{op},
	}, executor.ExecuteOptions{})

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
