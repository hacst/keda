//go:build e2e
// +build e2e

package aws_postgresql_rds_iam_test

import (
	"encoding/base64"
	"fmt"
	"os"
	"testing"

	"github.com/joho/godotenv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/kubernetes"

	. "github.com/kedacore/keda/v2/tests/helper"
	pg "github.com/kedacore/keda/v2/tests/scalers/postgresql/helper"
)

// Load environment variables from .env file
var _ = godotenv.Load("../../../.env")

const (
	testName = "aws-postgresql-rds-iam-test"
)

var (
	testNamespace             = fmt.Sprintf("%s-ns", testName)
	deploymentName            = fmt.Sprintf("%s-deployment", testName)
	scaledObjectName          = fmt.Sprintf("%s-so", testName)
	triggerAuthenticationName = fmt.Sprintf("%s-ta", testName)
	secretName                = fmt.Sprintf("%s-secret", testName)
	postgreSQLStatefulSetName = "aws-postgresql-client"
	postgresqlPodName         = fmt.Sprintf("%s-0", postgreSQLStatefulSetName)
	awsRegion                 = os.Getenv("TF_AWS_REGION")
	awsPostgreSQLHost         = os.Getenv("TF_AWS_POSTGRES_HOST")
	awsPostgreSQLDatabase     = os.Getenv("TF_AWS_POSTGRES_DB_NAME")
	awsPostgreSQLAdminUser    = os.Getenv("TF_AWS_POSTGRES_ADMIN_USERNAME")
	awsPostgreSQLAdminPass    = os.Getenv("TF_AWS_POSTGRES_ADMIN_PASSWORD")
	// Database user mapped to the IAM role assumed by KEDA. It must have been
	// granted the `rds_iam` role on the RDS instance.
	awsPostgreSQLIamUser    = os.Getenv("TF_AWS_POSTGRES_IAM_USER")
	awsPostgreSQLPort       = "5432"
	awsPostgreSQLConnString = getAwsConnectionString(awsPostgreSQLAdminUser, awsPostgreSQLAdminPass, awsPostgreSQLHost, awsPostgreSQLPort, awsPostgreSQLDatabase)
	localPostgreSQLUsername = "test-user"
	localPostgreSQLPassword = "test-password"
	localPostgreSQLDatabase = "test_db"
	minReplicaCount         = 0
	maxReplicaCount         = 2
)

type templateData struct {
	TestNamespace                 string
	DeploymentName                string
	ScaledObjectName              string
	TriggerAuthenticationName     string
	SecretName                    string
	PostgreSQLImage               string
	PostgreSQLStatefulSetName     string
	AwsPostgreSQLConnStringBase64 string
	AwsPostgreSQLHost             string
	AwsPostgreSQLPort             string
	AwsPostgreSQLDatabase         string
	AwsPostgreSQLIamUser          string
	AwsRegion                     string
	PostgreSQLUsername            string
	PostgreSQLPassword            string
	PostgreSQLDatabase            string
	MinReplicaCount               int
	MaxReplicaCount               int
}

const (
	awsSecretTemplate = `apiVersion: v1
kind: Secret
metadata:
  name: {{.SecretName}}
  namespace: {{.TestNamespace}}
type: Opaque
data:
  postgresql_conn_str: {{.AwsPostgreSQLConnStringBase64}}
`

	awsTriggerAuthTemplate = `
apiVersion: keda.sh/v1alpha1
kind: TriggerAuthentication
metadata:
  name: {{.TriggerAuthenticationName}}
  namespace: {{.TestNamespace}}
spec:
  podIdentity:
    provider: aws
`

	awsScaledObjectTemplate = `
apiVersion: keda.sh/v1alpha1
kind: ScaledObject
metadata:
  name: {{.ScaledObjectName}}
  namespace: {{.TestNamespace}}
spec:
  scaleTargetRef:
    name: {{.DeploymentName}}
  pollingInterval: 5
  cooldownPeriod:  10
  minReplicaCount: {{.MinReplicaCount}}
  maxReplicaCount: {{.MaxReplicaCount}}
  triggers:
  - type: postgresql
    metadata:
      host: {{.AwsPostgreSQLHost}}
      port: "{{.AwsPostgreSQLPort}}"
      userName: {{.AwsPostgreSQLIamUser}}
      dbName: {{.AwsPostgreSQLDatabase}}
      sslmode: require
      awsRegion: {{.AwsRegion}}
      targetQueryValue: "4"
      activationTargetQueryValue: "5"
      query: "SELECT CEIL(COUNT(*) / 5) FROM task_instance WHERE state='running' OR state='queued'"
    authenticationRef:
      name: {{.TriggerAuthenticationName}}
`
)

func TestPostgreSQLScalerAwsRdsIam(t *testing.T) {
	if awsPostgreSQLHost == "" || awsPostgreSQLDatabase == "" || awsPostgreSQLIamUser == "" ||
		awsPostgreSQLAdminUser == "" || awsPostgreSQLAdminPass == "" || awsRegion == "" {
		t.Skip("Skipping test: TF_AWS_REGION and TF_AWS_POSTGRES_{HOST,DB_NAME,IAM_USER,ADMIN_USERNAME,ADMIN_PASSWORD} must be set")
	}

	kc := GetKubernetesClient(t)
	_, postgreSQLtemplates := getPostgreSQLTemplateData()
	_, templates := getTemplateData()
	t.Cleanup(func() {
		execSQL(t, "DROP TABLE IF EXISTS task_instance;")
		KubectlDeleteMultipleWithTemplate(t, data, templates)
		DeleteKubernetesResources(t, testNamespace, data, postgreSQLtemplates)
	})

	// Create an in cluster PostgreSQL instance, it is only used as a psql client
	// to prepare the remote RDS database
	CreateKubernetesResources(t, kc, testNamespace, data, postgreSQLtemplates)

	require.True(t, WaitForStatefulsetReplicaReadyCount(t, kc, postgreSQLStatefulSetName, testNamespace, 1, 60, 3),
		"replica count should be %d after 3 minutes", 1)

	execSQL(t, "DROP TABLE IF EXISTS task_instance;")
	execSQL(t, "CREATE TABLE IF NOT EXISTS task_instance (id serial PRIMARY KEY,state VARCHAR(10));")
	execSQL(t, fmt.Sprintf(`GRANT ALL ON task_instance TO \"%s\";`, awsPostgreSQLIamUser))
	execSQL(t, fmt.Sprintf(`GRANT USAGE, SELECT ON SEQUENCE task_instance_id_seq TO \"%s\";`, awsPostgreSQLIamUser))

	// Create kubernetes resources for testing
	KubectlApplyMultipleWithTemplate(t, data, templates)
	assert.True(t, WaitForDeploymentReplicaReadyCount(t, kc, deploymentName, testNamespace, minReplicaCount, 60, 3),
		"replica count should be %d after 3 minutes", minReplicaCount)

	testActivation(t, kc, data)
	testScaleOut(t, kc, data)
	testScaleIn(t, kc)
}

// execSQL runs a statement against the remote RDS instance from the in cluster
// PostgreSQL pod, using the admin credentials.
func execSQL(t *testing.T, statement string) {
	ok, out, errOut, err := WaitForSuccessfulExecCommandOnSpecificPod(t, postgresqlPodName, testNamespace,
		fmt.Sprintf(`PGPASSWORD=%s psql -h %s -p %s -U %s -d %s -c "%s"`,
			awsPostgreSQLAdminPass, awsPostgreSQLHost, awsPostgreSQLPort, awsPostgreSQLAdminUser, awsPostgreSQLDatabase, statement), 60, 3)
	require.True(t, ok, "executing a command on PostgreSQL Pod should work; Output: %s, ErrorOutput: %s, Error: %s", out, errOut, err)
}

func testActivation(t *testing.T, kc *kubernetes.Clientset, data templateData) {
	t.Log("--- testing activation ---")
	KubectlReplaceWithTemplate(t, data, "lowLevelRecordsJobTemplate", pg.LowLevelRecordsJobTemplate)

	AssertReplicaCountNotChangeDuringTimePeriod(t, kc, deploymentName, testNamespace, minReplicaCount, 60)
}

func testScaleOut(t *testing.T, kc *kubernetes.Clientset, data templateData) {
	t.Log("--- testing scale out ---")
	KubectlReplaceWithTemplate(t, data, "insertRecordsJobTemplate", pg.InsertRecordsJobTemplate)

	assert.True(t, WaitForDeploymentReplicaReadyCount(t, kc, deploymentName, testNamespace, maxReplicaCount, 60, 3),
		"replica count should be %d after 3 minutes", maxReplicaCount)
}

func testScaleIn(t *testing.T, kc *kubernetes.Clientset) {
	t.Log("--- testing scale in ---")

	// As RDS is slower than an in cluster database (0 latency vs external service)
	// we need to remove the load and manually trigger the scaling in condition

	// Remove the load
	KubectlDeleteWithTemplate(t, data, "lowLevelRecordsJobTemplate", pg.LowLevelRecordsJobTemplate)
	KubectlDeleteWithTemplate(t, data, "insertRecordsJobTemplate", pg.InsertRecordsJobTemplate)
	// Update all the instances
	execSQL(t, "UPDATE task_instance SET state = 'processed';")

	assert.True(t, WaitForDeploymentReplicaReadyCount(t, kc, deploymentName, testNamespace, minReplicaCount, 60, 3),
		"replica count should be %d after 3 minutes", minReplicaCount)
}

var data = templateData{
	TestNamespace:                 testNamespace,
	PostgreSQLStatefulSetName:     postgreSQLStatefulSetName,
	DeploymentName:                deploymentName,
	ScaledObjectName:              scaledObjectName,
	MinReplicaCount:               minReplicaCount,
	MaxReplicaCount:               maxReplicaCount,
	TriggerAuthenticationName:     triggerAuthenticationName,
	SecretName:                    secretName,
	PostgreSQLImage:               pg.PostgresqlImage,
	AwsPostgreSQLHost:             awsPostgreSQLHost,
	AwsPostgreSQLPort:             awsPostgreSQLPort,
	AwsPostgreSQLDatabase:         awsPostgreSQLDatabase,
	AwsPostgreSQLIamUser:          awsPostgreSQLIamUser,
	AwsRegion:                     awsRegion,
	AwsPostgreSQLConnStringBase64: base64.StdEncoding.EncodeToString([]byte(awsPostgreSQLConnString)),
	PostgreSQLUsername:            localPostgreSQLUsername,
	PostgreSQLPassword:            localPostgreSQLPassword,
	PostgreSQLDatabase:            localPostgreSQLDatabase,
}

func getPostgreSQLTemplateData() (templateData, []Template) {
	return data, []Template{
		{Name: "postgreSQLStatefulSetTemplate", Config: pg.PostgreSQLStatefulSetTemplate},
	}
}

func getTemplateData() (templateData, []Template) {
	return data, []Template{
		{Name: "awsSecretTemplate", Config: awsSecretTemplate},
		{Name: "deploymentTemplate", Config: pg.DeploymentTemplate},
		{Name: "awsTriggerAuthTemplate", Config: awsTriggerAuthTemplate},
		{Name: "awsScaledObjectTemplate", Config: awsScaledObjectTemplate},
	}
}

func getAwsConnectionString(username, password, host, port, database string) string {
	return fmt.Sprintf("postgresql://%s:%s@%s:%s/%s?sslmode=require", username, password, host, port, database)
}
