package internal

import (
	"encoding/json"
	"os"
	"time"

	"github.com/aws/aws-sdk-go/service/sso"
	. "github.com/theurichde/go-aws-sso/pkg/sso"
	"github.com/urfave/cli/v2"
	"go.uber.org/zap"
)

// AssumeDirectly
// Directly assumes into a certain account and role, bypassing the prompt and interactive selection.
// TODO: figure out how to collapse this and main.start() into a shared call
// This one is for the credsprocess mode
func AssumeDirectly(sc *SSOClient, context *cli.Context) {
	startUrl := context.String("start-url")
	accountId := context.String("account-id")
	roleName := context.String("role-name")
	clientInformation := sc.ProcessClientInformation(startUrl)
	rci := &sso.GetRoleCredentialsInput{AccountId: &accountId, RoleName: &roleName, AccessToken: &clientInformation.AccessToken}
	roleCredentials, err := sc.SsoClient.GetRoleCredentials(rci)
	check(err)

	if context.Bool("persist") {
		template := ProcessPersistedCredentialsTemplate(roleCredentials, context.String("region"))
		WriteAWSCredentialsFile(&template, context.String("profile"))

		zap.S().Infof("Successful retrieved credentials for account: %s", accountId)
		zap.S().Infof("Assumed role: %s", roleName)
		zap.S().Infof("Credentials expire at: %s\n", time.Unix(*roleCredentials.RoleCredentials.Expiration/1000, 0))
	} else {
		template := ProcessCredentialProcessTemplate(accountId, roleName, context.String("region"))
		WriteAWSCredentialsFile(&template, context.String("profile"))

		creds := CredentialProcessOutput{
			Version:         1,
			AccessKeyId:     *roleCredentials.RoleCredentials.AccessKeyId,
			Expiration:      time.Now().Add(1 * time.Hour).Format(time.RFC3339),
			SecretAccessKey: *roleCredentials.RoleCredentials.SecretAccessKey,
			SessionToken:    *roleCredentials.RoleCredentials.SessionToken,
		}
		bytes, _ := json.Marshal(creds)
		_, err = os.Stdout.Write(bytes)
		check(err)
	}
}

// TODO: check SDK for this struct definition
type CredentialProcessOutput struct {
	Version         int    `json:"Version"`
	AccessKeyId     string `json:"AccessKeyId"`
	Expiration      string `json:"Expiration"`
	SecretAccessKey string `json:"SecretAccessKey"`
	SessionToken    string `json:"SessionToken"`
}
