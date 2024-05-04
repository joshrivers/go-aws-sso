package sso

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"

	"github.com/aws/aws-sdk-go/service/sso"
	"go.uber.org/zap"
	"gopkg.in/ini.v1"
)

// TODO: consider configfile reciever
// TODO: consider awsdir abstraction that manages both config and creds together

// TODO: this needs to be on a receiver
// TODO: credsfile reciever
// TODO: credsfile reciever needs a logger
var CredentialsFilePath = GetCredentialsFilePath()

// TODO: I don't like 'template'.
// TODO: do we want better INI handling in any way?
// TODO: figure out if this is actually two structs, one for credsprocess, one for persisted creds
type CredentialsFileTemplate struct {
	AwsAccessKeyId     string `ini:"aws_access_key_id,omitempty"`
	AwsSecretAccessKey string `ini:"aws_secret_access_key,omitempty"`
	AwsSessionToken    string `ini:"aws_session_token,omitempty"`
	CredentialProcess  string `ini:"credential_process,omitempty"`
	Output             string `ini:"output,omitempty"`
	Region             string `ini:"region,omitempty"`
}

// This saves the explicit credentials to the INI file when the feature flag is enabled
// TODO: does this ever combine with credentialsprocess?
// TODO: rename to roleoutput-to-ini-file-struct
// TODO: constructor for ini-struct
func ProcessPersistedCredentialsTemplate(credentials *sso.GetRoleCredentialsOutput, region string) CredentialsFileTemplate {
	profileTemplate := CredentialsFileTemplate{
		AwsAccessKeyId:     *credentials.RoleCredentials.AccessKeyId,
		AwsSecretAccessKey: *credentials.RoleCredentials.SecretAccessKey,
		AwsSessionToken:    *credentials.RoleCredentials.SessionToken,
		Region:             region,
	}

	return profileTemplate
}

// TODO: rename to init-ini-file-struct-for-credsproc
// TODO: constructor for ini-struct
func ProcessCredentialProcessTemplate(accountId string, roleName string, region string) CredentialsFileTemplate {
	exeName, err := os.Executable()
	check(err)
	profileTemplate := CredentialsFileTemplate{
		CredentialProcess: fmt.Sprintf("%s assume -q -a %s -n %s", exeName, accountId, roleName),
		Region:            region,
	}
	return profileTemplate
}

// Alignnment: file-system, host-environment, or ini-file
// Seems like creds-file and config-file should be their own full structs (with mixin?)
// TODO: credsfile reciever
func GetCredentialsFilePath() string {
	homeDir, err := os.UserHomeDir()
	check(err)
	return homeDir + "/.aws/credentials"
}

// TODO: credsfile reciever
// This is exposed in a way that forces external orchstration of file creation. This really should take back the power.
func WriteAWSCredentialsFile(template *CredentialsFileTemplate, profile string) {
	if !isFileOrFolderExisting(CredentialsFilePath) {
		createCredentialsFile()
	}
	writeIniFile(template, profile)
}

// TODO: credsfile reciever
// TODO: has-a aws-config-folder? (ENV variables?) (may be an over-design)
func createCredentialsFile() {
	dir := path.Dir(CredentialsFilePath)
	err := os.MkdirAll(dir, 0755)
	check(err)
	f, err := os.OpenFile(CredentialsFilePath, os.O_CREATE, 0644)
	check(err)
	defer f.Close()
}

// TODO: credsfile reciever
// TODO: credsfile load
// TODO: credsfile write
func writeIniFile(template *CredentialsFileTemplate, profile string) {
	cfg, err := ini.Load(CredentialsFilePath)
	check(err)

	recreateSection(template, profile, cfg)

	zap.S().Debugf("Saving ini file to %s", CredentialsFilePath)
	cfg.SaveTo(CredentialsFilePath)
}

// TODO: credsfile reciever
// set-profile?
func recreateSection(template *CredentialsFileTemplate, profile string, cfg *ini.File) {
	zap.S().Debugf("Deleting profile [%s] in credentials file", profile)
	cfg.DeleteSection(profile)
	sec, err := cfg.NewSection(profile)
	check(err)
	zap.S().Debugf("Reflecting profile [%s] in credentials file", profile)
	err = sec.ReflectFrom(template)
}

// isFileOrFolderExisting
// Checks either or not a target file is existing.
// Returns true if the target exists, otherwise false.
// TODO: this seems to only be "does file exist", the folder form is degenerate and only used when a call to create folder is used
// No reason for this: https://stackoverflow.com/a/22483001
func isFileOrFolderExisting(target string) bool {
	if _, err := os.Stat(target); err == nil {
		return true
	} else if os.IsNotExist(err) {
		return false
	} else {
		zap.S().Panicf("Could not determine if file or folder %s exists or not. Exiting.", target)
		return false
	}
}

// TODO: ClientInfoFile.READ()
func ReadClientInformation(file string) (ClientRegistration, error) {
	if isFileOrFolderExisting(file) {
		clientInformation := ClientRegistration{}
		content, _ := os.ReadFile(ClientInfoFileDestination())
		err := json.Unmarshal(content, &clientInformation)
		check(err)
		return clientInformation, nil
	}
	return ClientRegistration{}, errors.New("no ClientRegistration exist")
}

// TODO: check if this is a useful utility function, or if if can be decomposed
// I think this disappears once the AWS cachefile implementation slides in.
func WriteStructToFile(payload interface{}, dest string) {
	targetDir := path.Dir(dest)
	if !isFileOrFolderExisting(targetDir) {
		err := os.MkdirAll(targetDir, 0700)
		check(err)
	}
	file, err := json.MarshalIndent(payload, "", " ")
	check(err)
	_ = os.WriteFile(dest, file, 0600)
}

// TODO: use an errors-values pattern (?)
// Idea: browser-pop for errors in the background proecesses (since this gets lost)
// Figure out if I'm knee-jerk disliking the check pattern?
// Are there resources to clean up? Or is panicing out the desired behavior?
func check(err error) {
	if err != nil {
		zap.S().Fatalf("Something went wrong: %q", err)
	}
}
