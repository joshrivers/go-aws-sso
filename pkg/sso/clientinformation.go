package sso

import (
	"github.com/aws/aws-sdk-go/aws"
	"github.com/aws/aws-sdk-go/service/ssooidc"
	"os"
	"time"
)

// TODO: Determine if this needs safe String() and GoString() methods
type ClientRegistration struct {
	AccessTokenExpiresAt  time.Time
	AccessToken           string
	ClientId              string
	ClientSecret          string
	ClientSecretExpiresAt string
	DeviceCode            string
	//VerificationUriComplete string
	StartUrl string
}

// TODO: does this belong in file_system? Somewhere else?
// It has not sso_client dependencies. It is used across SSO and Internal.
// It may be a struct receiver: clientInfoFile.delete(), clientInfoFile.read(), etc.
// TODO: Research AWSCLI access token file naming formats
func ClientInfoFileDestination() string {
	homeDir, _ := os.UserHomeDir()
	return homeDir + "/.aws/sso/cache/access-token.json"
}

// TODO: combine with ClientRegistration (file these together?)
// Should use iTimer for testability? (Barely needs it)
func (ati ClientRegistration) isExpired() bool {
	if ati.AccessTokenExpiresAt.Before(time.Now()) {
		return true
	}
	return false
}

// TODO: this looks a lot like the first line of `handleOutdatedAccessToken` are these methods on token_file?
func generateCreateTokenInput(clientInformation *ClientRegistration) ssooidc.CreateTokenInput {
	return ssooidc.CreateTokenInput{
		ClientId:     &clientInformation.ClientId,
		ClientSecret: &clientInformation.ClientSecret,
		DeviceCode:   &clientInformation.DeviceCode,
		GrantType:    aws.String(grantType),
	}
}
