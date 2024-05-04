package sso

import (
	"errors"
	"github.com/aws/aws-sdk-go/service/sso/ssoiface"
	"os"
	"strconv"
	"time"

	"github.com/aws/aws-sdk-go/aws"
	"github.com/aws/aws-sdk-go/aws/awserr"
	"github.com/aws/aws-sdk-go/aws/credentials"
	"github.com/aws/aws-sdk-go/aws/session"
	"github.com/aws/aws-sdk-go/service/sso"
	"github.com/aws/aws-sdk-go/service/ssooidc"
	"github.com/aws/aws-sdk-go/service/ssooidc/ssooidciface"
	"go.uber.org/zap"
)

// TODO: provide specific location for constants
const grantType = "urn:ietf:params:oauth:grant-type:device_code"
const clientType = "public"
const clientName = "go-aws-sso"

// TODO: Segregate User output from AWS code
const lockedAuthFlowMsg = "There is already an authorization flow running. If you think that is wrong, try using --force"

// TODO: Test against live AWS versions list
var AwsRegions = []string{
	"us-east-2",
	"us-east-1",
	"us-west-1",
	"us-west-2",
	"af-south-1",
	"ap-east-1",
	"ap-south-1",
	"ap-northeast-3",
	"ap-northeast-2",
	"ap-southeast-1",
	"ap-southeast-2",
	"ap-northeast-1",
	"ca-central-1",
	"eu-central-1",
	"eu-west-1",
	"eu-west-2",
	"eu-south-1",
	"eu-west-3",
	"eu-north-1",
	"me-south-1",
	"sa-east-1",
	"us-gov-east-1",
	"us-gov-west-1",
}

type ClientInformation struct {
	AccessTokenExpiresAt    time.Time
	AccessToken             string
	ClientId                string
	ClientSecret            string
	ClientSecretExpiresAt   string
	DeviceCode              string
	VerificationUriComplete string
	StartUrl                string
}

// TODO: sso_client factory
// Fields:
//
//	  SSOCLIENT
//	  OIDCCLIENT
//	  TIMER
//	  LOGGER
//		 STARTURL (?)
//	  ?ClientInfo/TokenFile?
// TODO: simplifiy/localize interfaces (ssooidciface.SSOOIDCAPI and ssoiface.SSOAPI)

type SSOClient struct {
	SsoClient  ssoiface.SSOAPI
	OidcClient ssooidciface.SSOOIDCAPI
}

func NewSSOClient(region string) *SSOClient {
	sess := session.Must(session.NewSession(&aws.Config{
		Region:      aws.String(region),
		Credentials: credentials.AnonymousCredentials},
	))

	oidcClient := ssooidc.New(sess, aws.NewConfig().WithRegion(region))
	ssoClient := sso.New(sess, aws.NewConfig().WithRegion(region))
	return &SSOClient{
		SsoClient:  ssoClient,
		OidcClient: oidcClient,
	}
}

//func InitClients(region string) (ssooidciface.SSOOIDCAPI, ssoiface.SSOAPI) {
//	sess := session.Must(session.NewSession(&aws.Config{
//		Region:      aws.String(region),
//		Credentials: credentials.AnonymousCredentials},
//	))
//
//	oidcClient := ssooidc.New(sess, aws.NewConfig().WithRegion(region))
//	ssoClient := sso.New(sess, aws.NewConfig().WithRegion(region))
//
//	return oidcClient, ssoClient
//}

// TODO: does this belong in file_system? Somewhere else?
// It has not sso_client dependencies. It is used across SSO and Internal.
// It may be a struct receiver: clientInfoFile.delete(), clientInfoFile.read(), etc.
// TODO: Research AWSCLI access token file naming formats
func ClientInfoFileDestination() string {
	homeDir, _ := os.UserHomeDir()
	return homeDir + "/.aws/sso/cache/access-token.json"
}

// TODO: combine with ClientInformation (file these together?)
// Should use iTimer for testability? (Barely needs it)
func (ati ClientInformation) isExpired() bool {
	if ati.AccessTokenExpiresAt.Before(time.Now()) {
		return true
	}
	return false
}

// ProcessClientInformation tries to read available ClientInformation.
// If no ClientInformation is available, it creates new ones and writes this information to disk
// If the start url is overridden and differs from the previous one, a new Client is registered for the given start url.
// When the ClientInformation.AccessToken is expired, it starts retrieving a new AccessToken
// TODO: use sso_client as receiver
// QUESTION: does sso_client receiver know about starturl? Profile?
// Does ReadOrCreateToken
func (sc *SSOClient) ProcessClientInformation(startUrl string) ClientInformation {
	if isAuthorizationFlowLocked() {
		zap.S().Fatal(lockedAuthFlowMsg)
	}

	clientInformation, err := ReadClientInformation(ClientInfoFileDestination())
	// IF READ fails, or if contained data does not match current parameters, rebuild token file
	if err != nil || clientInformation.StartUrl != startUrl {
		lockAuthorizationFlow()
		defer unlockAuthorizationFlow()
		zap.S().Debugf("Encountered error while reading client information: %s", err)
		var clientInfoPointer *ClientInformation
		clientInfoPointer = sc.registerClient(startUrl)
		clientInfoPointer = retrieveToken(sc.OidcClient, Time{}, clientInfoPointer)
		WriteStructToFile(clientInfoPointer, ClientInfoFileDestination())
		clientInformation = *clientInfoPointer
	} else if clientInformation.isExpired() {
		if isAuthorizationFlowLocked() {
			//TODO: should this wait for lock resolution?
			zap.S().Fatal(lockedAuthFlowMsg)
		} else {
			lockAuthorizationFlow()
			defer unlockAuthorizationFlow()
			zap.S().Info("AccessToken expired. Start retrieving a new AccessToken")
			clientInformation = sc.handleOutdatedAccessToken(clientInformation, startUrl)
		}
	}
	return clientInformation
}

// TODO: this and `registerClient` are nearly the same
// Is this an sso_client function or a token_file function
func (sc *SSOClient) handleOutdatedAccessToken(clientInformation ClientInformation, startUrl string) ClientInformation {
	registerClientOutput := ssooidc.RegisterClientOutput{ClientId: &clientInformation.ClientId, ClientSecret: &clientInformation.ClientSecret}
	clientInformation.DeviceCode = *sc.startDeviceAuthorization(&registerClientOutput, startUrl).DeviceCode
	var clientInfoPointer *ClientInformation
	clientInfoPointer = retrieveToken(sc.OidcClient, Time{}, &clientInformation)
	WriteStructToFile(clientInfoPointer, ClientInfoFileDestination())
	return *clientInfoPointer
}

// TODO: this looks a lot like the first line of `handleOutdatedAccessToken` are these methods on token_file?
func generateCreateTokenInput(clientInformation *ClientInformation) ssooidc.CreateTokenInput {
	return ssooidc.CreateTokenInput{
		ClientId:     &clientInformation.ClientId,
		ClientSecret: &clientInformation.ClientSecret,
		DeviceCode:   &clientInformation.DeviceCode,
		GrantType:    aws.String(grantType),
	}
}

// TODO: this and `handleOutdatedAccessToken` are nearly the same
// Is this an sso_client function or a token_file function
func (sc *SSOClient) registerClient(startUrl string) *ClientInformation {
	rci := ssooidc.RegisterClientInput{ClientName: aws.String(clientName), ClientType: aws.String(clientType)}
	rco, err := sc.OidcClient.RegisterClient(&rci)
	check(err)

	sdao := sc.startDeviceAuthorization(rco, startUrl)

	return &ClientInformation{
		ClientId:                *rco.ClientId,
		ClientSecret:            *rco.ClientSecret,
		ClientSecretExpiresAt:   strconv.FormatInt(*rco.ClientSecretExpiresAt, 10),
		DeviceCode:              *sdao.DeviceCode,
		VerificationUriComplete: *sdao.VerificationUriComplete,
		StartUrl:                startUrl,
	}
}

// TODO: seems like an sso_client method
// where does the browser come from?
func (sc *SSOClient) startDeviceAuthorization(rco *ssooidc.RegisterClientOutput, startUrl string) ssooidc.StartDeviceAuthorizationOutput {
	sdao, err := sc.OidcClient.StartDeviceAuthorization(&ssooidc.StartDeviceAuthorizationInput{ClientId: rco.ClientId, ClientSecret: rco.ClientSecret, StartUrl: &startUrl})
	check(err)
	zap.S().Warnf("Please verify your client request: %s", *sdao.VerificationUriComplete)
	openUrlInBrowser(*sdao.VerificationUriComplete)
	return *sdao
}

// TODO: seems like an sso_client method
// Waits for token sucess from the browser
// Crashes the app if the token is not retrieved before timeout
// QUESTION: What are the other errors?
func retrieveToken(client ssooidciface.SSOOIDCAPI, timer Timer, info *ClientInformation) *ClientInformation {
	input := generateCreateTokenInput(info)
	for {
		cto, err := client.CreateToken(&input)
		if err != nil {
			var awsErr awserr.Error
			if errors.As(err, &awsErr) {
				if awsErr.Code() == "AuthorizationPendingException" {
					zap.S().Infof("Still waiting for authorization...")
					time.Sleep(3 * time.Second)
					continue
				} else {
					zap.S().Fatal(err)
				}
			}
		} else {
			info.AccessToken = *cto.AccessToken
			info.AccessTokenExpiresAt = timer.Now().Add(time.Hour*8 - time.Minute*5)
			return info
		}
	}
}
