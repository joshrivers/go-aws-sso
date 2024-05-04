package sso

import (
	"errors"
	"github.com/aws/aws-sdk-go/service/sso/ssoiface"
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
	SsoClient         ssoiface.SSOAPI
	OidcClient        ssooidciface.SSOOIDCAPI
	RegistrationState *ClientRegistration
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

// ProcessClientInformation tries to read available ClientRegistration.
// If no ClientRegistration is available, it creates new ones and writes this information to disk
// If the start url is overridden and differs from the previous one, a new Client is registered for the given start url.
// When the ClientRegistration.AccessToken is expired, it starts retrieving a new AccessToken
// TODO: use sso_client as receiver
// QUESTION: does sso_client receiver know about starturl? Profile?
// Does ReadOrCreateToken
func (sc *SSOClient) ProcessClientInformation(startUrl string) ClientRegistration {
	if isAuthorizationFlowLocked() {
		zap.S().Fatal(lockedAuthFlowMsg)
	}

	clientInformation, err := ReadClientInformation(ClientInfoFileDestination())
	sc.RegistrationState = &clientInformation
	// IF READ fails, or if contained data does not match current parameters, rebuild token file
	if err != nil || clientInformation.StartUrl != startUrl {
		lockAuthorizationFlow()
		defer unlockAuthorizationFlow()
		zap.S().Debugf("Encountered error while reading client information: %s", err)
		//var clientInfoPointer *ClientRegistration
		sc.RegistrationState = sc.registerClient(startUrl)
		sc.RegistrationState = sc.retrieveToken(Time{})
		WriteStructToFile(sc.RegistrationState, ClientInfoFileDestination())
		//clientInformation = *clientInfoPointer
	} else if sc.RegistrationState.isExpired() {
		if isAuthorizationFlowLocked() {
			//TODO: should this wait for lock resolution?
			zap.S().Fatal(lockedAuthFlowMsg)
		} else {
			lockAuthorizationFlow()
			defer unlockAuthorizationFlow()
			zap.S().Info("AccessToken expired. Start retrieving a new AccessToken")
			clientInformation = sc.handleOutdatedAccessToken(startUrl)
			sc.RegistrationState = &clientInformation
		}
	}
	return *sc.RegistrationState
}

// TODO: this and `registerClient` are nearly the same
// Is this an sso_client function or a token_file function
func (sc *SSOClient) handleOutdatedAccessToken(startUrl string) ClientRegistration {
	registerClientOutput := ssooidc.RegisterClientOutput{
		ClientId:     &sc.RegistrationState.ClientId,
		ClientSecret: &sc.RegistrationState.ClientSecret}
	sc.RegistrationState.DeviceCode = *sc.startDeviceAuthorization(&registerClientOutput, startUrl).DeviceCode
	var clientInfoPointer *ClientRegistration
	clientInfoPointer = sc.retrieveToken(Time{})
	WriteStructToFile(clientInfoPointer, ClientInfoFileDestination())
	return *clientInfoPointer
}

// TODO: this and `handleOutdatedAccessToken` are nearly the same
// Is this an sso_client function or a token_file function
func (sc *SSOClient) registerClient(startUrl string) *ClientRegistration {
	rci := ssooidc.RegisterClientInput{ClientName: aws.String(clientName), ClientType: aws.String(clientType)}
	rco, err := sc.OidcClient.RegisterClient(&rci)
	check(err)

	sdao := sc.startDeviceAuthorization(rco, startUrl)

	return &ClientRegistration{
		ClientId:     *rco.ClientId,
		ClientSecret: *rco.ClientSecret,
		//TODO: debug this? It looks like rco.ClientSecretExpiresAt isnt a string?
		ClientSecretExpiresAt: strconv.FormatInt(*rco.ClientSecretExpiresAt, 10),
		DeviceCode:            *sdao.DeviceCode,
		//VerificationUriComplete: *sdao.VerificationUriComplete,
		StartUrl: startUrl,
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
func (sc *SSOClient) retrieveToken(timer Timer) *ClientRegistration {
	input := generateCreateTokenInput(sc.RegistrationState)
	for {
		cto, err := sc.OidcClient.CreateToken(&input)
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
			sc.RegistrationState.AccessToken = *cto.AccessToken
			// TODO: determine if there is a more correct way of token expiration handling
			// Why does this not use cto.ExpiresIn ?
			sc.RegistrationState.AccessTokenExpiresAt = timer.Now().Add(time.Hour*8 - time.Minute*5)
			return sc.RegistrationState
		}
	}
}
