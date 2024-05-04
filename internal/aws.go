package internal

import (
	"fmt"
	"github.com/aws/aws-sdk-go/aws/awserr"
	"github.com/aws/aws-sdk-go/service/sso"
	"github.com/aws/aws-sdk-go/service/sso/ssoiface"
	"github.com/theurichde/go-aws-sso/internal/conui"
	. "github.com/theurichde/go-aws-sso/pkg/sso"
	"go.uber.org/zap"
	"sort"
	"strconv"
)

// TODO: Differentiate sso_client from UI
func RetrieveRoleInfo(accountInfo *sso.AccountInfo, clientInformation ClientRegistration, ssoClient ssoiface.SSOAPI, selector conui.Prompt) *sso.RoleInfo {

	// TODO: implement on sso_client
	lari := &sso.ListAccountRolesInput{AccountId: accountInfo.AccountId, AccessToken: &clientInformation.AccessToken}
	roles, _ := ssoClient.ListAccountRoles(lari)

	if len(roles.RoleList) == 1 {
		zap.S().Infof("Only one role available. Selected role: %s\n", *roles.RoleList[0].RoleName)
		return roles.RoleList[0]
	}

	var rolesToSelect []string
	linePrefix := "#"

	for i, info := range roles.RoleList {
		rolesToSelect = append(rolesToSelect, linePrefix+strconv.Itoa(i)+" "+*info.RoleName)
	}

	label := "Select your role - Hint: fuzzy search supported. To choose one role directly just enter #{Int}"
	indexChoice, _ := selector.Select(label, rolesToSelect, conui.FuzzySearchWithPrefixAnchor(rolesToSelect, linePrefix))
	roleInfo := roles.RoleList[indexChoice]
	return roleInfo
}

// TODO: Differentiate sso_client from UI
func RetrieveAccountInfo(clientInformation ClientRegistration, ssoClient ssoiface.SSOAPI, selector conui.Prompt) (*sso.AccountInfo, awserr.RequestFailure) {
	var maxSize int64 = 1000 // default is 20, but sometimes you have more accounts available ;-)
	// TODO: use a pager
	// TODO: implement on sso_client
	lai := sso.ListAccountsInput{AccessToken: &clientInformation.AccessToken, MaxResults: &maxSize}
	accounts, err := ssoClient.ListAccounts(&lai)
	if err != nil {
		// TODO: Needs errors.is()?
		// TODO: what other errors do we want to pss here?
		if awsError, ok := err.(awserr.RequestFailure); ok {
			return nil, awsError
		}
	}
	check(err)

	sortedAccounts := sortAccounts(accounts.AccountList)

	var accountsToSelect []string
	linePrefix := "#"

	for i, info := range sortedAccounts {
		accountsToSelect = append(accountsToSelect, linePrefix+strconv.Itoa(i)+" "+*info.AccountName+" "+*info.AccountId)
	}

	fmt.Println("Hint: fuzzy search supported. To choose one account directly just enter #{Int}.")

	indexChoice, _ := selector.Select("Select your account", accountsToSelect, conui.FuzzySearchWithPrefixAnchor(accountsToSelect, linePrefix))

	fmt.Println()

	accountInfo := sortedAccounts[indexChoice]

	zap.S().Infof("Selected account: %s - %s", *accountInfo.AccountName, *accountInfo.AccountId)
	fmt.Println()
	return &accountInfo, nil
}

func sortAccounts(accountList []*sso.AccountInfo) []sso.AccountInfo {
	var sortedAccounts []sso.AccountInfo
	for _, info := range accountList {
		sortedAccounts = append(sortedAccounts, *info)
	}
	sort.Slice(sortedAccounts, func(i, j int) bool {
		return *sortedAccounts[i].AccountName < *sortedAccounts[j].AccountName
	})
	return sortedAccounts
}
