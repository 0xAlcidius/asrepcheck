package query

import (
	"strconv"

	"github.com/go-ldap/ldap/v3"
)

// source: https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties
const (
	DONT_REQ_PREAUTH = 0x400000
)

type User struct {
	Name string
	UAC  int
}

func GetRoastable(users *ldap.SearchResult) []User {
	var roastables []User
	for _, user := range users.Entries {
		uac, _ := strconv.Atoi(user.GetAttributeValue("userAccountControl"))
		if uac&DONT_REQ_PREAUTH != 0 {
			name := user.GetAttributeValue("sAMAccountName")
			roastables = append(roastables, User{
				name,
				uac,
			})
		}
	}
	return roastables
}
