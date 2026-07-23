package query

import (
	"fmt"

	"github.com/go-ldap/ldap/v3"
)

func GetDN(conn *ldap.Conn, attr string) (string, error) {
	/*
		func NewSearchRequest(
			BaseDN string,
			Scope, DerefAliases, SizeLimit, TimeLimit int,
			TypesOnly bool,
			Filter string,
			Attributes []string,
			Controls []Control,
		) *SearchRequest

		* baseDN - will be empty on beginning;
		* Scope - ldap.ScopeBaseObject looks only for the object itself (excluding children);
		* DerefAliases - ldap.NeverDerefAliases ensures that if an entry is an alias, it's treated as an alias, not replaced by what it represents;
		* SizeLimit, TimeLimit - Doesn't really matter;
		* TypesOnly - I want the attribute values (name of DN), so this should be false. I dont want types only;
		* Filter - This is the ldap query;
		* Attributes - This is the list of ldap attributes to be returned for each matching entry;
		* Controls - Any special behavior you want. It's optional so it can be nil or []ldap.Control.
	*/
	req := ldap.NewSearchRequest(
		"", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)", []string{attr}, nil,
	)
	res, err := conn.Search(req)
	if err != nil {
		return "", err
	}
	if len(res.Entries) == 0 {
		return "", fmt.Errorf("empty RootDSE response")
	}
	// The first attribute should be the DN
	return res.Entries[0].GetAttributeValue(attr), nil
}
