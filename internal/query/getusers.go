package query

import (
	"fmt"
	"os"

	"github.com/go-ldap/ldap/v3"
)

// source: http://www.selfadsi.org/extended-ad/search-user-accounts.htm
const samNormalUserAccount = 805306368

func GetUsers(conn *ldap.Conn, baseDN *string) *ldap.SearchResult {
	req := ldap.NewSearchRequest(
		*baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(sAMAccountType=%d)", samNormalUserAccount),
		[]string{"sAMAccountName", "userAccountControl"},
		nil,
	)

	res, err := conn.SearchWithPaging(req, 1000)
	if err != nil {
		fmt.Fprintf(os.Stderr, "search failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Enumerated %d user accounts\n\n", len(res.Entries))

	return res
}
