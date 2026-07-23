package query

import (
	"fmt"
	"strconv"

	"github.com/go-ldap/ldap/v3"
)

func PrintAll(results *ldap.SearchResult) {
	fmt.Println("All Users:\n----------------------------------------------------------")
	for _, res := range results.Entries {
		name := res.GetAttributeValue("sAMAccountName")
		uac, _ := strconv.Atoi(res.GetAttributeValue("userAccountControl"))
		fmt.Printf("Name: %-20s\tUAC: 0x%06x\n", name, uac)
	}
	fmt.Println("----------------------------------------------------------")
}
