package auth

import (
	"fmt"
	"os"

	"github.com/go-ldap/ldap/v3"
)

func Authenticate(url string, domain *string) *ldap.Conn {
	conn, err := ldap.DialURL(url)
	if err != nil {
		fmt.Fprintln(os.Stderr, "connection to %s failed\nerror: %v", url, err)
		os.Exit(1)
	}

	var bindDesc string
	_, err = conn.NTLMChallengeBind(&ldap.NTLMBindRequest{
		Domain:             *domain,
		AllowEmptyPassword: true,
		Negotiator:         Negotiator{},
	})
	bindDesc = "NTLM null session"

	if err != nil {
		fmt.Fprintln(os.Stderr, "NTLM null session failed (%v); falling back to anonymous simple bind", err)
		if serr := conn.Bind("", ""); serr != nil {
			fmt.Fprintln(os.Stderr, "anonymous simple bind also failed: %v", serr)
			os.Exit(1)
		}
		bindDesc = "anonymous simple bind (degraded)"
	}

	fmt.Printf("LDAP bind OK: %s\n", bindDesc)
	return conn
}
