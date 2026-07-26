package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/0xalcidius/asrepcheck/internal/auth"
	"github.com/0xalcidius/asrepcheck/internal/query"
)

func main() {
	dc := flag.String("dc", "", "domain controller IP or hostname (required)")
	port := flag.Int("port", 389, "LDAP port (optional; default 389)")
	domain := flag.String("d", "", "AD domain for NTLM bind (optional; pulled from challenge if empty)")
	baseDN := flag.String("b", "", "base DN (optional; auto-detected DN if empty)")
	all := flag.Bool("all", false, "list all users found (optional)")
	user := flag.String("u", "", "username (optional; anonymous login if empty)")
	pass := flag.String("p", "", "password (optional; anonymous login if empty)")
	flag.Parse()

	if *dc == "" {
		fmt.Fprintln(os.Stderr, "error: -dc is required")
		flag.Usage()
		os.Exit(2)
	}

	url := fmt.Sprintf("ldap://%s:%d", *dc, *port)

	conn := auth.Authenticate(url, domain, user, pass)

	defer conn.Close()

	if *baseDN == "" {
		bd, err := query.GetDN(conn, "defaultNamingContext")
		if err != nil || bd == "" {
			fmt.Fprintln(os.Stderr, "Could not read defaultNamingContext from DN: %v\n\tsupply it explicitly with -b \"DC=example,DC=local\"", err)
			os.Exit(1)
		}
		*baseDN = bd
		fmt.Printf("DN Found: %s\n", *baseDN)
	}
	results := query.GetUsers(conn, baseDN)
	if *all {
		query.PrintAll(results)
	}
	roastables := query.GetRoastable(results)
	if len(roastables) > 0 {
		fmt.Println("\nAS-REP Roastable accounts:")
		for _, user := range roastables {
			fmt.Printf("%-20s\tUAC: 0x%06x\n", user.Name, user.UAC)
		}
	} else {
		fmt.Println("No AS-REP Roastable accounts could be found.")
	}
	os.Exit(0)
}
