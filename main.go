package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"os"

	"github.com/Azure/go-ntlmssp"
	"github.com/go-ldap/ldap/v3"
)

const (
	flagUnicode      = 0x00000001
	flagNTLM         = 0x00000200
	flagAnonymous    = 0x00000800
	flagAlwaysSign   = 0x00008000
	flagExtSessSec   = 0x00080000
	authHeaderLen    = 64
	NtLmAuthenticate = 0x00000003
)

type negotiator struct{}

func (negotiator) Negotiate(domain, workstation string) ([]byte, error) {
	msg, err := ntlmssp.NewNegotiateMessage(domain, workstation)
	if err != nil {
		return nil, fmt.Errorf("build negotiate: %w", err)
	}
	return msg, nil
}

func (negotiator) ChallengeResponse(challenge []byte, _ string, _ string) ([]byte, error) {
	return anonymousAuthenticate(challenge)
}

func anonymousAuthenticate(_ []byte) ([]byte, error) {
	flags := uint32(flagUnicode | flagNTLM | flagAlwaysSign | flagExtSessSec | flagAnonymous)

	buf := make([]byte, 65)

	copy(buf[0:8], []byte("NTLMSSP\x00"))                      // Signature
	binary.LittleEndian.PutUint32(buf[8:12], NtLmAuthenticate) // Message Type
	binary.LittleEndian.PutUint16(buf[12:14], uint16(1))       //	Challenge Response
	binary.LittleEndian.PutUint16(buf[14:16], uint16(1))       //	Challenge Response
	binary.LittleEndian.PutUint32(buf[16:20], uint32(64))      //	Challenge Response
	binary.LittleEndian.PutUint32(buf[60:64], flags)

	copy(buf[authHeaderLen:], []byte{0x00})
	return buf, nil
}

func findDN(conn *ldap.Conn, attr string) (string, error) {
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

func main() {
	dc := flag.String("dc", "", "domain controller IP or hostname (required)")
	port := flag.Int("port", 389, "LDAP port (default 389)")
	domain := flag.String("d", "", "AD domain for NTLM bind (optional; pulled from challenge if empty)")
	baseDN := flag.String("b", "", "base DN (auto-detected from RootDSE if empty)")
	flag.Parse()

	if *dc == "" {
		fmt.Fprintln(os.Stderr, "error: -dc is required")
		flag.Usage()
		os.Exit(2)
	}

	url := fmt.Sprintf("ldap://%s:%d", *dc, *port)

	conn, err := ldap.DialURL(url)
	if err != nil {
		fmt.Fprintln(os.Stderr, "connection to %s failed\nerror: %v", url, err)
		os.Exit(1)
	}

	var bindDesc string
	_, err = conn.NTLMChallengeBind(&ldap.NTLMBindRequest{
		Domain:             *domain,
		AllowEmptyPassword: true,
		Negotiator:         negotiator{},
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
	defer conn.Close()

	if *baseDN == "" {
		bd, err := findDN(conn, "defaultNamingContext")
		if err != nil || bd == "" {
			fmt.Fprintln(os.Stderr, "Could not read defaultNamingContext from RootDSE: %v\n\tsupply it explicitly with -b \"DC=example,DC=local\"", err)
			os.Exit(1)
		}
		*baseDN = bd
		fmt.Printf("DN Found: %s\n", *baseDN)
	}
}
