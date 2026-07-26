# ASREPCheck

ASREPCheck is a tool created to verify whether an account in a domain is eligible for AS-REP roasting. It does this by interacting with the LDAP service on port 389, which generally shouldn't raise too much suspicion as oppose to actively performing an AS-REP roast with impacket's GetNPUsers. This tool provides a step in the middle so that enumerating user's on which AS-REP roasting is applicable will only be shown.

## Prerequisites
For this to work, a couple of things are required:
* Access to a Domain Controller running LDAP;
* Either user credentials must be provided, or NULL sessions must be allowed on the Domain Controller;
* The Domain Controller must have atleast one user with pre-authentication disabled.

With these prerequisites in place, the tool can be used.
## Usage
**Ensure Golang is installed**
```shell
go version
```
**Clone ASREPCheck**
```shell
git clone https://github.com/0xAlcidius/asrepcheck.git
cd asrepcheck
```
**Install libraries**
```shell
go mod tidy
```
**Run ASREPCheck**
```shell
go run main.go -dc 10.10.10.10 -all
```

## Notes

This tool was made with the primary objective to learn more about ldap queries, authentication in LDAP and AS-REP Roasting.