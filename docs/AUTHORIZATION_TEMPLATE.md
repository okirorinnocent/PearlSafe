# Written Authorization for Security Assessment

*Template for GuardUG. Have a Ugandan lawyer review it before first use. This is not legal advice.*

**Between:** [Your business name / your full name], ("the Consultant")
**And:** [Client organisation], ("the Client"), represented by [Name, Role]

## 1. Authorization
The Client authorizes the Consultant to perform a non-destructive external security assessment of the following assets ONLY:

| Asset (domain / IP) | Owner / host |
|---|---|
| example.co.ug | Client / [hosting provider] |

The Client confirms that it owns these assets or has the right to authorize testing, and that it has informed any hosting provider where required by the provider's policy.

## 2. Activities permitted
- Reading public DNS records, the TLS certificate and the public web pages
- TCP connection checks on a fixed list of common service ports
- Requests for a fixed list of commonly exposed file paths (no brute force, no password guessing)
- Version-based vulnerability lookups

## 3. NOT permitted
Exploiting vulnerabilities, accessing accounts or data, password guessing, denial-of-service testing, social engineering, testing of third-party systems (hosting provider, payment gateways, mobile-money platforms).

## 4. Window and contacts
Testing window: [dates, times]  |  Client emergency contact: [name, phone]  |  Consultant contact: [name, phone]

## 5. Data handling
The Consultant will store findings securely, share them only with the Client, and delete raw scan data after [90] days. If personal data is encountered by accident, the Consultant will stop, not copy it, and notify the Client.

## 6. Reporting and liability
Findings are delivered in a written report. The assessment is a point-in-time check and does not guarantee security. [Add liability limits reviewed by a lawyer.]

**Client signature:** ____________  Name: ________  Role: ________  Date: ________
**Consultant signature:** ________  Name: ________  Date: ________
