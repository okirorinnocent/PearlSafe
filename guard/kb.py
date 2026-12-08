"""Knowledge base: plain-English explanation + fix steps for every finding.

This file is your real product. Improve the wording after every client conversation.
Texts are templates: {placeholders} are filled from the values a check passes in.
"""
from __future__ import annotations

from .models import Finding

T: dict = {}


def _t(fid, category, title, severity, explanation, impact, fix, effort="Easy (under 1 hour)", confidence="Confirmed"):
    T[fid] = dict(category=category, title=title, severity=severity, explanation=explanation,
                  impact=impact, fix=fix, effort=effort, confidence=confidence)


# ---------------------------------------------------------------- SSL / TLS
_t("SSL-EXPIRED", "Website encryption",
   "Your website's security certificate has expired", "Critical",
   "Your website's security certificate (the padlock) ran out on {expiry}. Visitors now see a full-page browser warning such as 'Your connection is not private', and many will leave.",
   "Customers, parents or donors may think the site is hacked or fake. Logins and payment forms cannot be trusted, and Google may rank you lower.",
   ["Ask your web host or web developer to renew the SSL certificate today.",
    "Ask them to switch on automatic renewal (free 'Let's Encrypt' or your host's 'AutoSSL') so this cannot happen again.",
    "Open your website in a private browser window afterwards and confirm the padlock shows.",
    "If renewal is manual, put a reminder in your calendar 30 days before the next expiry date."])

_t("SSL-EXPIRING", "Website encryption",
   "Your website's security certificate expires in {days} days", "Medium",
   "Your security certificate (the padlock) will expire on {expiry}. When it does, visitors will see a scary browser warning instead of your website.",
   "If nobody renews it in time, your site looks hacked or fake to customers until it is fixed.",
   ["Ask your web host or developer to renew the SSL certificate before {expiry}.",
    "Ask them to turn on automatic renewal (free 'Let's Encrypt' or your host's 'AutoSSL').",
    "Put a calendar reminder 30 days before each expiry date if renewal stays manual."])

_t("SSL-INVALID", "Website encryption",
   "Your website's security certificate is not trusted ({reason})", "High",
   "Browsers do not trust your website's certificate. Reason: {reason}. Visitors are shown a warning before they can enter.",
   "Visitors may leave or, worse, learn to click past security warnings, which is exactly what criminals count on.",
   ["Ask your web host or developer to install a valid certificate that covers exactly this website name ({host}).",
    "Free certificates (Let's Encrypt / AutoSSL) are enough for most small organisations.",
    "Check that both 'yourdomain' and 'www.yourdomain' are covered.",
    "Open the site in a private browser window to confirm the warning is gone."])

_t("SSL-NO-HTTPS", "Website encryption",
   "Your website does not offer a secure (HTTPS) connection", "High",
   "We could not open your website over a secure HTTPS connection. Everything visitors type (names, phone numbers, passwords) travels in a form others on the same network can read.",
   "Anyone on the same Wi-Fi or network path can read or change what your visitors send and see. Browsers mark the site 'Not secure'.",
   ["Ask your web host or developer to install an SSL certificate (free from Let's Encrypt, or 'AutoSSL' in cPanel).",
    "Make the website redirect all http:// visits to https://.",
    "Update links, forms and your Google Business profile to use https://."],
   effort="Easy to medium (1-3 hours)")

_t("SSL-LEGACY-TLS", "Website encryption",
   "Your server still accepts outdated encryption ({versions})", "Medium",
   "Your server still allows very old encryption versions ({versions}) that are known to be weak.",
   "A criminal on the same network could, in some situations, weaken the connection and read protected information.",
   ["Ask your host or IT person to disable TLS 1.0 and 1.1 and allow only TLS 1.2 and TLS 1.3.",
    "On shared hosting, open a support ticket asking the host to do this for your account or server.",
    "Test again after the change."],
   effort="Easy (host setting)")

_t("HTTP-NO-REDIRECT", "Website encryption",
   "Visitors who type http:// are not sent to the secure version", "Medium",
   "Your site works over https, but the old insecure address (http://) still opens normally instead of forwarding to the secure one.",
   "Visitors who use the insecure address, or old links, send their information without protection.",
   ["Ask your developer or host to add a permanent (301) redirect from http:// to https:// for the whole site.",
    "In cPanel this is often a single 'Force HTTPS Redirect' switch.",
    "Test by typing http://{host} in a browser: it should jump to https:// automatically."])

# ---------------------------------------------------------------- Headers & cookies
_t("HDR-HSTS", "Website protections",
   "Browsers are not told to always use the secure version of your site", "Low",
   "Your site does not send an 'HSTS' instruction. This tells browsers 'only ever talk to this site securely'.",
   "Without it, a visitor on public Wi-Fi (airport, cafe, hotel) can be tricked into using an insecure copy of your site.",
   ["Ask your developer to add the header: Strict-Transport-Security: max-age=31536000; includeSubDomains",
    "Only do this after https works everywhere on your site.",
    "In cPanel/Apache or Nginx this is one line in the site configuration."],
   effort="Easy (10 minutes)")

_t("HDR-CSP", "Website protections",
   "No protection against injected scripts (Content-Security-Policy)", "Low",
   "Your site does not tell browsers which scripts are allowed to run on your pages.",
   "If a hacker manages to slip a malicious script into your site (for example through a vulnerable plugin), nothing stops it from stealing visitor data.",
   ["Ask your developer to add a Content-Security-Policy header. Start in 'report-only' mode so nothing breaks.",
    "Tighten it gradually. WordPress sites usually need a tailored policy, so expect testing time.",
    "This is lower priority than the Critical/High items in this report."],
   effort="Medium (1-4 hours, needs testing)")

_t("HDR-XFO", "Website protections",
   "Your pages can be loaded inside other websites (clickjacking risk)", "Low",
   "Other websites can embed your pages invisibly in a frame, which is the basis of 'clickjacking' tricks.",
   "A criminal could trick your visitors or staff into clicking buttons on your site without realising.",
   ["Ask your developer to add the header: X-Frame-Options: SAMEORIGIN (or CSP frame-ancestors 'self').",
    "Skip this only if you intentionally embed your pages elsewhere."],
   effort="Easy (10 minutes)")

_t("HDR-MINOR", "Website protections",
   "Some minor protective settings are missing ({names})", "Low",
   "Your site does not send these small browser safety settings: {names}. They reduce accidental data leaks and file-type tricks.",
   "Each one alone is a small risk, but together they are part of basic website hygiene that insurers and partners look for.",
   ["Ask your developer to add these headers: X-Content-Type-Options: nosniff; Referrer-Policy: strict-origin-when-cross-origin; Permissions-Policy: camera=(), microphone=(), geolocation=()",
    "Many hosts and security plugins offer these as simple switches."],
   effort="Easy (15 minutes)")

_t("COOKIE-FLAGS", "Website protections",
   "Login/session cookies are missing safety flags ({names})", "Low",
   "Cookies are small files your site stores in visitors' browsers, including the one that keeps them logged in. These are missing safety flags: {problems}.",
   "Without the flags, a stolen or intercepted cookie can let someone take over a logged-in account without knowing the password.",
   ["Ask your developer to mark session cookies as Secure, HttpOnly and SameSite=Lax (or Strict).",
    "In WordPress, PHP or most frameworks this is a short configuration change.",
    "Test by logging in again after the change."],
   effort="Easy to medium (1-2 hours)")

_t("HDR-VERSION-LEAK", "Website protections",
   "Your server announces its software versions ({names})", "Low",
   "Your server tells every visitor exactly which software and version it runs ({names}).",
   "Attackers use this to pick tools that match your exact version, which saves them time. It is not dangerous on its own.",
   ["Ask your host or developer to hide version details (ServerTokens Prod / server_tokens off / expose_php=Off).",
    "More important than hiding versions: keep the software updated."],
   effort="Easy (15 minutes)")

# ---------------------------------------------------------------- DNS / email
_t("DNS-SPF-MISSING", "Email security",
   "Anyone can send emails pretending to be {apex} (no SPF record)", "High",
   "Your domain has no SPF record: a public note listing which servers may send email for {apex}. Without it, criminals can send emails that look exactly like they come from you.",
   "Parents, customers, suppliers or donors can be tricked with messages such as 'we changed our bank / mobile money number'. Your real emails are also more likely to land in spam.",
   ["Ask whoever manages your domain (registrar or web host) to add ONE TXT record on {apex}.",
    "If you use Google Workspace: v=spf1 include:_spf.google.com ~all",
    "If you use Microsoft 365: v=spf1 include:spf.protection.outlook.com -all",
    "If email comes from your hosting provider or other services too, include them as well. A domain can have only one SPF record.",
    "Send a test email to a Gmail address and check 'Show original' for SPF: PASS."],
   effort="Easy (30 minutes)")

_t("DNS-SPF-MISSING-NOMAIL", "Email security",
   "No SPF record on {apex} (it does not seem to receive email)", "Low",
   "Your domain publishes no SPF record. Even if you do not use this domain for email, criminals can still send emails that appear to come from it.",
   "Lower risk because you do not appear to use this domain for email, but it can still be used to impersonate you.",
   ["If this domain sends no email, ask your DNS manager to add the TXT record: v=spf1 -all",
    "If you do use email on it, see the email setup steps with your provider."])

_t("DNS-SPF-WEAK", "Email security",
   "Your email sender list (SPF) is too weak: {reason}", "Medium",
   "Your SPF record exists but is not effective. Problem: {reason}.",
   "Criminals can still send emails that look like they come from your domain.",
   ["Ask your DNS manager to fix the SPF record on {apex}. Current value: {record}",
    "Use '~all' or '-all' at the end instead of '+all' or '?all'.",
    "Keep only ONE SPF record per domain, and list every service that sends email for you."],
   effort="Easy (30 minutes)")

_t("DNS-DMARC-MISSING", "Email security",
   "No DMARC policy: fake emails in your name are not blocked", "High",
   "Your domain has no DMARC record. DMARC tells Gmail, Outlook and others what to do with emails that falsely claim to be from you.",
   "Fraud emails pretending to be your organisation (fake invoices, fake fee-payment instructions) reach their victims. It also hurts delivery of your genuine emails.",
   ["Ask your DNS manager to add a TXT record named _dmarc.{apex} with: v=DMARC1; p=none; rua=mailto:dmarc@{apex}",
    "Use p=none for 2-4 weeks to see who sends mail as you, then move to p=quarantine and finally p=reject.",
    "Make sure SPF and DKIM are working before enforcing.",
    "Free report readers: dmarcian, Postmark DMARC, or Google Postmaster Tools."],
   effort="Medium (1-2 hours plus 2-4 weeks monitoring)")

_t("DNS-DMARC-MISSING-NOMAIL", "Email security",
   "No DMARC policy on {apex} (it does not seem to receive email)", "Low",
   "No DMARC record exists. The domain does not appear to receive email, but criminals can still forge emails from it.",
   "Lower risk, but still easy to abuse for impersonation.",
   ["Ask your DNS manager to add a TXT record named _dmarc.{apex} with: v=DMARC1; p=reject"])

_t("DNS-DMARC-WEAK", "Email security",
   "Your DMARC policy only watches and does not block fake emails", "Medium",
   "Your DMARC policy is set to 'none': it reports on fake emails but does not stop them ({record}).",
   "That is a good first step, but criminals can still deliver fake emails in your name.",
   ["Review the DMARC reports for 2-4 weeks to see which services send email for you.",
    "When your real senders pass, change p=none to p=quarantine, then to p=reject.",
    "Ask your DNS manager or email provider to help if you are unsure."],
   effort="Medium (1-2 hours plus monitoring)")

_t("DNS-DKIM-UNCONFIRMED", "Email security",
   "We could not confirm email signing (DKIM)", "Info",
   "Email signing (DKIM) proves an email was really sent by your system. We tried the most common setups and could not find one. Your provider may use a name we did not test.",
   "If DKIM is really missing, your emails are easier to forge and more likely to land in spam.",
   ["Ask your email provider (Google Workspace, Microsoft 365, hosting company) to confirm DKIM signing is switched on for {apex}.",
    "Google: Admin console > Apps > Gmail > Authenticate email. Microsoft 365: Defender portal > Email authentication."],
   effort="Easy (30 minutes)", confidence="Needs manual check")

_t("DNS-CAA-MISSING", "Domain settings",
   "No restriction on who may issue certificates for your domain", "Low",
   "Your domain has no CAA record, which limits which companies may issue security certificates for it.",
   "Small extra protection against a fraudulent certificate being issued for your website name.",
   ["Optional: ask your DNS manager to add a CAA record such as: 0 issue \"letsencrypt.org\" (match the company that issues your certificate)."],
   effort="Easy (10 minutes)")

_t("DNS-SINGLE-NS", "Domain settings",
   "Your domain depends on a single name server", "Low",
   "Your domain lists only one name server (the system that tells the internet where your website and email are).",
   "If that one server fails, your website and email can disappear for everyone until it is restored.",
   ["Ask your registrar or DNS provider to add at least one more name server, ideally with a different provider.",
    "Cloudflare's free DNS is a simple option for small organisations."],
   effort="Easy (30 minutes)")

# ---------------------------------------------------------------- Ports
_t("PORT-EXPOSED", "Exposed services",
   "{service} (port {port}) can be reached from the internet", "High",
   "{why}",
   "{impact}",
   ["Ask your hosting provider or IT person to block port {port} from the public internet (firewall rule / security group).",
    "{fix_extra}",
    "If remote access is needed, allow only trusted IP addresses or require a VPN.",
    "Change passwords for this service afterwards, since attackers constantly try to guess them."],
   effort="Easy to medium (1-2 hours)")

# ---------------------------------------------------------------- Exposed files
_t("EXP-FILE", "Exposed files",
   "{title}", "High",
   "{what}",
   "{impact}",
   ["Remove the file from the public website folder or block access to it (your host can do this in minutes).",
    "{fix_extra}",
    "Treat anything that was inside as already seen by others: change those passwords and keys.",
    "Ask your developer to keep files like this outside the public web folder in future."],
   effort="Easy (30 minutes) plus password changes")

# ---------------------------------------------------------------- Software / vulnerabilities
_t("TECH-EOL", "Outdated software",
   "{name} {version} no longer receives security fixes", "High",
   "Your website appears to run {name} {version}, which reached end of support on {eol}. The makers no longer release security fixes for it.",
   "Any newly discovered flaw stays open permanently, so hackers can take over the website, steal data or plant malware.",
   ["Ask your web host to upgrade your account to a supported {name} version (hosting control panels usually have a 'Select PHP Version' option).",
    "Test the website after the upgrade, since old plugins or themes may need updating first.",
    "Have your developer replace plugins or themes that stop working on the newer version."],
   effort="Medium (2-6 hours with testing)", confidence="Probable")

_t("VULN-LIB-OLD", "Outdated software",
   "Outdated {name} {version} with known security flaws", "Medium",
   "Your website loads {name} version {version}, which has publicly known security weaknesses ({detail}).",
   "Weaknesses like these are often used to inject malicious scripts that steal logins or redirect visitors.",
   ["Ask your developer to update {name} to the latest stable version ({fixed}).",
    "If it comes from a theme or plugin, update that theme or plugin instead of editing files by hand.",
    "Test forms, menus and sliders afterwards, because old themes sometimes depend on old libraries."],
   effort="Easy to medium (1-3 hours)", confidence="Probable")

_t("VULN-CVE", "Outdated software",
   "{name} {version} has known security vulnerabilities", "Medium",
   "Your website appears to run {name} {version}. Public vulnerability databases list {total} known issues for this exact version ({detail}).",
   "Known flaws are scanned for constantly by criminals. If any apply to your setup, attackers can take over the website or server.",
   ["Ask your host or developer to update {name} to the latest supported version.",
    "Ask them to confirm whether security fixes were already applied by your hosting provider (some hosts patch without changing the version number).",
    "Take a full backup before updating."],
   effort="Medium (1-4 hours)", confidence="Needs manual check")


class _Safe(dict):
    def __missing__(self, key):
        return "{" + key + "}"


def make(fid: str, evidence: str = "", subject: str = "", severity: str | None = None,
         confidence: str | None = None, **ctx) -> Finding:
    t = T[fid]
    c = _Safe(ctx)
    fmt = lambda s: s.format_map(c)
    return Finding(
        id=fid, category=t["category"], title=fmt(t["title"]),
        severity=severity or t["severity"],
        explanation=fmt(t["explanation"]), impact=fmt(t["impact"]),
        fix_steps=[fmt(s) for s in t["fix"]], effort=t["effort"],
        confidence=confidence or t["confidence"], evidence=evidence, subject=subject,
    )
