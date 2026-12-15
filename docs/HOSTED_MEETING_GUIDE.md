# EvilGum hosted staging meeting demo

Open `https://51.21.150.172/` and sign in with the shared meeting credentials
in the private local file `.staging-work/meeting-login.txt`. Share credentials
only with intended attendees. The page and slide download require this login.
The IP is dynamically assigned to the staging EC2 instance and may change if
the instance is stopped and started. Do not change DNS or other servers.

The first three buttons use the official MCP SDK, EvilGum gateway and GitHub
adapter against the real disposable repository. The approved button creates a
new labelled GitHub issue on every click; check GitHub before retrying a timed-out
write. A successful hosted check on 29 October created issue #10. The other 20
buttons run explicitly labelled synthetic scenarios. Four are standalone
component tests, and the rest cover specific gateway or adapter paths; none
prove universal coverage or a production deployment.

On 29 October 2026 all 20 synthetic scenarios passed through the hosted HTTPS
page; the GitHub read, denied write and approved write also passed.
Unauthenticated access returned 401; authenticated slide and logo downloads
returned 200; a request without the CSRF token was rejected. The IP certificate
was issued by Let's Encrypt and validated by the browser. The proxy handles
renewal; IP certificates are short-lived, so verify it again before a meeting.

The gateway demonstration uses test identities, fakeredis and in-memory audit.
The seven synthetic tests are not live third-party integrations. This is not
an enterprise production deployment, a durable customer operator console, or
proof that every Atlas item is fully solved. See `REDTHREADSEC_MEETING_DEMO.md`
for the presentation story and questions; use the hosted page instead of the
local page referenced by older instructions.

Only EvilGum staging instance `i-0cd9d294751160b6d` and its dedicated security
group `sg-0a18c181f872fce2f` were changed. Its ports 80 and 443 are open for
HTTPS and certificate validation; port 22 was not opened. Services are named
`evilgum-meeting-app` and `evilgum-meeting-proxy`. The demo holds two scoped
GitHub credentials in a root-owned staging directory for the meeting; temporary
encrypted S3 provisioning objects were removed. After the meeting, revoke the
GitHub tokens, remove the staging-only secrets and services, and close the
staging-only firewall rules. Do not touch KOMPLY or Academy.
