import type { Finding, FindingStatus, StatusEvent } from "@/lib/types";

const O = {
  a01: ["A01:2021 Broken Access Control", "https://owasp.org/Top10/A01_2021-Broken_Access_Control/"],
  a02: ["A02:2021 Cryptographic Failures", "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/"],
  a03: ["A03:2021 Injection", "https://owasp.org/Top10/A03_2021-Injection/"],
  a04: ["A04:2021 Insecure Design", "https://owasp.org/Top10/A04_2021-Insecure_Design/"],
  a05: ["A05:2021 Security Misconfiguration", "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"],
  a06: [
    "A06:2021 Vulnerable and Outdated Components",
    "https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/",
  ],
  a07: [
    "A07:2021 Identification and Authentication Failures",
    "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/",
  ],
  a10: [
    "A10:2021 Server-Side Request Forgery",
    "https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/",
  ],
} as const;

const N = {
  a01: ["A01:2025 Broken Access Control", "https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/"],
  a02: ["A02:2025 Security Misconfiguration", "https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/"],
  a03: [
    "A03:2025 Software Supply Chain Failures",
    "https://owasp.org/Top10/2025/A03_2025-Software_Supply_Chain_Failures/",
  ],
  a04: ["A04:2025 Cryptographic Failures", "https://owasp.org/Top10/2025/A04_2025-Cryptographic_Failures/"],
  a05: ["A05:2025 Injection", "https://owasp.org/Top10/2025/A05_2025-Injection/"],
  a06: ["A06:2025 Insecure Design", "https://owasp.org/Top10/2025/A06_2025-Insecure_Design/"],
  a07: ["A07:2025 Authentication Failures", "https://owasp.org/Top10/2025/A07_2025-Authentication_Failures/"],
  a10: [
    "A10:2025 Mishandling of Exceptional Conditions",
    "https://owasp.org/Top10/2025/A10_2025-Mishandling_of_Exceptional_Conditions/",
  ],
} as const;

const W = "https://wstg.owasp.org";

function trail(start: string, steps: { at: string; to: FindingStatus; note: string }[]): StatusEvent[] {
  const events: StatusEvent[] = [
    { at: `${start}T15:00:00.000Z`, from: null, to: "Open", note: "Recorded during the assessment window." },
  ];
  let current: FindingStatus = "Open";
  for (const step of steps) {
    events.push({ at: step.at, from: current, to: step.to, note: step.note });
    current = step.to;
  }
  return events;
}

function base(
  partial: Omit<Finding, "source" | "acceptedJustification" | "acceptedReviewDate"> &
    Partial<Pick<Finding, "acceptedJustification" | "acceptedReviewDate">>,
): Finding {
  return {
    source: "seed",
    acceptedJustification: partial.acceptedJustification ?? null,
    acceptedReviewDate: partial.acceptedReviewDate ?? null,
    ...partial,
  };
}

export const SEED_FINDINGS: Finding[] = [
  base({
    id: "F-01",
    title: "SQL injection in login enables authentication bypass",
    vector31: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    vector40: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    assets: ["api.shiptrack.halcyon.example"],
    cwe: "CWE-89",
    cweName: "Improper Neutralization of Special Elements used in an SQL Command",
    owasp2021: O.a03[0],
    owasp2021Url: O.a03[1],
    owasp2025: N.a05[0],
    owasp2025Url: N.a05[1],
    wstg: "WSTG-INPV-05",
    wstgUrl: `${W}/latest/11-Injection/01-SQL_Injection/`,
    summary:
      "The customer login endpoint builds a database query from the username field. A crafted username makes the query succeed and issues a session for the first customer record.",
    businessImpact:
      "Anyone on the internet could sign in as a Halcyon customer, read shipment history, and change delivery instructions. That is a direct loss of customer trust and a likely contractual incident.",
    technical:
      "The login handler concatenates the username into a query instead of using a parameter. The database error path is suppressed, so the application returns a normal authenticated response when the query's condition is altered. The session that follows is a real application session, not a database shell.",
    reproduction:
      "1. Send POST /api/login to api.shiptrack.halcyon.example with a JSON body whose username contains a SQL meta-character and whose password is arbitrary.\n2. Observe HTTP 200 and a session cookie for the first user record.\n3. Call GET /api/orders with that cookie and confirm another customer's shipments are returned.",
    evidence: [
      {
        title: "Sanitized login exchange",
        lines: [
          "POST /api/login HTTP/1.1",
          "Host: api.shiptrack.halcyon.example",
          "Content-Type: application/json",
          "",
          '{"username":"[REDACTED]","password":"[REDACTED]"}',
          "",
          "HTTP/1.1 200 OK",
          "Set-Cookie: session=[REDACTED]; HttpOnly; Secure",
          '{"userId":"1","role":"customer"}',
        ],
      },
    ],
    likelihood: 5,
    impact: 5,
    remediationShort:
      "Replace the concatenated query with a parameterized statement and add a regression test that rejects meta-characters in the username.",
    remediationLong:
      "Adopt a single data-access layer that forbids string-built queries, and log authentication failures without echoing database detail.",
    references: [
      { label: "CWE-89", href: "https://cwe.mitre.org/data/definitions/89.html" },
      {
        label: "OWASP SQL injection cheat sheet",
        href: "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
      },
      { label: "OWASP Top 10 2021 A03", href: O.a03[1] },
    ],
    discovered: "2026-11-03",
    status: "Fixed",
    ownerRole: "Portal engineering",
    targetDate: "2026-11-18",
    statusHistory: trail("2026-11-03", [
      { at: "2026-11-06T16:00:00.000Z", to: "In progress", note: "Parameterized query in progress." },
      { at: "2026-11-18T18:00:00.000Z", to: "Fixed", note: "Fix deployed to the lab." },
      { at: "2026-12-02T15:00:00.000Z", to: "Retest", note: "Retest started." },
      { at: "2026-12-04T17:00:00.000Z", to: "Fixed", note: "Retest confirmed the login query is parameterized." },
    ]),
    retestNotes:
      "Retest on 4 December 2026: the same request shape now returns HTTP 401 and no session. Original 9.8 Critical is closed.",
  }),
  base({
    id: "F-02",
    title: "Default administrator credentials on the operations console",
    vector31: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L",
    vector40: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N",
    assets: ["admin.shiptrack.halcyon.example"],
    cwe: "CWE-1392",
    cweName: "Use of Default Credentials",
    owasp2021: O.a07[0],
    owasp2021Url: O.a07[1],
    owasp2025: N.a07[0],
    owasp2025Url: N.a07[1],
    wstg: "WSTG-ATHN-02",
    wstgUrl: `${W}/latest/08-Authentication/01-Default_Credentials/`,
    summary:
      "The operations console still accepts a vendor default administrator account. The account can list every shipment and change dispatcher assignments.",
    businessImpact:
      "A default password on an internet-facing admin console lets an outsider run Halcyon's dispatch desk. Missed deliveries and fraudulent reroutes would land on the operations team the same day.",
    technical:
      "The console image ships with a documented default account that was never rotated in the lab build. Login does not force a password change on first use. The account is a full administrator, not a setup-only user.",
    reproduction:
      "1. Open https://admin.shiptrack.halcyon.example/login.\n2. Submit the vendor's documented default username with the vendor's documented default password.\n3. Confirm the session lands on the dispatch board for all regions.",
    evidence: [
      {
        title: "Sanitized console login",
        lines: [
          "POST /login HTTP/1.1",
          "Host: admin.shiptrack.halcyon.example",
          "Content-Type: application/x-www-form-urlencoded",
          "",
          "username=[REDACTED]&password=[REDACTED]",
          "",
          "HTTP/1.1 302 Found",
          "Location: /dispatch",
        ],
      },
    ],
    likelihood: 5,
    impact: 5,
    remediationShort:
      "Disable the default account, set a unique administrator password, and require a change on first login.",
    remediationLong:
      "Bake images without default accounts and alert if a known default hash ever appears in the directory.",
    references: [
      { label: "CWE-1392", href: "https://cwe.mitre.org/data/definitions/1392.html" },
      {
        label: "OWASP authentication cheat sheet",
        href: "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
      },
    ],
    discovered: "2026-11-03",
    status: "Fixed",
    ownerRole: "Platform engineering",
    targetDate: "2026-11-10",
    statusHistory: trail("2026-11-03", [
      { at: "2026-11-04T15:00:00.000Z", to: "In progress", note: "Default account disabled in the lab image." },
      { at: "2026-11-09T16:00:00.000Z", to: "Fixed", note: "Unique administrator credential issued." },
      { at: "2026-12-02T15:30:00.000Z", to: "Retest", note: "Retest started." },
      { at: "2026-12-03T16:00:00.000Z", to: "Fixed", note: "Default password no longer authenticates." },
    ]),
    retestNotes: "Retest on 3 December 2026: the documented default password returns HTTP 401. Closed.",
  }),
  base({
    id: "F-03",
    title: "Unrestricted file upload leads to server-side code execution",
    vector31: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
    vector40: "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    assets: ["shiptrack.halcyon.example"],
    cwe: "CWE-434",
    cweName: "Unrestricted Upload of File with Dangerous Type",
    owasp2021: O.a04[0],
    owasp2021Url: O.a04[1],
    owasp2025: N.a06[0],
    owasp2025Url: N.a06[1],
    wstg: "WSTG-BUSL-09",
    wstgUrl: `${W}/latest/14-Business_Logic/09-Upload_of_Malicious_Files/`,
    summary:
      "A signed-in customer can upload a shipment document that the portal later serves from a location the application server executes. An authenticated attacker can run code as the portal user.",
    businessImpact:
      "A single customer account is enough to take over the portal host. From there, every shipment record and the API key store are in reach. Treat this as a host compromise, not a file-type nuisance.",
    technical:
      "The upload accepts the client-supplied extension and stores the file under the web root. The server is configured to execute that directory. Authentication is required, which is why Privileges Required is Low rather than None.",
    reproduction:
      "1. Sign in as the customer test account.\n2. POST /api/documents with a file whose extension is one the server executes. The body used in testing was a harmless marker, not a weaponized sample.\n3. Request the returned file URL and observe the marker evaluated by the server rather than downloaded.",
    evidence: [
      {
        title: "Sanitized upload",
        lines: [
          "POST /api/documents HTTP/1.1",
          "Host: api.shiptrack.halcyon.example",
          "Cookie: session=[REDACTED]",
          "Content-Type: multipart/form-data; boundary=pl",
          "",
          'filename="note.[REDACTED]"',
          "[REDACTED marker]",
          "",
          "HTTP/1.1 201 Created",
          "Location: /uploads/note.[REDACTED]",
        ],
      },
    ],
    likelihood: 4,
    impact: 5,
    remediationShort:
      "Store uploads outside the web root, allow only a short extension list, and serve them as downloads with a fixed content type.",
    remediationLong:
      "Scan uploads in a separate worker and give the portal process no permission to write executable paths.",
    references: [
      { label: "CWE-434", href: "https://cwe.mitre.org/data/definitions/434.html" },
      {
        label: "OWASP file upload cheat sheet",
        href: "https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html",
      },
    ],
    discovered: "2026-11-05",
    status: "In progress",
    ownerRole: "Portal engineering",
    targetDate: "2026-12-04",
    statusHistory: trail("2026-11-05", [
      {
        at: "2026-11-21T15:00:00.000Z",
        to: "In progress",
        note: "Storage move started. Not yet in the lab build under test.",
      },
    ]),
    retestNotes: "Not retested. The lab build on 2 December still stored uploads under the web root.",
  }),
  base({
    id: "F-04",
    title: "Predictable password-reset token",
    vector31: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
    vector40: null,
    assets: ["shiptrack.halcyon.example"],
    cwe: "CWE-640",
    cweName: "Weak Password Recovery Mechanism for Forgotten Password",
    owasp2021: O.a07[0],
    owasp2021Url: O.a07[1],
    owasp2025: N.a07[0],
    owasp2025Url: N.a07[1],
    wstg: "WSTG-ATHN-09",
    wstgUrl: `${W}/latest/08-Authentication/08-Weak_Password_Change_or_Reset_Functionalities/`,
    summary:
      "Password reset links are built from a short token that can be guessed when the requester already knows the account email and the approximate request time. Complexity is High because the window is narrow.",
    businessImpact:
      "A guessed reset link lets an attacker replace a customer's password and lock the real customer out of tracking. For a high-value shipper that is both a fraud path and a support-cost spike.",
    technical:
      "The token is derived from the account identifier and a coarse timestamp, then truncated. It is not a random value from a cryptographic generator. Guessing still takes many requests, which is why Attack Complexity is High.",
    reproduction:
      "1. Request a reset for a known lab customer address.\n2. Compare several issued tokens and note the shared structure.\n3. Submit a candidate token to /reset within the validity window and observe a password-change form for that account.",
    evidence: [
      {
        title: "Sanitized reset link",
        lines: [
          "GET /reset?token=[REDACTED] HTTP/1.1",
          "Host: shiptrack.halcyon.example",
          "",
          "HTTP/1.1 200 OK",
          "Password change form for customer [REDACTED]",
        ],
      },
    ],
    likelihood: 3,
    impact: 5,
    remediationShort: "Issue a 128-bit random token, store only a hash, and expire it within 30 minutes.",
    remediationLong: "Rate-limit reset requests per account and alert on bursts against the same customer.",
    references: [
      { label: "CWE-640", href: "https://cwe.mitre.org/data/definitions/640.html" },
      {
        label: "OWASP forgot-password cheat sheet",
        href: "https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html",
      },
    ],
    discovered: "2026-11-06",
    status: "Retest",
    ownerRole: "Identity engineering",
    targetDate: "2026-12-12",
    statusHistory: trail("2026-11-06", [
      { at: "2026-11-19T15:00:00.000Z", to: "In progress", note: "Random token implementation underway." },
      { at: "2026-12-01T16:00:00.000Z", to: "Fixed", note: "Claimed fixed in the candidate build." },
      {
        at: "2026-12-05T18:00:00.000Z",
        to: "Retest",
        note: "Retest in progress. Token format changed; expiry not yet confirmed.",
      },
    ]),
    retestNotes:
      "Retest started 5 December 2026. Tokens no longer share an obvious timestamp prefix. Expiry behavior is still being checked, so the finding stays in Retest.",
  }),
  base({
    id: "F-05",
    title: "Server-side request forgery in avatar from URL",
    vector31: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N",
    vector40: "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:N/SC:H/SI:N/SA:N",
    assets: ["api.shiptrack.halcyon.example"],
    cwe: "CWE-918",
    cweName: "Server-Side Request Forgery",
    owasp2021: O.a10[0],
    owasp2021Url: O.a10[1],
    owasp2025: N.a01[0],
    owasp2025Url: N.a01[1],
    wstg: "WSTG-INPV-19",
    wstgUrl: `${W}/latest/11-Injection/23-Server-Side_Request_Forgery/`,
    summary:
      "The profile feature fetches an avatar from a URL the user supplies. The portal server will request addresses on the lab network, including the metadata-style host used for the exercise.",
    businessImpact:
      "The portal becomes a proxy into the lab network. An attacker with a customer account can read internal service responses that are not meant for the internet, including configuration pages on 192.0.2.0/24.",
    technical:
      "Scope is Changed because the request leaves the portal and reaches another component. Integrity and availability of the portal itself are not affected; confidentiality of the downstream service is. The test used a documentation address only.",
    reproduction:
      "1. Sign in as the customer test account.\n2. PUT /api/profile/avatar with a url field set to http://192.0.2.10/health.\n3. The following GET of the avatar returns the body of that internal health page.",
    evidence: [
      {
        title: "Sanitized avatar fetch",
        lines: [
          "PUT /api/profile/avatar HTTP/1.1",
          "Host: api.shiptrack.halcyon.example",
          "Cookie: session=[REDACTED]",
          "",
          '{"url":"http://192.0.2.10/health"}',
          "",
          "HTTP/1.1 200 OK",
          "Avatar body matched the internal health page.",
        ],
      },
    ],
    likelihood: 4,
    impact: 4,
    remediationShort:
      "Remove URL fetch, or allow only a fixed image host and block link-local, loopback, and RFC 1918 and documentation ranges.",
    remediationLong: "Perform outbound fetches from a isolated worker with no route to internal services.",
    references: [
      { label: "CWE-918", href: "https://cwe.mitre.org/data/definitions/918.html" },
      {
        label: "OWASP SSRF prevention cheat sheet",
        href: "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
      },
    ],
    discovered: "2026-11-07",
    status: "Open",
    ownerRole: "API engineering",
    targetDate: "2026-12-20",
    statusHistory: trail("2026-11-07", []),
    retestNotes: "Not retested. Still open at report version 1.1.",
  }),
  base({
    id: "F-06",
    title: "JSON web tokens signed with a weak shared secret",
    vector31: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
    vector40: null,
    assets: ["api.shiptrack.halcyon.example"],
    cwe: "CWE-347",
    cweName: "Improper Verification of Cryptographic Signature",
    owasp2021: O.a02[0],
    owasp2021Url: O.a02[1],
    owasp2025: N.a04[0],
    owasp2025Url: N.a04[1],
    wstg: "WSTG-SESS-10",
    wstgUrl: `${W}/latest/10-Session_Management/10-JSON_Web_Tokens/`,
    summary:
      "API tokens (JWT) are HMAC-signed with a short dictionary word. An attacker who guesses the word can mint a token for any user id. Availability is unaffected.",
    businessImpact:
      "Forged tokens let an outsider act as dispatchers and customers without a password. Shipment changes would look legitimate in the audit log because the user id inside the token is trusted.",
    technical:
      "The signing key is a short human word shared by every environment, including the lab. Attack complexity is High because the word must be guessed or obtained; once it is known, any token can be produced. The test confirmed acceptance of a token signed with that word and did not publish the word.",
    reproduction:
      "1. Capture a normal API token after login.\n2. Confirm the header names a symmetric algorithm.\n3. Re-sign a token whose subject is a different lab user, using the recovered word, and call GET /api/orders. The API accepts it.",
    evidence: [
      {
        title: "Sanitized token check",
        lines: [
          "GET /api/orders HTTP/1.1",
          "Host: api.shiptrack.halcyon.example",
          "Authorization: Bearer [REDACTED]",
          "",
          "HTTP/1.1 200 OK",
          "Orders for user id [REDACTED], which was not the caller.",
        ],
      },
    ],
    likelihood: 3,
    impact: 4,
    remediationShort:
      "Rotate to a randomly generated key of at least 256 bits and reject tokens signed with the old key.",
    remediationLong:
      "Move session signing to an asymmetric key held outside the application config, and separate keys per environment.",
    references: [
      { label: "CWE-347", href: "https://cwe.mitre.org/data/definitions/347.html" },
      {
        label: "OWASP JSON web token cheat sheet",
        href: "https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html",
      },
    ],
    discovered: "2026-11-08",
    status: "Open",
    ownerRole: "Identity engineering",
    targetDate: "2026-12-11",
    statusHistory: trail("2026-11-08", []),
    retestNotes: "Not retested. Key rotation was scheduled and had not landed by 6 December.",
  }),
  base({
    id: "F-07",
    title: "Insecure direct object reference on the order API",
    vector31: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    vector40: "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
    assets: ["api.shiptrack.halcyon.example"],
    cwe: "CWE-639",
    cweName: "Authorization Bypass Through User-Controlled Key",
    owasp2021: O.a01[0],
    owasp2021Url: O.a01[1],
    owasp2025: N.a01[0],
    owasp2025Url: N.a01[1],
    wstg: "WSTG-ATHZ-04",
    wstgUrl: `${W}/latest/09-Authorization/04-Insecure_Direct_Object_References/`,
    summary:
      "GET /api/orders/{id} returns any order when the caller changes the numeric id. The caller must be signed in, but the API does not check that the order belongs to them.",
    businessImpact:
      "One customer can read another customer's consignee, address, and contents. For Halcyon that is a confidentiality breach across the whole book of business, even though the attacker cannot edit the order.",
    technical:
      "The handler loads the order by primary key and skips the ownership predicate used by the list endpoint. Integrity and availability are None. Confidentiality is High because full order records are returned.",
    reproduction:
      "1. Sign in as customer A and note an order id from GET /api/orders.\n2. Sign in as customer B.\n3. Request that same id. The response is customer A's order.",
    evidence: [
      {
        title: "Sanitized order read",
        lines: [
          "GET /api/orders/1002 HTTP/1.1",
          "Host: api.shiptrack.halcyon.example",
          "Cookie: session=[REDACTED]",
          "",
          "HTTP/1.1 200 OK",
          '{"id":1002,"owner":"[REDACTED]","destination":"[REDACTED]"}',
        ],
      },
    ],
    likelihood: 4,
    impact: 3,
    remediationShort: "Authorize every object read against the caller's account, including direct id lookups.",
    remediationLong:
      "Add an access-control test that fails the build when a second fixture user can read the first user's order.",
    references: [
      { label: "CWE-639", href: "https://cwe.mitre.org/data/definitions/639.html" },
      {
        label: "OWASP IDOR prevention cheat sheet",
        href: "https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html",
      },
    ],
    discovered: "2026-11-08",
    status: "In progress",
    ownerRole: "API engineering",
    targetDate: "2026-12-18",
    statusHistory: trail("2026-11-08", [
      {
        at: "2026-11-25T15:00:00.000Z",
        to: "In progress",
        note: "Ownership check added on the list route; the direct route is still open.",
      },
    ]),
    retestNotes: "Partial fix only. Direct id lookup was still unauthorized on 2 December.",
  }),
  base({
    id: "F-08",
    title: "Outdated client-side library with a known cross-site scripting flaw",
    vector31: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    vector40: null,
    assets: ["shiptrack.halcyon.example"],
    cwe: "CWE-1104",
    cweName: "Use of Unmaintained Third Party Components",
    owasp2021: O.a06[0],
    owasp2021Url: O.a06[1],
    owasp2025: N.a03[0],
    owasp2025Url: N.a03[1],
    wstg: "WSTG-CLNT-01",
    wstgUrl: `${W}/latest/15-Client-side/01.3-DOM-based_Cross_Site_Scripting/`,
    summary:
      "The portal ships an old front-end helper that is documented as vulnerable to script injection when it renders untrusted HTML. A victim has to open a crafted link, so user interaction is required.",
    businessImpact:
      "A customer who clicks a tracking link could run script in the portal origin and leak their own session. The blast radius is that browser, not the whole database, which is why both impacts are Low and scope is Changed.",
    technical:
      "The dependency is several major versions behind the release that fixed the renderer. The portal passes shipment notes through that helper. No availability impact was observed.",
    reproduction:
      "1. Identify the helper and version from the portal's script tag.\n2. Compare that version with the vendor advisory for the HTML renderer.\n3. Open a lab tracking link that includes a benign marker in the note field and observe the marker treated as markup.",
    evidence: [
      {
        title: "Sanitized script inventory",
        lines: [
          "GET /assets/vendor/render-helper.js HTTP/1.1",
          "Host: shiptrack.halcyon.example",
          "",
          "HTTP/1.1 200 OK",
          "Version banner: render-helper [REDACTED outdated]",
        ],
      },
    ],
    likelihood: 3,
    impact: 3,
    remediationShort: "Upgrade the helper to a supported release and pin it in the lockfile.",
    remediationLong: "Fail the build when a dependency has a known high-severity advisory.",
    references: [
      { label: "CWE-1104", href: "https://cwe.mitre.org/data/definitions/1104.html" },
      {
        label: "OWASP third-party JavaScript cheat sheet",
        href: "https://cheatsheetseries.owasp.org/cheatsheets/Third_Party_Javascript_Management_Cheat_Sheet.html",
      },
    ],
    discovered: "2026-11-09",
    status: "Open",
    ownerRole: "Front-end engineering",
    targetDate: "2027-01-15",
    statusHistory: trail("2026-11-09", []),
    retestNotes: "Not retested.",
  }),
  base({
    id: "F-09",
    title: "Stored cross-site scripting in shipment notes",
    vector31: "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
    vector40: "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
    assets: ["shiptrack.halcyon.example"],
    cwe: "CWE-79",
    cweName: "Improper Neutralization of Input During Web Page Generation",
    owasp2021: O.a03[0],
    owasp2021Url: O.a03[1],
    owasp2025: N.a05[0],
    owasp2025Url: N.a05[1],
    wstg: "WSTG-INPV-02",
    wstgUrl: `${W}/latest/15-Client-side/01.2-Stored_Cross_Site_Scripting/`,
    summary:
      "Shipment notes are stored and later written into the dispatcher view without encoding. A customer can leave a note that runs in a dispatcher's browser when the dispatcher opens the shipment.",
    businessImpact:
      "A malicious note can act as the dispatcher who reads it, including reassigning loads. The dispatcher has to open the shipment, and the script runs in the browser rather than on the server.",
    technical:
      "The note is saved as text and interpolated into HTML on the operations page. Privileges Required is Low because a customer account is enough to write the note. User interaction is Required.",
    reproduction:
      "1. Sign in as the customer test account and save a shipment note containing a harmless markup marker.\n2. Sign in as the dispatcher test account and open that shipment.\n3. The marker is interpreted by the browser instead of shown as text.",
    evidence: [
      {
        title: "Sanitized note render",
        lines: [
          "POST /api/shipments/1002/notes HTTP/1.1",
          "Host: api.shiptrack.halcyon.example",
          "",
          '{"note":"[REDACTED]"}',
          "",
          "Dispatcher view rendered the marker as markup.",
        ],
      },
    ],
    likelihood: 4,
    impact: 3,
    remediationShort: "Encode notes on output and send a content security policy that blocks inline script.",
    remediationLong:
      "Render customer text through a text node only, and add a template test that fails if raw notes reach innerHTML.",
    references: [
      { label: "CWE-79", href: "https://cwe.mitre.org/data/definitions/79.html" },
      {
        label: "OWASP XSS prevention cheat sheet",
        href: "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
      },
      {
        label: "MDN content security policy",
        href: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy",
      },
    ],
    discovered: "2026-11-09",
    status: "Fixed",
    ownerRole: "Front-end engineering",
    targetDate: "2026-11-27",
    statusHistory: trail("2026-11-09", [
      { at: "2026-11-14T15:00:00.000Z", to: "In progress", note: "Output encoding in review." },
      { at: "2026-11-27T16:00:00.000Z", to: "Fixed", note: "Notes render as text." },
      { at: "2026-12-04T15:00:00.000Z", to: "Retest", note: "Retest started." },
      { at: "2026-12-04T19:00:00.000Z", to: "Fixed", note: "Marker is visible as text only." },
    ]),
    retestNotes: "Retest on 4 December 2026: the marker is shown as text. Closed.",
  }),
  base({
    id: "F-10",
    title: "Verbose error messages disclose stack traces",
    vector31: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    vector40: null,
    assets: ["api.shiptrack.halcyon.example"],
    cwe: "CWE-209",
    cweName: "Generation of Error Message Containing Sensitive Information",
    owasp2021: O.a05[0],
    owasp2021Url: O.a05[1],
    owasp2025: N.a10[0],
    owasp2025Url: N.a10[1],
    wstg: "WSTG-ERRH-01",
    wstgUrl: `${W}/latest/12-Error_Handling/01-Improper_Error_Handling/`,
    summary:
      "Unhandled exceptions return a stack trace, file paths, and the framework version to any caller. No authentication is required.",
    businessImpact:
      "The traces do not dump the customer database, but they hand an attacker a map of the code layout and the exact build. That shortens the time to the next finding. Confidentiality impact is Low.",
    technical:
      "A deliberately invalid content type on POST /api/quotes triggers the framework's developer error page. The page is enabled in the lab configuration that was presented as production-like.",
    reproduction:
      "1. POST /api/quotes with a content type the route does not accept and an empty body.\n2. Read the HTTP 500 body.\n3. Note the framework version and absolute source paths.",
    evidence: [
      {
        title: "Sanitized error body",
        lines: [
          "POST /api/quotes HTTP/1.1",
          "Host: api.shiptrack.halcyon.example",
          "Content-Type: text/plain",
          "",
          "HTTP/1.1 500 Internal Server Error",
          "Exception: [REDACTED]",
          "at /srv/shiptrack/[REDACTED]",
        ],
      },
    ],
    likelihood: 5,
    impact: 2,
    remediationShort: "Return a generic error id to clients and keep stack traces in server logs.",
    remediationLong:
      "Turn off framework debug pages outside local development and alert if a response contains a stack frame.",
    references: [
      { label: "CWE-209", href: "https://cwe.mitre.org/data/definitions/209.html" },
      {
        label: "OWASP error handling cheat sheet",
        href: "https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html",
      },
    ],
    discovered: "2026-11-04",
    status: "Open",
    ownerRole: "Platform engineering",
    targetDate: "2026-12-31",
    statusHistory: trail("2026-11-04", []),
    retestNotes: "Not retested.",
  }),
  base({
    id: "F-11",
    title: "Missing anti-clickjacking and security headers",
    vector31: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
    vector40: null,
    assets: ["shiptrack.halcyon.example", "admin.shiptrack.halcyon.example"],
    cwe: "CWE-1021",
    cweName: "Improper Restriction of Rendered UI Layers or Frames",
    owasp2021: O.a05[0],
    owasp2021Url: O.a05[1],
    owasp2025: N.a02[0],
    owasp2025Url: N.a02[1],
    wstg: "WSTG-CLNT-09",
    wstgUrl: `${W}/latest/15-Client-side/08-Clickjacking/`,
    summary:
      "Neither the portal nor the operations console sends a frame-ancestors policy or X-Frame-Options. A hostile page can frame the login form. The user must interact with that page.",
    businessImpact:
      "A framed login can trick a dispatcher into approving a shipment they did not mean to approve. Confidentiality of stored data is not directly exposed, so confidentiality is None and integrity is Low.",
    technical:
      "Responses include a strict transport header and nothing else. There is no content security policy, no referrer policy, and no frame denial. User interaction is Required for the click path.",
    reproduction:
      "1. Request the portal home page and record response headers.\n2. Confirm Content-Security-Policy and X-Frame-Options are absent.\n3. Load the portal URL inside a frame on a lab page. The login form renders.",
    evidence: [
      {
        title: "Sanitized response headers",
        lines: [
          "GET / HTTP/1.1",
          "Host: shiptrack.halcyon.example",
          "",
          "HTTP/1.1 200 OK",
          "Strict-Transport-Security: max-age=15552000",
          "(no Content-Security-Policy)",
          "(no X-Frame-Options)",
        ],
      },
    ],
    likelihood: 4,
    impact: 2,
    remediationShort:
      "Send Content-Security-Policy: frame-ancestors 'none' and X-Frame-Options: DENY on every response.",
    remediationLong:
      "Add a baseline header set (frame denial, referrer policy, nosniff) at the edge so individual apps cannot forget it.",
    references: [
      { label: "CWE-1021", href: "https://cwe.mitre.org/data/definitions/1021.html" },
      {
        label: "OWASP clickjacking cheat sheet",
        href: "https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html",
      },
      {
        label: "MDN X-Frame-Options",
        href: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Frame-Options",
      },
    ],
    discovered: "2026-11-04",
    status: "Open",
    ownerRole: "Platform engineering",
    targetDate: "2026-12-06",
    statusHistory: trail("2026-11-04", []),
    retestNotes: "Not retested. Headers were unchanged on 2 December.",
  }),
  base({
    id: "F-12",
    title: "No rate limiting on login",
    vector31: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
    vector40: null,
    assets: ["api.shiptrack.halcyon.example"],
    cwe: "CWE-307",
    cweName: "Improper Restriction of Excessive Authentication Attempts",
    owasp2021: O.a07[0],
    owasp2021Url: O.a07[1],
    owasp2025: N.a07[0],
    owasp2025Url: N.a07[1],
    wstg: "WSTG-ATHN-03",
    wstgUrl: `${W}/latest/08-Authentication/02-Weak_Lock_Out_Mechanism/`,
    summary:
      "The login endpoint accepts an unlimited number of attempts. Guessing is still slow because passwords are hashed with a slow function, so attack complexity is High and confidentiality impact is Low.",
    businessImpact:
      "Online guessing is unlikely to beat the password hash on its own, but the endpoint can be used to confirm which email addresses exist and to harass the authentication service. Halcyon has chosen to accept that residual risk until the next quarter.",
    technical:
      "One thousand unsuccessful lab attempts produced HTTP 401 every time, with no lockout and no added delay. Account existence is revealed by a distinct message. No passwords were recovered.",
    reproduction:
      "1. POST /api/login repeatedly for one lab account with incorrect passwords.\n2. Observe that responses stay HTTP 401 and timing does not increase.\n3. Compare the message for an unknown email with the message for a known email.",
    evidence: [
      {
        title: "Sanitized attempt log",
        lines: [
          "POST /api/login HTTP/1.1",
          "Host: api.shiptrack.halcyon.example",
          "",
          '{"username":"[REDACTED]","password":"[REDACTED]"}',
          "",
          "HTTP/1.1 401 Unauthorized",
          "Attempt 1 and attempt 1000 returned the same status.",
        ],
      },
    ],
    likelihood: 2,
    impact: 2,
    remediationShort:
      "Add per-account and per-address throttling, and use one message for unknown users and bad passwords.",
    remediationLong: "Put login behind a gateway limit and alert on bursts.",
    references: [
      { label: "CWE-307", href: "https://cwe.mitre.org/data/definitions/307.html" },
      {
        label: "OWASP authentication cheat sheet",
        href: "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
      },
    ],
    discovered: "2026-11-10",
    status: "Accepted risk",
    ownerRole: "Identity engineering",
    targetDate: null,
    acceptedJustification:
      "Halcyon accepts the current exposure until 1 March 2027 because the slow password hash makes online guessing impractical, and a gateway limit is already funded for the next quarter. The distinct error message will still be aligned in that same change.",
    acceptedReviewDate: "2027-03-01",
    statusHistory: trail("2026-11-10", [
      {
        at: "2026-11-20T18:00:00.000Z",
        to: "Accepted risk",
        note: "Business acceptance recorded with a 1 March 2027 review.",
      },
    ]),
    retestNotes: "Accepted, not fixed. Review date 1 March 2027.",
  }),
  base({
    id: "F-13",
    title: "Software version banner disclosed",
    vector31: null,
    vector40: null,
    assets: ["shiptrack.halcyon.example"],
    cwe: "CWE-200",
    cweName: "Exposure of Sensitive Information to an Unauthorized Actor",
    owasp2021: O.a05[0],
    owasp2021Url: O.a05[1],
    owasp2025: N.a02[0],
    owasp2025Url: N.a02[1],
    wstg: "WSTG-INFO-02",
    wstgUrl: `${W}/latest/05-Information_Gathering/02-Fingerprint_Web_Server/`,
    summary:
      "The portal's server header names the product and the exact build. There is no direct security impact beyond making fingerprinting trivial, so this finding is informational and has no CVSS vector.",
    businessImpact:
      "By itself this does not expose shipments. It does tell an attacker which build notes to read. Remove it as hygiene, not as an emergency.",
    technical:
      "Every response includes a Server header with the product name and version. The value matches the build banner on the lab image. No other sensitive header was observed.",
    reproduction:
      "1. Request https://shiptrack.halcyon.example/.\n2. Read the Server header.\n3. Compare it with the lab image banner.",
    evidence: [
      {
        title: "Sanitized banner",
        lines: [
          "GET / HTTP/1.1",
          "Host: shiptrack.halcyon.example",
          "",
          "HTTP/1.1 200 OK",
          "Server: [REDACTED product]/[REDACTED version]",
        ],
      },
    ],
    likelihood: 5,
    impact: 1,
    remediationShort: "Replace the Server header with a generic token at the reverse proxy.",
    remediationLong: "Make header hygiene part of the edge baseline along with F-11.",
    references: [
      { label: "CWE-200", href: "https://cwe.mitre.org/data/definitions/200.html" },
      {
        label: "OWASP HTTP headers cheat sheet",
        href: "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html",
      },
    ],
    discovered: "2026-11-02",
    status: "Open",
    ownerRole: "Platform engineering",
    targetDate: "2027-01-31",
    statusHistory: trail("2026-11-02", []),
    retestNotes: "Informational. Still disclosed at version 1.1.",
  }),
];

export const SEED_BY_ID = new Map(SEED_FINDINGS.map((finding) => [finding.id, finding]));
