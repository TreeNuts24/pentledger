import type { Finding } from "@/lib/types";

export interface FindingTemplate {
  id: string;
  name: string;
  summary: string;
  draft: Pick<
    Finding,
    | "title"
    | "vector31"
    | "cwe"
    | "cweName"
    | "owasp2021"
    | "owasp2021Url"
    | "owasp2025"
    | "owasp2025Url"
    | "wstg"
    | "wstgUrl"
    | "summary"
    | "businessImpact"
    | "technical"
    | "reproduction"
    | "remediationShort"
    | "remediationLong"
    | "likelihood"
    | "impact"
    | "references"
  >;
}

const W = "https://wstg.owasp.org";

export const TEMPLATES: FindingTemplate[] = [
  {
    id: "tpl-sqli",
    name: "SQL injection",
    summary: "Untrusted input is copied into a query.",
    draft: {
      title: "SQL injection in a data lookup",
      vector31: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
      cwe: "CWE-89",
      cweName: "Improper Neutralization of Special Elements used in an SQL Command",
      owasp2021: "A03:2021 Injection",
      owasp2021Url: "https://owasp.org/Top10/A03_2021-Injection/",
      owasp2025: "A05:2025 Injection",
      owasp2025Url: "https://owasp.org/Top10/2025/A05_2025-Injection/",
      wstg: "WSTG-INPV-05",
      wstgUrl: `${W}/latest/11-Injection/01-SQL_Injection/`,
      summary: "A lookup builds a query from request data, so a crafted value can change which rows come back.",
      businessImpact: "An outsider may read or change records that belong to other customers.",
      technical: "The handler concatenates input into a statement instead of binding a parameter.",
      reproduction:
        "1. Send the lookup request with a meta-character in the filter field.\n2. Compare the rows returned with a normal request.",
      remediationShort: "Bind parameters and reject unexpected characters.",
      remediationLong: "Centralize data access so string-built queries cannot be merged.",
      likelihood: 4,
      impact: 5,
      references: [{ label: "CWE-89", href: "https://cwe.mitre.org/data/definitions/89.html" }],
    },
  },
  {
    id: "tpl-xss",
    name: "Stored cross-site scripting",
    summary: "Saved text is later treated as markup.",
    draft: {
      title: "Stored cross-site scripting in a user field",
      vector31: "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
      cwe: "CWE-79",
      cweName: "Improper Neutralization of Input During Web Page Generation",
      owasp2021: "A03:2021 Injection",
      owasp2021Url: "https://owasp.org/Top10/A03_2021-Injection/",
      owasp2025: "A05:2025 Injection",
      owasp2025Url: "https://owasp.org/Top10/2025/A05_2025-Injection/",
      wstg: "WSTG-INPV-02",
      wstgUrl: `${W}/latest/15-Client-side/01.2-Stored_Cross_Site_Scripting/`,
      summary: "A field that users can edit is written into a page without encoding.",
      businessImpact: "Whoever opens the page may run script as themselves.",
      technical: "The value is stored as text and interpolated into HTML.",
      reproduction:
        "1. Save a harmless marker in the field.\n2. Open the page as a second user and confirm the marker is treated as markup.",
      remediationShort: "Encode on output.",
      remediationLong: "Render user text only through text nodes.",
      likelihood: 3,
      impact: 3,
      references: [{ label: "CWE-79", href: "https://cwe.mitre.org/data/definitions/79.html" }],
    },
  },
  {
    id: "tpl-idor",
    name: "Direct object reference",
    summary: "An id in the URL is not checked against the caller.",
    draft: {
      title: "Missing authorization on a direct object read",
      vector31: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
      cwe: "CWE-639",
      cweName: "Authorization Bypass Through User-Controlled Key",
      owasp2021: "A01:2021 Broken Access Control",
      owasp2021Url: "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
      owasp2025: "A01:2025 Broken Access Control",
      owasp2025Url: "https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/",
      wstg: "WSTG-ATHZ-04",
      wstgUrl: `${W}/latest/09-Authorization/04-Insecure_Direct_Object_References/`,
      summary: "Changing an identifier returns another user's record.",
      businessImpact: "Customers can read records that are not theirs.",
      technical: "The handler loads by primary key and skips the ownership check.",
      reproduction: "1. Sign in as user A and note an id.\n2. Sign in as user B and request that id.",
      remediationShort: "Check ownership on every read.",
      remediationLong: "Add a cross-account test to the build.",
      likelihood: 4,
      impact: 3,
      references: [{ label: "CWE-639", href: "https://cwe.mitre.org/data/definitions/639.html" }],
    },
  },
  {
    id: "tpl-headers",
    name: "Missing security headers",
    summary: "Baseline browser headers are absent.",
    draft: {
      title: "Missing baseline security headers",
      vector31: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
      cwe: "CWE-1021",
      cweName: "Improper Restriction of Rendered UI Layers or Frames",
      owasp2021: "A05:2021 Security Misconfiguration",
      owasp2021Url: "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
      owasp2025: "A02:2025 Security Misconfiguration",
      owasp2025Url: "https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/",
      wstg: "WSTG-CLNT-09",
      wstgUrl: `${W}/latest/15-Client-side/08-Clickjacking/`,
      summary: "Responses do not stop other sites from framing the application.",
      businessImpact: "A user can be tricked into clicking a control they did not intend to click.",
      technical: "Frame-ancestors and X-Frame-Options are both absent.",
      reproduction: "1. Record response headers.\n2. Load the page in a frame on a lab host.",
      remediationShort: "Send frame-ancestors 'none'.",
      remediationLong: "Enforce a header baseline at the edge.",
      likelihood: 3,
      impact: 2,
      references: [{ label: "CWE-1021", href: "https://cwe.mitre.org/data/definitions/1021.html" }],
    },
  },
  {
    id: "tpl-ssrf",
    name: "Server-side request forgery",
    summary: "The server fetches a URL the user supplies.",
    draft: {
      title: "Server-side request forgery in a URL fetch",
      vector31: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N",
      cwe: "CWE-918",
      cweName: "Server-Side Request Forgery",
      owasp2021: "A10:2021 Server-Side Request Forgery",
      owasp2021Url: "https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/",
      owasp2025: "A01:2025 Broken Access Control",
      owasp2025Url: "https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/",
      wstg: "WSTG-INPV-19",
      wstgUrl: `${W}/latest/11-Injection/23-Server-Side_Request_Forgery/`,
      summary: "A feature fetches a user-supplied URL from the application server.",
      businessImpact: "The server can be used to read internal documentation addresses.",
      technical: "No allow-list is applied before the outbound request.",
      reproduction: "1. Submit a documentation IP as the URL.\n2. Compare the returned body with that host.",
      remediationShort: "Allow only a fixed host, or remove the fetch.",
      remediationLong: "Run outbound fetches from a network that cannot reach internal hosts.",
      likelihood: 3,
      impact: 4,
      references: [{ label: "CWE-918", href: "https://cwe.mitre.org/data/definitions/918.html" }],
    },
  },
  {
    id: "tpl-authn",
    name: "Weak authentication",
    summary: "Sign-in accepts a guessable or default credential.",
    draft: {
      title: "Weak or default credential on an administrative sign-in",
      vector31: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L",
      cwe: "CWE-1392",
      cweName: "Use of Default Credentials",
      owasp2021: "A07:2021 Identification and Authentication Failures",
      owasp2021Url: "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/",
      owasp2025: "A07:2025 Authentication Failures",
      owasp2025Url: "https://owasp.org/Top10/2025/A07_2025-Authentication_Failures/",
      wstg: "WSTG-ATHN-02",
      wstgUrl: `${W}/latest/08-Authentication/01-Default_Credentials/`,
      summary: "An administrative sign-in still accepts a default or shared password.",
      businessImpact: "An outsider can operate functions reserved for staff.",
      technical: "The account was never rotated after install.",
      reproduction: "1. Submit the documented default username and password.\n2. Confirm an administrative session.",
      remediationShort: "Disable the default account and force a unique password.",
      remediationLong: "Detect known default hashes in the directory.",
      likelihood: 4,
      impact: 5,
      references: [{ label: "CWE-1392", href: "https://cwe.mitre.org/data/definitions/1392.html" }],
    },
  },
];
