export interface SiteLinkConfig {
  readonly label: string;
  readonly href: string;
  readonly external?: boolean;
  readonly configured: boolean;
}

const rawGithubUrl = process.env.NEXT_PUBLIC_VEXREACH_GITHUB_URL?.trim() || "";
const rawContributeUrl =
  process.env.NEXT_PUBLIC_VEXREACH_CONTRIBUTE_URL?.trim() || "";
const rawDocsUrl = process.env.NEXT_PUBLIC_VEXREACH_DOCS_URL?.trim() || "/docs";

export const SITE_CONFIG = {
  name: "VEXReach",
  tagline: "Understand the path. Prove the risk.",
  positioning:
    "An AI-assisted vulnerability intelligence platform that investigates dependency vulnerabilities, application reachability, attack paths, runtime evidence and remediation impact to produce explainable security decisions.",
  apiBaseUrl:
    process.env.NEXT_PUBLIC_VEXREACH_API_BASE_URL?.trim().replace(/\/+$/, "") ||
    null,
  githubUrl: rawGithubUrl || null,
  contributeUrl: rawContributeUrl || null,
  docsUrl: rawDocsUrl,
  docsIsExternal: /^https?:\/\//i.test(rawDocsUrl),
  navItems: [
    { label: "Story", href: "/#journey", configured: true },
    { label: "Capabilities", href: "/#capabilities", configured: true },
    { label: "Demos", href: "/#demos", configured: true },
    { label: "Architecture", href: "/#architecture", configured: true },
    { label: "Deployment", href: "/#deployment", configured: true },
    { label: "Live API", href: "/#integration", configured: true },
    {
      label: "Docs",
      href: rawDocsUrl,
      external: /^https?:\/\//i.test(rawDocsUrl),
      configured: true,
    },
  ] as readonly SiteLinkConfig[],
} as const;
