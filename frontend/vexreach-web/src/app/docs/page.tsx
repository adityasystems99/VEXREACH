import Link from "next/link";

const endpoints = [
  ["GET", "/api/profile/:handle", "Profile details and shipped-work summary"],
  ["GET", "/api/work?category=:filter", "Proof of Work cards for the selected category"],
  ["GET", "/api/testimonials", "Student and team testimonials"],
  ["POST", "/api/register", "Student or hiring-team registration"],
];

export default function PortalDocsPage() {
  return (
    <main className="portal-shell docs-shell">
      <header className="site-header">
        <Link className="brand" href="/" aria-label="Dayzero home">
          <span className="brand-mark"><span /><span /><span /></span>
          <span className="brand-name">dayzero<span>.</span></span>
        </Link>
        <nav className="site-nav" aria-label="Main navigation">
          <Link href="/">Home</Link>
          <a href="https://github.com/adityasystems99/VEXREACH">Repository</a>
        </nav>
      </header>

      <div className="page-width docs-content">
        <p className="eyebrow">PORTAL GUIDE</p>
        <h1>Connect the Proof of Work portal.</h1>
        <p className="docs-lede">
          The portal runs with local demo data by default. Configure a compatible API when you
          are ready to use live profiles, projects, testimonials, and registration.
        </p>

        <section className="docs-card">
          <h2>Run the demo</h2>
          <p>From the repository root, start the existing Next.js app with its mock mode enabled:</p>
          <pre><code>{`cd frontend/vexreach-web
npm ci
npm run dev`}</code></pre>
          <p>
            Visit <code>http://localhost:3000</code>. Mock registration is only a preview and does
            not save submitted contact details.
          </p>
        </section>

        <section className="docs-card">
          <h2>Connect a live API</h2>
          <p>
            Set <code>NEXT_PUBLIC_USE_MOCKS=false</code> and <code>NEXT_PUBLIC_API_URL</code> in
            the Vercel project or local <code>.env.local</code>. The API origin is public browser
            configuration; do not put credentials in <code>NEXT_PUBLIC_*</code> variables.
          </p>
          <div className="docs-endpoints">
            {endpoints.map(([method, path, description]) => (
              <div className="docs-endpoint" key={path}>
                <span className="docs-method">{method}</span>
                <code>{path}</code>
                <span>{description}</span>
              </div>
            ))}
          </div>
          <p>
            Allow the exact deployed frontend origin in the API&apos;s CORS policy, including
            <code> GET</code>, <code>POST</code>, <code>OPTIONS</code>, and the
            <code> Content-Type</code> header. Validate and rate-limit registration server-side.
          </p>
        </section>

        <section className="docs-card">
          <h2>Deploy with Vercel</h2>
          <ol>
            <li>Keep the project root directory set to <code>frontend/vexreach-web</code>.</li>
            <li>Use the detected Next.js build command, <code>npm run build</code>.</li>
            <li>Use mock mode for a standalone preview, or configure the live API and CORS before redeploying.</li>
            <li>Check the home page, <code>/p/you</code>, project filters, and registration flow.</li>
          </ol>
          <p>
            See the app <Link href="https://github.com/adityasystems99/VEXREACH/blob/master/frontend/vexreach-web/README.md">README</Link> for
            environment examples and the full API contract.
          </p>
        </section>
      </div>
    </main>
  );
}
