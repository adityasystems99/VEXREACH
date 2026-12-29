"use client";

import { useEffect } from "react";

export default function ErrorPage({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  useEffect(() => {
    console.error("Portal route failed to render.", error);
  }, [error]);

  return (
    <main className="route-error">
      <p className="eyebrow">A SMALL DETOUR</p>
      <h1>We couldn&apos;t load this page.</h1>
      <p>Try again. If it keeps happening, the portal team can help.</p>
      <button className="button button--primary" onClick={reset}>Try again</button>
    </main>
  );
}
