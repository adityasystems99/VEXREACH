import type { Metadata } from "next";
import Link from "next/link";
import type { CSSProperties } from "react";
import { first } from "@/lib/format";
import { MIN_KEY_LENGTH, authMode, safeNext } from "@/lib/session";
import LoginForm from "./LoginForm";
import NeuralScene from "@/components/neural/NeuralScene";
import TiltCard from "./TiltCard";

export const metadata: Metadata = { title: "Sign in · VEXReach Console" };

const delay = (d: string) => ({ "--d": d }) as CSSProperties;

type SearchParams = Promise<Record<string, string | string[] | undefined>>;

export default async function LoginPage({ searchParams }: { searchParams: SearchParams }) {
  const next = safeNext(first((await searchParams).next));
  const mode = authMode();
  const keyTooShort = (process.env.VEXREACH_CONSOLE_ACCESS_KEY ?? "").trim().length > 0;

  return (
    <div className="vx-login relative min-h-dvh overflow-hidden">
      <div className="vx-backdrop" aria-hidden="true" />
      <NeuralScene />

      <div className="pointer-events-none relative z-10 flex min-h-dvh items-end px-5 pb-8 pt-[38vh] md:items-center md:px-12 md:py-12 lg:px-20">
        <TiltCard className="pointer-events-auto w-full max-w-[440px]">
          <div className="vx-card vx-rise">
            <span className="vx-corner" aria-hidden="true" />

            <div className="vx-rise flex items-center gap-2.5 text-[11px] uppercase tracking-[0.28em] text-violet-200/70" style={delay("0.15s")}>
              <span className="vx-dot" aria-hidden="true" />
              Operator access
            </div>

            <p className="vx-rise mt-7 text-sm text-violet-100/55" style={delay("0.25s")}>
              <span className="font-semibold text-white">VEXReach</span> Console
            </p>
            <h1
              className="vx-rise mt-2 font-display text-[2.35rem] leading-[1.05] tracking-[-0.02em] text-[#f6f1fb] sm:text-[2.7rem]"
              style={delay("0.35s")}
            >
              Find the paths that <span className="vx-gradient-text">reach you.</span>
            </h1>
            <p
              className="vx-rise mt-4 text-[15px] leading-relaxed text-violet-100/60"
              style={delay("0.45s")}
            >
              Every dot is a dependency, every line a call path. Sign in to see which vulnerable code your
              application can actually reach, and the evidence behind it.
            </p>

            <div className="vx-rise" style={delay("0.55s")}>
              {mode === "on" && <LoginForm next={next} />}

              {mode === "off" && (
                <div className="vx-notice mt-8">
                  <p className="font-medium text-amber-200">Sign-in is off on this console.</p>
                  <p className="mt-1.5 text-violet-100/60">
                    <code>VEXREACH_CONSOLE_ACCESS_KEY</code> isn&apos;t set, so anyone who can reach this server can
                    use it. That&apos;s fine on your own machine. Set a key of at least {MIN_KEY_LENGTH} characters to
                    require sign-in.
                  </p>
                  <Link href={next} className="vx-btn mt-5">
                    <span className="relative z-10">Continue to console →</span>
                  </Link>
                </div>
              )}

              {mode === "misconfigured" && (
                <div className="vx-notice mt-8">
                  <p className="font-medium text-rose-200">This console is locked.</p>
                  <p className="mt-1.5 text-violet-100/60">
                    {keyTooShort ? (
                      <>
                        <code>VEXREACH_CONSOLE_ACCESS_KEY</code> is shorter than {MIN_KEY_LENGTH} characters.
                      </>
                    ) : (
                      <>
                        This deployment has no <code>VEXREACH_CONSOLE_ACCESS_KEY</code>.
                      </>
                    )}{" "}
                    Set a long random key (at least {MIN_KEY_LENGTH} characters) in the server environment, then
                    redeploy.
                  </p>
                </div>
              )}
            </div>

            <p
              className="vx-rise mt-8 border-t border-white/[0.06] pt-5 text-[11px] leading-relaxed text-violet-100/35"
              style={delay("0.65s")}
            >
              Sessions last 12 hours. Verdicts come only from the backend&apos;s deterministic OpenVEX policy.
            </p>
          </div>
        </TiltCard>
      </div>
    </div>
  );
}
