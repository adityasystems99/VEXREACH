"use client";

import { useActionState, useEffect, useRef, useState } from "react";
import { signIn, type LoginState } from "./actions";
import { signalNeural } from "@/components/neural/NeuralScene";

export default function LoginForm({ next }: { next: string }) {
  const [state, action, pending] = useActionState<LoginState, FormData>(signIn, {});
  const [reveal, setReveal] = useState(false);
  const [shake, setShake] = useState(false);
  const input = useRef<HTMLInputElement>(null);

  useEffect(() => {
    signalNeural(pending ? "pending" : "idle");
  }, [pending]);

  useEffect(() => {
    if (!state.error) return;
    signalNeural("error");
    setShake(true);
    input.current?.select();
    const t = setTimeout(() => setShake(false), 520);
    return () => clearTimeout(t);
  }, [state]);

  return (
    <form action={action} className={`mt-8 ${shake ? "vx-shake" : ""}`} noValidate>
      <input type="hidden" name="next" value={next} />
      {/* Lets password managers file the key under one console account. The server ignores it. */}
      <input type="text" name="username" autoComplete="username" value="operator" readOnly hidden aria-hidden="true" />
      <label htmlFor="key" className="text-[11px] font-medium uppercase tracking-[0.22em] text-violet-100/55">
        Access key
      </label>
      <div className="vx-field mt-2">
        <svg viewBox="0 0 24 24" className="h-4 w-4 shrink-0 text-violet-300/70" aria-hidden="true">
          <path
            fill="none"
            stroke="currentColor"
            strokeWidth="1.7"
            strokeLinecap="round"
            d="M15.5 7.5a3.5 3.5 0 1 1-3.4 4.3L4 20m3-3 2 2m1-5 2 2"
          />
        </svg>
        <input
          ref={input}
          id="key"
          name="key"
          type={reveal ? "text" : "password"}
          autoComplete="current-password"
          autoCapitalize="none"
          autoCorrect="off"
          spellCheck={false}
          required
          autoFocus
          maxLength={512}
          placeholder="Paste your console key"
          aria-invalid={Boolean(state.error)}
          aria-describedby={state.error ? "key-error" : undefined}
          onChange={() => signalNeural("type")}
          className="vx-input"
        />
        <button
          type="button"
          onClick={() => setReveal((r) => !r)}
          className="rounded-md px-2 py-1 text-[11px] uppercase tracking-wider text-violet-200/60 transition-colors hover:text-white"
          aria-pressed={reveal}
          aria-label={reveal ? "Hide access key" : "Show access key"}
        >
          {reveal ? "Hide" : "Show"}
        </button>
      </div>

      <p id="key-error" role="alert" aria-live="polite" className="mt-2 min-h-[1.25rem] text-sm text-rose-300">
        {state.error ?? ""}
      </p>

      <button type="submit" disabled={pending} className="vx-btn group mt-3">
        <span className="relative z-10 flex items-center justify-center gap-2">
          {pending ? (
            <>
              <span className="vx-spinner" aria-hidden="true" />
              Verifying
            </>
          ) : (
            <>
              Enter console
              <span aria-hidden="true" className="transition-transform duration-300 group-hover:translate-x-1">
                →
              </span>
            </>
          )}
        </span>
      </button>
    </form>
  );
}
