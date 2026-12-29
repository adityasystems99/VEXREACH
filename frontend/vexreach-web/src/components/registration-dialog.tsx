"use client";

import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import { Check, LoaderCircle, X } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { register } from "@/lib/api";
import type { PortalRole } from "@/lib/types";

interface RegistrationDialogProps {
  open: boolean;
  role: PortalRole;
  onClose: () => void;
}

export function RegistrationDialog({ open, role, onClose }: RegistrationDialogProps) {
  const reducedMotion = useReducedMotion();
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [intent, setIntent] = useState<PortalRole>(role);
  const [status, setStatus] = useState<"idle" | "saving" | "done" | "error">("idle");
  const [message, setMessage] = useState("");

  useEffect(() => {
    if (open) {
      setIntent(role);
      setStatus("idle");
      setMessage("");
    }
  }, [open, role]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape" && status !== "saving") onClose();
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [onClose, open, status]);

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setStatus("saving");
    setMessage("");
    try {
      const result = await register({ name: name.trim(), email: email.trim(), intent });
      setStatus("done");
      setMessage(result.message);
    } catch (error) {
      setStatus("error");
      setMessage(error instanceof Error ? error.message : "Registration could not be completed.");
    }
  };

  const close = () => {
    if (status === "saving") return;
    setStatus("idle");
    setName("");
    setEmail("");
    setIntent(role);
    setMessage("");
    onClose();
  };

  return (
    <AnimatePresence>
      {open && (
        <motion.div
          className="dialog-scrim"
          role="presentation"
          initial={reducedMotion ? false : { opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          onMouseDown={(event) => {
            if (event.target === event.currentTarget) close();
          }}
        >
          <motion.section
            className="registration-dialog"
            role="dialog"
            aria-modal="true"
            aria-labelledby="registration-title"
            initial={reducedMotion ? false : { opacity: 0, y: 18, scale: 0.98 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: 12, scale: 0.98 }}
            transition={{ duration: 0.2 }}
          >
            <button className="icon-button dialog-close" onClick={close} aria-label="Close dialog">
              <X size={18} />
            </button>
            {status === "done" ? (
              <div className="registration-success">
                <span className="success-icon"><Check size={23} /></span>
                <p className="eyebrow">YOU&apos;RE ON THE LIST</p>
                <h2 id="registration-title">Good things start with a first step.</h2>
                <p>{message}</p>
                <button className="button button--primary" onClick={close}>Back to the story</button>
              </div>
            ) : (
              <>
                <p className="eyebrow">START YOUR NEXT CHAPTER</p>
                <h2 id="registration-title">Let&apos;s make your work visible.</h2>
                <p className="dialog-intro">
                  Share a few details and we&apos;ll point you to the right next step.
                </p>
                <form className="registration-form" onSubmit={submit}>
                  <label>
                    I&apos;m here as
                    <select value={intent} onChange={(event) => setIntent(event.target.value as PortalRole)}>
                      <option value="student">A student</option>
                      <option value="hiring">A hiring team</option>
                    </select>
                  </label>
                  <label>
                    Your name
                    <input
                      autoComplete="name"
                      autoFocus
                      maxLength={100}
                      required
                      value={name}
                      onChange={(event) => setName(event.target.value)}
                      placeholder="Alex Morgan"
                    />
                  </label>
                  <label>
                    Email address
                    <input
                      autoComplete="email"
                      maxLength={254}
                      required
                      type="email"
                      value={email}
                      onChange={(event) => setEmail(event.target.value)}
                      placeholder="alex@example.com"
                    />
                  </label>
                  {status === "error" && <p className="form-error" role="alert">{message}</p>}
                  <button className="button button--primary button--wide" disabled={status === "saving"}>
                    {status === "saving" ? (
                      <><LoaderCircle className="spin" size={17} /> Sending…</>
                    ) : (
                      <>Register <span aria-hidden="true">→</span></>
                    )}
                  </button>
                  <p className="form-note">Your details are only used to follow up on this request.</p>
                </form>
              </>
            )}
          </motion.section>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
