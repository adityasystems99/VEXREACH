"use client";

import type { SceneCopy } from "@/config/copy";
import { SignatureS } from "./SignatureS";

interface EditorialHeadingProps {
  copy: SceneCopy;
  align?: "left" | "center";
  priority?: "primary" | "compact";
}

/**
 * Editorial statement composition pairing the Script S visual signature with expressive serif copy.
 * Screen readers read the full contiguous leading word cleanly without splitting "S" from the word.
 */
export function EditorialHeading({
  copy,
  align = "center",
  priority = "primary",
}: EditorialHeadingProps) {
  const leadTail = copy.scriptLeadWord.startsWith("S")
    ? copy.scriptLeadWord.slice(1)
    : copy.scriptLeadWord;
  const alignClasses =
    align === "left" ? "text-left items-start" : "text-center items-center";
  const headingSize =
    priority === "primary"
      ? "text-3xl sm:text-5xl md:text-[3.4rem] lg:text-[4rem] leading-[1.06]"
      : "text-2xl sm:text-3xl md:text-4xl leading-[1.12]";

  return (
    <div className={`flex flex-col ${alignClasses} max-w-2xl`}>
      <p className="mb-3 flex items-center gap-2.5 text-[11px] font-medium uppercase tracking-[0.28em] text-ambercore-300/80">
        <span className="inline-block h-[1px] w-5 bg-ambercore-400/55" />
        <span>{copy.eyebrow}</span>
      </p>

      <h2
        className={`font-serif font-normal tracking-[-0.012em] text-ivory drop-shadow-[0_2px_24px_rgba(3,5,10,0.85)] ${headingSize}`}
      >
        <span className="whitespace-nowrap">
          <span className="sr-only">S</span>
          <SignatureS variant="drop" />
          <span>{leadTail}</span>
        </span>
        <span>{copy.headlineRest}</span>
      </h2>

      {copy.secondaryLine && (
        <p className="mt-4 max-w-xl font-serif text-lg sm:text-xl md:text-2xl italic text-ivory/85 leading-relaxed">
          {copy.secondaryLine}
        </p>
      )}

      <p className="mt-4 max-w-lg text-xs sm:text-sm font-light leading-relaxed tracking-wide text-slate-300/80">
        {copy.technicalNote}
      </p>
    </div>
  );
}
