"use client";

import { useEffect, useState } from "react";
import { ArrowLeft, ArrowUpRight, Check, Copy, MapPin, Star } from "lucide-react";
import Link from "next/link";
import { getProfile, getWork } from "@/lib/api";
import type { PortalProfile, WorkProject } from "@/lib/types";

export function SharedProfile({ handle }: { handle: string }) {
  const [profile, setProfile] = useState<PortalProfile | null>(null);
  const [work, setWork] = useState<WorkProject[]>([]);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  useEffect(() => {
    let active = true;
    setProfile(null);
    setError("");
    Promise.all([getProfile(handle), getWork("All")])
      .then(([nextProfile, nextWork]) => {
        if (!active) return;
        setProfile(nextProfile);
        setWork(nextWork);
      })
      .catch((cause: unknown) => {
        if (active) setError(cause instanceof Error ? cause.message : "Profile is unavailable.");
      });
    return () => {
      active = false;
    };
  }, [handle]);

  const share = async () => {
    try {
      await navigator.clipboard.writeText(window.location.href);
      setNotice("Profile link copied.");
    } catch {
      setNotice("Clipboard access is unavailable in this browser.");
    }
  };

  return (
    <main className="shared-profile-page">
      <header className="shared-profile-nav">
        <Link className="brand" href="/"><span className="brand-mark"><span /><span /><span /></span><span className="brand-name">dayzero<span>.</span></span></Link>
        <Link className="shared-back" href="/#work"><ArrowLeft size={14} /> Back to the story</Link>
      </header>
      <div className="shared-profile-content">
        {error ? (
          <div className="shared-profile-error"><p className="eyebrow">PROFILE UNAVAILABLE</p><h1>This link is taking a break.</h1><p>{error}</p><Link className="button button--primary" href="/">Explore Dayzero</Link></div>
        ) : !profile ? (
          <div className="shared-loading"><span className="skeleton skeleton--title" /><span className="skeleton skeleton--line" /><span className="skeleton skeleton--line skeleton--short" /></div>
        ) : (
          <>
            <section className="shared-profile-hero">
              <span className="shared-profile-avatar">{profile.name.slice(0, 1)}<i><Check size={11} /></i></span>
              <p className="eyebrow">A PROOF OF WORK PROFILE</p>
              <h1>{profile.name}</h1>
              <p className="shared-profile-headline">{profile.headline}</p>
              <div className="shared-profile-meta"><span><MapPin size={13} />{profile.location}</span><span><i />{profile.status}</span></div>
              <div className="shared-profile-stats"><div><b>{profile.shippedThisMonth}</b><span>shipped this month</span></div><div><b>{work.length}</b><span>work samples</span></div><div><b>{profile.averageMentorScore.toFixed(1)} <Star size={13} fill="currentColor" /></b><span>average mentor score</span></div></div>
              <button className="button button--outline" onClick={() => void share()}><Copy size={14} /> Share profile</button>
              {notice && <p className="shared-profile-notice" role="status">{notice}</p>}
            </section>
            <section className="shared-work">
              <div className="shared-work-heading"><div><p className="eyebrow">SELECTED WORK</p><h2>Built, reviewed, and shipped.</h2></div><span>SHARED BY {profile.name.split(" ")[0].toUpperCase()}</span></div>
              <div className="shared-work-grid">
                {work.map((project) => (
                  <article className="project-card" key={project.id}>
                    <div className="project-card__top"><span className={`category-tag category-tag--${project.category.toLowerCase()}`}>{project.category}</span><span className="project-date">{project.date}</span></div>
                    <h3>{project.title}</h3>
                    <p className="project-org">{project.organization}</p>
                    <p className="project-description">{project.description}</p>
                    <div className="project-rating"><span><Star size={14} fill="currentColor" /> {project.mentorScore.toFixed(1)}</span><small>MENTOR REVIEW</small></div>
                    <div className="project-metrics project-metrics--shared">{project.metrics.map((metric) => <div key={metric.label}><b>{metric.value}</b><span>{metric.label}</span></div>)}</div>
                  </article>
                ))}
              </div>
              <Link className="shared-cta" href="/"><span>Want to build a profile like this?</span>Explore the path <ArrowUpRight size={14} /></Link>
            </section>
          </>
        )}
      </div>
    </main>
  );
}
