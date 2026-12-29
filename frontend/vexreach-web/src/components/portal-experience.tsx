"use client";

import {
  AnimatePresence,
  motion,
  useReducedMotion,
} from "framer-motion";
import {
  ArrowDown,
  ArrowRight,
  ArrowUpRight,
  Check,
  ChevronDown,
  CircleHelp,
  Copy,
  Eye,
  FileCheck2,
  Layers3,
  Menu,
  Moon,
  Quote,
  Share2,
  Sparkles,
  Star,
  Sun,
  X,
} from "lucide-react";
import Link from "next/link";
import {
  useCallback,
  useEffect,
  useState,
  type ReactNode,
} from "react";
import { getProfile, getTestimonials, getWork, mocksEnabled } from "@/lib/api";
import {
  comparisonMilestones,
  journeyStages,
  mockProfile,
  portalCopy,
  roleTicker,
  shippedDeliverables,
} from "@/lib/mock-data";
import type {
  PortalProfile,
  PortalRole,
  ProfileTab,
  Testimonial,
  WorkCategory,
  WorkProject,
} from "@/lib/types";
import { workCategories } from "@/lib/types";
import { ParticleJourney } from "@/components/particle-journey";
import { RegistrationDialog } from "@/components/registration-dialog";
import { StageMockup } from "@/components/stage-mockup";

function Reveal({
  children,
  className,
  delay = 0,
}: {
  children: ReactNode;
  className?: string;
  delay?: number;
}) {
  const reducedMotion = useReducedMotion();
  return (
    <motion.div
      className={className}
      initial={reducedMotion ? false : { opacity: 0, y: 22 }}
      whileInView={{ opacity: 1, y: 0 }}
      viewport={{ once: true, amount: 0.12 }}
      transition={{ duration: reducedMotion ? 0 : 0.65, delay, ease: [0.2, 0.7, 0.2, 1] }}
    >
      {children}
    </motion.div>
  );
}

function SectionHeading({
  eyebrow,
  title,
  copy,
  align = "left",
}: {
  eyebrow: string;
  title: string;
  copy?: string;
  align?: "left" | "center";
}) {
  return (
    <div className={`section-heading section-heading--${align}`}>
      <p className="eyebrow">{eyebrow}</p>
      <h2>{title}</h2>
      {copy && <p className="section-heading__copy">{copy}</p>}
    </div>
  );
}

function LoadingCard() {
  return (
    <div className="loading-card" aria-label="Loading profile">
      <span className="skeleton skeleton--title" />
      <span className="skeleton skeleton--line" />
      <span className="skeleton skeleton--line skeleton--short" />
      <span className="skeleton skeleton--metric" />
    </div>
  );
}

function ApiNotice({
  message,
  retry,
}: {
  message: string;
  retry: () => void;
}) {
  return (
    <div className="api-notice" role="alert">
      <CircleHelp size={17} />
      <span>{message}</span>
      <button onClick={retry}>Try again</button>
    </div>
  );
}

export function PortalExperience() {
  const reducedMotion = useReducedMotion();
  const [role, setRole] = useState<PortalRole>("student");
  const [profile, setProfile] = useState<PortalProfile | null>(null);
  const [testimonials, setTestimonials] = useState<Testimonial[]>([]);
  const [projects, setProjects] = useState<WorkProject[]>([]);
  const [allProjects, setAllProjects] = useState<WorkProject[]>([]);
  const [profileLoading, setProfileLoading] = useState(true);
  const [workLoading, setWorkLoading] = useState(true);
  const [contentError, setContentError] = useState("");
  const [workError, setWorkError] = useState("");
  const [reloadKey, setReloadKey] = useState(0);
  const [filter, setFilter] = useState<WorkCategory>("All");
  const [tab, setTab] = useState<ProfileTab>("Work");
  const [expandedProject, setExpandedProject] = useState<string | null>(null);
  const [recruiterView, setRecruiterView] = useState(false);
  const [openMilestone, setOpenMilestone] = useState(0);
  const [activeTestimonial, setActiveTestimonial] = useState(0);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [toast, setToast] = useState("");
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [theme, setTheme] = useState<"light" | "dark">("light");

  const loadProfileContent = useCallback(async () => {
    setProfileLoading(true);
    setContentError("");
    try {
      const [nextProfile, nextTestimonials] = await Promise.all([
        getProfile("you"),
        getTestimonials(),
      ]);
      setProfile(nextProfile);
      setTestimonials(nextTestimonials);
    } catch (error) {
      setContentError(error instanceof Error ? error.message : "The portal data could not be loaded.");
    } finally {
      setProfileLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadProfileContent();
  }, [loadProfileContent, reloadKey]);

  useEffect(() => {
    let active = true;
    setWorkLoading(true);
    setWorkError("");
    getWork(filter)
      .then((result) => {
        if (!active) return;
        setProjects(result);
        if (filter === "All") setAllProjects(result);
      })
      .catch((error: unknown) => {
        if (!active) return;
        setWorkError(error instanceof Error ? error.message : "Work samples could not be loaded.");
      })
      .finally(() => {
        if (active) setWorkLoading(false);
      });
    return () => {
      active = false;
    };
  }, [filter, reloadKey]);

  useEffect(() => {
    if (!toast) return;
    const timer = window.setTimeout(() => setToast(""), 3200);
    return () => window.clearTimeout(timer);
  }, [toast]);

  const retry = () => setReloadKey((value) => value + 1);
  const openRegistration = (selectedRole = role) => {
    setRole(selectedRole);
    setDialogOpen(true);
  };

  const shareProfile = async () => {
    const profileUrl = `${window.location.origin}/p/${profile?.handle ?? "you"}`;
    try {
      await navigator.clipboard.writeText(profileUrl);
      setToast("Profile link copied. Ready to share.");
    } catch {
      setToast("Clipboard access is unavailable in this browser.");
    }
  };

  const visibleProfile = profile ?? (mocksEnabled ? mockProfile : null);
  const currentCopy = portalCopy[role];
  const navLinks = [
    { href: "#journey", label: "The path" },
    { href: "#work", label: "The work" },
    { href: "#compare", label: "Why now" },
    { href: "#stories", label: "Stories" },
  ];

  return (
    <div className="portal-shell" data-theme={theme}>
      <header className="site-header">
        <Link className="brand" href="#top" aria-label="Dayzero home">
          <span className="brand-mark"><span /><span /><span /></span>
          <span className="brand-name">dayzero<span>.</span></span>
        </Link>
        <nav className={`site-nav${mobileMenuOpen ? " site-nav--open" : ""}`} aria-label="Main navigation">
          {navLinks.map((item) => (
            <a key={item.href} href={item.href} onClick={() => setMobileMenuOpen(false)}>{item.label}</a>
          ))}
          <button className="nav-register" onClick={() => openRegistration()}>
            Register <ArrowUpRight size={14} />
          </button>
          <button
            className="theme-toggle"
            aria-label={`Switch to ${theme === "light" ? "dark" : "light"} theme`}
            aria-pressed={theme === "dark"}
            onClick={() => setTheme((current) => current === "light" ? "dark" : "light")}
          >
            {theme === "light" ? <Moon size={16} /> : <Sun size={16} />}
          </button>
        </nav>
        <button
          className="mobile-menu-button"
          aria-label={mobileMenuOpen ? "Close menu" : "Open menu"}
          aria-expanded={mobileMenuOpen}
          onClick={() => setMobileMenuOpen((open) => !open)}
        >
          {mobileMenuOpen ? <X size={20} /> : <Menu size={20} />}
        </button>
      </header>

      <div className="announcement">
        <Sparkles size={14} />
        <span>FOUNDATION DAY</span>
        <span className="announcement-dot">·</span>
        <a href="#stories">Read the story <ArrowUpRight size={13} /></a>
      </div>

      <main>
        <div className="journey-backdrop" id="journey">
          <ParticleJourney />
          <section className="hero-section page-width" id="top">
            <div className="hero-copy">
              <div className="role-switch" role="group" aria-label="Choose your perspective">
                <button
                  className={role === "student" ? "role-switch__button is-active" : "role-switch__button"}
                  onClick={() => setRole("student")}
                >
                  I&apos;m a student
                </button>
                <button
                  className={role === "hiring" ? "role-switch__button is-active" : "role-switch__button"}
                  onClick={() => setRole("hiring")}
                >
                  I&apos;m hiring
                </button>
              </div>
              <motion.p
                className="hero-kicker"
                key={currentCopy.kicker}
                initial={reducedMotion ? false : { opacity: 0, y: 7 }}
                animate={{ opacity: 1, y: 0 }}
              >
                {currentCopy.kicker}
              </motion.p>
              <h1>Day 0 <span>ready.</span></h1>
              <p className="hero-description">{currentCopy.subhead}</p>
              <div className="hero-actions">
                <button className="button button--primary" onClick={() => openRegistration()}>
                  Register <ArrowRight size={17} />
                </button>
                <a className="button button--quiet" href="#journey-stages">
                  See how it works <ArrowDown size={15} />
                </a>
              </div>
              <div className="hero-proofline">
                <div className="avatar-stack" aria-hidden="true">
                  <span className="avatar avatar--violet">A</span>
                  <span className="avatar avatar--peach">M</span>
                  <span className="avatar avatar--mint">J</span>
                  <span className="avatar avatar--blue">R</span>
                </div>
                <p><b>Built by doing.</b> Ready by showing.</p>
              </div>
            </div>

            <Reveal className="hero-preview-wrap" delay={0.15}>
              <div className="hero-orbit-label"><span className="live-dot" /> YOUR WORK, IN MOTION</div>
              <div className="hero-preview-card">
                <div className="preview-topline">
                  <div className="preview-person">
                    <span className="avatar avatar--large avatar--violet">{visibleProfile?.name.slice(0, 1) ?? "A"}</span>
                    <div><b>{visibleProfile?.name ?? "Your profile"}</b><small>{visibleProfile?.headline ?? "Your next proof starts here"}</small></div>
                  </div>
                  <span className="open-badge"><i /> OPEN TO WORK</span>
                </div>
                <div className="preview-metric">
                  <span className="preview-metric__number">{visibleProfile?.shippedThisMonth ?? "—"}</span>
                  <div><b>shipped this month</b><small>Work that moved a real outcome</small></div>
                  <ArrowUpRight size={17} />
                </div>
                <div className="deliverable-list">
                  <div className="deliverable-heading"><span>RECENT DELIVERABLES</span><span>THIS MONTH</span></div>
                  {shippedDeliverables.map((item, index) => (
                    <div className="deliverable-row" key={item.title}>
                      <span className={`deliverable-icon deliverable-icon--${index}`}><FileCheck2 size={16} /></span>
                      <div><b>{item.title}</b><small>{item.category}</small></div>
                      <span className="deliverable-detail">{item.detail}</span>
                    </div>
                  ))}
                </div>
                <div className="preview-footer"><span><Check size={13} /> Reviewed by a mentor</span><span>Proof builds over time <ArrowRight size={13} /></span></div>
              </div>
              <div className="floating-proof floating-proof--left"><span className="floating-proof__icon"><Star size={15} fill="currentColor" /></span><span><b>4.9</b><small>mentor score</small></span></div>
              <div className="floating-proof floating-proof--right"><span className="floating-proof__icon floating-proof__icon--green"><Check size={15} /></span><span><b>Verified</b><small>work, not claims</small></span></div>
            </Reveal>
            <div className="hero-scroll-hint"><span /> SCROLL TO SEE THE STORY</div>
          </section>

          <section className="role-strip" aria-label="Explore career tracks">
            <p>WORK THAT MAPS TO</p>
            <div className="ticker-window">
              <motion.div
                className="ticker-track"
                animate={reducedMotion ? undefined : { x: ["0%", "-50%"] }}
                transition={{ duration: 32, repeat: Infinity, ease: "linear" }}
              >
                {[...roleTicker, ...roleTicker].map((item, index) => (
                  <span className="ticker-item" key={`${item}-${index}`}><i />{item}</span>
                ))}
              </motion.div>
            </div>
          </section>

          <section className="progression-section page-width" id="progression">
            <div className="progression-heading" id="journey-stages">
              <SectionHeading
                eyebrow="A PATH THAT ADDS UP"
                title="How a student becomes a capsule."
                copy="Four clear steps. One growing body of work. Every stage leaves you with something you can show."
              />
              <span className="progression-note"><Layers3 size={15} /> LEARN → PROVE → WORK → PROOF</span>
            </div>
            <div className="stage-list">
              {journeyStages.map((stage, index) => (
                <Reveal key={stage.number} className={`stage-row stage-row--${index % 2 ? "reverse" : "normal"}`}>
                  <div className="stage-copy">
                    <div className="stage-index"><span>{stage.number}</span><i /></div>
                    <p className="eyebrow">{stage.label}</p>
                    <h3>{stage.title}</h3>
                    <p className="stage-body">{stage.body}</p>
                    <p className="stage-detail"><Check size={14} /> {stage.detail}</p>
                  </div>
                  <div className="stage-art"><StageMockup stage={index + 1} /></div>
                </Reveal>
              ))}
            </div>
          </section>
        </div>

        <section className="profile-section section-pad" id="work">
          <div className="page-width">
            <Reveal>
              <SectionHeading
                eyebrow="NOT ANOTHER PORTFOLIO TEMPLATE"
                title="Proof of Work, in context."
                copy="A living profile of what you shipped, how you worked, and what your teammates can vouch for."
                align="center"
              />
            </Reveal>
            <Reveal className="profile-browser">
              <div className="browser-chrome">
                <div className="browser-dots"><i /><i /><i /></div>
                <div className="browser-address"><span className="lock-symbol">⌑</span> app.yourdomain.com/p/{visibleProfile?.handle ?? "you"}</div>
                <div className="browser-chrome__end"><span className="browser-secure"><Check size={12} /> VERIFIED PROFILE</span></div>
              </div>
              <div className="profile-app">
                {contentError && <ApiNotice message={contentError} retry={retry} />}
                <div className="profile-top">
                  <div className="profile-identity">
                    <div className="profile-avatar">{visibleProfile?.name.slice(0, 1) ?? "A"}<span><Check size={11} /></span></div>
                    <div>
                      {profileLoading ? <span className="skeleton skeleton--profile-name" /> : <h3>{visibleProfile?.name ?? "Profile preview"}</h3>}
                      <p>{visibleProfile?.headline ?? "Your work story goes here"}</p>
                      <div className="profile-meta"><span><i /> {visibleProfile?.status ?? "Profile preview"}</span><span>{visibleProfile?.location ?? "Your location"}</span></div>
                    </div>
                  </div>
                  <div className="profile-actions">
                    <button className={recruiterView ? "button button--soft is-selected" : "button button--soft"} onClick={() => setRecruiterView((value) => !value)}>
                      <Eye size={15} /> {recruiterView ? "Recruiter view on" : "Recruiter view"}
                    </button>
                    <button className="button button--outline" onClick={() => void shareProfile()}><Share2 size={15} /> Share profile</button>
                  </div>
                </div>
                {recruiterView && (
                  <div className="recruiter-banner"><Sparkles size={14} /> Recruiter view shows the work, feedback, and skills first.</div>
                )}
                <div className="profile-summary">
                  <div><b>{visibleProfile?.shippedThisMonth ?? "—"}</b><span>shipped this month</span></div>
                  <div><b>{allProjects.length || "—"}</b><span>work samples</span></div>
                  <div><b>{visibleProfile?.capsule ?? "Loading capsule…"}</b><span>team capsule</span></div>
                  <div><b>{visibleProfile?.averageMentorScore.toFixed(1) ?? "—"} <Star size={13} fill="currentColor" /></b><span>average mentor score</span></div>
                </div>
                <div className="profile-tabs" role="tablist" aria-label="Profile sections">
                  {(["Work", "Reviews", "Skills", "Activity"] as ProfileTab[]).map((item) => (
                    <button
                      className={tab === item ? "profile-tab is-active" : "profile-tab"}
                      key={item}
                      role="tab"
                      aria-selected={tab === item}
                      onClick={() => setTab(item)}
                    >
                      {item}
                      {tab === item && <motion.span layoutId="profile-tab-indicator" className="profile-tab__indicator" transition={{ type: "spring", stiffness: 420, damping: 34 }} />}
                    </button>
                  ))}
                </div>
                <div className="profile-content" role="tabpanel">
                  {tab === "Work" && (
                    <>
                      <div className="work-toolbar">
                        <div><h4>Selected work</h4><p>Real briefs. Thoughtful reviews. Measurable outcomes.</p></div>
                        <div className="filter-row" aria-label="Filter work by category">
                          {workCategories.map((category) => (
                            <button
                              className={filter === category ? "filter-pill is-active" : "filter-pill"}
                              key={category}
                              onClick={() => {
                                setFilter(category);
                                setExpandedProject(null);
                              }}
                            >
                              {category}
                            </button>
                          ))}
                        </div>
                      </div>
                      {workError && <ApiNotice message={workError} retry={retry} />}
                      {workLoading ? (
                        <div className="project-grid">
                          {[0, 1, 2].map((item) => <LoadingCard key={item} />)}
                        </div>
                      ) : projects.length === 0 ? (
                        <div className="empty-state">No projects in this category yet.</div>
                      ) : (
                        <div className="project-grid">
                          {projects.map((project) => {
                            const expanded = expandedProject === project.id;
                            return (
                              <motion.article
                                className={`project-card${expanded ? " project-card--expanded" : ""}`}
                                key={project.id}
                                layout
                                whileHover={reducedMotion ? undefined : { y: -3 }}
                                transition={{ duration: 0.2 }}
                              >
                                <div className="project-card__top"><span className={`category-tag category-tag--${project.category.toLowerCase()}`}>{project.category}</span><span className="project-date">{project.date}</span></div>
                                <h5>{project.title}</h5>
                                <p className="project-org">{project.organization}</p>
                                <p className="project-description">{project.description}</p>
                                <div className="project-rating"><span><Star size={14} fill="currentColor" /> {project.mentorScore.toFixed(1)}</span><small>MENTOR REVIEW</small></div>
                                <div className="project-skills">{project.skills.map((skill) => <span key={skill}>{skill}</span>)}</div>
                                <button
                                  className="project-expand"
                                  aria-expanded={expanded}
                                  onClick={() => setExpandedProject(expanded ? null : project.id)}
                                >
                                  {expanded ? "Hide metrics" : "See outcome metrics"}
                                  <ChevronDown size={15} className={expanded ? "chevron-up" : ""} />
                                </button>
                                <AnimatePresence initial={false}>
                                  {expanded && (
                                    <motion.div
                                      className="project-metrics"
                                      initial={reducedMotion ? false : { height: 0, opacity: 0 }}
                                      animate={{ height: "auto", opacity: 1 }}
                                      exit={{ height: 0, opacity: 0 }}
                                    >
                                      {project.metrics.map((metric) => <div key={metric.label}><b>{metric.value}</b><span>{metric.label}</span></div>)}
                                    </motion.div>
                                  )}
                                </AnimatePresence>
                              </motion.article>
                            );
                          })}
                        </div>
                      )}
                    </>
                  )}
                  {tab === "Reviews" && (
                    <div className="review-grid">
                      {testimonials.map((item) => (
                        <article className="review-card" key={item.id}>
                          <Quote size={19} />
                          <p>“{item.quote}”</p>
                          <div><span className={`avatar avatar--${item.color}`}>{item.initials}</span><span><b>{item.name}</b><small>{item.role}</small></span></div>
                        </article>
                      ))}
                    </div>
                  )}
                  {tab === "Skills" && (
                    <div className="skills-panel">
                      <div><p className="eyebrow">SKILLS WITH RECEIPTS</p><h4>Built through shipped work.</h4><p>Each skill is connected to projects and reviews, not just self-reported.</p></div>
                      <div className="skills-list">
                        {(visibleProfile?.skills ?? []).map((skill, index) => (
                          <div className="skill-row" key={skill}><span>{skill}</span><div><i style={{ width: `${88 - index * 9}%` }} /></div><small>{allProjects[index % Math.max(allProjects.length, 1)]?.category ?? "REVIEWED"}</small></div>
                        ))}
                      </div>
                    </div>
                  )}
                  {tab === "Activity" && (
                    <div className="activity-list">
                      {allProjects.map((project) => (
                        <div className="activity-item" key={project.id}><span className="activity-check"><Check size={13} /></span><div><b>{project.title}</b><p>{project.organization} · {project.date}</p></div><span className="activity-score"><Star size={13} fill="currentColor" /> {project.mentorScore.toFixed(1)}</span></div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
              <div className="browser-bottom"><span><Check size={13} /> This profile is a live demo with sample work.</span><span>Private by default · Shared by you</span></div>
            </Reveal>
            <div className="profile-note"><Copy size={14} /> Your profile grows as your work does—share only when you&apos;re ready.</div>
          </div>
        </section>

        <section className="compare-section section-pad" id="compare">
          <div className="page-width">
            <Reveal>
              <SectionHeading
                eyebrow="SAME AMBITION. DIFFERENT MOMENTUM."
                title="From “maybe ready” to Day 0 ready."
                copy="A clearer path doesn't skip the learning. It makes every month count."
                align="center"
              />
            </Reveal>
            <div className="comparison">
              <div className="comparison-header">
                <div className="comparison-side comparison-side--traditional"><span className="comparison-icon"><Layers3 size={17} /></span><div><small>THE USUAL WAY</small><h3>Still getting ready</h3></div><span className="comparison-time">+3–6 months</span></div>
                <div className="comparison-header__arrow"><ArrowRight size={18} /></div>
                <div className="comparison-side comparison-side--platform"><span className="comparison-icon"><Sparkles size={17} /></span><div><small>THE DAYZERO WAY</small><h3>Ready by showing</h3></div><span className="comparison-time">Day 0 ready</span></div>
              </div>
              <div className="timeline">
                {comparisonMilestones.map((milestone, index) => {
                  const isOpen = openMilestone === index;
                  return (
                    <div className={`timeline-row${isOpen ? " timeline-row--open" : ""}`} key={milestone.month}>
                      <button
                        className="timeline-trigger"
                        aria-expanded={isOpen}
                        onClick={() => setOpenMilestone(isOpen ? -1 : index)}
                      >
                        <span className="timeline-month">{milestone.month}</span>
                        <span className="timeline-summary">{isOpen ? "Milestone detail" : "See what changes"}</span>
                        <ChevronDown size={16} className={isOpen ? "chevron-up" : ""} />
                      </button>
                      <AnimatePresence initial={false}>
                        {isOpen && (
                          <motion.div
                            className="timeline-detail"
                            initial={reducedMotion ? false : { height: 0, opacity: 0 }}
                            animate={{ height: "auto", opacity: 1 }}
                            exit={{ height: 0, opacity: 0 }}
                          >
                            <p><span className="timeline-dot timeline-dot--muted" />{milestone.traditional}</p>
                            <p><span className="timeline-dot" />{milestone.platform}</p>
                          </motion.div>
                        )}
                      </AnimatePresence>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>
        </section>

        <section className="stories-section section-pad" id="stories">
          <div className="page-width">
            <Reveal className="stories-heading">
              <div><p className="eyebrow">NOT JUST A FIRST JOB</p><h2>Small wins. Real momentum.</h2></div>
              <div className="stories-controls">
                <span>{testimonials.length ? `0${activeTestimonial + 1} / 0${testimonials.length}` : "STORIES"}</span>
                <button className="icon-button" aria-label="Previous story" onClick={() => setActiveTestimonial((value) => Math.max(0, value - 1))}><ArrowRight className="arrow-flip" size={17} /></button>
                <button className="icon-button" aria-label="Next story" onClick={() => setActiveTestimonial((value) => (value + 1) % Math.max(testimonials.length, 1))}><ArrowRight size={17} /></button>
              </div>
            </Reveal>
            {testimonials.length > 0 ? (
              <div className="testimonials-stream">
                {testimonials.map((item, index) => (
                  <motion.button
                    className={`testimonial-card${activeTestimonial === index ? " is-active" : ""}`}
                    key={item.id}
                    onClick={() => setActiveTestimonial(index)}
                    whileHover={reducedMotion ? undefined : { y: -4 }}
                    aria-pressed={activeTestimonial === index}
                  >
                    <span className={`testimonial-mark testimonial-mark--${item.color}`}><Quote size={17} /></span>
                    <p>“{item.quote}”</p>
                    <span className="testimonial-author"><span className={`avatar avatar--${item.color}`}>{item.initials}</span><span><b>{item.name}</b><small>{item.role}</small></span><ArrowUpRight size={15} /></span>
                  </motion.button>
                ))}
              </div>
            ) : (
              <div className="testimonial-empty">Stories are loading. Please check back shortly.</div>
            )}
          </div>
        </section>

        <section className="final-cta">
          <div className="final-cta__orb" aria-hidden="true" />
          <div className="page-width final-cta__content">
            <Reveal>
              <p className="eyebrow">YOUR NEXT STEP IS A SMALL ONE</p>
              <h2>Don&apos;t wait to feel ready.<br /><span>Build the proof.</span></h2>
              <p>Start with one skill. Ship one thing. Let the work open the next door.</p>
              <button className="button button--light" onClick={() => openRegistration()}>
                {currentCopy.cta} <ArrowRight size={17} />
              </button>
              <div className="cta-reassurance"><Check size={14} /> Thoughtful pace <i /> Real feedback <i /> Your work stays yours</div>
            </Reveal>
          </div>
        </section>
      </main>

      <footer className="site-footer page-width">
        <Link className="brand" href="#top"><span className="brand-mark"><span /><span /><span /></span><span className="brand-name">dayzero<span>.</span></span></Link>
        <p>Build the proof. Be ready for what&apos;s next.</p>
        <div className="footer-links">
          <a href="#journey">How it works</a>
          <a href="#work">Proof of Work</a>
          <button onClick={() => openRegistration()}>Register <ArrowUpRight size={12} /></button>
        </div>
        <small>© {new Date().getFullYear()} Dayzero · Made for the next generation of builders.</small>
      </footer>

      <RegistrationDialog open={dialogOpen} role={role} onClose={() => setDialogOpen(false)} />
      <AnimatePresence>
        {toast && (
          <motion.div className="toast-message" role="status" initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: 10 }}>
            <Check size={16} /> {toast}
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
