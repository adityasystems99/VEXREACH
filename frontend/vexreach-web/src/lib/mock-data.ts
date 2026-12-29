import type { PortalProfile, PortalRole, Testimonial, WorkProject } from "@/lib/types";

export const portalCopy: Record<PortalRole, { kicker: string; subhead: string; cta: string }> = {
  student: {
    kicker: "Your next chapter starts before graduation.",
    subhead:
      "Learn the craft. Ship work with a real team. Walk into your first day with proof.",
    cta: "Register as a student",
  },
  hiring: {
    kicker: "Meet people who have already done the work.",
    subhead:
      "See reviewed projects, team habits, and measurable outcomes before the first interview.",
    cta: "Meet the talent",
  },
};

export const roleTicker = [
  "SDE",
  "Data Analytics",
  "GTM Strategy",
  "RevOps",
  "Founder’s Office",
  "Growth",
  "Product",
  "Design",
  "Research",
];

export const shippedDeliverables = [
  { title: "Churn dashboard", category: "PRODUCT ANALYTICS", detail: "−32% decision time" },
  { title: "Weekly revenue report", category: "REVOPS SPRINT", detail: "4 hrs saved / week" },
  { title: "Market sizing", category: "BUILD WEEKEND", detail: "18 interviews synthesized" },
];

export const journeyStages = [
  {
    number: "01",
    label: "LEARN",
    title: "Build the fundamentals.",
    body: "Short, applied modules turn classroom concepts into skills you can use on a team.",
    detail: "Learn by doing, with a mentor in your corner.",
  },
  {
    number: "02",
    label: "PROVE",
    title: "Make the work visible.",
    body: "Career sprints give you a clear brief, a real deadline, and feedback you can act on.",
    detail: "Every sprint ends with something shipped.",
  },
  {
    number: "03",
    label: "WORK",
    title: "Ship alongside a team.",
    body: "Join a small capsule, own a piece of a shared outcome, and learn how good teams move.",
    detail: "Real collaboration. Clear ownership.",
  },
  {
    number: "04",
    label: "PROOF",
    title: "Carry your proof with you.",
    body: "Reviewed work, mentor notes, and outcomes become a living profile you can share.",
    detail: "Not another claim. A body of work.",
  },
];

export const comparisonMilestones = [
  {
    month: "Month 1",
    traditional: "Collect course notes and start searching for a first opportunity.",
    platform: "Pick a skill track, finish an applied module, and get mentor feedback.",
  },
  {
    month: "Month 3",
    traditional: "Add another certificate; still figuring out what hiring teams value.",
    platform: "Ship a sprint deliverable and explain the decisions behind it.",
  },
  {
    month: "Month 6",
    traditional: "Apply broadly with a CV that lists skills but has little proof.",
    platform: "Join a capsule and contribute to a shared team outcome.",
  },
  {
    month: "Month 9",
    traditional: "Prepare for interviews while waiting for the first real project.",
    platform: "Build a reviewed portfolio with measurable work and references.",
  },
  {
    month: "Month 12",
    traditional: "Start the role and learn the day-to-day from scratch.",
    platform: "Walk in ready to contribute from Day 0.",
  },
];

export const mockProfile: PortalProfile = {
  handle: "you",
  name: "Aarav Mehta",
  headline: "Product-minded builder · Data & Growth",
  location: "Bengaluru, India",
  status: "Open to opportunities",
  shippedThisMonth: 3,
  shippedLabel: "real deliverables shipped this month",
  averageMentorScore: 4.8,
  capsule: "Northstar · Growth pod",
  skills: ["SQL", "Product analytics", "Experiment design", "Storytelling"],
  focusAreas: ["Data Analytics", "Growth", "Product"],
};

export const mockWork: WorkProject[] = [
  {
    id: "churn-dashboard",
    title: "Churn dashboard",
    category: "Capsule",
    organization: "Northstar · Growth pod",
    description:
      "Built a cohort view that helped a three-person team spot at-risk accounts two weeks earlier.",
    mentorScore: 4.9,
    date: "May 2025",
    metrics: [
      { label: "Accounts reviewed", value: "2,840" },
      { label: "Earlier signal", value: "14 days" },
      { label: "Decision time", value: "−32%" },
    ],
    skills: ["SQL", "Looker", "Product analytics"],
  },
  {
    id: "revenue-report",
    title: "Weekly revenue report",
    category: "Sprint",
    organization: "Career sprint · RevOps",
    description:
      "Turned a noisy spreadsheet into a repeatable weekly revenue story for a mock SaaS team.",
    mentorScore: 4.8,
    date: "Apr 2025",
    metrics: [
      { label: "Sources unified", value: "5" },
      { label: "Reporting time saved", value: "4 hrs/wk" },
      { label: "Forecast variance", value: "−18%" },
    ],
    skills: ["Sheets", "SQL", "Revenue operations"],
  },
  {
    id: "market-sizing",
    title: "Market sizing: creator tools",
    category: "Hackathon",
    organization: "Build Weekend · 2025",
    description:
      "Sized an emerging category from the bottom up and presented a clear beachhead recommendation.",
    mentorScore: 4.7,
    date: "Mar 2025",
    metrics: [
      { label: "Interviews", value: "18" },
      { label: "Segments mapped", value: "6" },
      { label: "Final pitch", value: "Top 5" },
    ],
    skills: ["Research", "Market sizing", "Communication"],
  },
  {
    id: "onboarding-analysis",
    title: "Onboarding drop-off analysis",
    category: "Internship",
    organization: "Fieldnotes · Product",
    description:
      "Mapped the first-week funnel and shipped three testable improvements with the product team.",
    mentorScore: 4.9,
    date: "Feb 2025",
    metrics: [
      { label: "Funnel steps", value: "8" },
      { label: "Opportunities found", value: "3" },
      { label: "Activation lift", value: "+11%" },
    ],
    skills: ["Amplitude", "Funnel analysis", "Experiment design"],
  },
  {
    id: "society-ops",
    title: "Society event ops kit",
    category: "Society",
    organization: "Analytics Society",
    description:
      "Created a lightweight operating system for events, sponsors, and volunteer hand-offs.",
    mentorScore: 4.6,
    date: "Jan 2025",
    metrics: [
      { label: "Events supported", value: "7" },
      { label: "Volunteer hours", value: "120+" },
      { label: "Show-up rate", value: "+26%" },
    ],
    skills: ["Operations", "Notion", "Stakeholder management"],
  },
];

export const mockTestimonials: Testimonial[] = [
  {
    id: "devika",
    quote:
      "I stopped saying I was interested in analytics and started showing the decisions I could already make.",
    name: "Devika S.",
    role: "Analyst, early-stage SaaS",
    initials: "DS",
    color: "lilac",
  },
  {
    id: "rohan",
    quote:
      "The work was real, the feedback was specific, and the team learned how to ship together.",
    name: "Rohan K.",
    role: "Capsule lead · Product",
    initials: "RK",
    color: "peach",
  },
  {
    id: "maya",
    quote:
      "A portfolio of reviewed work gave me a better first conversation than another line on my CV.",
    name: "Maya R.",
    role: "Growth associate",
    initials: "MR",
    color: "mint",
  },
];
