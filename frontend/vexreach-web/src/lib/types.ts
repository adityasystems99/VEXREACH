export const workCategories = [
  "All",
  "Capsule",
  "Sprint",
  "Internship",
  "Society",
  "Hackathon",
] as const;

export type WorkCategory = (typeof workCategories)[number];
export type PortalRole = "student" | "hiring";
export type ProfileTab = "Work" | "Reviews" | "Skills" | "Activity";

export interface PortalProfile {
  handle: string;
  name: string;
  headline: string;
  location: string;
  status: "Open to opportunities" | "Currently working";
  shippedThisMonth: number;
  shippedLabel: string;
  averageMentorScore: number;
  capsule: string;
  skills: string[];
  focusAreas: string[];
}

export interface WorkMetric {
  label: string;
  value: string;
}

export interface WorkProject {
  id: string;
  title: string;
  category: Exclude<WorkCategory, "All">;
  organization: string;
  description: string;
  mentorScore: number;
  date: string;
  metrics: WorkMetric[];
  skills: string[];
}

export interface Testimonial {
  id: string;
  quote: string;
  name: string;
  role: string;
  initials: string;
  color: string;
}

export interface RegistrationInput {
  name: string;
  email: string;
  intent: PortalRole;
}

export interface RegistrationResult {
  id: string;
  message: string;
}
