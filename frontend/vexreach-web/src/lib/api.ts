import {
  mockProfile,
  mockTestimonials,
  mockWork,
} from "@/lib/mock-data";
import type {
  PortalProfile,
  RegistrationInput,
  RegistrationResult,
  Testimonial,
  WorkCategory,
  WorkProject,
} from "@/lib/types";

export const mocksEnabled = process.env.NEXT_PUBLIC_USE_MOCKS !== "false";
const API_URL = process.env.NEXT_PUBLIC_API_URL?.replace(/\/+$/, "");

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status?: number,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  if (!API_URL) {
    throw new ApiError(
      "Live API mode is enabled, but NEXT_PUBLIC_API_URL is not configured.",
    );
  }

  let response: Response;
  try {
    response = await fetch(`${API_URL}${path}`, {
      ...init,
      headers: {
        Accept: "application/json",
        ...(init?.body ? { "Content-Type": "application/json" } : {}),
        ...init?.headers,
      },
      cache: "no-store",
      signal: AbortSignal.timeout(8_000),
    });
  } catch (error) {
    const message =
      error instanceof Error ? error.message : "The request could not be completed.";
    throw new ApiError(`Could not reach the portal API: ${message}`);
  }

  if (!response.ok) {
    throw new ApiError(`Portal API returned HTTP ${response.status}.`, response.status);
  }

  try {
    return (await response.json()) as T;
  } catch {
    throw new ApiError("The portal API returned invalid JSON.", response.status);
  }
}

const delay = (duration: number) =>
  new Promise<void>((resolve) => window.setTimeout(resolve, duration));

export async function getProfile(handle = "you"): Promise<PortalProfile> {
  if (mocksEnabled) {
    await delay(240);
    return { ...mockProfile, handle };
  }
  return request<PortalProfile>(`/api/profile/${encodeURIComponent(handle)}`);
}

export async function getWork(category: WorkCategory): Promise<WorkProject[]> {
  if (mocksEnabled) {
    await delay(180);
    return category === "All"
      ? [...mockWork]
      : mockWork.filter((project) => project.category === category);
  }
  return request<WorkProject[]>(`/api/work?category=${encodeURIComponent(category)}`);
}

export async function getTestimonials(): Promise<Testimonial[]> {
  if (mocksEnabled) {
    await delay(180);
    return [...mockTestimonials];
  }
  return request<Testimonial[]>("/api/testimonials");
}

export async function register(input: RegistrationInput): Promise<RegistrationResult> {
  if (mocksEnabled) {
    await delay(420);
    return {
      id: `demo-${Date.now()}`,
      message: `Thanks, ${input.name.split(" ")[0]}. Demo mode is on; connect the portal API to submit this request.`,
    };
  }
  return request<RegistrationResult>("/api/register", {
    method: "POST",
    body: JSON.stringify(input),
  });
}
