export interface ProtocolFeatureFlag {
  readonly backendBaseUrl: string | null;
  readonly isMockMode: boolean;
  readonly specStatus: "configurable_draft";
  readonly lastUpdatedNote: string;
}

export const PROTOCOL_ENV: ProtocolFeatureFlag = {
  backendBaseUrl:
    process.env.NEXT_PUBLIC_RELAY_API_BASE_URL &&
    process.env.NEXT_PUBLIC_RELAY_API_BASE_URL.trim().length > 0
      ? process.env.NEXT_PUBLIC_RELAY_API_BASE_URL.trim().replace(/\/+$/, "")
      : null,
  isMockMode:
    !process.env.NEXT_PUBLIC_RELAY_API_BASE_URL ||
    process.env.NEXT_PUBLIC_RELAY_API_BASE_URL.trim().length === 0,
  specStatus: "configurable_draft",
  lastUpdatedNote:
    "All cryptographic primitives, hop counts, and network telemetry remain configurable draft placeholders until protocol specification confirmation.",
};
