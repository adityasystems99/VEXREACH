import { SharedProfile } from "@/components/shared-profile";

export default async function SharedProfileRoute({
  params,
}: {
  params: Promise<{ handle: string }>;
}) {
  const { handle } = await params;
  return <SharedProfile handle={handle} />;
}
