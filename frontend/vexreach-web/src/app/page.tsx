"use client";

import { useState } from "react";
import { CinematicScrollExperience } from "@/components/experience/CinematicScrollExperience";
import { ArchitectureSection } from "@/components/sections/ArchitectureSection";
import { CapabilitiesSection } from "@/components/sections/CapabilitiesSection";
import { FooterSection } from "@/components/sections/FooterSection";
import { HeroSection } from "@/components/sections/HeroSection";
import { InteractiveDemosSection } from "@/components/sections/InteractiveDemosSection";
import { LiveIntegrationPanel } from "@/components/sections/LiveIntegrationPanel";
import { Navbar } from "@/components/ui/Navbar";

export default function VEXReachHomePage() {
  const [backendConnected, setBackendConnected] = useState<boolean | null>(null);

  return (
    <div className="min-h-screen bg-graphite text-signal-ice">
      <Navbar backendConnected={backendConnected} />
      <main id="main-content" tabIndex={-1} className="focus:outline-none">
        <HeroSection />
        <CinematicScrollExperience />
        <CapabilitiesSection />
        <InteractiveDemosSection />
        <ArchitectureSection />
        <LiveIntegrationPanel onStatusChange={setBackendConnected} />
      </main>
      <FooterSection />
    </div>
  );
}
