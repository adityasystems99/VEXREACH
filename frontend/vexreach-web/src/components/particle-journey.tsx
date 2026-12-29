"use client";

import { useEffect, useRef, useState } from "react";
import * as THREE from "three";

const clamp = (value: number, min: number, max: number) =>
  Math.min(max, Math.max(min, value));

export function ParticleJourney() {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const [fallback, setFallback] = useState(false);

  useEffect(() => {
    const canvas = canvasRef.current;
    const observedSection = document.getElementById("journey");
    if (!canvas || !observedSection) return;

    const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reducedMotion) {
      setFallback(true);
      return;
    }

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({
        canvas,
        alpha: true,
        antialias: false,
        powerPreference: "low-power",
      });
    } catch {
      setFallback(true);
      return;
    }

    const scene = new THREE.Scene();
    const camera = new THREE.OrthographicCamera(-5, 5, 3.2, -3.2, 0.1, 50);
    camera.position.z = 10;

    const count = 196;
    const ambient = new Float32Array(count * 3);
    const cluster = new Float32Array(count * 3);
    const ring = new Float32Array(count * 3);
    const sizes = new Float32Array(count);
    const core = new Float32Array(count);
    const phases = new Float32Array(count);

    for (let index = 0; index < count; index += 1) {
      const offset = index * 3;
      const isCore = index === 0;
      const angle = (index / (count - 1)) * Math.PI * 2;
      const group = index % 4;
      const groupAngle = (group / 4) * Math.PI * 2;
      const distance = isCore ? 0 : 0.18 + ((index * 37) % 100) / 300;

      ambient[offset] = isCore ? 0 : (Math.random() - 0.5) * 8.2;
      ambient[offset + 1] = isCore ? 0 : (Math.random() - 0.5) * 5.2;
      ambient[offset + 2] = isCore ? 0 : (Math.random() - 0.5) * 1.4;

      cluster[offset] = isCore ? 0 : Math.cos(groupAngle) * 0.62 + Math.cos(angle) * distance;
      cluster[offset + 1] = isCore ? 0 : Math.sin(groupAngle) * 0.42 + Math.sin(angle) * distance;
      cluster[offset + 2] = 0;

      ring[offset] = Math.cos(angle) * 1.45;
      ring[offset + 1] = Math.sin(angle) * 0.88;
      ring[offset + 2] = 0;
      sizes[index] = isCore ? 0 : Math.random() * 1.5;
      core[index] = isCore ? 1 : 0;
      phases[index] = Math.random() * Math.PI * 2;
    }

    const geometry = new THREE.BufferGeometry();
    geometry.setAttribute("aAmbient", new THREE.BufferAttribute(ambient, 3));
    geometry.setAttribute("aCluster", new THREE.BufferAttribute(cluster, 3));
    geometry.setAttribute("aRing", new THREE.BufferAttribute(ring, 3));
    geometry.setAttribute("aSize", new THREE.BufferAttribute(sizes, 1));
    geometry.setAttribute("aCore", new THREE.BufferAttribute(core, 1));
    geometry.setAttribute("aPhase", new THREE.BufferAttribute(phases, 1));

    const material = new THREE.ShaderMaterial({
      transparent: true,
      depthWrite: false,
      uniforms: {
        uMorph: { value: 0 },
        uTime: { value: 0 },
        uParallax: { value: new THREE.Vector2(0, 0) },
      },
      vertexShader: `
        attribute vec3 aAmbient;
        attribute vec3 aCluster;
        attribute vec3 aRing;
        attribute float aSize;
        attribute float aCore;
        attribute float aPhase;
        uniform float uMorph;
        uniform float uTime;
        uniform vec2 uParallax;
        varying float vAlpha;
        varying float vCore;
        void main() {
          float toCluster = smoothstep(0.02, 0.42, uMorph);
          float toRing = smoothstep(0.48, 0.96, uMorph);
          vec3 point = mix(aAmbient, aCluster, toCluster);
          point = mix(point, aRing, toRing);
          point.xy += uParallax * (0.08 + aCore * 0.15);
          point.y += sin(uTime * 0.45 + aPhase) * 0.012;
          vec4 viewPosition = modelViewMatrix * vec4(point, 1.0);
          gl_Position = projectionMatrix * viewPosition;
          gl_PointSize = mix(1.7 + aSize, 20.0, aCore) * (8.0 / max(1.0, -viewPosition.z));
          vCore = aCore;
          vAlpha = mix(0.18, 0.92, toRing) * (1.0 - aCore) + aCore;
        }
      `,
      fragmentShader: `
        varying float vAlpha;
        varying float vCore;
        void main() {
          float radius = length(gl_PointCoord - vec2(0.5));
          float glow = smoothstep(0.5, 0.04, radius);
          vec3 color = mix(vec3(0.62, 0.48, 0.94), vec3(0.55, 0.24, 0.91), vCore);
          float alpha = glow * vAlpha * mix(0.6, 0.95, vCore);
          gl_FragColor = vec4(color, alpha);
        }
      `,
    });
    const points = new THREE.Points(geometry, material);
    scene.add(points);

    const connections: THREE.Vector3[] = [];
    for (let index = 1; index < 49; index += 1) {
      const offset = index * 3;
      connections.push(
        new THREE.Vector3(cluster[offset], cluster[offset + 1], 0),
        new THREE.Vector3(
          cluster[((index % 48) + 1) * 3],
          cluster[((index % 48) + 1) * 3 + 1],
          0,
        ),
      );
    }
    const lineGeometry = new THREE.BufferGeometry().setFromPoints(connections);
    const lineMaterial = new THREE.LineBasicMaterial({
      color: 0x9c6af2,
      transparent: true,
      opacity: 0,
      depthWrite: false,
    });
    const lines = new THREE.LineSegments(lineGeometry, lineMaterial);
    scene.add(lines);

    const resize = () => {
      const width = Math.max(1, canvas.clientWidth);
      const height = Math.max(1, canvas.clientHeight);
      renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
      renderer.setSize(width, height, false);
      const aspect = width / height;
      camera.left = -3.2 * aspect;
      camera.right = 3.2 * aspect;
      camera.top = 3.2;
      camera.bottom = -3.2;
      camera.updateProjectionMatrix();
    };
    resize();

    const pointer = new THREE.Vector2(0, 0);
    const onPointerMove = (event: PointerEvent) => {
      pointer.set(
        (event.clientX / window.innerWidth - 0.5) * 2,
        (0.5 - event.clientY / window.innerHeight) * 2,
      );
    };
    window.addEventListener("resize", resize);
    window.addEventListener("pointermove", onPointerMove, { passive: true });

    let active = false;
    let frame = 0;
    let startedAt = performance.now();
    const updateMorph = () => {
      const progression = document.getElementById("progression");
      if (!progression) return;
      const bounds = progression.getBoundingClientRect();
      const progress = clamp(
        (window.innerHeight - bounds.top) / (bounds.height + window.innerHeight),
        0,
        1,
      );
      material.uniforms.uMorph.value = progress;
      const inCluster = clamp((progress - 0.12) / 0.25, 0, 1);
      const leavingCluster = clamp((0.88 - progress) / 0.3, 0, 1);
      lineMaterial.opacity = inCluster * leavingCluster * 0.48;
    };
    const animate = (now: number) => {
      if (!active) return;
      frame = window.requestAnimationFrame(animate);
      material.uniforms.uTime.value = (now - startedAt) / 1000;
      material.uniforms.uParallax.value.lerp(pointer, 0.018);
      updateMorph();
      renderer.render(scene, camera);
    };

    const observer = new IntersectionObserver(
      ([entry]) => {
        active = entry.isIntersecting;
        if (active && !frame) {
          startedAt = performance.now();
          frame = window.requestAnimationFrame(animate);
        } else if (!active && frame) {
          window.cancelAnimationFrame(frame);
          frame = 0;
        }
      },
      { threshold: 0 },
    );
    observer.observe(observedSection);
    updateMorph();

    return () => {
      observer.disconnect();
      window.cancelAnimationFrame(frame);
      window.removeEventListener("resize", resize);
      window.removeEventListener("pointermove", onPointerMove);
      geometry.dispose();
      material.dispose();
      lineGeometry.dispose();
      lineMaterial.dispose();
      renderer.dispose();
    };
  }, []);

  return (
    <div className={`particle-journey${fallback ? " particle-journey--fallback" : ""}`} aria-hidden="true">
      {fallback ? (
        <div className="fallback-orbit">
          <span className="fallback-orbit__ring" />
          <span className="fallback-orbit__dot" />
          <span className="fallback-orbit__label">YOU</span>
        </div>
      ) : (
        <>
          <canvas ref={canvasRef} className="particle-journey__canvas" />
          <span className="particle-journey__you">YOU</span>
        </>
      )}
    </div>
  );
}
