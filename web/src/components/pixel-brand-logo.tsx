import * as React from "react";

/**
 * Crisp 16x16 retro pixel-art Freedom winged mecha emblem (pure SVG pixel grid).
 */
export function PixelWingLogo({ className = "size-8" }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 16 16"
      shapeRendering="crispEdges"
      aria-label="FREEDOM-X10"
      className={className}
    >
      {/* Left & Right cobalt/cyan pixel wings */}
      <rect x="0" y="2" width="2" height="2" fill="#00e5ff" />
      <rect x="14" y="2" width="2" height="2" fill="#00e5ff" />
      <rect x="1" y="4" width="3" height="2" fill="#2563eb" />
      <rect x="12" y="4" width="3" height="2" fill="#2563eb" />
      <rect x="0" y="6" width="4" height="2" fill="#00e5ff" />
      <rect x="12" y="6" width="4" height="2" fill="#00e5ff" />
      <rect x="1" y="8" width="3" height="2" fill="#1d4ed8" />
      <rect x="12" y="8" width="3" height="2" fill="#1d4ed8" />
      <rect x="2" y="10" width="2" height="2" fill="#38bdf8" />
      <rect x="12" y="10" width="2" height="2" fill="#38bdf8" />

      {/* Golden V-fin antenna */}
      <rect x="4" y="2" width="2" height="1" fill="#facc15" />
      <rect x="10" y="2" width="2" height="1" fill="#facc15" />
      <rect x="5" y="3" width="2" height="1" fill="#facc15" />
      <rect x="9" y="3" width="2" height="1" fill="#facc15" />
      <rect x="7" y="4" width="2" height="1" fill="#ef4444" />

      {/* White mecha helmet & face */}
      <rect x="6" y="2" width="4" height="2" fill="#e2e8f0" />
      <rect x="5" y="5" width="6" height="5" fill="#f8fafc" />
      <rect x="6" y="10" width="4" height="2" fill="#cbd5e1" />

      {/* Glowing cyber pixel visor eyes */}
      <rect x="5" y="6" width="6" height="2" fill="#0f172a" />
      <rect x="6" y="6" width="1" height="2" fill="#00ff9d" />
      <rect x="9" y="6" width="1" height="2" fill="#00ff9d" />

      {/* Crimson chin & cyber core */}
      <rect x="7" y="9" width="2" height="1" fill="#ef4444" />
      <rect x="6" y="12" width="4" height="2" fill="#1e3a8a" />
      <rect x="7" y="12" width="2" height="1" fill="#00e5ff" />
    </svg>
  );
}
