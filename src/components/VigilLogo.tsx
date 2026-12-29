interface VigilLogoProps {
  size?: number;
}

export function VigilLogo({ size = 34 }: VigilLogoProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 256 256"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-label="Vigil Logo"
    >
      <defs>
        <linearGradient id="vl-bg" x1="24" y1="16" x2="232" y2="240" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#131e36" />
          <stop offset="100%" stopColor="#090e1c" />
        </linearGradient>
        <linearGradient id="vl-border" x1="32" y1="20" x2="224" y2="236" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#22d3ee" />
          <stop offset="52%" stopColor="#38bdf8" />
          <stop offset="100%" stopColor="#6366f1" />
        </linearGradient>
        <linearGradient id="vl-left" x1="64" y1="74" x2="128" y2="196" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#67e8f9" />
          <stop offset="100%" stopColor="#0ea5e9" />
        </linearGradient>
        <linearGradient id="vl-right" x1="192" y1="74" x2="128" y2="196" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#818cf8" />
          <stop offset="100%" stopColor="#4f46e5" />
        </linearGradient>
        <linearGradient id="vl-core" x1="128" y1="72" x2="128" y2="132" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#f0f9ff" />
          <stop offset="100%" stopColor="#38bdf8" />
        </linearGradient>
      </defs>
      <path
        d="M128 16L222 52V128C222 183 179 224 128 240C77 224 34 183 34 128V52L128 16Z"
        fill="url(#vl-bg)"
        stroke="url(#vl-border)"
        strokeWidth="10"
        strokeLinejoin="round"
      />
      <path
        d="M128 34L204 63V126C204 171 169 205 128 219C87 205 52 171 52 126V63L128 34Z"
        fill="#0d1528"
        fillOpacity="0.72"
        stroke="#1e293b"
        strokeWidth="2"
      />
      <polygon points="74,80 100,80 128,154 128,194 74,80" fill="url(#vl-left)" />
      <polygon points="182,80 156,80 128,154 128,194 182,80" fill="url(#vl-right)" />
      <polygon points="128,74 146,102 128,130 110,102" fill="url(#vl-core)" />
      <polygon points="128,90 136,102 128,114 120,102" fill="#0b1120" />
    </svg>
  );
}
