/**
 * Sentry sidebar eye: a monochrome eye whose pupil glances left, right and center
 * on a slow, calm loop while Sentry is enabled. Static otherwise.
 * The pupil moves with transform only; prefers-reduced-motion stops it (styles.css).
 */
export function SentryEye({ active, size = 18 }: { active: boolean; size?: number }) {
  return (
    <span className={active ? "sentry-eye-stack is-on" : "sentry-eye-stack"} aria-hidden="true">
      {/* Disabled state: ordinary eye in the nav text color */}
      <svg className="sentry-eye sentry-eye-off" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <path d="M2.06 12.35a1 1 0 0 1 0-.7 10.75 10.75 0 0 1 19.88 0 1 1 0 0 1 0 .7 10.75 10.75 0 0 1-19.88 0" />
        <circle cx="12" cy="12" r="3" />
      </svg>
      {/* Enabled state: black-and-white eye with a separately animated pupil */}
      <svg className="sentry-eye sentry-eye-on" width={size} height={size} viewBox="0 0 24 24">
        <path
          d="M2.2 12c2.3-4.3 5.8-6.6 9.8-6.6s7.5 2.3 9.8 6.6c-2.3 4.3-5.8 6.6-9.8 6.6S4.5 16.3 2.2 12z"
          fill="#f8fafc"
          stroke="#0b0f17"
          strokeWidth="1.2"
          strokeLinejoin="round"
        />
        <g className="sentry-pupil">
          <circle cx="12" cy="12" r="3.3" fill="#05070b" />
          <circle cx="13.1" cy="10.9" r="0.9" fill="#f8fafc" opacity="0.9" />
        </g>
      </svg>
    </span>
  );
}
