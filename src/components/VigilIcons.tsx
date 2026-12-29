import type { ThreatVerdict } from "../types";

interface IconProps {
  size?: number;
  className?: string;
}

/** Crisp inline SVG icon per threat verdict. */
export function VerdictIcon({
  verdict,
  size = 14,
  className,
}: IconProps & { verdict: ThreatVerdict }) {
  switch (verdict) {
    case "clean_cheat":
      return (
        <svg
          width={size}
          height={size}
          viewBox="0 0 18 18"
          fill="none"
          className={className}
          aria-hidden="true"
        >
          <path
            d="M9 1.75L3 4.25V8.6C3 12.2 5.56 15.2 9 16.25C12.44 15.2 15 12.2 15 8.6V4.25L9 1.75Z"
            stroke="currentColor"
            strokeWidth="1.65"
            strokeLinejoin="round"
          />
          <path
            d="M6.3 9.1L8.15 10.95L11.9 7.2"
            stroke="currentColor"
            strokeWidth="1.75"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      );
    case "informational":
      return (
        <svg
          width={size}
          height={size}
          viewBox="0 0 18 18"
          fill="none"
          className={className}
          aria-hidden="true"
        >
          <path
            d="M9 2L15 5.4V12.6L9 16L3 12.6V5.4L9 2Z"
            stroke="currentColor"
            strokeWidth="1.6"
            strokeLinejoin="round"
          />
          <path
            d="M3.3 5.6L9 9L14.7 5.6M9 9V15.7"
            stroke="currentColor"
            strokeWidth="1.5"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      );
    case "suspicious":
      return (
        <svg
          width={size}
          height={size}
          viewBox="0 0 18 18"
          fill="none"
          className={className}
          aria-hidden="true"
        >
          <path
            d="M8.13 3.15L2.05 13.7C1.66 14.37 2.15 15.2 2.92 15.2H15.08C15.85 15.2 16.34 14.37 15.95 13.7L9.87 3.15C9.48 2.48 8.52 2.48 8.13 3.15Z"
            stroke="currentColor"
            strokeWidth="1.65"
            strokeLinejoin="round"
          />
          <path
            d="M9 6.8V10.1"
            stroke="currentColor"
            strokeWidth="1.75"
            strokeLinecap="round"
          />
          <circle cx="9" cy="12.55" r="0.9" fill="currentColor" />
        </svg>
      );
    case "harmful":
    default:
      return (
        <svg
          width={size}
          height={size}
          viewBox="0 0 18 18"
          fill="none"
          className={className}
          aria-hidden="true"
        >
          <path
            d="M9 1.75L3 4.25V8.6C3 12.2 5.56 15.2 9 16.25C12.44 15.2 15 12.2 15 8.6V4.25L9 1.75Z"
            stroke="currentColor"
            strokeWidth="1.65"
            strokeLinejoin="round"
          />
          <path
            d="M6.8 6.8L11.2 11.2M11.2 6.8L6.8 11.2"
            stroke="currentColor"
            strokeWidth="1.75"
            strokeLinecap="round"
          />
        </svg>
      );
  }
}

/** One-click Allow & watch icon: shield with calm eye inside. */
export function AllowWatchIcon({ size = 14, className }: IconProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 18 18"
      fill="none"
      className={className}
      aria-hidden="true"
    >
      <path
        d="M9 1.75L3 4.25V8.6C3 12.2 5.56 15.2 9 16.25C12.44 15.2 15 12.2 15 8.6V4.25L9 1.75Z"
        stroke="currentColor"
        strokeWidth="1.55"
        strokeLinejoin="round"
      />
      <path
        d="M5.4 9C6.25 7.55 7.5 6.85 9 6.85C10.5 6.85 11.75 7.55 12.6 9C11.75 10.45 10.5 11.15 9 11.15C7.5 11.15 6.25 10.45 5.4 9Z"
        stroke="currentColor"
        strokeWidth="1.4"
        strokeLinejoin="round"
      />
      <circle cx="9" cy="9" r="1.25" fill="currentColor" />
    </svg>
  );
}

/** Small consistent inline SVG icon per cheat-harm category. */
export function HarmCategoryIcon({
  category,
  size = 13,
  className,
}: IconProps & { category: string }) {
  switch (category) {
    case "discord_token_theft":
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" fill="none" className={className} aria-hidden="true">
          <rect x="2" y="3.5" width="12" height="9" rx="2.5" stroke="currentColor" strokeWidth="1.5" />
          <circle cx="6" cy="8" r="1.1" fill="currentColor" />
          <circle cx="10" cy="8" r="1.1" fill="currentColor" />
        </svg>
      );
    case "browser_credential_theft":
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" fill="none" className={className} aria-hidden="true">
          <circle cx="6" cy="8" r="3" stroke="currentColor" strokeWidth="1.5" />
          <path d="M8.8 8H14M12 8V10.5M14 8V10" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
        </svg>
      );
    case "webhook_exfil":
    case "telegram_exfil":
    case "paste_exfil":
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" fill="none" className={className} aria-hidden="true">
          <path d="M2.5 8L13.5 3L10.8 13.5L7.6 9.4L2.5 8Z" stroke="currentColor" strokeWidth="1.45" strokeLinejoin="round" />
        </svg>
      );
    case "crypto_miner":
    case "crypto_clipper":
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" fill="none" className={className} aria-hidden="true">
          <circle cx="8" cy="8" r="5.5" stroke="currentColor" strokeWidth="1.5" />
          <path d="M8 4.8V11.2M6.2 6.5H9.2C9.9 6.5 10.3 6.9 10.3 7.4C10.3 7.9 9.9 8.2 9.2 8.2H6.2M6.2 8.2H9.5C10.1 8.2 10.6 8.6 10.6 9.2C10.6 9.8 10.1 10.1 9.4 10.1H6.2" stroke="currentColor" strokeWidth="1.25" strokeLinecap="round" />
        </svg>
      );
    case "ransomware_pattern":
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" fill="none" className={className} aria-hidden="true">
          <rect x="3.2" y="7" width="9.6" height="6.8" rx="1.6" stroke="currentColor" strokeWidth="1.5" />
          <path d="M5.5 7V5.2C5.5 3.8 6.6 2.7 8 2.7C9.4 2.7 10.5 3.8 10.5 5.2V7" stroke="currentColor" strokeWidth="1.5" />
        </svg>
      );
    case "unnecessary_persistence":
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" fill="none" className={className} aria-hidden="true">
          <path d="M12.5 8A4.5 4.5 0 1 1 9.5 3.75" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
          <path d="M9.5 2V4.5H12" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      );
    default:
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" fill="none" className={className} aria-hidden="true">
          <circle cx="8" cy="8" r="5.5" stroke="currentColor" strokeWidth="1.5" />
          <path d="M8 5.2V8.5" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
          <circle cx="8" cy="10.8" r="0.85" fill="currentColor" />
        </svg>
      );
  }
}

/** Bootable USB rescue scanner icon for No-Defender mode. */
export function RescueUsbIcon({ size = 15, className }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 18 18" fill="none" className={className} aria-hidden="true">
      <rect x="4" y="6.5" width="10" height="8.5" rx="2" stroke="currentColor" strokeWidth="1.6" />
      <path d="M6.2 6.5V3.3C6.2 2.86 6.56 2.5 7 2.5H11C11.44 2.5 11.8 2.86 11.8 3.3V6.5" stroke="currentColor" strokeWidth="1.5" />
      <path d="M7.6 10.75H10.4M9 9.35V12.15" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
    </svg>
  );
}
